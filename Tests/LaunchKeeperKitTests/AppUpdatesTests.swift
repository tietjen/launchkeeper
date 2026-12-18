import XCTest
@testable import LaunchKeeperKit

/// The update check: local facts, the three sources, the pre-check.
/// Everything is answered from memory — no test asks a real server.
final class AppUpdatesTests: XCTestCase {
    private var root = ""
    private var disk = DiskView()
    /// The server the tests talk to: answers from memory, notes what was asked.
    private final class Server: @unchecked Sendable {
        private let lock = NSLock()
        private var log: [String] = []
        private var table: [String: Result<Data, UpdateFetcher.Failure>] = [:]
        var asked: [String] { lock.withLock { log } }
        subscript(url: String) -> Result<Data, UpdateFetcher.Failure>? {
            get { lock.withLock { table[url] } }
            set { lock.withLock { table[url] = newValue } }
        }
        func get(_ url: URL) -> Result<Data, UpdateFetcher.Failure> {
            lock.withLock {
                log.append(url.absoluteString)
                return table[url.absoluteString] ?? .failure(UpdateFetcher.Failure("HTTP 404"))
            }
        }
    }

    /// The store numbers this Mac "noted", by app path.
    private var storeNumbers: [String: Int] = [:]
    private var answers = Server()
    private var asked: [String] { answers.asked }

    override func setUpWithError() throws {
        root = NSTemporaryDirectory() + "lk-updates-" + UUID().uuidString
        try FileManager.default.createDirectory(atPath: root, withIntermediateDirectories: true)
        disk = DiskView(rootPrefix: root)
    }

    override func tearDown() {
        try? FileManager.default.removeItem(atPath: root)
    }

    // MARK: - Helpers

    /// A string shaped like an Ed25519 public key (32 bytes).
    private let key = Data(repeating: 7, count: 32).base64EncodedString()
    /// A string shaped like an Ed25519 signature (64 bytes).
    private static let signature = Data(repeating: 9, count: 64).base64EncodedString()

    @discardableResult
    private func app(_ name: String, id: String, version: String = "1.0", build: String = "100",
                     extra: [String: Any] = [:], receipt: Bool = false) throws -> AppIdentity {
        let path = "/Applications/\(name).app"
        try FileManager.default.createDirectory(atPath: root + path + "/Contents", withIntermediateDirectories: true)
        var info: [String: Any] = ["CFBundleIdentifier": id, "CFBundleName": name,
                                   "CFBundleShortVersionString": version, "CFBundleVersion": build]
        info.merge(extra) { _, new in new }
        try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0)
            .write(to: URL(fileURLWithPath: root + path + "/Contents/Info.plist"))
        if receipt {
            try FileManager.default.createDirectory(atPath: root + path + "/Contents/_MASReceipt",
                                                    withIntermediateDirectories: true)
            try Data("r".utf8).write(to: URL(fileURLWithPath: root + path + "/Contents/_MASReceipt/receipt"))
        }
        return try XCTUnwrap(AppIdentity.read(bundlePath: path, disk: disk))
    }

    private func cask(_ token: String, app: String, version: String) throws {
        let folder = root + "/opt/homebrew/Caskroom/\(token)/.metadata"
        try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
        let receipt: [String: Any] = ["source": ["version": version],
                                      "uninstall_artifacts": [["uninstall": [["quit": "x"]]], ["app": [app]]]]
        try JSONSerialization.data(withJSONObject: receipt)
            .write(to: URL(fileURLWithPath: folder + "/INSTALL_RECEIPT.json"))
    }

    private func checker() -> UpdateChecker {
        let server = answers
        var checker = UpdateChecker(fetch: UpdateFetcher { server.get($0) }, system: "14.5.0", country: "de")
        let numbers = storeNumbers
        checker.storeNumber = { numbers[$0] }       // never Spotlight in a test
        return checker
    }

    private func feed(_ items: String) -> Result<Data, UpdateFetcher.Failure> {
        .success(Data("""
        <?xml version="1.0"?>
        <rss xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle" version="2.0"><channel>
        \(items)
        </channel></rss>
        """.utf8))
    }

    private func item(build: String, short: String, url: String = "https://vendor.example/app.zip",
                      signature: String? = AppUpdatesTests.signature, more: String = "") -> String {
        """
        <item><title>\(short)</title><pubDate>Mon, 14 Dec 2026 10:00:00 +0000</pubDate>
        <sparkle:version>\(build)</sparkle:version><sparkle:shortVersionString>\(short)</sparkle:shortVersionString>
        \(more)
        <enclosure url="\(url)" length="1" type="application/octet-stream"\(signature.map { " sparkle:edSignature=\"\($0)\"" } ?? "")/>
        </item>
        """
    }

    private func facts(_ apps: [AppIdentity]) -> [AppUpdateFacts] {
        UpdateChecker.facts(for: apps, disk: disk)
    }

    // MARK: - Versions

    func testVersionsAreOrderedLikeSparkleDoes() {
        XCTAssertTrue(VersionOrder.isNewer("1.10", than: "1.9"))
        XCTAssertTrue(VersionOrder.isNewer("3.1.0", than: "2.12.2"))
        XCTAssertFalse(VersionOrder.isNewer("1.2", than: "1.2.0"))
        XCTAssertFalse(VersionOrder.isNewer("1.2.0", than: "1.2"))
        XCTAssertTrue(VersionOrder.isNewer("1.2.1", than: "1.2"))
        XCTAssertTrue(VersionOrder.isNewer("1.0", than: "1.0b3"), "a pre-release is older than its release")
        XCTAssertTrue(VersionOrder.isNewer("1.0b4", than: "1.0b3"))
        XCTAssertTrue(VersionOrder.isNewer("72", than: "071"))
        XCTAssertFalse(VersionOrder.isNewer("1.0", than: "1.0"))
        XCTAssertTrue(VersionOrder.isNewer("99999999999999999999999999.1", than: "99999999999999999999999998.9"),
                      "numbers too large for an integer still compare")
        XCTAssertEqual(VersionOrder.compare("v8.38.0", "8.38.0"), .orderedSame, "a tag name is the version")
        XCTAssertEqual(VersionOrder.compare("6.3.1 (45300)", "6.3.1.45300"), .orderedSame)
        XCTAssertTrue(VersionOrder.isNewer("1.0", than: "1.0-rc1"))
    }

    // MARK: - Local facts

    func testFactsComeFromTheBundleAndTheCaskroom() throws {
        let sparkle = try app("Term", id: "com.vendor.term",
                              extra: ["SUFeedURL": "https://vendor.example/appcast.xml", "SUPublicEDKey": key])
        let store = try app("Notes", id: "com.vendor.notes", receipt: true)
        let brewed = try app("Duck", id: "com.vendor.duck")
        let plain = try app("Plain", id: "com.vendor.plain")
        try cask("duck", app: "Duck.app", version: "9.5.4")
        let found = facts([sparkle, store, brewed, plain])
        XCTAssertEqual(found.map(\.source), [.sparkle, .appStore, .homebrew, .unknown])
        XCTAssertEqual(found[0].build, "100")
        XCTAssertTrue(found[0].hasUpdateKey)
        XCTAssertEqual(found[2].cask, "duck")
        XCTAssertEqual(found[2].caskVersion, "9.5.4")
    }

    func testAStoreReceiptWinsOverAFeedInTheBundle() throws {
        let both = try app("Both", id: "com.vendor.both", extra: ["SUFeedURL": "https://vendor.example/a.xml"],
                           receipt: true)
        XCTAssertEqual(facts([both])[0].source, .appStore)
    }

    func testACaskFolderWithAnOddNameIsNotRead() throws {
        try cask("..evil", app: "Duck.app", version: "1")
        try cask("Has Space", app: "Duck.app", version: "1")
        XCTAssertTrue(HomebrewCasks.installed(disk: disk).isEmpty)
        XCTAssertFalse(HomebrewCasks.isToken("a/b"))
        XCTAssertFalse(HomebrewCasks.isToken("a?b=c"))
        XCTAssertTrue(HomebrewCasks.isToken("visual-studio-code@insiders"))
    }

    /// Review: the cask renames the app, the receipt is missing, or two casks claim one app.
    func testCasksAreMatchedByTheAppsPlaceNotByAName() throws {
        // A cask that renames its app: on disk it has the target's name.
        let folder = root + "/opt/homebrew/Caskroom/renamed/.metadata"
        try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
        try JSONSerialization.data(withJSONObject: ["source": ["version": "2.0"],
            "uninstall_artifacts": [["app": ["Original.app", ["target": "Shown.app"]]]]])
            .write(to: URL(fileURLWithPath: folder + "/INSTALL_RECEIPT.json"))
        // An old cask without a receipt: only Homebrew's link says where the app is.
        let old = root + "/opt/homebrew/Caskroom/old/1.5"
        try FileManager.default.createDirectory(atPath: old, withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(atPath: old + "/Old.app", withDestinationPath: "/Applications/Old.app")
        // Two casks that both say they placed the same app.
        try cask("one", app: "Twice.app", version: "1")
        try cask("two", app: "Twice.app", version: "1")
        let found = HomebrewCasks.installed(disk: disk)
        XCTAssertEqual(found["/Applications/Shown.app"]?.token, "renamed")
        XCTAssertNil(found["/Applications/Original.app"])
        XCTAssertEqual(found["/Applications/Old.app"], HomebrewCasks.Installed(token: "old", version: "1.5"))
        XCTAssertNil(found["/Applications/Twice.app"], "claimed by two: given to neither")
        // An app of the same file name elsewhere is not the cask's.
        XCTAssertNil(found[NSHomeDirectory() + "/Applications/Shown.app"])
    }

    func testAPlaceholderIsNoUpdateKey() throws {
        let term = try app("Term", id: "com.vendor.term",
                           extra: ["SUFeedURL": "https://vendor.example/appcast.xml", "SUPublicEDKey": "TODO"])
        XCTAssertFalse(facts([term])[0].hasUpdateKey)
        XCTAssertFalse(AppUpdateFacts.decodes(Data(count: 31).base64EncodedString(), bytes: 32), "one byte short")
        XCTAssertTrue(AppUpdateFacts.decodes("  " + key + "\n", bytes: 32), "space around it is not part of it")
    }

    /// Second review: a link that does not name an absolute app path is ignored,
    /// and a receipt name with a folder in it is left to the link.
    func testOddCaskRecordsAreNotGuessedAt() throws {
        let old = root + "/opt/homebrew/Caskroom/rel/1.0"
        try FileManager.default.createDirectory(atPath: old, withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(atPath: old + "/Rel.app", withDestinationPath: "../../Rel.app")
        let folder = root + "/opt/homebrew/Caskroom/deep/.metadata"
        try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
        try JSONSerialization.data(withJSONObject: ["uninstall_artifacts": [["app": ["Sub/Deep.app"]]]])
            .write(to: URL(fileURLWithPath: folder + "/INSTALL_RECEIPT.json"))
        XCTAssertTrue(HomebrewCasks.installed(disk: disk).isEmpty)
    }

    func testOfflineAsksNobodyAndNamesTheHost() throws {
        let sparkle = try app("Term", id: "com.vendor.term", extra: ["SUFeedURL": "https://vendor.example/appcast.xml"])
        let plain = try app("Plain", id: "com.vendor.plain")
        let plan = checker().plan(facts([sparkle, plain]))
        XCTAssertEqual(plan.map(\.state), [.notChecked, .noSource])
        XCTAssertEqual(plan[0].asks, "vendor.example")
        XCTAssertTrue(asked.isEmpty)
    }

    // MARK: - Sparkle

    func testAFeedWithANewerBuildIsAnUpdateThatPassesThePreCheck() throws {
        let term = try app("Term", id: "com.vendor.term", version: "3.7.9", build: "379",
                           extra: ["SUFeedURL": "https://vendor.example/appcast.xml", "SUPublicEDKey": key])
        answers["https://vendor.example/appcast.xml"] = feed(
            item(build: "378", short: "3.7.8") + item(build: "3710", short: "3.7.10",
                 more: "<sparkle:releaseNotesLink>https://vendor.example/notes.html</sparkle:releaseNotesLink>"))
        let status = checker().check(facts([term]))[0]
        XCTAssertEqual(status.state, .available)
        XCTAssertEqual(status.available, "3.7.10")
        XCTAssertEqual(status.availableBuild, "3710")
        XCTAssertEqual(status.notes, "https://vendor.example/notes.html")
        XCTAssertTrue(status.concerns.isEmpty)
        XCTAssertTrue(status.verifiable)
        XCTAssertEqual(status.verification, .passed)
        XCTAssertEqual(asked, ["https://vendor.example/appcast.xml"])
    }

    func testTheSameOrAnOlderBuildIsCurrent() throws {
        let term = try app("Term", id: "com.vendor.term", version: "3.7.10", build: "3710",
                           extra: ["SUFeedURL": "https://vendor.example/appcast.xml"])
        answers["https://vendor.example/appcast.xml"] = feed(item(build: "3710", short: "3.7.10"))
        let status = checker().check(facts([term]))[0]
        XCTAssertEqual(status.state, .current)
        XCTAssertEqual(status.verification, .notAssessed, "no update: nothing to judge — not “nothing in the way”")
    }

    /// Review S1: a delta's enclosure (signed, HTTPS) must not stand in for the full download.
    func testADeltaIsNotTheDownload() throws {
        let term = try app("Term", id: "com.vendor.term",
                           extra: ["SUFeedURL": "https://vendor.example/appcast.xml", "SUPublicEDKey": key])
        answers["https://vendor.example/appcast.xml"] = feed("""
            <item><sparkle:version>200</sparkle:version><sparkle:shortVersionString>2.0</sparkle:shortVersionString>
            <sparkle:deltas><enclosure url="https://vendor.example/d.delta" sparkle:version="999"
              sparkle:deltaFrom="100" sparkle:edSignature="\(Self.signature)"/></sparkle:deltas>
            <enclosure url="http://vendor.example/full.zip"/></item>
            """)
        let status = checker().check(facts([term]))[0]
        XCTAssertEqual(status.availableBuild, "200")
        XCTAssertEqual(status.download, "http://vendor.example/full.zip")
        XCTAssertEqual(status.concerns, [.downloadNotSecure, .noSignature])
        XCTAssertEqual(status.verification, .failed)
    }

    /// Review: a build is never compared with a shown version.
    func testOnlyLikeIsComparedWithLike() throws {
        let term = try app("Term", id: "com.vendor.term", version: "3.7.9", build: "",
                           extra: ["SUFeedURL": "https://vendor.example/appcast.xml"])
        answers["https://vendor.example/appcast.xml"] = feed(
            "<item><sparkle:version>3710</sparkle:version><enclosure url=\"https://vendor.example/a.zip\"/></item>")
        let status = checker().check(facts([term]))[0]
        XCTAssertEqual(status.state, .unknown)
        XCTAssertEqual(status.reason, "the versions cannot be compared")
    }

    func testASignatureThatIsNoSignatureDoesNotPass() throws {
        let term = try app("Term", id: "com.vendor.term",
                           extra: ["SUFeedURL": "https://vendor.example/appcast.xml", "SUPublicEDKey": key])
        answers["https://vendor.example/appcast.xml"] = feed(item(build: "200", short: "2.0", signature: "x"))
        XCTAssertEqual(checker().check(facts([term]))[0].concerns, [.noSignature])
    }

    /// An installed app chooses its feed address — it must not point this tool at the home network.
    func testAFeedOnALocalAddressIsNotAsked() throws {
        for (index, feed) in ["https://localhost/a.xml", "https://192.168.1.10/a.xml", "https://nas.local/a.xml",
                              "https://[::1]/a.xml", "https://printer/a.xml", "https://git.home.arpa/a.xml"].enumerated() {
            let term = try app("Term\(index)", id: "com.vendor.term\(index)", extra: ["SUFeedURL": feed])
            let status = checker().check(facts([term]))[0]
            XCTAssertEqual(status.reason, "the feed points at a local address — not asked", feed)
        }
        XCTAssertTrue(asked.isEmpty)
        XCTAssertTrue(UpdateFetcher.isPublic(host: "vendor.example"))
        XCTAssertTrue(UpdateFetcher.isPublic(host: "updates.1password.com"))
        for host in ["localhost.", "nas.local.", "0x7f.1", "127.1", "2130706433", "127.0.0.1.", "::ffff:127.0.0.1",
                     "exa\nmple.com", "", "a..b"] {
            XCTAssertFalse(UpdateFetcher.isPublic(host: host), host)
        }
    }

    /// Review S5: a feed must not write lines of its own into the output.
    func testForeignTextIsOneBoundedLine() throws {
        let term = try app("Term", id: "com.vendor.term", extra: ["SUFeedURL": "https://vendor.example/appcast.xml"])
        answers["https://vendor.example/appcast.xml"] = feed("""
            <item><pubDate>today&#10;UPDATE  Evil  1 → 2&#10;        pre-check: passed</pubDate>
            <sparkle:version>200</sparkle:version>
            <sparkle:shortVersionString>2.0\(String(repeating: "9", count: 500))</sparkle:shortVersionString>
            <enclosure url="https://vendor.example/a.zip"/></item>
            """)
        let status = checker().check(facts([term]))[0]
        XCTAssertEqual(status.available?.count, 64)
        XCTAssertFalse(status.published?.contains("\n") ?? true)
        XCTAssertEqual(UpdateChecker.clean("a\u{1B}[2Jb\u{202E}c\r\nd"), "a[2Jbcd", "escape and direction marks go")
        let text = UpdateRenderer.render([status], all: true)
        XCTAssertEqual(text.components(separatedBy: "\n").filter { $0.hasPrefix("UPDATE") }.count, 1)
        // What the bundle itself claims is foreign text, too: its identifier, its feed's host.
        let odd = try app("Odd", id: "com.vendor.odd\nUPDATE  Evil", extra: ["SUFeedURL": "https://exa%0Ample%1B.com/a.xml"])
        let plan = checker().plan(facts([odd]))
        let listed = UpdateRenderer.render(plan, all: true)
        XCTAssertEqual(listed.components(separatedBy: "\n").count, 2, "one line for the app, one summary")
        XCTAssertFalse(listed.unicodeScalars.contains { $0.value == 27 })
        XCTAssertEqual(checker().check(facts([odd]))[0].reason, "the feed points at a local address — not asked",
                       "a host that is no DNS name is not asked")
        XCTAssertEqual(UpdateChecker.clean(String(repeating: "a\u{301}", count: 5000), limit: 8)?.unicodeScalars.count, 8)
    }

    func testWhatStandsInTheWayOfAVerifiedUpdateIsNamed() throws {
        let term = try app("Term", id: "com.vendor.term", extra: ["SUFeedURL": "https://vendor.example/appcast.xml"])
        answers["https://vendor.example/appcast.xml"] = feed(
            item(build: "200", short: "2.0", url: "http://vendor.example/app.zip", signature: nil))
        let status = checker().check(facts([term]))[0]
        XCTAssertEqual(status.state, .available)
        XCTAssertEqual(status.concerns, [.noKey, .downloadNotSecure, .noSignature])
        XCTAssertFalse(status.verifiable)
    }

    func testAFeedOverPlainHTTPIsNotAskedAtAll() throws {
        let term = try app("Term", id: "com.vendor.term", extra: ["SUFeedURL": "http://vendor.example/appcast.xml"])
        let status = checker().check(facts([term]))[0]
        XCTAssertEqual(status.state, .unknown)
        XCTAssertEqual(status.concerns, [.feedNotSecure])
        XCTAssertTrue(asked.isEmpty)
    }

    func testAFeedAddressWithCredentialsOrWithoutHostIsNotAsked() {
        XCTAssertFalse(UpdateFetcher.allowed(URL(string: "https://user:secret@vendor.example/a.xml")!))
        XCTAssertFalse(UpdateFetcher.allowed(URL(string: "file:///etc/passwd")!))
        XCTAssertFalse(UpdateFetcher.allowed(URL(string: "https:///a.xml")!))
        XCTAssertTrue(UpdateFetcher.allowed(URL(string: "https://vendor.example/a.xml")!))
    }

    func testBetaChannelOtherSystemsAndTooNewSystemsAreNotOffered() throws {
        let term = try app("Term", id: "com.vendor.term", extra: ["SUFeedURL": "https://vendor.example/appcast.xml"])
        answers["https://vendor.example/appcast.xml"] = feed(
            item(build: "900", short: "9.0", more: "<sparkle:channel>beta</sparkle:channel>")
            + item(build: "800", short: "8.0", more: "<sparkle:minimumSystemVersion>15.0</sparkle:minimumSystemVersion>")
            + item(build: "700", short: "7.0").replacingOccurrences(of: "type=", with: "sparkle:os=\"windows\" type=")
            + item(build: "150", short: "1.5", more: "<sparkle:minimumSystemVersion>14.0</sparkle:minimumSystemVersion>"))
        let status = checker().check(facts([term]))[0]
        XCTAssertEqual(status.available, "1.5")
        // Review S3: an entry this macOS is too new for is not offered either.
        answers["https://vendor.example/appcast.xml"] = feed(
            item(build: "300", short: "3.0", more: "<sparkle:maximumSystemVersion>13.9</sparkle:maximumSystemVersion>")
            + item(build: "150", short: "1.5"))
        XCTAssertEqual(checker().check(facts([term]))[0].available, "1.5")
    }

    func testAFeedThatIsNotAFeedOrDoesNotAnswerIsUnknownWithTheReason() throws {
        let term = try app("Term", id: "com.vendor.term", extra: ["SUFeedURL": "https://vendor.example/appcast.xml"])
        answers["https://vendor.example/appcast.xml"] = .success(Data("<html>login</html>".utf8))
        var status = checker().check(facts([term]))[0]
        XCTAssertEqual(status.state, .unknown)
        XCTAssertEqual(status.reason, "the feed has no entry for this system")
        answers["https://vendor.example/appcast.xml"] = .failure(UpdateFetcher.Failure("timed out"))
        status = checker().check(facts([term]))[0]
        XCTAssertEqual(status.reason, "feed: timed out")
    }

    /// The feed is foreign text: an entity that points at a local file stays unresolved.
    func testAnExternalEntityInAFeedIsNotResolved() throws {
        let secret = root + "/secret.txt"
        try Data("TOP-SECRET".utf8).write(to: URL(fileURLWithPath: secret))
        let xml = """
        <?xml version="1.0"?><!DOCTYPE rss [<!ENTITY x SYSTEM "file://\(secret)">]>
        <rss xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle"><channel><item>
        <sparkle:version>200</sparkle:version><sparkle:shortVersionString>&x;</sparkle:shortVersionString>
        <enclosure url="https://vendor.example/a.zip"/></item></channel></rss>
        """
        let items = Appcast.items(in: Data(xml.utf8))
        XCTAssertFalse(items.contains { ($0.shortVersion ?? "").contains("TOP-SECRET") })
    }

    func testANotesLinkThatIsNotHTTPSIsNotPassedOn() throws {
        let term = try app("Term", id: "com.vendor.term", extra: ["SUFeedURL": "https://vendor.example/appcast.xml"])
        answers["https://vendor.example/appcast.xml"] = feed(
            item(build: "200", short: "2.0", more: "<sparkle:releaseNotesLink>file:///etc/passwd</sparkle:releaseNotesLink>"))
        XCTAssertNil(checker().check(facts([term]))[0].notes)
    }

    // MARK: - App Store

    func testStoreAppsAreAskedInOneQuestion() throws {
        let notes = try app("Notes", id: "com.vendor.notes", version: "7.72", receipt: true)
        let draw = try app("Draw", id: "com.vendor.draw", version: "2.0", receipt: true)
        let gone = try app("Gone", id: "com.vendor.gone", version: "1.0", receipt: true)
        let url = "https://itunes.apple.com/lookup?bundleId=com.vendor.draw,com.vendor.gone,com.vendor.notes&country=de"
        answers[url] = .success(try JSONSerialization.data(withJSONObject: ["resultCount": 2, "results": [
            ["bundleId": "com.vendor.notes", "version": "7.72", "trackId": 1, "kind": "mac-software"],
            ["bundleId": "com.vendor.draw", "version": "2.1", "trackId": 42, "kind": "mac-software",
             "currentVersionReleaseDate": "2026-12-08T17:37:22Z"]]]))
        let statuses = checker().check(facts([notes, draw, gone]))
        XCTAssertEqual(asked, [url])
        XCTAssertEqual(statuses.map(\.state), [.current, .available, .unknown])
        XCTAssertEqual(statuses[1].available, "2.1")
        XCTAssertEqual(statuses[1].download, "macappstore://apps.apple.com/app/id42")
        XCTAssertTrue(statuses[2].reason?.hasPrefix("not in the App Store of “de”") ?? false)
        XCTAssertEqual(statuses[1].verification, .store)
        XCTAssertFalse(statuses[1].verifiable, "the store verifies its own — LaunchKeeper does not replace store apps")
    }

    /// Review S3: the store offers a Mac only what runs on it.
    func testAStoreVersionThatNeedsANewerSystemIsNoUpdate() throws {
        let notes = try app("Notes", id: "com.vendor.notes", version: "7.0", receipt: true)
        answers["https://itunes.apple.com/lookup?bundleId=com.vendor.notes&country=de"] = .success(
            try JSONSerialization.data(withJSONObject: ["results": [
                ["bundleId": "com.vendor.notes", "version": "8.0", "minimumOsVersion": "15.0", "kind": "mac-software"]]]))
        let status = checker().check(facts([notes]))[0]
        XCTAssertEqual(status.state, .current)
        XCTAssertEqual(status.reason, "8.0 needs macOS 15.0")
        XCTAssertTrue(UpdateRenderer.render([status], all: true).contains("(8.0 needs macOS 15.0)"))
    }

    /// Second review: an iPhone app on the Mac is read from the iOS entry,
    /// a Mac app from the Mac entry — one bundle identifier can have both —
    /// and an iOS version is never held against this Mac's macOS.
    func testEachStoreAppIsReadFromTheEntryOfItsOwnKind() throws {
        let mac = try app("Both", id: "com.vendor.both", version: "3.2", receipt: true)
        // An iPhone app: a wrapper without `Contents`, the real bundle inside.
        let wrapper = root + "/Applications/Phone.app/Wrapper"
        try FileManager.default.createDirectory(atPath: wrapper + "/Phone.app", withIntermediateDirectories: true)
        try PropertyListSerialization.data(fromPropertyList: ["CFBundleIdentifier": "com.vendor.phone",
            "CFBundleName": "Phone", "CFBundleShortVersionString": "7.0"], format: .xml, options: 0)
            .write(to: URL(fileURLWithPath: wrapper + "/Phone.app/Info.plist"))
        try Data("m".utf8).write(to: URL(fileURLWithPath: wrapper + "/iTunesMetadata.plist"))
        let phone = try XCTUnwrap(AppIdentity.read(bundlePath: "/Applications/Phone.app", disk: disk))
        let found = facts([mac, phone])
        XCTAssertEqual(found.map(\.mobile), [false, true])
        XCTAssertEqual(found.map(\.source), [.appStore, .appStore])
        answers["https://itunes.apple.com/lookup?bundleId=com.vendor.both,com.vendor.phone&country=de"] = .success(
            try JSONSerialization.data(withJSONObject: ["results": [
                ["bundleId": "com.vendor.both", "version": "3.2", "kind": "mac-software"],
                ["bundleId": "com.vendor.both", "version": "5.1", "kind": "software", "minimumOsVersion": "18.0"],
                ["bundleId": "com.vendor.phone", "version": "7.72", "kind": "software", "minimumOsVersion": "17.0"]]]))
        let statuses = checker().check(found)
        XCTAssertEqual(statuses[0].state, .current, "the iOS edition's 5.1 is not this Mac app's update")
        XCTAssertEqual(statuses[1].state, .available, "iOS 17 as a minimum says nothing about macOS 14")
        XCTAssertEqual(statuses[1].available, "7.72")
    }

    /// Seen on a real system (Kindle, AusweisApp, Prime Video): a Mac app the
    /// store lists only once, under the mobile kind — one version for all devices.
    func testAUniversalAppIsReadFromItsOnlyEntry() throws {
        let kindle = try app("Kindle", id: "com.vendor.kindle", version: "7.72", receipt: true)
        let video = try app("Video", id: "com.vendor.video", version: "10.160", receipt: true)
        answers["https://itunes.apple.com/lookup?bundleId=com.vendor.kindle,com.vendor.video&country=de"] = .success(
            try JSONSerialization.data(withJSONObject: ["results": [
                ["bundleId": "com.vendor.kindle", "version": "7.72", "kind": "software", "minimumOsVersion": "17.0",
                 "trackId": 302],
                ["bundleId": "com.vendor.video", "version": "10.161.1", "kind": "software", "minimumOsVersion": "17.0",
                 "trackId": 545],
                ["bundleId": "com.vendor.odd", "version": "9.9", "trackId": 7]]]))
        storeNumbers = ["/Applications/Kindle.app": 302, "/Applications/Video.app": 545]
        let statuses = checker().check(facts([kindle, video]))
        XCTAssertEqual(statuses.map(\.state), [.current, .available], "and its iOS minimum is not held against macOS 14")
        XCTAssertEqual(statuses[1].available, "10.161.1")
        XCTAssertEqual(statuses[1].download, "macappstore://apps.apple.com/app/id545")
    }

    /// Review: the Mac app left the store, a separate iPhone app keeps the
    /// identifier. Only the store's number tells the two apart.
    func testAnEntryForOtherDevicesIsNotThisMacAppsUpdate() throws {
        let left = try app("Left", id: "com.vendor.left", version: "3.2", receipt: true)
        answers["https://itunes.apple.com/lookup?bundleId=com.vendor.left&country=de"] = .success(
            try JSONSerialization.data(withJSONObject: ["results": [
                ["bundleId": "com.vendor.left", "version": "5.1", "kind": "software", "trackId": 999]]]))
        storeNumbers = ["/Applications/Left.app": 111]      // installed from another entry
        var status = checker().check(facts([left]))[0]
        XCTAssertEqual(status.state, .unknown)
        XCTAssertEqual(status.reason, "the store lists this identifier only for other devices — not compared")
        storeNumbers = [:]                                  // Spotlight knows nothing: not guessed
        status = checker().check(facts([left]))[0]
        XCTAssertEqual(status.state, .unknown)
    }

    /// Second review: one failed question must not cost the others' answers.
    func testAFailedStoreQuestionCostsOnlyItsOwnApps() throws {
        let apps = try (0..<45).map { try app("S\($0)", id: String(format: "com.vendor.s%02d", $0), version: "1.0", receipt: true) }
        let second = "https://itunes.apple.com/lookup?bundleId="
            + (40..<45).map { String(format: "com.vendor.s%02d", $0) }.joined(separator: ",") + "&country=de"
        answers[second] = .success(try JSONSerialization.data(withJSONObject: ["results": [
            ["bundleId": "com.vendor.s44", "version": "2.0", "kind": "mac-software"]]]))
        let statuses = checker().check(facts(apps))      // the first question answers 404
        XCTAssertEqual(statuses[0].reason, "App Store: HTTP 404")
        XCTAssertEqual(statuses[44].state, .available)
    }

    func testMoreStoreAppsThanFitOneQuestionAreAskedInSeveral() throws {
        let apps = try (0..<45).map { try app("S\($0)", id: String(format: "com.vendor.s%02d", $0), receipt: true) }
        _ = checker().check(facts(apps))
        XCTAssertEqual(asked.count, 2)
        XCTAssertTrue(asked.allSatisfy { $0.hasPrefix("https://itunes.apple.com/lookup?bundleId=") })
    }

    func testABundleIdentifierThatIsNoNameIsNotSentToTheStore() throws {
        let odd = try app("Odd", id: "com.vendor.odd&country=xx", receipt: true)
        let statuses = checker().check(facts([odd]))
        XCTAssertTrue(asked.isEmpty)
        XCTAssertEqual(statuses[0].state, .unknown)
        XCTAssertEqual(statuses[0].reason, "the bundle identifier is not a plain name — not asked")
    }

    // MARK: - Homebrew

    func testACaskWithANewerVersionIsAnUpdateAndTheAppOnDiskIsTheTruth() throws {
        let duck = try app("Duck", id: "com.vendor.duck", version: "9.5.4")
        let self1 = try app("Pass", id: "com.vendor.pass", version: "8.12.50")
        try cask("duck", app: "Duck.app", version: "9.5.4,1")
        try cask("pass", app: "Pass.app", version: "8.12.40")       // Homebrew's record lags
        answers["https://formulae.brew.sh/api/cask/duck.json"] = .success(try JSONSerialization.data(withJSONObject: [
            "token": "duck", "version": "9.7.0,44100", "url": "https://vendor.example/duck.zip", "sha256": "ab12",
            "auto_updates": false]))
        answers["https://formulae.brew.sh/api/cask/pass.json"] = .success(try JSONSerialization.data(withJSONObject: [
            "token": "pass", "version": "8.12.50", "url": "https://vendor.example/pass.zip", "sha256": "cd34",
            "auto_updates": true]))
        let statuses = checker().check(facts([duck, self1]))
        XCTAssertEqual(statuses[0].state, .available)
        XCTAssertEqual(statuses[0].available, "9.7.0")
        XCTAssertEqual(statuses[0].how, "brew upgrade --cask duck")
        XCTAssertTrue(statuses[0].verifiable)
        XCTAssertEqual(statuses[1].state, .current, "the app updated itself; Homebrew's older record does not count")
        XCTAssertTrue(statuses[1].updatesItself)
    }

    /// Review S2: a cask's version scheme need not be the app's.
    func testWhatHomebrewInstalledAndStillOffersIsCurrentWhateverTheAppCallsItself() throws {
        let text = try app("Text", id: "com.vendor.text", version: "Build 4192")
        let year = try app("Year", id: "com.vendor.year", version: "24.12")
        try cask("text", app: "Text.app", version: "4192")
        try cask("year", app: "Year.app", version: "2024.12,881")
        let own = try app("Own", id: "com.vendor.own", version: "24.12")
        try cask("own", app: "Own.app", version: "2024.12,881")
        answers["https://formulae.brew.sh/api/cask/text.json"] = .success(try JSONSerialization.data(withJSONObject: [
            "version": "4192", "url": "https://vendor.example/t.zip", "sha256": "ab"]))
        answers["https://formulae.brew.sh/api/cask/year.json"] = .success(try JSONSerialization.data(withJSONObject: [
            "version": "2024.12,902", "url": "https://vendor.example/y.zip", "sha256": "ab"]))
        answers["https://formulae.brew.sh/api/cask/own.json"] = .success(try JSONSerialization.data(withJSONObject: [
            "version": "2024.12,902", "url": "https://vendor.example/o.zip", "sha256": "ab", "auto_updates": true]))
        let statuses = checker().check(facts([text, year, own]))
        // Same shown version, a newer build after the comma: both are
        // Homebrew's own scheme, `brew upgrade` would act — unless the app updates itself.
        XCTAssertEqual(statuses.map(\.state), [.current, .available, .current])
        XCTAssertEqual(statuses[1].available, "2024.12,902")
    }

    /// Seen on a real system: Steam states no shown version, only a build
    /// ("6.1"). Homebrew's older record ("6.0") made "6.1 → 6.1" of it.
    func testAnAppWithoutAShownVersionIsComparedByItsBuild() throws {
        let path = "/Applications/Steam.app"
        try FileManager.default.createDirectory(atPath: root + path + "/Contents", withIntermediateDirectories: true)
        try PropertyListSerialization.data(fromPropertyList: ["CFBundleIdentifier": "com.vendor.steam",
            "CFBundleName": "Steam", "CFBundleVersion": "6.1"], format: .xml, options: 0)
            .write(to: URL(fileURLWithPath: root + path + "/Contents/Info.plist"))
        let steam = try XCTUnwrap(AppIdentity.read(bundlePath: path, disk: disk))
        try cask("steam", app: "Steam.app", version: "6.0")
        answers["https://formulae.brew.sh/api/cask/steam.json"] = .success(try JSONSerialization.data(withJSONObject: [
            "version": "6.1", "url": "https://vendor.example/s.dmg", "sha256": "ab"]))
        XCTAssertEqual(checker().check(facts([steam]))[0].state, .current)
        // A build of another form says nothing: "1201" is not newer than
        // "0.6.0". Homebrew's record decides then.
        let other = "/Applications/Brew.app"
        try FileManager.default.createDirectory(atPath: root + other + "/Contents", withIntermediateDirectories: true)
        try PropertyListSerialization.data(fromPropertyList: ["CFBundleIdentifier": "com.vendor.brew",
            "CFBundleName": "Brew", "CFBundleVersion": "1201", "CFBundleShortVersionString": ""], format: .xml, options: 0)
            .write(to: URL(fileURLWithPath: root + other + "/Contents/Info.plist"))
        let brew = try XCTUnwrap(AppIdentity.read(bundlePath: other, disk: disk))
        XCTAssertNil(brew.version, "an empty version is no version")
        try cask("brew", app: "Brew.app", version: "0.5.0")
        answers["https://formulae.brew.sh/api/cask/brew.json"] = .success(try JSONSerialization.data(withJSONObject: [
            "version": "0.6.0", "url": "https://vendor.example/b.zip", "sha256": "ab"]))
        let status = checker().check(facts([brew]))[0]
        XCTAssertEqual(status.state, .available)
        XCTAssertEqual(status.available, "0.6.0")
    }

    func testACaskWithoutChecksumOrWithLatestIsNotVerifiable() throws {
        let duck = try app("Duck", id: "com.vendor.duck", version: "1.0")
        try cask("duck", app: "Duck.app", version: "1.0")
        answers["https://formulae.brew.sh/api/cask/duck.json"] = .success(try JSONSerialization.data(withJSONObject: [
            "version": "2.0", "url": "https://vendor.example/duck.zip", "sha256": "no_check"]))
        var status = checker().check(facts([duck]))[0]
        XCTAssertEqual(status.concerns, [.noChecksum])
        answers["https://formulae.brew.sh/api/cask/duck.json"] = .success(try JSONSerialization.data(withJSONObject: [
            "version": "latest", "url": "https://vendor.example/duck.zip", "sha256": "no_check"]))
        status = checker().check(facts([duck]))[0]
        XCTAssertEqual(status.state, .unknown)
    }

    // MARK: - Output

    func testTheTableNamesUpdateSourceAndPreCheck() throws {
        let term = try app("Term", id: "com.vendor.term", version: "1.0",
                           extra: ["SUFeedURL": "https://vendor.example/appcast.xml"])
        let plain = try app("Plain", id: "com.vendor.plain")
        answers["https://vendor.example/appcast.xml"] = feed(item(build: "200", short: "2.0"))
        let statuses = checker().check(facts([term, plain]))
        let text = UpdateRenderer.render(statuses, all: false)
        XCTAssertTrue(text.contains("UPDATE  Term  1.0 → 2.0  [sparkle]"))
        XCTAssertTrue(text.contains("NOT verifiable — the installed app has no update key"))
        XCTAssertFalse(text.contains("Plain"))
        XCTAssertTrue(text.contains("2 apps: 1 with an update, 0 current, 0 not answered, 1 without a known source"))
        XCTAssertTrue(UpdateRenderer.render(statuses, all: true).contains("Plain"))
        // The JSON carries the same.
        let json = try JSONRenderer.encode(statuses)
        XCTAssertTrue(json.contains("\"no-update-key\""))
        XCTAssertTrue(json.contains("\"verification\" : \"failed\""))
        XCTAssertTrue(json.contains("\"verification\" : \"not-assessed\""))
    }

    // MARK: - The real fetcher, against a server in this process

    /// Review B1: the answer is stopped while it comes in — also without a
    /// stated length — not buffered whole and measured afterwards.
    func testTheRealFetcherStopsAnAnswerThatGrowsTooLarge() {
        let fetcher = UpdateFetcher.live(client: "test", protocols: [StubServer.self])
        StubServer.reset()
        guard case let .failure(failure) = fetcher.get(URL(string: "https://stub.example/endless")!) else {
            return XCTFail("an endless answer was accepted")
        }
        XCTAssertEqual(failure.reason, "answer too large")
        // Not "soon after the limit": how fast the stub is stopped depends on the machine.
        XCTAssertLessThan(StubServer.sent, 64 * 1024 * 1024, "stopped before the server was done")
        guard case let .failure(stated) = fetcher.get(URL(string: "https://stub.example/stated")!) else {
            return XCTFail("an answer that states a huge length was accepted")
        }
        XCTAssertEqual(stated.reason, "answer too large")
    }

    func testTheRealFetcherReadsASmallAnswerAndSendsNothingPersonal() {
        let fetcher = UpdateFetcher.live(client: "launchkeeper/test", protocols: [StubServer.self])
        StubServer.reset()
        guard case let .success(data) = fetcher.get(URL(string: "https://stub.example/small")!) else {
            return XCTFail("no answer")
        }
        XCTAssertEqual(String(decoding: data, as: UTF8.self), "hello")
        XCTAssertEqual(StubServer.headers["User-Agent"], "launchkeeper/test")
        XCTAssertEqual(StubServer.headers["Accept-Language"], "en")
        XCTAssertNil(StubServer.headers["Cookie"])
        guard case let .failure(missing) = fetcher.get(URL(string: "https://stub.example/missing")!) else {
            return XCTFail("a 404 was accepted")
        }
        XCTAssertEqual(missing.reason, "HTTP 404")
        guard case let .failure(plain) = fetcher.get(URL(string: "http://stub.example/small")!) else {
            return XCTFail("plain HTTP was asked")
        }
        XCTAssertEqual(plain.reason, "not an HTTPS address")
    }

    func testTheRealFetcherRefusesARedirectAwayFromHTTPS() {
        let fetcher = UpdateFetcher.live(client: "test", protocols: [StubServer.self])
        StubServer.reset()
        guard case let .failure(failure) = fetcher.get(URL(string: "https://stub.example/redirect")!) else {
            return XCTFail("a redirect to plain HTTP was followed")
        }
        XCTAssertEqual(failure.reason, "redirect refused (not HTTPS, or to a local address)")
        XCTAssertFalse(StubServer.paths.contains("http://stub.example/small"))
        // A public server must not send this tool into the local network either.
        guard case .failure = fetcher.get(URL(string: "https://stub.example/inward")!) else {
            return XCTFail("a redirect to a local address was followed")
        }
        XCTAssertFalse(StubServer.paths.contains("https://nas.local/small"))
    }
}

/// Answers in place of the network, inside the test process.
private final class StubServer: URLProtocol, @unchecked Sendable {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var _sent = 0
    nonisolated(unsafe) private static var _headers: [String: String] = [:]
    nonisolated(unsafe) private static var _paths: [String] = []
    static var sent: Int { lock.withLock { _sent } }
    static var headers: [String: String] { lock.withLock { _headers } }
    static var paths: [String] { lock.withLock { _paths } }
    static func reset() { lock.withLock { _sent = 0; _headers = [:]; _paths = [] } }

    private var stopped = false

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() { Self.lock.withLock { stopped = true } }

    override func startLoading() {
        guard let url = request.url, let client else { return }
        Self.lock.withLock {
            Self._headers = request.allHTTPHeaderFields ?? [:]
            Self._paths.append(url.absoluteString)
        }
        func answer(_ code: Int, headers: [String: String] = [:]) -> HTTPURLResponse {
            HTTPURLResponse(url: url, statusCode: code, httpVersion: "HTTP/1.1", headerFields: headers)!
        }
        switch url.path {
        case "/small":
            client.urlProtocol(self, didReceive: answer(200), cacheStoragePolicy: .notAllowed)
            client.urlProtocol(self, didLoad: Data("hello".utf8))
            client.urlProtocolDidFinishLoading(self)
        case "/missing":
            client.urlProtocol(self, didReceive: answer(404), cacheStoragePolicy: .notAllowed)
            client.urlProtocolDidFinishLoading(self)
        case "/stated":
            client.urlProtocol(self, didReceive: answer(200, headers: ["Content-Length": "999999999"]),
                               cacheStoragePolicy: .notAllowed)
            client.urlProtocol(self, didLoad: Data(count: 1024))
            client.urlProtocolDidFinishLoading(self)
        case "/inward":
            client.urlProtocol(self, wasRedirectedTo: URLRequest(url: URL(string: "https://nas.local/small")!),
                               redirectResponse: answer(302, headers: ["Location": "https://nas.local/small"]))
        case "/redirect":
            client.urlProtocol(self, wasRedirectedTo: URLRequest(url: URL(string: "http://stub.example/small")!),
                               redirectResponse: answer(302, headers: ["Location": "http://stub.example/small"]))
        default:    // "/endless": no stated length, megabyte after megabyte
            client.urlProtocol(self, didReceive: answer(200), cacheStoragePolicy: .notAllowed)
            let chunk = Data(count: 1024 * 1024)
            DispatchQueue.global().async { [self] in
                for _ in 0..<64 {
                    if Self.lock.withLock({ stopped }) { return }
                    client.urlProtocol(self, didLoad: chunk)
                    Self.lock.withLock { Self._sent += chunk.count }
                    Thread.sleep(forTimeInterval: 0.01)
                }
                client.urlProtocolDidFinishLoading(self)
            }
        }
    }
}
