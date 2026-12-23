import CryptoKit
import XCTest
@testable import LaunchKeeperKit

/// Replacing an app with its newer version: every check, the swap, the way
/// back. The installer's own runs download nothing, run no command and ask
/// no framework; the tests of the real tools at the end stay on this Mac (a
/// stub server, `cat`, the seal of a system app). Everything lives in a
/// temporary folder.
final class AppUpdateInstallerTests: XCTestCase {
    private var root = ""
    private var disk = DiskView()
    private let fm = FileManager.default

    /// What the outside world did and what it answers.
    private final class World: @unchecked Sendable {
        var commands: [[String]] = []
        var environments: [[String: String]?] = []
        var asked: [String] = []
        var downloads: [String] = []
        /// The bytes a download writes.
        var bytes = Data([0x50, 0x4B, 0x03, 0x04, 1, 2, 3])
        var signatureHolds = true
        var running = false
        /// Becomes true when the swap is about to happen (a start in between).
        var runningAtSecondLook = false
        var looks = 0
        var broken: Set<String> = []          // bundles whose seal does not hold (by file name)
        var teams: [String: String] = [:]     // by file name
        var otherMaker = false
        var gatekeeper: String?
        /// What unpacking produces: name → (id, shown, build).
        var payload: [(name: String, id: String, shown: String, build: String)] = []
        /// What `brew` does to the installed app.
        var brew: (() -> Void)?
        var brewOutput = ""
        var brewExit: Int32 = 0
        var fetchExit: Int32 = 0
        var mounted = false
        /// Runs while `brew fetch` "downloads".
        var duringFetch: (() -> Void)?
    }

    private var world = World()
    private let key = Data(repeating: 7, count: 32).base64EncodedString()
    private let signature = Data(repeating: 9, count: 64).base64EncodedString()

    override func setUpWithError() throws {
        // Resolved: the swap and the checks work with real paths.
        root = URL(fileURLWithPath: NSTemporaryDirectory()).resolvingSymlinksInPath().path + "/lk-install-" + UUID().uuidString
        try fm.createDirectory(atPath: root + "/Applications", withIntermediateDirectories: true)
        disk = DiskView(rootPrefix: root)
        world = World()
        world.payload = [("Term.app", "com.vendor.term", "2.0", "200")]
    }

    override func tearDown() {
        try? fm.removeItem(atPath: root)
    }

    // MARK: - Helpers

    private func bundle(at path: String, id: String, shown: String, build: String, extra: [String: Any] = [:]) throws {
        try fm.createDirectory(atPath: path + "/Contents", withIntermediateDirectories: true)
        var info: [String: Any] = ["CFBundleIdentifier": id, "CFBundleName": "Term",
                                   "CFBundleShortVersionString": shown, "CFBundleVersion": build]
        info.merge(extra) { _, new in new }
        try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0)
            .write(to: URL(fileURLWithPath: path + "/Contents/Info.plist"))
    }

    private func installedApp(id: String = "com.vendor.term", extra: [String: Any]? = nil) throws -> AppUpdateFacts {
        let more = extra ?? ["SUFeedURL": "https://vendor.example/feed.xml", "SUPublicEDKey": key]
        try bundle(at: root + "/Applications/Term.app", id: id, shown: "1.0", build: "100", extra: more)
        world.teams["Term.app"] = "TEAM123456"
        let app = try XCTUnwrap(AppIdentity.read(bundlePath: "/Applications/Term.app", disk: disk))
        return UpdateChecker.facts(for: [app], disk: disk)[0]
    }

    private func feed(build: String = "200", shown: String = "2.0", url: String = "https://vendor.example/term.zip",
                      signed: Bool = true) -> Data {
        Data("""
        <?xml version="1.0"?>
        <rss xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle" version="2.0"><channel>
        <item><sparkle:version>\(build)</sparkle:version><sparkle:shortVersionString>\(shown)</sparkle:shortVersionString>
        <enclosure url="\(url)" length="1000" type="application/octet-stream"\(signed ? " sparkle:edSignature=\"\(signature)\"" : "")/>
        </item></channel></rss>
        """.utf8)
    }

    private func version(at path: String) -> String? {
        (try? PlistReader.readDictionary(fromFile: path + "/Contents/Info.plist"))?["CFBundleShortVersionString"] as? String
    }

    private func installer(feed: Data? = nil) -> AppUpdateInstaller {
        let world = world, fm = fm
        let answer = feed ?? self.feed()
        let checker = UpdateChecker(fetch: UpdateFetcher { url in
            world.asked.append(url.absoluteString)
            return url.absoluteString == "https://vendor.example/feed.xml" ? .success(answer) : .failure(.init("HTTP 404"))
        }, system: "14.5.0", country: "de")
        let make: (String) -> Void = { folder in
            for app in world.payload {
                let path = folder + "/" + app.name
                try? fm.createDirectory(atPath: path + "/Contents", withIntermediateDirectories: true)
                let info: [String: Any] = ["CFBundleIdentifier": app.id, "CFBundleShortVersionString": app.shown,
                                           "CFBundleVersion": app.build]
                try? PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0)
                    .write(to: URL(fileURLWithPath: path + "/Contents/Info.plist"))
            }
        }
        let run: UpdateInstallTools.Run = { command, arguments, environment, _ in
            world.commands.append([command] + arguments)
            world.environments.append(environment)
            switch (command as NSString).lastPathComponent {
            case "ditto":
                if arguments.first == "-x" { make(arguments[3]) } else { try? fm.copyItem(atPath: arguments[0], toPath: arguments[1]) }
            case "hdiutil":
                if arguments.first == "attach" { make(arguments[5]); world.mounted = true } else { world.mounted = false }
            case "brew":
                if arguments.first == "fetch" {
                    world.duringFetch?()
                    return CommandResult(exitCode: world.fetchExit, stdout: "", stderr: "")
                }
                world.brew?()
                return CommandResult(exitCode: world.brewExit, stdout: world.brewOutput, stderr: "")
            default: break
            }
            return CommandResult(exitCode: 0, stdout: "", stderr: "")
        }
        let name: (String) -> String = { ($0 as NSString).lastPathComponent }
        let code = CodeChecks(
            validity: { world.broken.contains(name($0)) ? "the seal is broken" : nil },
            team: { path in path.contains("/unpacked/") ? (world.otherMaker ? "OTHER00000" : "TEAM123456") : world.teams[name(path)] },
            sameMaker: { _, _ in world.otherMaker ? "does not satisfy the requirement" : nil },
            gatekeeper: { _ in world.gatekeeper })
        let tools = UpdateInstallTools(
            run: run, code: code,
            download: { url, file, _ in
                world.downloads.append(url.absoluteString)
                fm.createFile(atPath: file, contents: world.bytes)
                return nil
            },
            signed: { _, signature, key in signature.count == 64 && key.count == 32 && world.signatureHolds },
            isRunning: { _ in
                world.looks += 1
                return world.running || (world.runningAtSecondLook && world.looks > 1)
            },
            home: root + "/Users/me", brewCandidates: [root + "/opt/homebrew/bin/brew"])
        var all = tools
        all.isMounted = { _ in world.mounted }
        return AppUpdateInstaller(checker: checker, disk: disk, staging: root + "/staging",
                                  quarantine: QuarantineStore(root: root + "/quarantine"), tools: all,
                                  history: HistoryStore(directory: root + "/history", tool: "test"))
    }

    private func failed(_ result: UpdateInstallResult) -> String? { result.checks.first { !$0.passed }?.name }

    private func assertUntouched(file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(version(at: root + "/Applications/Term.app"), "1.0", "the installed app is untouched", file: file, line: line)
        XCTAssertEqual((try? fm.contentsOfDirectory(atPath: root + "/staging")) ?? [], [], "nothing is left behind", file: file, line: line)
    }

    // MARK: - Sparkle: the good way

    func testAPlanAsksTheFeedAndDownloadsNothing() throws {
        let fact = try installedApp()
        let result = installer().install(fact, mode: .plan)
        XCTAssertEqual(result.outcome, .planned)
        XCTAssertEqual(result.to, "2.0")
        XCTAssertEqual(world.asked, ["https://vendor.example/feed.xml"])
        XCTAssertTrue(world.downloads.isEmpty)
        XCTAssertTrue(world.commands.isEmpty)
        assertUntouched()
    }

    func testVerifyingRunsEveryCheckAndChangesNothing() throws {
        let fact = try installedApp()
        let result = installer().install(fact, mode: .verify)
        XCTAssertEqual(result.outcome, .verified, result.reason ?? "")
        XCTAssertEqual(world.downloads, ["https://vendor.example/term.zip"])
        XCTAssertTrue(result.checks.allSatisfy(\.passed))
        XCTAssertFalse(fm.fileExists(atPath: root + "/quarantine"))
        assertUntouched()
    }

    func testAnUpdateReplacesTheAppAndKeepsTheOldVersion() throws {
        let fact = try installedApp()
        let result = installer().install(fact, mode: .apply)
        XCTAssertEqual(result.outcome, .installed, result.reason ?? "")
        XCTAssertEqual(result.from, "1.0")
        XCTAssertEqual(result.to, "2.0")
        XCTAssertEqual(version(at: root + "/Applications/Term.app"), "2.0")
        let name = try XCTUnwrap(result.quarantine)
        let store = QuarantineStore(root: root + "/quarantine")
        let manifest = try XCTUnwrap(store.load(name))
        XCTAssertEqual(manifest.kind, "update")
        XCTAssertEqual(manifest.status, "applied-ok")
        XCTAssertEqual(manifest.version, "1.0")
        XCTAssertEqual(version(at: store.quarantinedPath(name, original: "/Applications/Term.app")), "1.0")
        XCTAssertEqual((try? fm.contentsOfDirectory(atPath: root + "/staging")) ?? [], [])
        // The new version carries the quarantine mark: macOS looks once more.
        var mark = [CChar](repeating: 0, count: 128)
        XCTAssertGreaterThan(getxattr(root + "/Applications/Term.app", "com.apple.quarantine", &mark, 127, 0, XATTR_NOFOLLOW), 0)
        XCTAssertTrue(String(cString: mark).hasPrefix("0181;"), "downloaded, and not to be run from a translocated copy")
        let records = HistoryStore(directory: root + "/history", tool: "test").read().records
        XCTAssertEqual(records.first?.action, "update")
        XCTAssertEqual(records.first?.quarantine, name)
    }

    func testADiskImageIsOpenedReadOnlyAndClosedAgain() throws {
        let fact = try installedApp()
        world.bytes = Data(repeating: 0, count: 600) + Data("koly".utf8) + Data(repeating: 0, count: 508)
        let result = installer().install(fact, mode: .apply)
        XCTAssertEqual(result.outcome, .installed, result.reason ?? "")
        let attach = try XCTUnwrap(world.commands.first { $0.contains("attach") })
        XCTAssertTrue(attach.contains("-readonly") && attach.contains("-nobrowse") && attach.contains("-noautoopen"))
        XCTAssertTrue(world.commands.contains { $0.contains("detach") }, "the image is closed again")
        XCTAssertEqual(version(at: root + "/Applications/Term.app"), "2.0")
    }

    // MARK: - Sparkle: what stops a run

    func testAWrongSignatureDiscardsTheDownloadUnopened() throws {
        let fact = try installedApp()
        world.signatureHolds = false
        let result = installer().install(fact, mode: .apply)
        XCTAssertEqual(result.outcome, .refused)
        XCTAssertTrue(world.commands.isEmpty, "nothing reads a download whose signature does not hold")
        assertUntouched()
    }

    func testAnInstallerPackageIsNotRun() throws {
        let fact = try installedApp()
        world.bytes = Data("xar!........".utf8)
        let result = installer().install(fact, mode: .apply)
        XCTAssertEqual(result.outcome, .refused)
        XCTAssertTrue(world.commands.isEmpty)
        assertUntouched()
    }

    func testAnotherAppUnderTheSameNameIsRefused() throws {
        let fact = try installedApp()
        world.payload = [("Term.app", "com.other.app", "2.0", "200")]
        let result = installer().install(fact, mode: .apply)
        XCTAssertEqual(failed(result), "it is the same app (bundle identifier)")
        assertUntouched()
    }

    func testADownloadThatIsNotNewerIsRefusedWhateverTheFeedSays() throws {
        let fact = try installedApp()
        world.payload = [("Term.app", "com.vendor.term", "0.9", "90")]
        let result = installer().install(fact, mode: .apply)
        XCTAssertEqual(failed(result), "its version is newer than the installed one")
        assertUntouched()
    }

    func testTwoAppsInOneDownloadAreRefused() throws {
        let fact = try installedApp()
        world.payload.append(("Extra.app", "com.vendor.extra", "1.0", "1"))
        let result = installer().install(fact, mode: .apply)
        XCTAssertEqual(failed(result), "the download holds exactly one app")
        assertUntouched()
    }

    func testAnotherMakerIsRefused() throws {
        let fact = try installedApp()
        world.otherMaker = true
        let result = installer().install(fact, mode: .apply)
        XCTAssertEqual(result.outcome, .refused)
        XCTAssertTrue(failed(result)?.hasPrefix("it comes from the same maker") ?? false)
        assertUntouched()
    }

    func testWhatGatekeeperRejectsIsRefused() throws {
        let fact = try installedApp()
        world.gatekeeper = "rejected"
        let result = installer().install(fact, mode: .apply)
        XCTAssertEqual(failed(result), "Gatekeeper accepts it as notarized")
        assertUntouched()
    }

    func testABrokenSealOfTheNewVersionIsRefused() throws {
        let fact = try installedApp()
        world.payload = [("Term2.app", "com.vendor.term", "2.0", "200")]
        world.broken = ["Term2.app"]
        let result = installer().install(fact, mode: .apply)
        XCTAssertEqual(failed(result), "its signature holds")
        assertUntouched()
    }

    func testAnInstalledAppWithABrokenSealAnchorsNothing() throws {
        let fact = try installedApp()
        world.broken = ["Term.app"]
        let result = installer().install(fact, mode: .apply)
        XCTAssertEqual(result.outcome, .refused)
        XCTAssertTrue(world.asked.isEmpty, "nobody is asked")
        assertUntouched()
    }

    func testAnAppWithoutAnUpdateKeyIsRefused() throws {
        let fact = try installedApp(extra: ["SUFeedURL": "https://vendor.example/feed.xml"])
        let result = installer().install(fact, mode: .apply)
        XCTAssertEqual(failed(result), "the installed app carries an update key")
        XCTAssertTrue(world.asked.isEmpty)
    }

    func testAnUnsignedFeedEntryIsRefused() throws {
        let fact = try installedApp()
        let result = installer(feed: feed(signed: false)).install(fact, mode: .apply)
        XCTAssertEqual(result.outcome, .refused)
        XCTAssertTrue(world.downloads.isEmpty)
    }

    func testADownloadOverPlainHTTPIsRefused() throws {
        let fact = try installedApp()
        let result = installer(feed: feed(url: "http://vendor.example/term.zip")).install(fact, mode: .apply)
        XCTAssertEqual(result.outcome, .refused)
        XCTAssertTrue(world.downloads.isEmpty)
    }

    func testARunningAppIsNotReplacedAndNobodyIsAsked() throws {
        let fact = try installedApp()
        world.running = true
        let result = installer().install(fact, mode: .apply)
        XCTAssertEqual(failed(result), "the app is not running")
        XCTAssertTrue(world.asked.isEmpty)
        assertUntouched()
    }

    func testAnAppStartedDuringTheRunIsNotReplaced() throws {
        let fact = try installedApp()
        world.runningAtSecondLook = true
        let result = installer().install(fact, mode: .apply)
        XCTAssertEqual(failed(result), "the app is still not running")
        assertUntouched()
    }

    func testAnAppOfAnotherUserIsNotTouched() throws {
        let fact = try installedApp()
        var installer = installer()
        installer.tools.user = getuid() + 1
        let result = installer.install(fact, mode: .apply)
        XCTAssertEqual(failed(result), "the app belongs to you")
        XCTAssertTrue(world.asked.isEmpty)
    }

    func testALinkAtTheAppsPlaceIsNotFollowed() throws {
        let fact = try installedApp()
        try fm.moveItem(atPath: root + "/Applications/Term.app", toPath: root + "/Real.app")
        try fm.createSymbolicLink(atPath: root + "/Applications/Term.app", withDestinationPath: root + "/Real.app")
        let result = installer().install(fact, mode: .apply)
        XCTAssertEqual(failed(result), "the app is a bundle at its place")
        XCTAssertEqual(version(at: root + "/Real.app"), "1.0")
    }

    func testLaunchKeeperDoesNotReplaceItself() throws {
        let fact = try installedApp(id: "de.paranoidsecurity.LaunchKeeper")
        let result = installer().install(fact, mode: .apply)
        XCTAssertEqual(result.outcome, .refused)
        XCTAssertTrue(world.asked.isEmpty)
    }

    func testAStoreAppIsLeftToTheStore() throws {
        var fact = try installedApp()
        fact.storeReceipt = true
        let result = installer().install(fact, mode: .apply)
        XCTAssertEqual(result.outcome, .refused)
        XCTAssertTrue(world.asked.isEmpty)
    }

    func testAFileNameWithControlCharactersDoesNotReachTheOutput() throws {
        let fact = try installedApp()
        world.payload = [("Te\u{1B}[31mrm\u{07}.app", "com.vendor.term", "2.0", "200")]
        let result = installer().install(fact, mode: .verify)
        XCTAssertEqual(result.outcome, .verified, result.reason ?? "")
        let text = UpdateInstallRenderer.render(result)
        XCTAssertFalse(text.unicodeScalars.contains { $0.value == 0x1B || $0.value == 0x07 })
    }

    func testAnArchiveOfAnotherKindIsNotOpened() throws {
        let fact = try installedApp()
        world.bytes = Data([0x1F, 0x8B, 0x08, 0x00]) + Data(repeating: 0, count: 100)   // gzip, shorter than a disk image's trailer
        let result = installer().install(fact, mode: .apply)
        XCTAssertEqual(failed(result), "the download is a zip archive or a disk image")
        assertUntouched()
    }

    func testAStagingFolderThatIsALinkIsNotUsed() throws {
        let fact = try installedApp()
        try fm.createDirectory(atPath: root + "/elsewhere", withIntermediateDirectories: true)
        try fm.createSymbolicLink(atPath: root + "/staging", withDestinationPath: root + "/elsewhere")
        let result = installer().install(fact, mode: .apply)
        XCTAssertEqual(failed(result), "a private folder for the download")
        XCTAssertEqual(try fm.contentsOfDirectory(atPath: root + "/elsewhere"), [])
        XCTAssertEqual(version(at: root + "/Applications/Term.app"), "1.0")
    }

    func testAnOldWorkFolderIsSweptAndAFreshOneIsLeftAlone() throws {
        let fact = try installedApp()
        let old = root + "/staging/" + UUID().uuidString, fresh = root + "/staging/" + UUID().uuidString
        let foreign = root + "/staging/notes"
        for folder in [old, fresh, foreign] { try fm.createDirectory(atPath: folder, withIntermediateDirectories: true) }
        try fm.setAttributes([.modificationDate: Date().addingTimeInterval(-86_400)], ofItemAtPath: old)
        try fm.setAttributes([.modificationDate: Date().addingTimeInterval(-86_400)], ofItemAtPath: foreign)
        XCTAssertEqual(installer().install(fact, mode: .verify).outcome, .verified)
        XCTAssertFalse(fm.fileExists(atPath: old))
        XCTAssertTrue(fm.fileExists(atPath: fresh), "another run may be at work")
        XCTAssertTrue(fm.fileExists(atPath: foreign), "only folders of our own naming")
    }

    // MARK: - Undo

    func testUndoChecksTheOldVersionLikeANewOne() throws {
        let fact = try installedApp()
        let subject = installer()
        let name = try XCTUnwrap(subject.install(fact, mode: .apply).quarantine)
        world.otherMaker = true
        let result = subject.undo(name: name, apply: true)
        XCTAssertEqual(failed(result), "both versions come from the same maker")
        XCTAssertEqual(version(at: root + "/Applications/Term.app"), "2.0")
    }

    func testUndoRefusesAManifestWhoseStateWasEdited() throws {
        let fact = try installedApp()
        let subject = installer()
        let name = try XCTUnwrap(subject.install(fact, mode: .apply).quarantine)
        let store = QuarantineStore(root: root + "/quarantine")
        var manifest = try XCTUnwrap(store.load(name))
        manifest.status = "planned\u{1B}[2J"
        XCTAssertNil(store.write(manifest))
        let result = subject.undo(name: name, apply: true)
        XCTAssertEqual(result.outcome, .refused)
        XCTAssertFalse(UpdateInstallRenderer.render(result).unicodeScalars.contains { $0.value == 0x1B })
    }

    func testUndoBringsTheOldVersionBackAndKeepsTheNewOne() throws {
        let fact = try installedApp()
        let subject = installer()
        let name = try XCTUnwrap(subject.install(fact, mode: .apply).quarantine)
        let plan = subject.undo(name: name, apply: false)
        XCTAssertEqual(plan.outcome, .planned, plan.reason ?? "")
        XCTAssertEqual(version(at: root + "/Applications/Term.app"), "2.0")
        let result = subject.undo(name: name, apply: true)
        XCTAssertEqual(result.outcome, .restored, result.reason ?? "")
        XCTAssertEqual(version(at: root + "/Applications/Term.app"), "1.0")
        let store = QuarantineStore(root: root + "/quarantine")
        XCTAssertEqual(version(at: store.quarantinedPath(name, original: "/Applications/Term.app")), "2.0")
        XCTAssertEqual(store.load(name)?.status, "restored")
        XCTAssertEqual(subject.undo(name: name, apply: true).outcome, .refused, "an undo runs once")
    }

    func testUndoDoesNotFollowAManifestThatPointsElsewhere() throws {
        let fact = try installedApp()
        let subject = installer()
        let name = try XCTUnwrap(subject.install(fact, mode: .apply).quarantine)
        let store = QuarantineStore(root: root + "/quarantine")
        var manifest = try XCTUnwrap(store.load(name))
        try bundle(at: root + "/elsewhere/Term.app", id: "com.vendor.term", shown: "6.6", build: "666")
        manifest.moves[0].quarantined = root + "/elsewhere/Term.app"
        XCTAssertNil(store.write(manifest))
        let result = subject.undo(name: name, apply: true)
        XCTAssertEqual(result.outcome, .refused)
        XCTAssertEqual(version(at: root + "/Applications/Term.app"), "2.0")
    }

    func testUndoRefusesWhileTheAppRuns() throws {
        let fact = try installedApp()
        let subject = installer()
        let name = try XCTUnwrap(subject.install(fact, mode: .apply).quarantine)
        world.running = true
        XCTAssertEqual(subject.undo(name: name, apply: true).outcome, .refused)
        XCTAssertEqual(version(at: root + "/Applications/Term.app"), "2.0")
    }

    func testUndoKnowsOnlyUpdates() {
        XCTAssertEqual(installer().undo(name: "2026-01-01-000000Z-uninstall-x", apply: true).outcome, .refused)
    }

    // MARK: - Homebrew

    private func caskApp(brewMode: Int = 0o755, folderMode: Int = 0o755, library: Bool = true) throws -> AppUpdateFacts {
        var fact = try installedApp(extra: [:])
        fact.cask = "term"
        fact.caskVersion = "1.0"
        try fm.createDirectory(atPath: root + "/opt/homebrew/bin", withIntermediateDirectories: true,
                               attributes: [.posixPermissions: 0o755])
        try fm.setAttributes([.posixPermissions: folderMode], ofItemAtPath: root + "/opt/homebrew/bin")
        fm.createFile(atPath: root + "/opt/homebrew/bin/brew", contents: Data("#!/bin/sh\n".utf8),
                      attributes: [.posixPermissions: brewMode])
        if library {
            try fm.createDirectory(atPath: root + "/opt/homebrew/Library/Homebrew", withIntermediateDirectories: true,
                                   attributes: [.posixPermissions: 0o755])
            fm.createFile(atPath: root + "/opt/homebrew/Library/Homebrew/brew.sh", contents: Data(),
                          attributes: [.posixPermissions: 0o644])
        }
        XCTAssertEqual(fact.source, .homebrew)
        return fact
    }

    private var brew: String { root + "/opt/homebrew/bin/brew" }

    func testACaskIsOnlyPlannedWithoutApply() throws {
        let fact = try caskApp()
        let result = installer().install(fact, mode: .plan)
        XCTAssertEqual(result.outcome, .planned, result.reason ?? "")
        XCTAssertEqual(result.command, [root + "/opt/homebrew/bin/brew", "upgrade", "--cask", "term"])
        XCTAssertTrue(world.commands.isEmpty)
    }

    func testACaskIsUpgradedByHomebrewInAFixedEnvironment() throws {
        let fact = try caskApp()
        let path = root + "/Applications/Term.app"
        world.brew = { [self] in try? bundle(at: path, id: "com.vendor.term", shown: "2.0", build: "200") }
        let result = installer().install(fact, mode: .apply)
        XCTAssertEqual(result.outcome, .installed, result.reason ?? "")
        XCTAssertEqual(result.to, "2.0")
        XCTAssertEqual(world.commands, [[brew, "fetch", "--cask", "term"], [brew, "upgrade", "--cask", "term"]])
        let environment = try XCTUnwrap(world.environments.first ?? nil)
        XCTAssertEqual(environment["SUDO_ASKPASS"], "/usr/bin/false", "a cask that wants root stops, nobody is asked")
        XCTAssertEqual(environment["HOME"], root + "/Users/me")
        XCTAssertEqual(Set(environment.keys), ["HOME", "USER", "LOGNAME", "PATH", "LANG", "HOMEBREW_NO_ANALYTICS",
                                               "HOMEBREW_NO_ENV_HINTS", "HOMEBREW_NO_COLOR", "SUDO_ASKPASS"])
        XCTAssertNil(result.quarantine)
    }

    func testAnUnchangedAppAfterHomebrewIsAFailureWhateverItsExitCode() throws {
        let fact = try caskApp()
        world.brewOutput = "==> Upgrading term\nsudo: a password is required\n"
        world.brewExit = 1
        let result = installer().install(fact, mode: .apply)
        XCTAssertEqual(result.outcome, .failed)
        XCTAssertTrue(result.reason?.contains("administrator rights") ?? false, result.reason ?? "")
        XCTAssertEqual(result.output.last, "sudo: a password is required")
    }

    func testABrewOthersMayChangeIsNotRun() throws {
        let fact = try caskApp(brewMode: 0o777)
        let result = installer().install(fact, mode: .apply)
        XCTAssertEqual(failed(result), "Homebrew is yours")
        XCTAssertTrue(world.commands.isEmpty)
    }

    func testABrewFolderWritableByAnotherGroupIsNotTrusted() throws {
        let fact = try caskApp(folderMode: 0o775)
        try XCTSkipIf((try fm.attributesOfItem(atPath: root + "/opt/homebrew/bin")[.groupOwnerAccountID] as? NSNumber)?.intValue == 80)
        XCTAssertEqual(failed(installer().install(fact, mode: .plan)), "Homebrew is yours")
    }

    func testHomebrewsOwnSetupWithTheAdminGroupIsAccepted() throws {
        let fact = try caskApp(folderMode: 0o775)
        // Homebrew's installer: folders writable by the group `admin`.
        try XCTSkipIf(chown(root + "/opt/homebrew/bin", getuid(), 80) != 0, "this user is not in the admin group")
        XCTAssertEqual(installer().install(fact, mode: .plan).outcome, .planned)
    }

    func testABrewWhoseLibraryIsMissingIsNotRun() throws {
        let fact = try caskApp(library: false)
        XCTAssertEqual(failed(installer().install(fact, mode: .plan)), "Homebrew is yours")
    }

    func testNoNewerVersionAtHomebrewIsNoFailure() throws {
        let fact = try caskApp()
        world.brewOutput = "Warning: Not upgrading term, the latest version is already installed\n"
        let result = installer().install(fact, mode: .apply)
        XCTAssertEqual(result.outcome, .refused)
        XCTAssertTrue(result.reason?.contains("offers no newer version") ?? false, result.reason ?? "")
    }

    func testAnAppThatIsGoneAfterHomebrewIsSaidSo() throws {
        let fact = try caskApp()
        let path = root + "/Applications/Term.app"
        world.brew = { [fm] in try? fm.removeItem(atPath: path) }
        world.brewExit = 1
        let result = installer().install(fact, mode: .apply)
        XCTAssertEqual(result.outcome, .failed)
        XCTAssertTrue(result.reason?.contains("no longer at its place") ?? false, result.reason ?? "")
    }

    func testAnOlderVersionAfterHomebrewIsAFailure() throws {
        let fact = try caskApp()
        let path = root + "/Applications/Term.app"
        world.brew = { [self] in try? bundle(at: path, id: "com.vendor.term", shown: "0.9", build: "90") }
        let result = installer().install(fact, mode: .apply)
        XCTAssertEqual(result.outcome, .failed)
        XCTAssertTrue(result.reason?.contains("not to a newer version") ?? false, result.reason ?? "")
    }

    func testAnAppStartedDuringHomebrewsDownloadIsNotReplaced() throws {
        let fact = try caskApp()
        world.duringFetch = { [world] in world.running = true }
        let result = installer().install(fact, mode: .apply)
        XCTAssertEqual(failed(result), "the app is still not running")
        XCTAssertEqual(world.commands, [[brew, "fetch", "--cask", "term"]])
    }

    func testABuildThatCountsDownStillCountsAsNewerByItsShownVersion() throws {
        let fact = try caskApp()
        let path = root + "/Applications/Term.app"
        world.brew = { [self] in try? bundle(at: path, id: "com.vendor.term", shown: "2.0", build: "12") }
        XCTAssertEqual(installer().install(fact, mode: .apply).outcome, .installed)
    }

    func testCaveatsThatMentionAPasswordAreNoFailure() throws {
        let fact = try caskApp()
        world.brewOutput = "Warning: Not upgrading term\n==> Caveats\nterm asks for your password on first start\n"
        XCTAssertEqual(installer().install(fact, mode: .apply).outcome, .refused)
    }

    func testAHomebrewWhoseLibraryAnotherGroupMayChangeIsNotRun() throws {
        let fact = try caskApp()
        try fm.setAttributes([.posixPermissions: 0o777], ofItemAtPath: root + "/opt/homebrew/Library")
        XCTAssertEqual(failed(installer().install(fact, mode: .plan)), "Homebrew is yours")
    }

    func testAFailedDownloadAtHomebrewStopsBeforeTheUpgrade() throws {
        let fact = try caskApp()
        world.fetchExit = 1
        let result = installer().install(fact, mode: .apply)
        XCTAssertEqual(result.outcome, .failed)
        XCTAssertEqual(world.commands, [[brew, "fetch", "--cask", "term"]])
    }

    func testACaskNameThatIsNoneIsNotPassedOn() throws {
        var fact = try caskApp()
        fact.cask = "--force; rm"
        let result = installer().install(fact, mode: .apply)
        XCTAssertEqual(result.outcome, .refused)
        XCTAssertTrue(world.commands.isEmpty)
    }

    // MARK: - The real tools (nothing leaves this Mac)

    func testADownloadIsWrittenToAPrivateFile() throws {
        try fm.createDirectory(atPath: root + "/dl", withIntermediateDirectories: true)
        let file = root + "/dl/a"
        XCTAssertNil(UpdateDownload.fetch(URL(string: "https://stub.example/file")!, to: file, limit: 1_000,
                                          client: "test", protocols: [DownloadStub.self]))
        XCTAssertEqual(fm.contents(atPath: file), Data(repeating: 65, count: 300))
        XCTAssertEqual((try fm.attributesOfItem(atPath: file)[.posixPermissions] as? NSNumber)?.intValue, 0o600)
    }

    func testADownloadLargerThanStatedIsStopped() throws {
        try fm.createDirectory(atPath: root + "/dl", withIntermediateDirectories: true)
        let failure = UpdateDownload.fetch(URL(string: "https://stub.example/file")!, to: root + "/dl/b", limit: 100,
                                           client: "test", protocols: [DownloadStub.self])
        XCTAssertEqual(failure?.reason, "larger than expected")
        XCTAssertLessThanOrEqual((fm.contents(atPath: root + "/dl/b") ?? Data()).count, 100)
    }

    func testADownloadIsNotFollowedAwayFromHTTPSAndNotTakenFromAnError() throws {
        try fm.createDirectory(atPath: root + "/dl", withIntermediateDirectories: true)
        XCTAssertEqual(UpdateDownload.fetch(URL(string: "https://stub.example/away")!, to: root + "/dl/c", limit: 1_000,
                                            client: "test", protocols: [DownloadStub.self])?.reason,
                       "redirected away from public HTTPS")
        XCTAssertEqual(UpdateDownload.fetch(URL(string: "https://stub.example/missing")!, to: root + "/dl/d", limit: 1_000,
                                            client: "test", protocols: [DownloadStub.self])?.reason, "HTTP 404")
        XCTAssertNotNil(UpdateDownload.fetch(URL(string: "http://stub.example/file")!, to: root + "/dl/e", limit: 1_000,
                                             client: "test", protocols: [DownloadStub.self]))
        XCTAssertNotNil(UpdateDownload.fetch(URL(string: "https://192.168.1.5/file")!, to: root + "/dl/f", limit: 1_000,
                                             client: "test", protocols: [DownloadStub.self]))
    }

    func testTheSignatureIsVerifiedOverTheFilesBytes() throws {
        let secret = Curve25519.Signing.PrivateKey()
        let bytes = Data("the download".utf8)
        let file = root + "/signed"
        fm.createFile(atPath: file, contents: bytes)
        let signature = try secret.signature(for: bytes)
        let key = secret.publicKey.rawRepresentation
        XCTAssertTrue(UpdateInstallTools.ed25519(file: file, signature: signature, key: key))
        fm.createFile(atPath: file, contents: bytes + Data([0]))
        XCTAssertFalse(UpdateInstallTools.ed25519(file: file, signature: signature, key: key), "one more byte")
        fm.createFile(atPath: file, contents: bytes)
        XCTAssertFalse(UpdateInstallTools.ed25519(file: file, signature: signature,
                                                  key: Curve25519.Signing.PrivateKey().publicKey.rawRepresentation), "another key")
        XCTAssertFalse(UpdateInstallTools.ed25519(file: file, signature: Data(repeating: 0, count: 64), key: Data(count: 5)))
    }

    func testAHugeStatedLengthIsCappedAndCrashesNothing() throws {
        let fact = try installedApp()
        let text = String(decoding: feed(), as: UTF8.self).replacingOccurrences(of: "length=\"1000\"", with: "length=\"9223372036854775807\"")
        XCTAssertEqual(installer(feed: Data(text.utf8)).install(fact, mode: .verify).outcome, .verified)
    }

    func testOutputIsKeptWhenSomethingElseHoldsThePipeOpen() {
        let started = Date()
        let run = UpdateInstallTools.quietRun(command: "/bin/sh", arguments: ["-c", "echo first; sleep 20 & echo second"],
                                              environment: nil, timeout: 10)
        XCTAssertEqual(run.exitCode, 0)
        XCTAssertEqual(run.stdout, "first\nsecond\n")
        XCTAssertLessThan(Date().timeIntervalSince(started), 9, "not waited for the straggler")
    }

    func testACommandRunsWithClosedInputAndTheGivenEnvironmentOnly() {
        // `cat` would wait for input for ever if stdin were ours.
        let read = UpdateInstallTools.quietRun(command: "/bin/cat", arguments: [], environment: nil, timeout: 10)
        XCTAssertEqual(read.exitCode, 0)
        let env = UpdateInstallTools.quietRun(command: "/usr/bin/env", arguments: [], environment: ["ONLY": "this"], timeout: 10)
        XCTAssertEqual(env.stdout.trimmingCharacters(in: .whitespacesAndNewlines), "ONLY=this")
        let slow = UpdateInstallTools.quietRun(command: "/bin/sleep", arguments: ["30"], environment: nil, timeout: 0.3)
        XCTAssertEqual(slow.exitCode, -2)
    }

    func testTheSealOfASystemAppHoldsAndItIsItsOwnMaker() throws {
        let calculator = "/System/Applications/Calculator.app"
        try XCTSkipUnless(fm.fileExists(atPath: calculator))
        let checks = CodeChecks.live(run: UpdateInstallTools.quietRun)
        XCTAssertNil(checks.validity(calculator))
        XCTAssertNil(checks.sameMaker(calculator, calculator))
        // A bundle that is no signed code is not "the same maker" as anything.
        try bundle(at: root + "/Applications/Plain.app", id: "x.y", shown: "1", build: "1")
        XCTAssertNotNil(checks.validity(root + "/Applications/Plain.app"))
        XCTAssertNotNil(checks.sameMaker(root + "/Applications/Plain.app", calculator))
    }

    func testARunningProcessIsFoundByItsBundle() {
        let ps: UpdateInstallTools.Run = { _, _, _, _ in
            CommandResult(exitCode: 0, stdout: "/Applications/Term.app/Contents/MacOS/Term\n/usr/sbin/syslogd\n", stderr: "")
        }
        XCTAssertTrue(UpdateInstallTools.runs(from: "/Applications/Term.app", run: ps))
        XCTAssertFalse(UpdateInstallTools.runs(from: "/Applications/Ter.app", run: ps))
        XCTAssertFalse(UpdateInstallTools.runs(from: "/Applications/Term", run: ps), "a name that only starts alike")
        let moved: UpdateInstallTools.Run = { _, _, _, _ in
            CommandResult(exitCode: 0, stdout: "/private/var/folders/ab/T/AppTranslocation/1234/d/Term.app/Contents/MacOS/Term\n", stderr: "")
        }
        XCTAssertTrue(UpdateInstallTools.runs(from: "/Applications/Term.app", run: moved), "run from a translocated copy")
        XCTAssertFalse(UpdateInstallTools.runs(from: "/Applications/Other.app", run: moved))
        let broken: UpdateInstallTools.Run = { _, _, _, _ in CommandResult(exitCode: 1, stdout: "", stderr: "") }
        XCTAssertTrue(UpdateInstallTools.runs(from: "/Applications/Term.app", run: broken), "cannot tell means: it runs")
    }

    // MARK: - The feed's size

    func testTheFeedsLengthIsRead() {
        XCTAssertEqual(Appcast.items(in: feed()).first?.length, 1000)
    }
}

/// Answers downloads from memory.
private final class DownloadStub: URLProtocol, @unchecked Sendable {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}
    override func startLoading() {
        guard let url = request.url else { return }
        func answer(_ code: Int, _ headers: [String: String] = [:]) -> HTTPURLResponse {
            HTTPURLResponse(url: url, statusCode: code, httpVersion: "HTTP/1.1", headerFields: headers)!
        }
        switch url.path {
        case "/file":
            client?.urlProtocol(self, didReceive: answer(200), cacheStoragePolicy: .notAllowed)
            for _ in 0..<3 { client?.urlProtocol(self, didLoad: Data(repeating: 65, count: 100)) }
        case "/away":
            client?.urlProtocol(self, wasRedirectedTo: URLRequest(url: URL(string: "http://stub.example/file")!),
                                redirectResponse: answer(302, ["Location": "http://stub.example/file"]))
            return
        default:
            client?.urlProtocol(self, didReceive: answer(404), cacheStoragePolicy: .notAllowed)
        }
        client?.urlProtocolDidFinishLoading(self)
    }
}
