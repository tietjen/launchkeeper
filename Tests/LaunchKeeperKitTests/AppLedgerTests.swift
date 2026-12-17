import XCTest
@testable import LaunchKeeperKit

// V0.17: the app ledger. Hermetic: a temp tree plays "/", the home is the
// logical /Users/alice inside it. The tests are the rules, one by one —
// above all the ones that keep user data out.

final class AppLedgerTests: XCTestCase {
    private var root = ""
    private let home = "/Users/alice"
    private let id = "com.vendor.Writer"
    private let appPath = "/Applications/Writer.app"

    override func setUpWithError() throws {
        root = FileManager.default.temporaryDirectory
            .appendingPathComponent("lk-ledger-\(UUID().uuidString)", isDirectory: true).path
        try FileManager.default.createDirectory(atPath: root + home + "/Library", withIntermediateDirectories: true)
        plist(appPath + "/Contents/Info.plist", ["CFBundleIdentifier": id, "CFBundleName": "Writer",
                                                 "CFBundleShortVersionString": "3.1"])
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(atPath: root)
    }

    private func write(_ path: String, _ content: String = "x") {
        try? FileManager.default.createDirectory(atPath: ((root + path) as NSString).deletingLastPathComponent,
                                                 withIntermediateDirectories: true)
        FileManager.default.createFile(atPath: root + path, contents: Data(content.utf8))
    }

    private func folder(_ path: String) {
        try? FileManager.default.createDirectory(atPath: root + path, withIntermediateDirectories: true)
    }

    private func plist(_ path: String, _ dict: [String: Any]) {
        let data = try! PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0)
        write(path, "")
        FileManager.default.createFile(atPath: root + path, contents: data)
    }

    private var disk: DiskView { DiskView(rootPrefix: root) }
    private var app: AppIdentity { AppIdentity.read(bundlePath: appPath, disk: disk)! }

    /// Another installed app, by identifier (its bundle is not on disk — the rules only need the identity).
    private func other(_ identifier: String, path: String? = nil) -> AppIdentity {
        AppIdentity(bundleIdentifier: identifier, name: identifier, path: path ?? "/Applications/\(identifier).app")
    }

    /// The ledger as a process WITH Full Disk Access sees it (containers are looked into).
    private func ledger(others: [String] = [], custom: [String] = [], for target: AppIdentity? = nil) -> [LedgerEntry] {
        AppAttribution(disk: disk, home: home, exclusions: LedgerExclusions(home: home, custom: custom),
                       others: others.map { other($0) }, inspectContainers: true).entries(for: target ?? app)
    }

    private func link(_ path: String, to target: String) {
        try? FileManager.default.createDirectory(atPath: ((root + path) as NSString).deletingLastPathComponent,
                                                 withIntermediateDirectories: true)
        try! FileManager.default.createSymbolicLink(atPath: root + path, withDestinationPath: target)
    }

    private func bundle(_ path: String, id: String, name: String) -> AppIdentity {
        plist(path + "/Contents/Info.plist", ["CFBundleIdentifier": id, "CFBundleName": name])
        return AppIdentity.read(bundlePath: path, disk: disk)!
    }

    private func entry(_ path: String, in entries: [LedgerEntry]) -> LedgerEntry? {
        entries.first { $0.path == path }
    }

    // MARK: Identity

    func testIdentityComesFromTheBundle() {
        XCTAssertEqual(app, AppIdentity(bundleIdentifier: id, name: "Writer", path: appPath, version: "3.1"))
        XCTAssertNil(AppIdentity.read(bundlePath: "/Applications/Missing.app", disk: disk))
        plist("/Applications/NoID.app/Contents/Info.plist", ["CFBundleName": "NoID"])
        XCTAssertNil(AppIdentity.read(bundlePath: "/Applications/NoID.app", disk: disk))
    }

    func testInstalledAppsAreFoundOneFolderDeepAndByIdPathOrName() {
        plist("/Applications/Suite/Sheet.app/Contents/Info.plist", ["CFBundleIdentifier": "com.vendor.Sheet"])
        plist(home + "/Applications/Mine.app/Contents/Info.plist", ["CFBundleIdentifier": "org.me.mine"])
        plist("/Applications/Suite/Deep/Hidden.app/Contents/Info.plist", ["CFBundleIdentifier": "com.vendor.Hidden"])
        let apps = InstalledApps.list(disk: disk, home: home)
        XCTAssertEqual(apps.map(\.bundleIdentifier).sorted(), ["com.vendor.Sheet", id, "org.me.mine"].sorted())
        XCTAssertEqual(InstalledApps.find("COM.VENDOR.WRITER", in: apps).map(\.path), [appPath])
        XCTAssertEqual(InstalledApps.find(appPath + "/", in: apps).map(\.bundleIdentifier), [id])
        XCTAssertEqual(InstalledApps.find("mine", in: apps).map(\.bundleIdentifier), ["org.me.mine"])
        XCTAssertTrue(InstalledApps.find("Writ", in: apps).isEmpty, "no partial names")
    }

    // MARK: Certain

    func testExactIdentifierEntriesAreCertainAndPreselected() {
        plist(home + "/Library/Preferences/\(id).plist", ["a": 1])
        folder(home + "/Library/Caches/\(id)")
        folder(home + "/Library/Saved Application State/\(id).savedState")
        folder("/Library/Application Support/\(id)")
        let entries = ledger()
        XCTAssertEqual(entries.first?.rule, .application, "the bundle comes first")
        for path in [home + "/Library/Preferences/\(id).plist", home + "/Library/Caches/\(id)",
                     home + "/Library/Saved Application State/\(id).savedState", "/Library/Application Support/\(id)"] {
            let found = entry(path, in: entries)
            XCTAssertEqual(found?.rule, .exactIdentifier, path)
            XCTAssertEqual(found?.confidence, .certain)
            XCTAssertEqual(found?.preselected, true)
        }
        XCTAssertEqual(entry("/Library/Application Support/\(id)", in: entries)?.needsRoot, true)
        XCTAssertEqual(entry(home + "/Library/Caches/\(id)", in: entries)?.needsRoot, false)
    }

    func testAServiceThatRunsTheAppsCodeIsCertainWhateverItsLabel() {
        plist(home + "/Library/LaunchAgents/whatever.plist",
              ["Label": "whatever", "ProgramArguments": [appPath + "/Contents/MacOS/agent", "--run"]])
        plist("/Library/LaunchDaemons/x.plist", ["Label": "x", "Program": "/usr/local/bin/x",
                                                 "AssociatedBundleIdentifiers": [id]])
        plist("/Library/LaunchDaemons/other.plist", ["Label": "other", "Program": "/Applications/Writer.app.evil/x"])
        let entries = ledger()
        XCTAssertEqual(entry(home + "/Library/LaunchAgents/whatever.plist", in: entries)?.rule, .serviceInBundle)
        let daemon = entry("/Library/LaunchDaemons/x.plist", in: entries)
        XCTAssertEqual(daemon?.rule, .serviceAssociated)
        XCTAssertEqual(daemon?.needsRoot, true)
        XCTAssertEqual(daemon?.kind, "launch-daemon")
        XCTAssertNil(entry("/Library/LaunchDaemons/other.plist", in: entries), "a path that only starts like the bundle is not inside it")
    }

    func testAContainerNamedByUUIDIsFoundThroughItsMetadata() {
        let container = home + "/Library/Containers/0A1B2C3D-0000-0000-0000-000000000000"
        plist(container + "/.com.apple.containermanagerd.metadata.plist", ["MCMMetadataIdentifier": id])
        let other = home + "/Library/Containers/11111111-0000-0000-0000-000000000000"
        plist(other + "/.com.apple.containermanagerd.metadata.plist", ["MCMMetadataIdentifier": "com.else.app"])
        let entries = ledger()
        XCTAssertEqual(entry(container, in: entries)?.rule, .containerMetadata)
        XCTAssertNil(entry(other, in: entries))
    }

    func testWithoutALookIntoContainersNothingInsideIsReadAndTheyCountAsUserData() {
        let byUUID = home + "/Library/Containers/0A1B2C3D-0000-0000-0000-000000000000"
        plist(byUUID + "/.com.apple.containermanagerd.metadata.plist", ["MCMMetadataIdentifier": id])
        folder(home + "/Library/Containers/\(id)/Data/Documents")
        let entries = AppAttribution(disk: disk, home: home).entries(for: app)   // the default: no look inside
        XCTAssertNil(entry(byUUID, in: entries), "the metadata rule needs a look inside")
        let named = entry(home + "/Library/Containers/\(id)", in: entries)
        XCTAssertEqual(named?.rule, .exactIdentifier)
        XCTAssertEqual(named?.preselected, false, "unknown contents stay on the safe side")
    }

    func testTheSignatureFillsInTeamAndGroupsAndADeclaredGroupIsListedButNeverPreselected() throws {
        let signed = app.resolvingSignature(disk: disk) { path in
            XCTAssertEqual(path, self.root + self.appPath, "the reader gets the path on disk")
            return AppSignature(teamIdentifier: "TEAM123456", applicationGroups: ["TEAM123456.Office"])
        }
        XCTAssertEqual(signed.teamIdentifier, "TEAM123456")
        XCTAssertEqual(app.resolvingSignature(disk: disk) { _ in nil }, app, "unsigned: unchanged")

        folder(home + "/Library/Group Containers/TEAM123456.Office")
        folder(home + "/Library/Group Containers/TEAM123456.Other")
        let entries = AppAttribution(disk: disk, home: home).entries(for: signed)
        let group = entry(home + "/Library/Group Containers/TEAM123456.Office", in: entries)
        XCTAssertEqual(group?.rule, .groupEntitlement)
        XCTAssertEqual(group?.confidence, .likely)
        XCTAssertEqual(group?.preselected, false)
        XCTAssertNil(entry(home + "/Library/Group Containers/TEAM123456.Other", in: entries),
                     "the team's prefix alone is no tie")
        XCTAssertTrue(ledger().allSatisfy { $0.kind != "group-container" }, "without the signature: nothing")

        // An identity stored before app groups existed still decodes.
        let old = Data(#"{"bundleIdentifier":"a.b","name":"B","path":"/Applications/B.app"}"#.utf8)
        XCTAssertEqual(try JSONDecoder().decode(AppIdentity.self, from: old).applicationGroups, [])
    }

    func testReadingARealSignatureWorksAndUnsignedCodeHasNone() throws {
        // A system app is always there and always signed by Apple (no team).
        let system = try XCTUnwrap(AppSignature.read(bundlePath: "/System/Applications/Calculator.app"))
        XCTAssertNil(system.teamIdentifier)
        let notes = try XCTUnwrap(AppSignature.read(bundlePath: "/System/Applications/Notes.app"))
        XCTAssertFalse(notes.applicationGroups.isEmpty, "the app groups come from the entitlements")
        XCTAssertNil(AppSignature.read(bundlePath: root + appPath), "an Info.plist alone is no signature")
    }

    // MARK: User data stays out

    func testNothingInUserFoldersIsEverListed() {
        // What a name search finds and must not: the user's own work.
        folder(home + "/Documents/Writer")
        folder(home + "/Documents/\(id)")
        write(home + "/Desktop/Writer")
        folder(home + "/Writer")
        folder(home + "/Library/Mobile Documents/\(id)")
        folder(home + "/Library/CloudStorage/Writer")
        folder("/Users/Shared/Writer")
        folder("/Users/bob/Library/Caches/\(id)")
        let entries = ledger()
        XCTAssertEqual(entries.map(\.path), [appPath], "only the bundle")
    }

    func testAContainerWithDocumentsIsListedButNotPreselected() {
        let container = home + "/Library/Containers/\(id)"
        write(container + "/Data/Documents/Novel.writer")
        let found = entry(container, in: ledger())
        XCTAssertEqual(found?.confidence, .certain)
        XCTAssertEqual(found?.userData, true)
        XCTAssertEqual(found?.preselected, false, "the user's documents are in there")

        try? FileManager.default.removeItem(atPath: root + container + "/Data/Documents/Novel.writer")
        XCTAssertEqual(entry(container, in: ledger())?.preselected, true, "an empty Documents folder holds nothing")
    }

    func testGroupContainersAreSharedAndNeverPreselected() {
        folder(home + "/Library/Group Containers/group.\(id)")
        folder(home + "/Library/Group Containers/ABCDE12345.\(id)")
        folder(home + "/Library/Group Containers/ABCDE12345.Office")   // a suite's group: not ours by name
        let entries = ledger()
        for name in ["group.\(id)", "ABCDE12345.\(id)"] {
            let found = entry(home + "/Library/Group Containers/" + name, in: entries)
            XCTAssertEqual(found?.rule, .groupContainer)
            XCTAssertEqual(found?.preselected, false)
        }
        XCTAssertNil(entry(home + "/Library/Group Containers/ABCDE12345.Office", in: entries))
    }

    func testProtectedFoldersCompareByComponentAndRefuseDotDot() {
        let exclusions = LedgerExclusions(home: home, custom: ["Projects", "/opt/data"])
        XCTAssertTrue(exclusions.protects(home + "/Documents"))
        XCTAssertTrue(exclusions.protects(home + "/Documents/x/y"))
        XCTAssertTrue(exclusions.protects(home + "/Projects/a"))
        XCTAssertTrue(exclusions.protects("/opt/data/a"))
        XCTAssertTrue(exclusions.protects(home), "the home itself")
        XCTAssertTrue(exclusions.protects(home + "/.config/writer"), "nothing directly in the home")
        XCTAssertTrue(exclusions.protects(home + "/Library/../Documents/x"))
        XCTAssertTrue(exclusions.protects("/Volumes/USB/Library/Caches/\(id)"))
        XCTAssertFalse(exclusions.protects(home + "/Library/Caches/\(id)"))
        XCTAssertFalse(exclusions.protects(home + "/Library/Documents2"), "a folder that only starts like a protected one")
        XCTAssertFalse(exclusions.protects("/opt/database"))
        XCTAssertFalse(exclusions.protects("/Library/LaunchDaemons/x.plist"))
    }

    func testTheExclusionsSeeThroughOtherSpellingsOfTheSamePath() {
        let exclusions = LedgerExclusions(home: home, custom: ["library/caches/Keep", "", "  "])
        XCTAssertTrue(exclusions.protects("/System/Volumes/Data" + home + "/Documents/x"), "the data volume's alias")
        XCTAssertTrue(exclusions.protects(home + "/Library//Mobile Documents/x"))
        XCTAssertTrue(exclusions.protects(home + "/Library/./Mobile Documents/x"))
        XCTAssertTrue(exclusions.protects(home + "/documents/x"), "the standard volume ignores case")
        XCTAssertTrue(exclusions.protects("/users/bob/Library/Caches/x"))
        XCTAssertTrue(exclusions.protects("/volumes/USB/x"))
        XCTAssertTrue(exclusions.protects(home + "/Library/Caches/Keep/x"), "a custom folder, whatever its case")
        XCTAssertTrue(exclusions.protects("Library/Caches/x"), "a relative path is unknown territory")
        XCTAssertTrue(exclusions.protects(home + "/"))
        XCTAssertFalse(exclusions.protects(home + "/Library/Caches/Other"), "an empty custom entry protects nothing")
        XCTAssertFalse(exclusions.protects("/System/Volumes/Data" + home + "/Library/Caches/x"))
        XCTAssertFalse(exclusions.protects("/Users"))
    }

    // MARK: What is found is looked at, not followed

    func testASymbolicLinkIsNeverCertainAndOneIntoProtectedTerritoryIsNotListed() {
        folder(home + "/Documents/novel")
        folder(home + "/Library/Elsewhere")
        link(home + "/Library/Caches/\(id)", to: home + "/Documents/novel")
        link(home + "/Library/Logs/\(id)", to: "../../Documents/novel")
        link(home + "/Library/WebKit/\(id)", to: "../Elsewhere")
        let entries = ledger()
        XCTAssertNil(entry(home + "/Library/Caches/\(id)", in: entries), "absolute link into Documents")
        XCTAssertNil(entry(home + "/Library/Logs/\(id)", in: entries), "relative link into Documents")
        let harmless = entry(home + "/Library/WebKit/\(id)", in: entries)
        XCTAssertEqual(harmless?.rule, .exactIdentifier)
        XCTAssertEqual(harmless?.confidence, .likely)
        XCTAssertEqual(harmless?.preselected, false)
        XCTAssertEqual(harmless?.caveat?.contains(home + "/Library/Elsewhere"), true)
    }

    func testAContainerCountsAsUserDataUnlessItsDocumentsArePlainlyEmpty() throws {
        func container(_ name: String) -> String { home + "/Library/Containers/" + name }
        // Hidden files are files.
        write(container(id) + "/Data/Documents/.hidden-only")
        XCTAssertEqual(entry(container(id), in: ledger())?.userData, true)
        try FileManager.default.removeItem(atPath: root + container(id))
        // Finder's bookkeeping is not a document.
        write(container(id) + "/Data/Documents/.DS_Store")
        XCTAssertEqual(entry(container(id), in: ledger())?.userData, false)
        try FileManager.default.removeItem(atPath: root + container(id))
        // Documents is a link: what is behind it is not looked at.
        folder(container(id) + "/Data")
        link(container(id) + "/Data/Documents", to: home + "/Documents")
        XCTAssertEqual(entry(container(id), in: ledger())?.userData, true)
        try FileManager.default.removeItem(atPath: root + container(id))
        // A folder that cannot be listed is unknown, not empty.
        write(container(id) + "/Data/Documents/letter.txt")
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: root + container(id) + "/Data/Documents")
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o755],
                                                       ofItemAtPath: root + container(id) + "/Data/Documents") }
        XCTAssertEqual(entry(container(id), in: ledger())?.userData, true)
        XCTAssertEqual(entry(container(id), in: ledger())?.preselected, false)
    }

    func testTheAppBundleInAProtectedFolderIsShownButNeverPreselected() {
        let stray = bundle(home + "/Documents/Stuff.app", id: "com.vendor.Stuff", name: "Stuff")
        let entries = ledger(for: stray)
        XCTAssertEqual(entries.map(\.path), [home + "/Documents/Stuff.app"])
        XCTAssertEqual(entries.first?.userData, true)
        XCTAssertEqual(entries.first?.preselected, false)
    }

    // MARK: An identifier is only as good as it is unique

    func testWhenAnotherBundleCarriesTheSameIdentifierNothingItFindsIsCertain() {
        folder(home + "/Library/Application Support/\(id)")
        write(home + "/Library/Preferences/\(id).plist")
        plist(home + "/Library/LaunchAgents/own.plist", ["Label": "own", "Program": appPath + "/Contents/MacOS/x"])
        let twin = other(id.uppercased(), path: home + "/Applications/Writer Copy.app")
        let entries = AppAttribution(disk: disk, home: home, others: [twin, other("org.else.App")],
                                     inspectContainers: true).entries(for: app)
        for path in [home + "/Library/Application Support/\(id)", home + "/Library/Preferences/\(id).plist"] {
            XCTAssertEqual(entry(path, in: entries)?.confidence, .likely)
            XCTAssertEqual(entry(path, in: entries)?.preselected, false)
            XCTAssertEqual(entry(path, in: entries)?.caveat?.contains("Writer Copy.app"), true)
        }
        XCTAssertEqual(entry(appPath, in: entries)?.preselected, true, "the bundle is this app's by its path")
        XCTAssertEqual(entry(home + "/Library/LaunchAgents/own.plist", in: entries)?.confidence, .certain,
                       "a job that runs this bundle's code is this bundle's")
        // The app itself in the list of others is not its own twin.
        XCTAssertEqual(AppAttribution(disk: disk, home: home, others: [app]).entries(for: app)
            .first { $0.kind == "preferences" }?.confidence, .certain)
    }

    func testAVendorNameOrATwoPartIdentifierProvesLittle() {
        folder(home + "/Library/Application Support/Google")
        folder(home + "/Library/Caches/Google.helper")
        let vendor = bundle("/Applications/Chromish.app", id: "Google", name: "Chromish")
        XCTAssertEqual(ledger(for: vendor).map(\.path), ["/Applications/Chromish.app"],
                       "one word is a name, not an identifier")

        folder(home + "/Library/Caches/team.Immersed")
        folder(home + "/Library/Caches/team.Immersed.agent")
        plist(home + "/Library/LaunchAgents/team.Immersed.updater.plist", ["Label": "team.Immersed.updater"])
        let twoPart = bundle("/Applications/Immersed.app", id: "team.Immersed", name: "Immersed")
        let entries = ledger(for: twoPart)
        XCTAssertEqual(entries.map(\.path), ["/Applications/Immersed.app", home + "/Library/Caches/team.Immersed"],
                       "exact only — a two-part prefix would take a vendor's whole namespace")
        XCTAssertEqual(entries.last?.confidence, .likely)
        XCTAssertEqual(entries.last?.preselected, false)
    }

    func testAJobThatNamesSeveralAppsIsNotCertainAndAProgramPathWithDotsIsNotInside() {
        plist("/Library/LaunchDaemons/shared.plist", ["Label": "corp.updater", "Program": "/Library/Corp/updater",
                                                      "AssociatedBundleIdentifiers": [id, "com.corp.Other"]])
        plist("/Library/LaunchDaemons/single.plist", ["Label": "corp.single", "Program": "/Library/Corp/single",
                                                      "AssociatedBundleIdentifiers": id])
        plist("/Library/LaunchDaemons/dots.plist", ["Label": "corp.dots", "Program": appPath + "/../Evil/x"])
        let entries = ledger()
        let shared = entry("/Library/LaunchDaemons/shared.plist", in: entries)
        XCTAssertEqual(shared?.rule, .serviceAssociated)
        XCTAssertEqual(shared?.confidence, .likely)
        XCTAssertEqual(shared?.caveat, "also names com.corp.Other")
        XCTAssertEqual(entry("/Library/LaunchDaemons/single.plist", in: entries)?.confidence, .certain)
        XCTAssertNil(entry("/Library/LaunchDaemons/dots.plist", in: entries))
    }

    func testAShorterIdentifierOfAnotherAppTakesNothingAway() {
        let pro = bundle("/Applications/Writer Pro.app", id: "\(id).Pro", name: "Writer Pro")
        folder(home + "/Library/Caches/\(id).Pro.helper")
        let entries = AppAttribution(disk: disk, home: home, others: [app]).entries(for: pro)
        XCTAssertEqual(entries.first { $0.kind == "caches" }?.rule, .identifierPrefix)
    }

    // MARK: Installed apps

    func testAnIPhoneAppInItsWrapperIsReadByTheBundleInside() {
        plist("/Applications/Listen.app/Wrapper/Listen.app/Info.plist",
              ["CFBundleIdentifier": "com.vendor.iphone", "CFBundleDisplayName": "Listen", "CFBundleShortVersionString": "4.0"])
        write("/Applications/Listen.app/Wrapper/iTunesMetadata.plist")
        XCTAssertEqual(AppIdentity.read(bundlePath: "/Applications/Listen.app", disk: disk),
                       AppIdentity(bundleIdentifier: "com.vendor.iphone", name: "Listen",
                                   path: "/Applications/Listen.app", version: "4.0"))
        XCTAssertEqual(InstalledApps.list(disk: disk, home: home).map(\.name), ["Listen", "Writer"])
        // Two bundles in one wrapper: which one is the app is not ours to guess.
        plist("/Applications/Listen.app/Wrapper/Other.app/Info.plist", ["CFBundleIdentifier": "com.vendor.other"])
        XCTAssertNil(AppIdentity.read(bundlePath: "/Applications/Listen.app", disk: disk))
        // A Mac app with a broken Info.plist is not a wrapper, whatever lies in a Wrapper folder.
        folder("/Applications/Broken.app/Contents")
        plist("/Applications/Broken.app/Wrapper/Inner.app/Info.plist", ["CFBundleIdentifier": "com.vendor.inner"])
        XCTAssertNil(AppIdentity.read(bundlePath: "/Applications/Broken.app", disk: disk))
    }

    func testTheAppListReadsLinkedBundlesOnlyOutsideProtectedFoldersAndNoPlaceholders() {
        _ = bundle(home + "/Documents/Stuff.app", id: "com.vendor.Stuff", name: "Stuff")
        _ = bundle("/opt/tools/Tool.app", id: "org.tools.Tool", name: "Tool")
        link("/Applications/Linked.app", to: home + "/Documents/Stuff.app")
        link("/Applications/Tool.app", to: "../opt/tools/Tool.app")
        mkfifo(root + "/Applications/Pipe.app", 0o644)
        folder("/Applications/Hang.app/Contents")
        mkfifo(root + "/Applications/Hang.app/Contents/Info.plist", 0o644)   // must not block the read
        let apps = InstalledApps.list(disk: disk, home: home)
        XCTAssertEqual(apps.map(\.path), ["/Applications/Tool.app", appPath])
        XCTAssertEqual(InstalledApps.find("/applications/Writer.app/", in: apps).map(\.path), [appPath])
        XCTAssertEqual(InstalledApps.find("/Applications/./Writer.app", in: apps).map(\.path), [appPath])
    }

    func testACustomExclusionRemovesEntries() {
        folder(home + "/Library/Application Support/\(id)")
        XCTAssertNotNil(entry(home + "/Library/Application Support/\(id)", in: ledger()))
        XCTAssertNil(entry(home + "/Library/Application Support/\(id)",
                           in: ledger(custom: ["Library/Application Support/\(id)"])))
    }

    // MARK: Likely and unclear

    func testPrefixAndLabelHitsAreLikelyAndNotPreselected() {
        folder(home + "/Library/Caches/\(id).helper")
        plist(home + "/Library/Preferences/ByHost/\(id).ABCDEF.plist", ["a": 1])
        plist(home + "/Library/LaunchAgents/\(id).updater.plist",
              ["Label": "\(id).updater", "Program": "/Library/Vendor/updater"])
        let entries = ledger()
        XCTAssertEqual(entry(home + "/Library/Caches/\(id).helper", in: entries)?.rule, .identifierPrefix)
        XCTAssertEqual(entry(home + "/Library/Preferences/ByHost/\(id).ABCDEF.plist", in: entries)?.rule, .identifierPrefix)
        let service = entry(home + "/Library/LaunchAgents/\(id).updater.plist", in: entries)
        XCTAssertEqual(service?.rule, .serviceLabel)
        XCTAssertEqual(service?.confidence, .likely)
        XCTAssertEqual(service?.preselected, false)
    }

    func testAnEntryNamedLikeAnotherInstalledAppIsThatAppsNotAPrefixHit() {
        folder(home + "/Library/Caches/\(id).Pro")
        folder(home + "/Library/Caches/\(id).Pro.helper")
        plist(home + "/Library/LaunchAgents/\(id).Pro.agent.plist", ["Label": "\(id).Pro.agent", "Program": "/x"])
        XCTAssertEqual(ledger().count, 4, "without knowing the sibling, all three look like ours")
        XCTAssertEqual(ledger(others: ["\(id).Pro"]).map(\.path), [appPath])
    }

    func testIdentifierMatchingNeverUsesContains() {
        folder(home + "/Library/Caches/x.\(id)")
        folder(home + "/Library/Caches/\(id)2")
        folder(home + "/Library/Caches/com.vendor")
        folder(home + "/Library/Application Support/Vendor")
        XCTAssertEqual(ledger().map(\.path), [appPath])
    }

    func testANameOnlyHitIsUnclearEqualNeverContainsAndNotForShortNames() {
        folder(home + "/Library/Application Support/Writer")
        folder(home + "/Library/Application Support/Writer Pro")
        folder(home + "/Library/Application Support/Typewriter")
        let entries = ledger()
        let found = entry(home + "/Library/Application Support/Writer", in: entries)
        XCTAssertEqual(found?.rule, .nameOnly)
        XCTAssertEqual(found?.confidence, .unclear)
        XCTAssertEqual(found?.preselected, false)
        XCTAssertEqual(entries.count, 2)

        plist("/Applications/Go.app/Contents/Info.plist", ["CFBundleIdentifier": "org.vendor.go", "CFBundleName": "Go"])
        folder(home + "/Library/Application Support/Go")
        let short = AppIdentity.read(bundlePath: "/Applications/Go.app", disk: disk)!
        XCTAssertEqual(AppAttribution(disk: disk, home: home).entries(for: short).map(\.path), ["/Applications/Go.app"])
    }

    func testTheStrongerRuleWinsAndTheOrderIsBundleThenConfidence() {
        // Label carries the id (likely) AND the program lies in the bundle (certain).
        plist(home + "/Library/LaunchAgents/\(id).plist", ["Label": id, "Program": appPath + "/Contents/MacOS/Writer"])
        folder(home + "/Library/Caches/\(id).helper")
        folder(home + "/Library/Logs/Writer")
        let entries = ledger()
        XCTAssertEqual(entry(home + "/Library/LaunchAgents/\(id).plist", in: entries)?.rule, .serviceInBundle)
        XCTAssertEqual(entries.map(\.confidence), [.certain, .certain, .likely, .unclear])
        XCTAssertTrue(LedgerConfidence.certain > .likely && LedgerConfidence.likely > .unclear)
    }

    func testEntriesRoundTripAsJSON() throws {
        folder(home + "/Library/Caches/\(id)")
        let entries = ledger()
        let data = try JSONEncoder().encode(entries)
        XCTAssertEqual(try JSONDecoder().decode([LedgerEntry].self, from: data), entries)
        XCTAssertTrue(String(decoding: data, as: UTF8.self).contains("exact-identifier"))
    }
}
