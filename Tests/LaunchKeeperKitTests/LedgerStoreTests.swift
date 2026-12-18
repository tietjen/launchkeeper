import XCTest
@testable import LaunchKeeperKit

// V0.18: the kept ledger. Hermetic: a temp tree plays "/", the ledger's
// own directory is a temp folder as well — nothing touches the real home.

final class LedgerStoreTests: XCTestCase {
    private var root = ""
    private var ledgerDirectory = ""
    private let home = "/Users/alice"
    private let id = "com.vendor.Writer"
    private let appPath = "/Applications/Writer.app"
    private var clock = Date(timeIntervalSince1970: 1_800_000_000)

    override func setUpWithError() throws {
        let base = FileManager.default.temporaryDirectory
            .appendingPathComponent("lk-kept-\(UUID().uuidString)", isDirectory: true).path
        root = base + "/root"
        ledgerDirectory = base + "/ledger"
        try FileManager.default.createDirectory(atPath: root + home + "/Library", withIntermediateDirectories: true)
        install(appPath, id: id, name: "Writer")
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(atPath: (root as NSString).deletingLastPathComponent)
    }

    // MARK: Helpers

    private func write(_ path: String, _ content: String = "x") {
        try? FileManager.default.createDirectory(atPath: ((root + path) as NSString).deletingLastPathComponent,
                                                 withIntermediateDirectories: true)
        FileManager.default.createFile(atPath: root + path, contents: Data(content.utf8))
    }

    private func install(_ path: String, id: String, name: String, version: String = "1.0") {
        let data = try! PropertyListSerialization.data(
            fromPropertyList: ["CFBundleIdentifier": id, "CFBundleName": name, "CFBundleShortVersionString": version],
            format: .xml, options: 0)
        write(path + "/Contents/Info.plist")
        FileManager.default.createFile(atPath: root + path + "/Contents/Info.plist", contents: data)
    }

    private func delete(_ path: String) { try? FileManager.default.removeItem(atPath: root + path) }

    private var disk: DiskView { DiskView(rootPrefix: root) }
    private var store: LedgerStore { LedgerStore(directory: ledgerDirectory) }

    /// The updater against the temp tree, with the real rules.
    private var updater: LedgerUpdater {
        let disk = self.disk, home = self.home
        return LedgerUpdater(store: store, disk: disk, now: { [unowned self] in self.clock },
                             apps: { InstalledApps.list(disk: disk, home: home) },
                             attribution: { app, others in
                                 AppAttribution(disk: disk, home: home, others: others).entries(for: app)
                             })
    }

    private func advance(hours: Double) { clock = clock.addingTimeInterval(hours * 3600) }

    private func record(_ name: String = "Writer") -> AppLedgerRecord? {
        store.contents().records.first { $0.app.name == name }
    }

    private func entry(_ record: AppLedgerRecord?, _ suffix: String) -> LedgerRecordEntry? {
        record?.entries.first { $0.entry.path.hasSuffix(suffix) }
    }

    // MARK: The first run

    func testFirstRunRecordsTheStartingStock() {
        write(home + "/Library/Preferences/\(id).plist")
        let summary = updater.update()
        XCTAssertNil(summary.skipped)
        XCTAssertEqual(summary.apps, 1)
        XCTAssertEqual(summary.newApps, 1)
        XCTAssertEqual(summary.newEntries, 0, "the starting stock is not 'new'")
        let record = record()
        XCTAssertEqual(record?.firstSeen, clock)
        XCTAssertEqual(record?.sawInstall, false, "nobody watched the installation")
        let preferences = entry(record, "Preferences/\(id).plist")
        XCTAssertEqual(preferences?.initial, true)
        XCTAssertEqual(preferences?.entry.firstSeen, clock)
        XCTAssertEqual(store.state()?.started, clock)
    }

    func testUnchangedRunWritesNoRecord() {
        write(home + "/Library/Preferences/\(id).plist")
        updater.update()
        advance(hours: 1)
        let summary = updater.update()
        XCTAssertEqual(summary.written, 0)
        XCTAssertEqual(store.state()?.lastUpdate, clock)
    }

    // MARK: What turns up later

    func testEntryThatAppearsLaterIsDatedAndNotInitial() {
        updater.update()
        let begin = clock
        advance(hours: 2)
        write(home + "/Library/Caches/\(id)/data")
        let summary = updater.update()
        XCTAssertEqual(summary.newEntries, 1)
        let caches = entry(record(), "Caches/\(id)")
        XCTAssertEqual(caches?.initial, false)
        XCTAssertEqual(caches?.entry.firstSeen, clock)
        XCTAssertEqual(record()?.firstSeen, begin, "the record keeps its own beginning")
    }

    func testAppThatTurnsUpBetweenCloseRunsSawItsInstallation() {
        updater.update()
        advance(hours: 1)
        install("/Applications/Paint.app", id: "com.vendor.Paint", name: "Paint")
        write(home + "/Library/Preferences/com.vendor.Paint.plist")
        updater.update()
        XCTAssertEqual(record("Paint")?.sawInstall, true)
        XCTAssertEqual(entry(record("Paint"), "com.vendor.Paint.plist")?.initial, true)
    }

    func testAppThatTurnsUpAfterALongPauseDidNotSeeItsInstallation() {
        updater.update()
        advance(hours: 24 * 5)
        install("/Applications/Paint.app", id: "com.vendor.Paint", name: "Paint")
        updater.update()
        XCTAssertEqual(record("Paint")?.sawInstall, false)
    }

    // MARK: What disappears

    func testGoneEntryIsDatedKeptAndLaterDropped() {
        write(home + "/Library/Caches/\(id)/data")
        updater.update()
        advance(hours: 1)
        delete(home + "/Library/Caches/\(id)")
        let summary = updater.update()
        XCTAssertEqual(summary.goneEntries, 1)
        XCTAssertEqual(entry(record(), "Caches/\(id)")?.goneSince, clock)
        XCTAssertEqual(entry(record(), "Caches/\(id)")?.preselected, false)
        advance(hours: 24 * 31)
        updater.update()
        XCTAssertNil(entry(record(), "Caches/\(id)"), "after the retention the gone entry leaves the record")
    }

    func testEntryThatComesBackKeepsItsFirstDate() {
        write(home + "/Library/Caches/\(id)/data")
        updater.update()
        let first = clock
        advance(hours: 1)
        delete(home + "/Library/Caches/\(id)")
        updater.update()
        advance(hours: 1)
        write(home + "/Library/Caches/\(id)/data")
        updater.update()
        let caches = entry(record(), "Caches/\(id)")
        XCTAssertNil(caches?.goneSince)
        XCTAssertEqual(caches?.entry.firstSeen, first)
    }

    func testEntryNoRuleConfirmsAnyMoreIsKeptButNotTrusted() {
        let path = home + "/Library/Preferences/\(id).plist"
        write(path)
        let found = AppAttribution(disk: disk, home: home).entries(for: InstalledApps.list(disk: disk, home: home)[0])
        let app = InstalledApps.list(disk: disk, home: home)[0]
        let before = LedgerMerge.installed(previous: nil, app: app, found: found, sawInstall: false, now: clock,
                                           exists: { self.disk.exists($0) })
        XCTAssertEqual(entry(before, "\(id).plist")?.preselected, true)
        let later = clock.addingTimeInterval(60)
        // The rules name nothing this time, but the file is still there.
        let after = LedgerMerge.installed(previous: before, app: app, found: [], sawInstall: false, now: later,
                                          exists: { self.disk.exists($0) })
        let kept = entry(after, "\(id).plist")
        XCTAssertNil(kept?.goneSince)
        XCTAssertEqual(kept?.unconfirmedSince, later)
        XCTAssertEqual(kept?.preselected, false)
        // Confirmed again: trusted again.
        let again = LedgerMerge.installed(previous: after, app: app, found: found, sawInstall: false,
                                          now: later.addingTimeInterval(60), exists: { self.disk.exists($0) })
        XCTAssertNil(entry(again, "\(id).plist")?.unconfirmedSince)
    }

    // MARK: A removed app

    func testRemovedAppKeepsWhatIsLeft() {
        write(home + "/Library/Preferences/\(id).plist")
        write(home + "/Library/Caches/\(id)/data")
        updater.update()
        advance(hours: 1)
        delete(appPath)
        let summary = updater.update()
        XCTAssertEqual(summary.removedApps, 1)
        let record = record()
        XCTAssertEqual(record?.removedSince, clock)
        XCTAssertEqual(entry(record, "Writer.app")?.goneSince, clock)
        XCTAssertNil(entry(record, "\(id).plist")?.goneSince)
        XCTAssertNil(entry(record, "\(id).plist")?.unconfirmedSince, "no rule ran — nothing became doubtful")
        XCTAssertEqual(entry(record, "\(id).plist")?.preselected, true)
    }

    func testRemovedAppWithNothingLeftLosesItsRecord() {
        write(home + "/Library/Preferences/\(id).plist")
        updater.update()
        advance(hours: 1)
        delete(appPath)
        delete(home + "/Library/Preferences/\(id).plist")
        updater.update()
        XCTAssertNil(record())
    }

    func testReinstalledAppIsInstalledAgain() {
        write(home + "/Library/Preferences/\(id).plist")
        updater.update()
        let first = clock
        advance(hours: 1)
        delete(appPath)
        updater.update()
        advance(hours: 1)
        install(appPath, id: id, name: "Writer", version: "2.0")
        updater.update()
        XCTAssertNil(record()?.removedSince)
        XCTAssertEqual(record()?.firstSeen, first)
        XCTAssertEqual(record()?.app.version, "2.0")
    }

    func testMovedAppTakesItsHistoryAlong() {
        write(home + "/Library/Preferences/\(id).plist")
        updater.update()
        let first = clock
        advance(hours: 1)
        delete(appPath)
        install(home + "/Applications/Writer.app", id: id, name: "Writer")
        let summary = updater.update()
        XCTAssertEqual(summary.removedApps, 0)
        XCTAssertEqual(summary.newApps, 0)
        let records = store.contents().records
        XCTAssertEqual(records.map(\.app.path), [home + "/Applications/Writer.app"])
        XCTAssertEqual(records.first?.firstSeen, first, "the record moved with the app")
        XCTAssertEqual(entry(records.first, "\(id).plist")?.entry.firstSeen, first)
        XCTAssertEqual(records.first?.sawInstall, false)
        XCTAssertNotNil(records.first?.entries.first { $0.entry.path == appPath }?.goneSince,
                        "the old place of the bundle is recorded as gone")
        XCTAssertEqual(try? FileManager.default.contentsOfDirectory(atPath: ledgerDirectory + "/apps").count, 1)
    }

    // MARK: Another app in the old one's place (review B1)

    func testAnotherIdentifierAtTheSamePathSupersedesTheOldRecord() {
        write(home + "/Library/Preferences/\(id).plist")
        updater.update()
        advance(hours: 1)
        // An update rebrands the app: same bundle path, new identifier.
        install(appPath, id: "com.newvendor.Writer", name: "Writer")
        updater.update()
        let records = store.contents().records
        let old = records.first { $0.app.bundleIdentifier == id }
        let new = records.first { $0.app.bundleIdentifier == "com.newvendor.Writer" }
        XCTAssertEqual(old?.removedSince, clock, "the old app is gone, whatever lies at its path")
        XCTAssertNil(entry(old, "Writer.app"), "the bundle at the path is not the old app's")
        let preferences = entry(old, "\(id).plist")
        XCTAssertEqual(preferences?.unconfirmedSince, clock)
        XCTAssertEqual(preferences?.preselected, false)
        XCTAssertEqual(preferences?.entry.confidence, .likely, "doubted wherever the entry is read")
        XCTAssertEqual(new?.sawInstall, false, "an identifier that changed in place is no installation")
        XCTAssertNotNil(entry(new, "Writer.app"))
    }

    // MARK: Leftovers of a removed app (review S1)

    func testLeftoverThatComesBackWithoutTheAppIsDoubted() {
        write(home + "/Library/Preferences/\(id).plist")
        write(home + "/Library/Caches/\(id)/data")
        updater.update()
        advance(hours: 1)
        delete(appPath)
        delete(home + "/Library/Caches/\(id)")
        updater.update()
        XCTAssertNotNil(entry(record(), "Caches/\(id)")?.goneSince)
        advance(hours: 1)
        // Somebody made the folder again — it was not the app, the app is gone.
        write(home + "/Library/Caches/\(id)/data")
        updater.update()
        let caches = entry(record(), "Caches/\(id)")
        XCTAssertNil(caches?.goneSince)
        XCTAssertEqual(caches?.unconfirmedSince, clock)
        XCTAssertEqual(caches?.preselected, false)
        XCTAssertEqual(entry(record(), "\(id).plist")?.preselected, true, "what never left stays as it was")
    }

    func testLeftoverAnInstalledAppIsTiedToIsNoLongerCertain() {
        // The helper owns its own preferences while both are installed …
        install("/Applications/Writer Helper.app", id: id + ".helper", name: "Writer Helper")
        write(home + "/Library/Preferences/\(id).helper.plist")
        updater.update()
        XCTAssertEqual(entry(record("Writer Helper"), "\(id).helper.plist")?.preselected, true)
        XCTAssertNil(entry(record("Writer"), "\(id).helper.plist"))
        advance(hours: 1)
        // … once it is deleted, the main app is tied to the file by its prefix.
        delete("/Applications/Writer Helper.app")
        updater.update()
        XCTAssertNotNil(entry(record("Writer"), "\(id).helper.plist"))
        let left = entry(record("Writer Helper"), "\(id).helper.plist")
        XCTAssertEqual(left?.unconfirmedSince, clock)
        XCTAssertEqual(left?.preselected, false)
    }

    // MARK: Containers without Full Disk Access (review S9)

    func testRunWithoutContainerAccessLeavesMetadataEntriesAlone() {
        let app = InstalledApps.list(disk: disk, home: home)[0]
        let container = LedgerEntry(path: home + "/Library/Containers/ABCD-1234", kind: "container",
                                    rule: .containerMetadata, detail: "")
        let preferences = LedgerEntry(path: home + "/Library/Preferences/\(id).plist", kind: "preferences",
                                      rule: .exactIdentifier, detail: "")
        let before = LedgerMerge.installed(previous: nil, app: app, found: [container, preferences],
                                           sawInstall: false, now: clock, exists: { _ in true })
        let later = clock.addingTimeInterval(60)
        let blind = LedgerMerge.installed(previous: before, app: app, found: [], sawInstall: false, now: later,
                                          containersInspected: false, exists: { _ in true })
        XCTAssertNil(entry(blind, "ABCD-1234")?.unconfirmedSince, "a run that cannot look proves nothing")
        XCTAssertEqual(entry(blind, "\(id).plist")?.unconfirmedSince, later, "any other rule had its chance")
        let seeing = LedgerMerge.installed(previous: before, app: app, found: [], sawInstall: false, now: later,
                                           containersInspected: true, exists: { _ in true })
        XCTAssertEqual(entry(seeing, "ABCD-1234")?.unconfirmedSince, later)
    }

    // MARK: A ledger that cannot be read or is newer (review S3)

    func testRecordOfANewerVersionIsLeftAlone() throws {
        updater.update()
        let apps = ledgerDirectory + "/apps"
        let name = try XCTUnwrap(FileManager.default.contentsOfDirectory(atPath: apps).first)
        let newer = Data(#"{"schema": 99, "future": true}"#.utf8)
        try newer.write(to: URL(fileURLWithPath: apps + "/" + name))
        advance(hours: 1)
        write(home + "/Library/Preferences/\(id).plist")
        updater.update()
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: apps + "/" + name)), newer)
        XCTAssertEqual(store.contents().newer.count, 1)
    }

    func testLedgerOfANewerVersionIsLeftAloneAsAWhole() throws {
        updater.update()
        let started = store.state()?.started
        try Data(#"{"schema": 99}"#.utf8).write(to: URL(fileURLWithPath: ledgerDirectory + "/state.json"))
        advance(hours: 1)
        write(home + "/Library/Preferences/\(id).plist")
        let summary = updater.update()
        XCTAssertNotNil(summary.skipped)
        XCTAssertNil(entry(record(), "\(id).plist"), "nothing was written")
        XCTAssertNotNil(started)
    }

    func testUnreadableRecordsFolderIsNotAnEmptyLedger() throws {
        updater.update()
        let apps = ledgerDirectory + "/apps"
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: apps)
        let contents = store.contents()
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: apps)
        XCTAssertNotNil(contents.failure, "a reader must be able to tell 'cannot read' from 'nothing there'")
        XCTAssertNil(LedgerStore(directory: ledgerDirectory + "-none").contents().failure, "no ledger yet is no failure")
    }

    func testWriterRepairsTheFoldersPermissionsInsteadOfStartingOver() throws {
        write(home + "/Library/Preferences/\(id).plist")
        updater.update()
        let first = clock
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: ledgerDirectory + "/apps")
        advance(hours: 1)
        let summary = updater.update()
        XCTAssertNil(summary.skipped)
        XCTAssertEqual(record()?.firstSeen, first, "the history was not replaced")
    }

    func testTornRecordIsReplacedWithoutClaimingToHaveSeenTheInstallation() throws {
        updater.update()
        let apps = ledgerDirectory + "/apps"
        let name = try XCTUnwrap(FileManager.default.contentsOfDirectory(atPath: apps).first)
        try Data().write(to: URL(fileURLWithPath: apps + "/" + name))
        advance(hours: 1)
        updater.update()
        XCTAssertEqual(record()?.firstSeen, clock)
        XCTAssertEqual(record()?.sawInstall, false)
    }

    func testStoppedWriterLeavesNoTemporaryFilesBehind() {
        updater.update()
        let stale = ledgerDirectory + "/apps/.x.json.4711.tmp"
        FileManager.default.createFile(atPath: stale, contents: Data("half".utf8))
        advance(hours: 1)
        updater.update()
        XCTAssertFalse(FileManager.default.fileExists(atPath: stale))
    }

    func testStatusOfAnotherProcessIsNotTakenAway() {
        // A second `ledger watch` wrote the file last; the first one ends.
        store.save(LedgerAgentStatus(pid: getpid() + 1, version: "other", started: clock, heartbeat: clock,
                                     watchedFolders: 1, fullDiskAccess: "denied"), of: .terminal)
        store.removeStatus(of: .terminal)
        XCTAssertEqual(store.agentStatus(of: .terminal)?.version, "other")
    }

    func testStatusKnowsWhetherItsProcessExists() {
        var status = LedgerAgentStatus(pid: getpid(), version: "x", started: Date(), heartbeat: Date(),
                                       watchedFolders: 0, fullDiskAccess: "unknown")
        XCTAssertTrue(status.processExists)
        // The same id, but the status is older than the process: the id was handed out again.
        status.started = Date(timeIntervalSince1970: 1_000_000_000)
        XCTAssertFalse(status.processExists)
        status.pid = 0
        XCTAssertFalse(status.processExists)
    }

    func testMovedAppKeepsItsOldRecordWhenTheNewOneCannotBeWritten() throws {
        write(home + "/Library/Preferences/\(id).plist")
        updater.update()
        let first = clock
        advance(hours: 1)
        delete(appPath)
        let moved = home + "/Applications/Writer.app"
        install(moved, id: id, name: "Writer")
        // Something stands where the new record should go: the write fails.
        let key = LedgerStore.key(for: AppIdentity(bundleIdentifier: id, name: "Writer", path: moved))
        let blocker = ledgerDirectory + "/apps/" + key + ".json"
        try FileManager.default.createDirectory(atPath: blocker + "/x", withIntermediateDirectories: true)
        let summary = updater.update()
        XCTAssertFalse(summary.failures.isEmpty)
        try FileManager.default.removeItem(atPath: blocker)
        XCTAssertEqual(store.contents().records.map(\.firstSeen), [first], "the history is still on file")
        advance(hours: 1)
        updater.update()
        let records = store.contents().records
        XCTAssertEqual(records.map(\.app.path), [moved])
        XCTAssertEqual(records.first?.firstSeen, first, "and moves along once the write works")
        XCTAssertEqual(records.first?.sawInstall, false)
    }

    func testBundleRenamedOnlyInCaseTakesItsRecordAlong() {
        let app = InstalledApps.list(disk: disk, home: home)[0]
        var renamed = app
        renamed.path = app.path.replacingOccurrences(of: "Writer.app", with: "writer.app")
        var listed = [app]
        let updater = LedgerUpdater(store: store, disk: disk, now: { [unowned self] in self.clock },
                                    apps: { listed }, attribution: { _, _ in [] })
        updater.update()
        let first = clock
        advance(hours: 1)
        // The volume does not tell case apart: the old path still "exists".
        listed = [renamed]
        let summary = updater.update()
        XCTAssertEqual(summary.newApps, 0)
        let records = store.contents().records
        XCTAssertEqual(records.map(\.app.path), [renamed.path], "no dead record stays behind as installed")
        XCTAssertEqual(records.first?.firstSeen, first)
    }

    func testBlindRunTreatsAMetadataContainerAsHoldingUserData() {
        let app = InstalledApps.list(disk: disk, home: home)[0]
        let container = LedgerEntry(path: home + "/Library/Containers/ABCD-1234", kind: "container",
                                    rule: .containerMetadata, detail: "")
        let before = LedgerMerge.installed(previous: nil, app: app, found: [container], sawInstall: false,
                                           now: clock, exists: { _ in true })
        XCTAssertEqual(entry(before, "ABCD-1234")?.preselected, true)
        let later = clock.addingTimeInterval(60)
        let blind = LedgerMerge.installed(previous: before, app: app, found: [], sawInstall: false, now: later,
                                          containersInspected: false, exists: { _ in true })
        XCTAssertEqual(entry(blind, "ABCD-1234")?.entry.userData, true, "what is inside may have changed unseen")
        XCTAssertEqual(entry(blind, "ABCD-1234")?.preselected, false)
        // Gone and back while nobody could look: doubted.
        let gone = LedgerMerge.installed(previous: before, app: app, found: [], sawInstall: false, now: later,
                                         containersInspected: false, exists: { _ in false })
        let back = LedgerMerge.installed(previous: gone, app: app, found: [], sawInstall: false,
                                         now: later.addingTimeInterval(60), containersInspected: false,
                                         exists: { _ in true })
        XCTAssertNotNil(entry(back, "ABCD-1234")?.unconfirmedSince)
    }

    func testKeyDoesNotDependOnTheIdentifiersCase() {
        let upper = AppIdentity(bundleIdentifier: "Com.Vendor.App", name: "x", path: "/Applications/x.app")
        let lower = AppIdentity(bundleIdentifier: "com.vendor.app", name: "x", path: "/Applications/x.app")
        XCTAssertEqual(LedgerStore.key(for: upper), LedgerStore.key(for: lower))
    }

    func testEachKeeperHasItsOwnStatus() {
        let status = LedgerAgentStatus(pid: getpid(), version: "service", started: clock, heartbeat: clock,
                                       watchedFolders: 1, fullDiskAccess: "denied")
        var other = status
        other.version = "terminal"
        store.save(status, of: .service)
        store.save(other, of: .terminal)
        XCTAssertEqual(store.agentStatus(of: .service)?.version, "service")
        XCTAssertEqual(store.agentStatus(of: .terminal)?.version, "terminal")
        store.removeStatus(of: .terminal)
        XCTAssertNil(store.agentStatus(of: .terminal))
        XCTAssertNotNil(store.agentStatus(of: .service))
    }

    func testEmptyAppListRemovesNoAppThatIsOnDisk() {
        write(home + "/Library/Preferences/\(id).plist")
        updater.update()
        advance(hours: 1)
        var blind = updater
        blind.apps = { [] }
        blind.update()
        XCTAssertNil(record()?.removedSince, "an app is removed when its bundle is gone, not when a list is empty")
    }

    func testOnlyAClearNoCountsAsGone() throws {
        XCTAssertTrue(LedgerUpdater.exists(root + appPath))
        XCTAssertFalse(LedgerUpdater.exists(root + "/Applications/Nothing.app"))
        // A folder that cannot be searched: what lies below is unknown, not gone.
        let closed = root + "/closed"
        try FileManager.default.createDirectory(atPath: closed + "/X.app", withIntermediateDirectories: true)
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: closed)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: closed) }
        XCTAssertTrue(LedgerUpdater.exists(closed + "/X.app"))
    }

    func testAppMissingFromTheListButOnDiskIsLeftAlone() {
        updater.update()
        advance(hours: 1)
        install("/Applications/Paint.app", id: "com.vendor.Paint", name: "Paint")
        var partial = updater
        let disk = self.disk, home = self.home
        partial.apps = { InstalledApps.list(disk: disk, home: home).filter { $0.name == "Paint" } }
        partial.update()
        XCTAssertNil(record()?.removedSince)
    }

    // MARK: The files

    func testKeyIsASafePathComponent() {
        let hostile = AppIdentity(bundleIdentifier: "../../etc/passwd", name: "x", path: "/Applications/x.app")
        let key = LedgerStore.key(for: hostile)
        XCTAssertFalse(key.contains("/"))
        XCTAssertFalse(key.hasPrefix("."))
        let empty = AppIdentity(bundleIdentifier: "///", name: "x", path: "/Applications/x.app")
        XCTAssertTrue(LedgerStore.key(for: empty).hasPrefix("app-"))
        let long = AppIdentity(bundleIdentifier: String(repeating: "a", count: 500), name: "x", path: "/a.app")
        XCTAssertLessThanOrEqual(LedgerStore.key(for: long).count, 117)
    }

    func testTwoBundlesWithTheSameIdentifierHaveTwoRecords() {
        install("/Applications/Writer Beta.app", id: id, name: "Writer Beta")
        updater.update()
        XCTAssertEqual(store.contents().records.count, 2)
    }

    func testFilesAreClosedToOthers() throws {
        updater.update()
        let attributes = try FileManager.default.attributesOfItem(atPath: ledgerDirectory)
        XCTAssertEqual(attributes[.posixPermissions] as? Int, 0o700)
        let name = try XCTUnwrap(FileManager.default.contentsOfDirectory(atPath: ledgerDirectory + "/apps").first)
        let file = try FileManager.default.attributesOfItem(atPath: ledgerDirectory + "/apps/" + name)
        XCTAssertEqual(file[.posixPermissions] as? Int, 0o600)
    }

    func testRootWritesNothing() {
        var rootStore = store
        rootStore.euid = { 0 }
        var asRoot = updater
        asRoot.store = rootStore
        let summary = asRoot.update()
        XCTAssertEqual(summary.skipped, "ledger: not written as root")
        XCTAssertFalse(FileManager.default.fileExists(atPath: ledgerDirectory))
    }

    func testLedgerDirectoryThatIsALinkIsRefused() throws {
        let elsewhere = (ledgerDirectory as NSString).deletingLastPathComponent + "/elsewhere"
        try FileManager.default.createDirectory(atPath: elsewhere, withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(atPath: ledgerDirectory, withDestinationPath: elsewhere)
        let summary = updater.update()
        XCTAssertNotNil(summary.skipped)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: elsewhere), [])
    }

    func testRecordFileThatIsALinkIsNotWrittenThrough() throws {
        updater.update()
        let apps = ledgerDirectory + "/apps"
        let name = try XCTUnwrap(FileManager.default.contentsOfDirectory(atPath: apps).first)
        let victim = (ledgerDirectory as NSString).deletingLastPathComponent + "/victim"
        FileManager.default.createFile(atPath: victim, contents: Data("keep".utf8))
        try FileManager.default.removeItem(atPath: apps + "/" + name)
        try FileManager.default.createSymbolicLink(atPath: apps + "/" + name, withDestinationPath: victim)
        advance(hours: 1)
        updater.update()
        XCTAssertEqual(try String(contentsOfFile: victim, encoding: .utf8), "keep")
        XCTAssertNotNil(record(), "the link was replaced by a real record")
    }

    func testForeignAndRenamedFilesAreNotRecords() throws {
        updater.update()
        let apps = ledgerDirectory + "/apps"
        let name = try XCTUnwrap(FileManager.default.contentsOfDirectory(atPath: apps).first)
        FileManager.default.createFile(atPath: apps + "/junk.json", contents: Data("{".utf8))
        try FileManager.default.copyItem(atPath: apps + "/" + name, toPath: apps + "/copy.json")
        let contents = store.contents()
        XCTAssertEqual(contents.records.count, 1)
        XCTAssertEqual(contents.unreadable, 2)
    }

    func testSecondWriterIsTurnedAway() {
        let outer = store.withLock { () -> String? in
            self.updater.update().skipped
        }
        XCTAssertEqual(outer.value, LedgerStore.busy)
    }

    // MARK: The real system (opt-in)

    /// Reads the real application and library folders, writes a ledger in
    /// a temp folder — never the real one. Off unless `LK_LIVE_LEDGER=1`:
    /// it says how long a run takes on this Mac and that two runs in a row
    /// agree.
    func testLiveSystemRunIsStable() throws {
        try XCTSkipUnless(ProcessInfo.processInfo.environment["LK_LIVE_LEDGER"] == "1", "opt-in")
        var live = LedgerUpdater.live()
        live.store = store
        let begin = Date()
        let first = live.update()
        let seconds = Date().timeIntervalSince(begin)
        let second = live.update()
        print("live ledger: \(first.apps) apps, \(first.entries) entries, \(String(format: "%.2f", seconds)) s; "
              + "second run wrote \(second.written), new \(second.newEntries), gone \(second.goneEntries), "
              + "failures \(first.failures.count)")
        XCTAssertNil(first.skipped)
        XCTAssertEqual(first.failures, [])
        XCTAssertEqual(second.written, 0, "a second look right after the first changes no record")
        XCTAssertEqual(store.contents().unreadable, 0)
    }
}

// The agent's decisions, driven by hand: no timers, no kqueue.
final class LedgerAgentTests: XCTestCase {
    private var directory = ""
    private var listing: [String: Set<String>] = [:]
    private var runs = 0
    private var clock = Date(timeIntervalSince1970: 1_800_000_000)

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("lk-agent-\(UUID().uuidString)", isDirectory: true).path
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(atPath: directory)
    }

    private func agent(gap: TimeInterval = 0) -> LedgerAgent {
        var pace = LedgerAgent.Pace()
        pace.gap = gap
        return LedgerAgent(version: "test", pace: pace, store: LedgerStore(directory: directory),
                           folders: { ["/watched"] },
                           names: { [unowned self] in self.listing[$0] },
                           update: { [unowned self] in
                               self.runs += 1
                               return LedgerUpdateSummary()
                           },
                           access: { "unknown" }, now: { [unowned self] in self.clock })
    }

    func testTrackerOnlyReportsNamesThatComeAndGo() {
        var tracker = FolderNamesTracker()
        XCTAssertFalse(tracker.update(["a"], for: "/f"), "the first look sets the reference")
        XCTAssertFalse(tracker.update(["a"], for: "/f"))
        XCTAssertTrue(tracker.update(["a", "b"], for: "/f"))
        XCTAssertFalse(tracker.update(nil, for: "/f"), "unreadable is not empty")
        XCTAssertFalse(tracker.update(["a", "b"], for: "/f"))
        XCTAssertTrue(tracker.update(["b"], for: "/f"))
    }

    func testFolderEventWithoutANewNameRunsNothing() {
        listing["/watched"] = ["com.vendor.Writer.plist"]
        let agent = agent()
        agent.run(reason: "start")
        XCTAssertEqual(runs, 1)
        // A save replaced the file: the folder fired, the names are the same.
        agent.folderChanged("/watched")
        agent.check()
        XCTAssertEqual(runs, 1)
    }

    func testNewNameRunsTheUpdater() {
        listing["/watched"] = ["a.plist"]
        let agent = agent()
        agent.run(reason: "start")
        listing["/watched"] = ["a.plist", "b.plist"]
        agent.folderChanged("/watched")
        agent.check()
        XCTAssertEqual(runs, 2)
    }

    func testRunsKeepTheirDistance() {
        listing["/watched"] = ["a.plist"]
        let agent = agent(gap: 120)
        agent.run(reason: "start")
        listing["/watched"] = ["a.plist", "b.plist"]
        agent.folderChanged("/watched")
        agent.check()
        XCTAssertEqual(runs, 1, "inside the gap the run waits")
        clock = clock.addingTimeInterval(200)
        agent.requestRun(reason: "folder")
        XCTAssertEqual(runs, 1, "one run is already waiting — no second one is queued")
    }

    func testNameThatAppearsDuringARunCausesAnotherRun() {
        listing["/watched"] = ["a.plist"]
        var agent: LedgerAgent!
        var pace = LedgerAgent.Pace()
        pace.gap = 0
        agent = LedgerAgent(version: "test", pace: pace, store: LedgerStore(directory: directory),
                            folders: { ["/watched"] }, names: { [unowned self] in self.listing[$0] },
                            update: { [unowned self] in
                                self.runs += 1
                                // An installer writes while the updater works.
                                if self.runs == 1 { self.listing["/watched"] = ["a.plist", "late.plist"] }
                                return LedgerUpdateSummary()
                            },
                            access: { "unknown" }, now: { [unowned self] in self.clock })
        agent.run(reason: "start")
        agent.folderChanged("/watched")
        agent.check()
        XCTAssertEqual(runs, 2, "the reference is what was there BEFORE the run")
    }

    func testRunTurnedAwayByTheLockIsRepeatedOnce() {
        var agent: LedgerAgent!
        var pace = LedgerAgent.Pace()
        pace.gap = 0
        agent = LedgerAgent(version: "test", pace: pace, store: LedgerStore(directory: directory),
                            folders: { [] }, names: { _ in nil },
                            update: { [unowned self] in
                                self.runs += 1
                                var summary = LedgerUpdateSummary()
                                summary.skipped = LedgerStore.busy
                                return summary
                            },
                            access: { "unknown" }, now: { [unowned self] in self.clock })
        agent.run(reason: "folder")
        XCTAssertEqual(runs, 2, "once more — and not again and again")
    }

    func testStoppedAgentDoesNothingMore() {
        listing["/watched"] = ["a.plist"]
        let agent = agent()
        agent.run(reason: "start")
        agent.stop()
        XCTAssertNil(LedgerStore(directory: directory).agentStatus(), "a stopped keeper takes its status along")
        listing["/watched"] = ["a.plist", "b.plist"]
        agent.folderChanged("/watched")
        agent.check()
        agent.tick()
        agent.requestRun(reason: "late")
        XCTAssertEqual(runs, 1)
    }

    func testClockSetBackDoesNotPostponeRuns() {
        let agent = agent(gap: 120)
        agent.run(reason: "start")
        clock = clock.addingTimeInterval(-86_400)
        agent.tick()
        XCTAssertEqual(runs, 1, "the run is queued, not started at once")
        // … and it is queued for the gap at most, not for the jump.
        XCTAssertEqual(LedgerAgent.wait(gap: 120, sinceLast: -86_400), 120)
        XCTAssertEqual(LedgerAgent.wait(gap: 120, sinceLast: 30), 90)
        XCTAssertLessThanOrEqual(LedgerAgent.wait(gap: 120, sinceLast: 500), 0)
    }

    func testAgentSaysItIsThereBeforeTheFirstRun() {
        let store = LedgerStore(directory: directory)
        let queue = DispatchQueue(label: "test.agent-start")
        var seen: LedgerAgentStatus?
        let agent = LedgerAgent(version: "test", queue: queue, store: store, folders: { [] }, names: { _ in nil },
                                update: {
                                    // The first run is still at work: the status must be there already.
                                    seen = store.agentStatus()
                                    return LedgerUpdateSummary()
                                },
                                access: { "unknown" }, now: { [unowned self] in self.clock })
        agent.start()
        queue.sync {}
        XCTAssertEqual(seen?.pid, getpid())
        agent.stop()
    }

    func testTerminalKeeperWritesItsOwnStatus() {
        let agent = LedgerAgent(version: "cli", keeper: .terminal, store: LedgerStore(directory: directory),
                                folders: { [] }, names: { _ in nil }, update: { LedgerUpdateSummary() },
                                access: { "unknown" }, now: { [unowned self] in self.clock })
        agent.run(reason: "start")
        XCTAssertNil(LedgerStore(directory: directory).agentStatus(of: .service))
        XCTAssertEqual(LedgerStore(directory: directory).agentStatus(of: .terminal)?.version, "cli")
        agent.retireStatus()
        XCTAssertNil(LedgerStore(directory: directory).agentStatus(of: .terminal))
    }

    func testTickRunsOnlyWhenTheLastRunIsOld() {
        let agent = agent()
        agent.run(reason: "start")
        clock = clock.addingTimeInterval(3600)
        agent.tick()
        XCTAssertEqual(runs, 1)
        clock = clock.addingTimeInterval(6 * 3600)
        agent.tick()
        XCTAssertEqual(runs, 2)
    }

    func testStatusIsWrittenAfterARun() {
        let agent = agent()
        agent.run(reason: "start")
        let status = LedgerStore(directory: directory).agentStatus()
        XCTAssertEqual(status?.version, "test")
        XCTAssertEqual(status?.heartbeat, Date(timeIntervalSince1970: 1_800_000_000))
        XCTAssertEqual(status?.pid, getpid())
    }

    func testWatchedFoldersFollowTheRules() {
        let folders = LedgerWatchFolders(home: "/Users/alice").folders
        XCTAssertTrue(folders.contains("/Users/alice/Library/Preferences"))
        XCTAssertTrue(folders.contains("/Users/alice/Library/Containers"))
        XCTAssertTrue(folders.contains("/Users/alice/Library/Group Containers"))
        XCTAssertTrue(folders.contains("/Users/alice/Library/LaunchAgents"))
        XCTAssertTrue(folders.contains("/Library/LaunchDaemons"))
        XCTAssertTrue(folders.contains("/Applications"))
        XCTAssertFalse(folders.contains { $0.contains("/Documents") })
        XCTAssertEqual(Set(folders).count, folders.count)
    }

    func testFolderWatchFiresForANewEntry() throws {
        let folder = directory + "/watched"
        try FileManager.default.createDirectory(atPath: folder + "/sub", withIntermediateDirectories: true)
        let queue = DispatchQueue(label: "test.folder-watch")
        let fired = expectation(description: "fires for a new entry")
        fired.assertForOverFulfill = false
        let watch = FolderWatch(queue: queue) { _ in fired.fulfill() }
        XCTAssertEqual(queue.sync { watch.watch([folder, directory + "/missing"]) }, 1)
        FileManager.default.createFile(atPath: folder + "/new.plist", contents: Data())
        wait(for: [fired], timeout: 5)
        queue.sync { watch.stop() }
    }

    func testFolderWatchStaysQuietForWritesIntoWhatIsThere() throws {
        let folder = directory + "/watched"
        try FileManager.default.createDirectory(atPath: folder + "/sub", withIntermediateDirectories: true)
        FileManager.default.createFile(atPath: folder + "/kept.plist", contents: Data())
        let queue = DispatchQueue(label: "test.folder-watch")
        let fired = expectation(description: "stays quiet")
        fired.isInverted = true
        let watch = FolderWatch(queue: queue) { _ in fired.fulfill() }
        XCTAssertEqual(queue.sync { watch.watch([folder]) }, 1)
        // Appending to a file and creating something one level down: the folder's own entries stay the same.
        let handle = try XCTUnwrap(FileHandle(forWritingAtPath: folder + "/kept.plist"))
        handle.write(Data("more".utf8))
        try handle.close()
        FileManager.default.createFile(atPath: folder + "/sub/deep.plist", contents: Data())
        wait(for: [fired], timeout: 1.5)
        queue.sync { watch.stop() }
    }

    func testFolderWatchOpensARecreatedFolderAgain() throws {
        let folder = directory + "/watched"
        try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
        let queue = DispatchQueue(label: "test.folder-watch")
        let gone = expectation(description: "fires when the folder goes")
        gone.assertForOverFulfill = false
        let again = expectation(description: "fires in the new folder")
        again.assertForOverFulfill = false
        var recreated = false
        let watch = FolderWatch(queue: queue) { _ in
            if recreated { again.fulfill() } else { gone.fulfill() }
        }
        XCTAssertEqual(queue.sync { watch.watch([folder]) }, 1)
        try FileManager.default.removeItem(atPath: folder)
        wait(for: [gone], timeout: 5)
        try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
        queue.sync {
            recreated = true
            XCTAssertEqual(watch.watch([folder]), 1, "the dropped source is opened on the folder that is there now")
        }
        FileManager.default.createFile(atPath: folder + "/new.plist", contents: Data())
        wait(for: [again], timeout: 5)
        queue.sync { watch.stop() }
    }
}
