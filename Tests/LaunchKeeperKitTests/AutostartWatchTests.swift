import XCTest
@testable import LaunchKeeperKit

// V0.19: the autostart watch of the app's service — a reference inventory
// on disk, scripted scans, a temp directory. Nothing here touches the real
// system or the real home.

final class AutostartWatchTests: XCTestCase {
    private var directory = ""
    private var logPath = ""
    private var reports: [ScanReport] = []
    private var clock = Date(timeIntervalSince1970: 1_800_000_000)
    private var appAlive = true

    override func setUpWithError() throws {
        let base = FileManager.default.temporaryDirectory
            .appendingPathComponent("lk-autostart-\(UUID().uuidString)", isDirectory: true).path
        directory = base + "/watch"
        logPath = base + "/logs/watch.log"
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(atPath: (directory as NSString).deletingLastPathComponent)
    }

    private var store: AutostartWatchStore { AutostartWatchStore(directory: directory) }

    private func item(_ key: String, enabled: Bool = true, type: ItemType = .launchAgentUser) -> BackgroundItem {
        BackgroundItem(key: key, displayName: key, type: type, path: "/x/\(key).plist", label: key, domain: .user,
                       enabled: enabled)
    }

    private func report(_ items: [BackgroundItem], incomplete: [String] = []) -> ScanReport {
        ScanReport(items: items, uncorrelated: [], warnings: [], incompleteLayers: incomplete)
    }

    private func watch(tool: String = "test") -> AutostartWatch {
        AutostartWatch(store: store, log: WatchEventLog(path: logPath), tool: tool,
                       appRuns: { [unowned self] _ in self.appAlive },
                       now: { [unowned self] in self.clock },
                       scan: { [unowned self] in
                           self.reports.isEmpty ? self.report([]) : self.reports.removeFirst()
                       })
    }

    private var logged: [WatchEvent] {
        guard let text = try? String(contentsOfFile: logPath, encoding: .utf8) else { return [] }
        return text.split(separator: "\n").compactMap { try? JSONDecoder().decode(WatchEvent.self, from: Data($0.utf8)) }
    }

    // MARK: The check

    func testFirstCheckTakesTheReferenceAndReportsNothing() {
        reports = [report([item("com.vendor.a")])]
        let result = watch().check(trigger: "start")
        XCTAssertTrue(result.tookBaseline)
        XCTAssertTrue(result.events.isEmpty)
        XCTAssertEqual(result.entries, 1)
        XCTAssertEqual(store.baseline()?.items.map(\.key), ["com.vendor.a"])
        XCTAssertTrue(logged.isEmpty)
    }

    func testTheReferenceSurvivesTheProcess() {
        // The point of keeping it on disk: what was installed while nobody
        // ran is found by the first check of the next process.
        reports = [report([item("com.vendor.a")])]
        _ = watch().check(trigger: "start")
        clock += 3600
        reports = [report([item("com.vendor.a"), item("com.vendor.new")])]
        let result = watch().check(trigger: "start")
        XCTAssertFalse(result.tookBaseline)
        XCTAssertEqual(result.events.map(\.kind), [.added])
        XCTAssertEqual(result.notify.map(\.key), ["com.vendor.new"])
        XCTAssertEqual(logged.map(\.key), ["com.vendor.new"])
        XCTAssertEqual(result.baselineTaken, Date(timeIntervalSince1970: 1_800_000_000), "the reference keeps its date")
        XCTAssertEqual(store.baseline()?.items.count, 2, "and moves on")
    }

    func testRemovedIsLoggedButNotNotified() {
        reports = [report([item("com.vendor.a"), item("com.vendor.b")]), report([item("com.vendor.a", enabled: false)])]
        _ = watch().check(trigger: "start")
        let result = watch().check(trigger: "interval")
        XCTAssertEqual(result.events.map(\.kind), [.removed, .changed])
        XCTAssertEqual(result.notify.map(\.kind), [.changed])
    }

    func testAnIncompleteScanChangesNothing() {
        reports = [report([item("com.vendor.a")]), report([], incomplete: ["launchctl print gui/501"]),
                   report([item("com.vendor.a")])]
        _ = watch().check(trigger: "start")
        let skipped = watch().check(trigger: "interval")
        XCTAssertNotNil(skipped.skipped)
        XCTAssertTrue(skipped.events.isEmpty)
        XCTAssertEqual(store.baseline()?.items.count, 1, "the reference stays")
        XCTAssertTrue(watch().check(trigger: "interval").events.isEmpty, "nothing shows as removed and back")
    }

    func testAReferenceOfAnotherVersionIsReplacedNotCompared() {
        reports = [report([item("com.vendor.a")]), report([item("com.vendor.a"), item("com.vendor.b")])]
        _ = watch(tool: "1.0").check(trigger: "start")
        let result = watch(tool: "2.0").check(trigger: "start")
        XCTAssertTrue(result.tookBaseline, "another version reads the system differently")
        XCTAssertTrue(result.events.isEmpty)
        XCTAssertEqual(store.baseline()?.tool, "2.0")
    }

    func testListeningProcessesAreNoNews() {
        reports = [report([item("com.vendor.a")]), report([item("com.vendor.a"), item("listen:firefox", type: .listener)])]
        _ = watch().check(trigger: "start")
        XCTAssertTrue(watch().check(trigger: "interval").events.isEmpty)
    }

    // MARK: Next to the app

    func testWhileTheAppWatchesTheServiceOnlyMovesItsReference() {
        reports = [report([item("com.vendor.a")]), report([item("com.vendor.a"), item("com.vendor.b")]),
                   report([item("com.vendor.a"), item("com.vendor.b")])]
        store.save(WatchAppPresence(pid: 1, started: clock, watching: true, baselineTaken: clock))
        clock += 60
        _ = watch().check(trigger: "start")
        clock += 60
        let result = watch().check(trigger: "fsevents: /x")
        XCTAssertTrue(result.deferred)
        XCTAssertTrue(result.events.isEmpty)
        XCTAssertTrue(result.notify.isEmpty)
        XCTAssertTrue(logged.isEmpty, "the app logs it")
        // The app is gone: what it saw is not reported again.
        appAlive = false
        XCTAssertTrue(watch().check(trigger: "interval").events.isEmpty)
    }

    /// Review B1: the app starts at login next to the service (or is opened
    /// after the change). Its watch takes what is there as its reference
    /// and will never report it — so the service must.
    func testAnAppWhoseWatchStartedAfterTheServicesLastLookSilencesNothing() {
        reports = [report([item("com.vendor.a")]),
                   report([item("com.vendor.a"), item("com.evil.installed-while-logged-out")]),
                   report([item("com.vendor.a"), item("com.evil.installed-while-logged-out"), item("com.vendor.later")])]
        _ = watch().check(trigger: "start")          // before the logout
        clock += 8 * 3600
        // Login: the app is up and watching, but has no reference yet …
        store.save(WatchAppPresence(pid: 1, started: clock, watching: true))
        var result = watch().check(trigger: "start")
        XCTAssertFalse(result.deferred)
        XCTAssertEqual(result.notify.map(\.key), ["com.evil.installed-while-logged-out"])
        // … and even once it has one, it is younger than the service's last look.
        reports.insert(contentsOf: [report([item("com.vendor.a")]),
                                    report([item("com.vendor.a"), item("com.evil.installed-while-logged-out")])], at: 0)
        store.removeBaseline()
        _ = watch().check(trigger: "start")
        clock += 8 * 3600
        store.save(WatchAppPresence(pid: 1, started: clock, watching: true, baselineTaken: clock))
        result = watch().check(trigger: "start")
        XCTAssertEqual(result.notify.map(\.key), ["com.evil.installed-while-logged-out"])
        // From now on the app's reference is the older one: it reports, the service follows.
        clock += 600
        result = watch().check(trigger: "fsevents: /x")
        XCTAssertTrue(result.deferred)
        XCTAssertTrue(result.notify.isEmpty)
    }

    func testAPresenceFileOfADeadAppSilencesNothing() {
        reports = [report([item("com.vendor.a")]), report([item("com.vendor.a"), item("com.vendor.b")])]
        _ = watch().check(trigger: "start")
        store.save(WatchAppPresence(pid: 1, started: clock, watching: true, baselineTaken: clock - 60))
        appAlive = false
        let result = watch().check(trigger: "interval")
        XCTAssertFalse(result.deferred)
        XCTAssertEqual(result.notify.map(\.key), ["com.vendor.b"])
    }

    func testWhatTheAppDidItselfIsListedAsItsOwnAndNotNotified() {
        reports = [report([item("com.vendor.a")]), report([item("com.vendor.a", enabled: false)]),
                   report([item("com.vendor.a", enabled: false), item("com.vendor.b")])]
        _ = watch().check(trigger: "start")
        // The app is open, its own watch is off, and it just finished an action.
        store.save(WatchAppPresence(pid: 1, started: clock, watching: false, lastActionEnd: clock))
        clock += 10
        let own = watch().check(trigger: "fsevents: /x")
        XCTAssertEqual(own.events.map(\.note), [WatchEvent.ownActionNote])
        XCTAssertTrue(own.notify.isEmpty)
        XCTAssertEqual(logged.map(\.note), [WatchEvent.ownActionNote])
        // Later the same app is still open; a change now is somebody else's.
        clock += AutostartWatch.ownActionGrace
        let foreign = watch().check(trigger: "fsevents: /x")
        XCTAssertEqual(foreign.notify.map(\.key), ["com.vendor.b"])
    }

    func testAnActionInProgressCountsAsOwn() {
        reports = [report([item("com.vendor.a")]), report([])]
        _ = watch().check(trigger: "start")
        store.save(WatchAppPresence(pid: 1, started: clock, watching: false, actionsActive: 1))
        let result = watch().check(trigger: "fsevents: /x")
        XCTAssertEqual(result.events.map(\.note), [WatchEvent.ownActionNote])
    }

    /// Review S1: a full disk must not turn one change into a report at every check.
    func testForgettingDropsTheReferenceKeptInMemory() throws {
        reports = [report([item("com.vendor.a")]), report([item("com.vendor.a"), item("com.vendor.b")]),
                   report([item("com.vendor.a"), item("com.vendor.b"), item("com.vendor.while-off")])]
        let watch = watch()
        _ = watch.check(trigger: "start")
        let blocker = directory + "/.baseline.json.\(getpid()).tmp"
        try FileManager.default.createDirectory(atPath: blocker + "/x", withIntermediateDirectories: true)
        XCTAssertNotNil(watch.check(trigger: "interval").failure)
        try FileManager.default.removeItem(atPath: blocker)
        // Turned off: both references go. Turned on again: a first reference, no report.
        store.removeBaseline()
        watch.forget()
        let again = watch.check(trigger: "start")
        XCTAssertTrue(again.tookBaseline)
        XCTAssertTrue(again.events.isEmpty)
    }

    func testAReferenceThatCannotBeWrittenIsKeptInMemory() throws {
        reports = [report([item("com.vendor.a")]), report([item("com.vendor.a"), item("com.vendor.b")]),
                   report([item("com.vendor.a"), item("com.vendor.b")]),
                   report([item("com.vendor.a"), item("com.vendor.b"), item("com.vendor.c")])]
        let watch = watch()                         // one watch, as in the agent
        _ = watch.check(trigger: "start")
        // The writer's temporary name is taken by a folder: nothing can be written.
        let blocker = directory + "/.baseline.json.\(getpid()).tmp"
        try FileManager.default.createDirectory(atPath: blocker + "/x", withIntermediateDirectories: true)
        let first = watch.check(trigger: "interval")
        XCTAssertNotNil(first.failure)
        XCTAssertEqual(first.notify.map(\.key), ["com.vendor.b"])
        XCTAssertTrue(watch.check(trigger: "interval").events.isEmpty, "not reported a second time")
        try FileManager.default.removeItem(atPath: blocker)
        let later = watch.check(trigger: "interval")
        XCTAssertNil(later.failure)
        XCTAssertEqual(later.notify.map(\.key), ["com.vendor.c"])
        XCTAssertEqual(store.baseline()?.items.count, 3)
    }

    /// Review S3: right after a login a service is not listening yet.
    func testPortsOfAnEntryAreNoNews() {
        var before = item("com.vendor.sync")
        before.metadata["listening"] = "tcp/8384"
        reports = [report([before]), report([item("com.vendor.sync")])]
        _ = watch().check(trigger: "start")
        XCTAssertTrue(watch().check(trigger: "start").events.isEmpty)
    }

    /// Whether something counts as orphaned hangs on Spotlight answering.
    func testAFlipOfOrphanedIsListedButNotNotified() {
        var after = item("com.vendor.a")
        after.orphaned = true
        reports = [report([item("com.vendor.a")]), report([after])]
        _ = watch().check(trigger: "start")
        let result = watch().check(trigger: "interval")
        XCTAssertEqual(result.events.map(\.kind), [.changed])
        XCTAssertTrue(result.notify.isEmpty)
    }

    /// Review S4: the service looks late — after the quiet period, the gap and its scan.
    func testAnOwnActionIsStillOwnAfterGapAndScan() {
        reports = [report([item("com.vendor.a")]), report([item("com.vendor.a", enabled: false)])]
        _ = watch().check(trigger: "start")
        store.save(WatchAppPresence(pid: 1, started: clock, watching: false, lastActionEnd: clock))
        clock += AutostartAgent.Pace().gap + AutostartAgent.Pace().settle + 30
        XCTAssertTrue(watch().check(trigger: "fsevents: /x").notify.isEmpty)
        // And an action that ends while the check runs counts, too.
        reports = [report([item("com.vendor.a")])]
        store.save(WatchAppPresence(pid: 1, started: clock, watching: false, lastActionEnd: clock + 5))
        XCTAssertTrue(watch().check(trigger: "fsevents: /x").notify.isEmpty)
    }

    func testNotificationsOffStillLogs() {
        reports = [report([item("com.vendor.a")]), report([item("com.vendor.a"), item("com.vendor.b")])]
        store.save(AutostartWatchSettings(background: true, notify: false))
        _ = watch().check(trigger: "start")
        let result = watch().check(trigger: "interval")
        XCTAssertEqual(result.events.count, 1)
        XCTAssertTrue(result.notify.isEmpty)
        XCTAssertEqual(logged.count, 1)
    }

    // MARK: The files

    func testSettingsDefaultToOffAndTolerateMissingKeys() throws {
        XCTAssertEqual(store.settings(), AutostartWatchSettings(background: false, notify: true))
        try FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: true)
        try Data(#"{"background": true}"#.utf8).write(to: URL(fileURLWithPath: directory + "/settings.json"))
        XCTAssertEqual(store.settings(), AutostartWatchSettings(background: true, notify: true))
        try Data("not json".utf8).write(to: URL(fileURLWithPath: directory + "/settings.json"))
        XCTAssertEqual(store.settings(), AutostartWatchSettings(), "unreadable means the defaults: off")
        XCTAssertNil(store.readableSettings(), "but the service is told that the file could not be read")
        try FileManager.default.removeItem(atPath: directory + "/settings.json")
        XCTAssertEqual(store.readableSettings(), AutostartWatchSettings(), "a missing file is the defaults")
    }

    func testNothingIsWrittenAsRootOrThroughALink() throws {
        var root = store
        root.euid = { 0 }
        XCTAssertNotNil(root.save(AutostartWatchSettings(background: true)))
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory))

        // A link under the settings' name: not read through.
        try FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: true)
        let elsewhere = (directory as NSString).deletingLastPathComponent + "/elsewhere.json"
        try Data(#"{"background": true}"#.utf8).write(to: URL(fileURLWithPath: elsewhere))
        try FileManager.default.createSymbolicLink(atPath: directory + "/settings.json", withDestinationPath: elsewhere)
        XCTAssertFalse(store.settings().background)
        // Writing replaces the link, it does not write through it.
        XCTAssertNil(store.save(AutostartWatchSettings(background: false, notify: false)))
        XCTAssertEqual(try String(contentsOfFile: elsewhere, encoding: .utf8), #"{"background": true}"#)
    }

    func testDirectoryAndFilesAreClosedToOthers() throws {
        XCTAssertNil(store.save(AutostartWatchSettings(background: true)))
        let folder = try FileManager.default.attributesOfItem(atPath: directory)[.posixPermissions] as? Int
        let file = try FileManager.default.attributesOfItem(atPath: directory + "/settings.json")[.posixPermissions] as? Int
        XCTAssertEqual(folder, 0o700)
        XCTAssertEqual(file, 0o600)
    }

    func testOnlyTheOwnStatusAndPresenceAreRemoved() {
        store.save(AutostartWatchStatus(pid: 1, version: "x", started: clock, heartbeat: clock, enabled: true))
        store.save(WatchAppPresence(pid: 1, started: clock, watching: true))
        store.removeStatus()
        store.removeAppPresence()
        XCTAssertNotNil(store.status(), "another process's status stays")
        XCTAssertNotNil(store.appPresence())
        store.save(AutostartWatchStatus(pid: getpid(), version: "x", started: clock, heartbeat: clock, enabled: true))
        store.save(WatchAppPresence(pid: getpid(), started: clock, watching: true))
        store.removeStatus()
        store.removeAppPresence()
        XCTAssertNil(store.status())
        XCTAssertNil(store.appPresence())
    }

    func testLogIsNotWrittenThroughALink() throws {
        let logs = (logPath as NSString).deletingLastPathComponent
        try FileManager.default.createDirectory(atPath: logs, withIntermediateDirectories: true)
        let target = logs + "/target"
        FileManager.default.createFile(atPath: target, contents: Data())
        try FileManager.default.createSymbolicLink(atPath: logPath, withDestinationPath: target)
        let event = WatchEvent(timestamp: "t", kind: .added, changes: [], trigger: "x")
        XCTAssertFalse(WatchEventLog(path: logPath).append(event))
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: target)).count, 0)
    }

    /// Review C5: a pipe under the log's name must not hold the service forever.
    func testLogIsNotWrittenIntoAPipe() throws {
        try FileManager.default.createDirectory(atPath: (logPath as NSString).deletingLastPathComponent,
                                                withIntermediateDirectories: true)
        XCTAssertEqual(mkfifo(logPath, 0o600), 0)
        let event = WatchEvent(timestamp: "t", kind: .added, changes: [], trigger: "x")
        XCTAssertFalse(WatchEventLog(path: logPath).append(event))
    }

    // MARK: Scan options

    func testTheServiceNeverAsksForBTMSignaturesOrUserFolders() {
        let options = AutostartWatch.scanOptions
        XCTAssertFalse(options.scanBTM, "sfltool dumpbtm asks for Touch ID")
        XCTAssertFalse(options.scanSignatures)
        XCTAssertTrue(options.avoidUserFolders)
    }

    func testShellScannerDoesNotOpenSourcedFilesInTheUsersFolders() throws {
        let home = (directory as NSString).deletingLastPathComponent + "/home"
        try FileManager.default.createDirectory(atPath: home + "/Documents", withIntermediateDirectories: true)
        try FileManager.default.createDirectory(atPath: home + "/.config", withIntermediateDirectories: true)
        try Data("echo doc\n".utf8).write(to: URL(fileURLWithPath: home + "/Documents/env.sh"))
        try Data("echo cfg\n".utf8).write(to: URL(fileURLWithPath: home + "/.config/env.sh"))
        try Data("source ~/Documents/env.sh\nsource ~/.config/env.sh\n".utf8)
            .write(to: URL(fileURLWithPath: home + "/.zshrc"))
        func sourced(avoid: Bool) -> [String] {
            ShellStartupScanner(home: home, systemFiles: [], pathsDirectories: [], avoidUserFolders: avoid).scan()
                .files.filter { $0.kind == "sourced" }.map(\.path).sorted()
        }
        XCTAssertEqual(sourced(avoid: false), [home + "/.config/env.sh", home + "/Documents/env.sh"])
        XCTAssertEqual(sourced(avoid: true), [home + "/.config/env.sh"])
        // Review S5: dotfiles kept in Documents and linked into the home.
        try FileManager.default.createDirectory(atPath: home + "/Documents/dotfiles", withIntermediateDirectories: true)
        try Data("source ~/.config/env.sh\n".utf8).write(to: URL(fileURLWithPath: home + "/Documents/dotfiles/zprofile"))
        try FileManager.default.createSymbolicLink(atPath: home + "/.zprofile",
                                                   withDestinationPath: home + "/Documents/dotfiles/zprofile")
        try FileManager.default.createSymbolicLink(atPath: home + "/dotfiles", withDestinationPath: home + "/Documents/dotfiles")
        func profiles(avoid: Bool) -> [String] {
            ShellStartupScanner(home: home, systemFiles: [], pathsDirectories: [], avoidUserFolders: avoid).scan()
                .files.filter { $0.kind == "profile" }.map(\.path).sorted()
        }
        XCTAssertEqual(profiles(avoid: false), [home + "/.zprofile", home + "/.zshrc"])
        XCTAssertEqual(profiles(avoid: true), [home + "/.zshrc"], "a profile linked into Documents is not opened")
        XCTAssertTrue(ShellStartupScanner.isUserFolder(home + "/dotfiles/zprofile", home: home), "through a linked folder")
        XCTAssertTrue(ShellStartupScanner.isUserFolder(home + "/Desktop/x", home: home))
        XCTAssertTrue(ShellStartupScanner.isUserFolder("/Volumes/Stick/x", home: home))
        XCTAssertFalse(ShellStartupScanner.isUserFolder(home + "/Documentsx/y", home: home))
        XCTAssertFalse(ShellStartupScanner.isUserFolder(home + "/Library/Preferences/x", home: home))
    }
}

/// The loop around the check: follows the settings file, collects file
/// events, steps back when told to stop.
final class AutostartAgentTests: XCTestCase {
    private var directory = ""
    private var checks: [String] = []
    private var next = AutostartCheck()
    private var triggersStarted = 0
    private var triggersStopped = 0
    private var triggersWork = true
    private var fire: ((String) -> Void)?
    private var delivered: [[WatchEvent]] = []
    private var clock = Date(timeIntervalSince1970: 1_800_000_000)
    private let queue = DispatchQueue(label: "test.autostart-agent")

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("lk-autostart-agent-\(UUID().uuidString)", isDirectory: true).path
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(atPath: directory)
    }

    private var store: AutostartWatchStore { AutostartWatchStore(directory: directory) }

    private var forgotten = 0

    private func agent(settle: TimeInterval = 0, gap: TimeInterval = 0) -> AutostartAgent {
        var pace = AutostartAgent.Pace()
        pace.settle = settle
        pace.gap = gap
        return AutostartAgent(version: "test", pace: pace, queue: queue, store: store,
                              check: { [unowned self] reason in
                                  self.checks.append(reason)
                                  return self.next
                              },
                              forget: { [unowned self] in self.forgotten += 1 },
                              triggers: { [unowned self] onChange in
                                  guard self.triggersWork else { return nil }
                                  self.triggersStarted += 1
                                  self.fire = onChange
                                  return { self.triggersStopped += 1 }
                              },
                              deliver: { [unowned self] events, done in
                                  self.delivered.append(events)
                                  done("handed over")
                              },
                              now: { [unowned self] in self.clock })
    }

    /// Lets everything queued so far (and what that queues at once) run.
    private func drain() {
        for _ in 0..<3 { queue.sync {} }
    }

    private func wait(_ seconds: TimeInterval) {
        let done = expectation(description: "wait")
        queue.asyncAfter(deadline: .now() + seconds) { done.fulfill() }
        wait(for: [done], timeout: seconds + 5)
        drain()
    }

    func testOffByDefaultTheAgentOnlySaysItIsThere() {
        let agent = agent()
        agent.start()
        drain()
        XCTAssertTrue(checks.isEmpty, "nothing is scanned until the user turns the watch on")
        XCTAssertEqual(triggersStarted, 0)
        XCTAssertEqual(store.status()?.enabled, false)
        XCTAssertEqual(store.status()?.pid, getpid())
        agent.stop()
        XCTAssertNil(store.status())
    }

    func testTurnedOnItChecksAtOnceAndWatchesFiles() {
        store.save(AutostartWatchSettings(background: true))
        next.tookBaseline = true
        next.entries = 7
        next.baselineTaken = clock
        let agent = agent()
        agent.start()
        drain()
        XCTAssertEqual(checks, ["start"])
        XCTAssertEqual(triggersStarted, 1)
        let status = store.status()
        XCTAssertEqual(status?.enabled, true)
        XCTAssertEqual(status?.fileEvents, true)
        XCTAssertEqual(status?.entries, 7)
        XCTAssertEqual(status?.lastCheck, clock)
        agent.stop()
        XCTAssertEqual(triggersStopped, 1)
    }

    func testTheSwitchIsFollowedWhileRunning() {
        let agent = agent()
        agent.start()
        drain()
        store.save(AutostartWatchSettings(background: true))
        queue.sync { agent.settingsChanged() }
        drain()
        XCTAssertEqual(checks, ["start"])
        // A reference from the first check lies on disk …
        store.save(AutostartBaseline(tool: "t", scope: AutostartWatch.scope, taken: clock, checked: clock, items: []))
        store.save(AutostartWatchSettings(background: false))
        queue.sync { agent.settingsChanged() }
        drain()
        // … and goes with the switch: what changes while off is not news later.
        XCTAssertNil(store.baseline())
        XCTAssertEqual(triggersStopped, 1)
        XCTAssertEqual(store.status()?.enabled, false)
        queue.sync { agent.fileChanged("/Library/LaunchAgents/x.plist") }
        drain()
        XCTAssertEqual(checks, ["start"], "off means off — no check for a file event")
        agent.stop()
    }

    func testFileEventsCollapseIntoOneCheck() {
        store.save(AutostartWatchSettings(background: true))
        let agent = agent(settle: 0.2)
        agent.start()
        drain()
        fire?("/Library/LaunchAgents/a.plist")
        fire?("/Library/LaunchAgents/b.plist")
        fire?("/Library/LaunchDaemons/c.plist")
        drain()
        XCTAssertEqual(checks, ["start"], "the burst is waited out")
        wait(0.5)
        XCTAssertEqual(checks, ["start", "fsevents: /Library/LaunchAgents/a.plist (+2 more)"])
        agent.stop()
    }

    func testWhatDeservesANotificationIsDeliveredAndTheOutcomeKept() {
        store.save(AutostartWatchSettings(background: true))
        let event = WatchEvent(timestamp: "t", kind: .added, key: "com.vendor.new", changes: [], trigger: "x")
        next.events = [event]
        next.notify = [event]
        let agent = agent()
        agent.start()
        drain()
        XCTAssertEqual(delivered.map { $0.map(\.key) }, [["com.vendor.new"]])
        XCTAssertEqual(store.status()?.notifications, "handed over")
        agent.stop()
    }

    func testWithoutFileEventsTheIntervalStillChecks() {
        store.save(AutostartWatchSettings(background: true))
        triggersWork = false
        let agent = agent()
        agent.start()
        drain()
        XCTAssertEqual(store.status()?.fileEvents, false)
        clock += AutostartAgent.Pace().full + 1
        queue.sync { agent.tick() }
        wait(0.1)
        XCTAssertEqual(checks, ["start", "interval"])
        // Not yet due again: only a sign of life.
        clock += 60
        queue.sync { agent.tick() }
        wait(0.1)
        XCTAssertEqual(checks.count, 2)
        XCTAssertEqual(store.status()?.heartbeat, clock)
        agent.stop()
    }

    func testASkippedScanKeepsWhatIsKnownAboutTheReference() {
        store.save(AutostartWatchSettings(background: true))
        next.entries = 12
        next.baselineTaken = clock
        let agent = agent()
        agent.start()
        drain()
        next = AutostartCheck()
        next.skipped = "scan incomplete (pluginkit) — not compared"
        queue.sync { agent.run(reason: "interval") }
        let status = store.status()
        XCTAssertEqual(status?.lastSkip, "scan incomplete (pluginkit) — not compared")
        XCTAssertEqual(status?.entries, 12)
        agent.stop()
    }

    /// Review C2: a settings file that cannot be read is not "turned off".
    func testAnUnreadableSettingsFileChangesNothing() throws {
        store.save(AutostartWatchSettings(background: true))
        let agent = agent()
        agent.start()
        drain()
        store.save(AutostartBaseline(tool: "t", scope: AutostartWatch.scope, taken: clock, checked: clock, items: []))
        try Data("{ torn".utf8).write(to: URL(fileURLWithPath: directory + "/settings.json"))
        queue.sync { agent.settingsChanged() }
        drain()
        XCTAssertEqual(store.status()?.enabled, true)
        XCTAssertNotNil(store.baseline(), "the reference is not thrown away for a failed read")
        XCTAssertEqual(triggersStopped, 0)
        agent.stop()
    }

    /// Second review: without this both watches report every change until
    /// the service's next check — up to half an hour after each app start.
    func testTheAppsNewReferenceMakesTheServiceLookOnce() {
        store.save(AutostartWatchSettings(background: true))
        let agent = agent()
        agent.start()
        drain()
        XCTAssertEqual(checks, ["start"])
        clock += 600
        store.save(WatchAppPresence(pid: 1, started: clock, watching: true, baselineTaken: clock))
        queue.sync { agent.settingsChanged() }
        wait(0.1)
        XCTAssertEqual(checks, ["start", "interval"])
        // The look is now younger than the app's reference: no loop.
        clock += 1
        queue.sync { agent.settingsChanged() }
        wait(0.1)
        XCTAssertEqual(checks.count, 2)
        agent.stop()
    }

    /// Second review: turned off, the reference in memory goes like the one on disk.
    func testTurningOffForgetsWhatIsKeptInMemory() {
        store.save(AutostartWatchSettings(background: true))
        let agent = agent()
        agent.start()
        drain()
        XCTAssertEqual(forgotten, 0)
        store.save(AutostartWatchSettings(background: false))
        queue.sync { agent.settingsChanged() }
        drain()
        XCTAssertEqual(forgotten, 1)
        agent.stop()
    }

    /// Review C4: at a login a source may just not have answered yet.
    func testASkippedScanIsTriedAgainAtTheNextTick() {
        store.save(AutostartWatchSettings(background: true))
        next.skipped = "scan incomplete (pluginkit) — not compared"
        let agent = agent()
        agent.start()
        drain()
        clock += 300
        queue.sync { agent.tick() }
        wait(0.1)
        XCTAssertEqual(checks, ["start", "interval"], "not only after the long interval")
        agent.stop()
    }

    /// Review S2: a status that cannot be written must not start a loop of attempts.
    func testAStatusThatCannotBeWrittenIsNotRetriedOnEveryEvent() throws {
        try FileManager.default.createDirectory(atPath: directory + "/agent.json/x", withIntermediateDirectories: true)
        let agent = agent()
        agent.start()
        drain()
        XCTAssertNil(store.status(), "a folder sits where the status belongs")
        let before = try FileManager.default.attributesOfItem(atPath: directory)[.modificationDate] as? Date
        Thread.sleep(forTimeInterval: 0.3)          // time for kqueue events to arrive and be answered
        for _ in 0..<5 { queue.sync { agent.settingsChanged() } }
        drain()
        let after = try FileManager.default.attributesOfItem(atPath: directory)[.modificationDate] as? Date
        XCTAssertEqual(before, after, "nothing was written again")
        agent.stop()
    }

    func testAStoppedAgentDoesNothingMore() {
        store.save(AutostartWatchSettings(background: true))
        let agent = agent()
        agent.start()
        drain()
        agent.stop()
        queue.sync {
            agent.run(reason: "late")
            agent.fileChanged("/x")
            agent.tick()
            agent.settingsChanged()
        }
        drain()
        XCTAssertEqual(checks, ["start"])
        XCTAssertNil(store.status())
    }
}
