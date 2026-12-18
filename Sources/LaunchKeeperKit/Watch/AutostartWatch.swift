import Foundation
#if canImport(Darwin)
import Darwin
#endif

// V0.19 — the autostart watch for a process nobody sees: the LaunchKeeper
// app's per-user service. `launchkeeper watch` and the app's own watch keep
// their reference inventory in memory and lose it when they end; whatever
// was installed while they did not run goes unnoticed. The service keeps
// the reference on disk, so the first look after a login compares with the
// last look before the logout.
//
// Three things are different from the watch in a window or a terminal:
//
// - It never reads Background Task Management. Without root `sfltool
//   dumpbtm` makes macOS ask for Touch ID — out of nowhere, for a process
//   without a window. What only BTM knows, the app's watch sees.
// - It opens nothing in the user's own folders and checks no signatures:
//   both can make macOS ask for access to Documents, Desktop or Downloads.
// - It steps back while the app's watch runs and has had its reference
//   since before the service last looked: that one sees more (BTM) and
//   knows which changes the app made itself. The service then only moves
//   its reference on, so nothing is reported twice. (Should the app be
//   quit between the service's look and its own, that change is lost —
//   the app looks seconds later.)
//
// The watch is a notice, not a guard: any process of the same user can
// rewrite these files or stop the service. It reports what an installer
// or an app does in the open, not what malware of that user hides.

/// The inventory the service compares with, as it lies on disk.
public struct AutostartBaseline: Codable, Sendable {
    /// The file format.
    public var schema: Int
    /// The kit version that wrote it. Another version reads the system
    /// differently; its inventory is not compared with this one's.
    public var tool: String
    /// Which sources the inventory covers (`AutostartWatch.scope`).
    public var scope: String
    /// When this reference was first taken.
    public var taken: Date
    /// When it was last compared and moved on.
    public var checked: Date
    /// The inventory.
    public var items: [BackgroundItem]

    /// Creates a baseline.
    public init(schema: Int = AutostartWatchStore.schema, tool: String, scope: String, taken: Date, checked: Date,
                items: [BackgroundItem]) {
        self.schema = schema
        self.tool = tool
        self.scope = scope
        self.taken = taken
        self.checked = checked
        self.items = items
    }
}

/// What the user chose for the service's watch. Written by the app, read
/// by the service — the only thing the service takes from anyone.
public struct AutostartWatchSettings: Codable, Equatable, Sendable {
    /// Watch while LaunchKeeper is closed. Off until the user turns it on.
    public var background: Bool
    /// Show a notification for what is new or changed.
    public var notify: Bool

    /// Creates settings.
    public init(background: Bool = false, notify: Bool = true) {
        self.background = background
        self.notify = notify
    }

    /// Reads settings; a missing key keeps its default.
    public init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        background = try values.decodeIfPresent(Bool.self, forKey: .background) ?? false
        notify = try values.decodeIfPresent(Bool.self, forKey: .notify) ?? true
    }
}

/// What the running LaunchKeeper app says about itself, for the service.
public struct WatchAppPresence: Codable, Equatable, Sendable {
    /// The app's process.
    public var pid: Int32
    /// When it started.
    public var started: Date
    /// Whether the app's own watch is on — then the service steps back.
    public var watching: Bool
    /// How many actions the app is executing right now.
    public var actionsActive: Int
    /// When the app last finished an action.
    public var lastActionEnd: Date?
    /// When the app's watch took its own reference inventory; `nil` while
    /// it has none. A watch that was just turned on has seen nothing yet:
    /// whatever exists at that moment becomes its reference, unreported.
    public var baselineTaken: Date?

    /// Creates a presence.
    public init(pid: Int32, started: Date, watching: Bool, actionsActive: Int = 0, lastActionEnd: Date? = nil,
                baselineTaken: Date? = nil) {
        self.pid = pid
        self.started = started
        self.watching = watching
        self.actionsActive = actionsActive
        self.lastActionEnd = lastActionEnd
        self.baselineTaken = baselineTaken
    }

    /// Whether the app's watch reports every change made after `date`:
    /// it is on and took its reference no later than that.
    /// - Parameter date: When the service last compared.
    public func covers(since date: Date) -> Bool {
        guard watching, let baselineTaken else { return false }
        return baselineTaken <= date
    }

    /// Whether the app that wrote this still runs.
    public var processExists: Bool { ProcessCheck.exists(pid: pid, started: started) }
}

/// What the service's watch says about itself.
public struct AutostartWatchStatus: Codable, Equatable, Sendable {
    /// The service's process.
    public var pid: Int32
    /// The version of the program that runs it.
    public var version: String
    /// When it started.
    public var started: Date
    /// When it last wrote this status.
    public var heartbeat: Date
    /// Whether the user turned the watch on.
    public var enabled: Bool
    /// Whether file-system events set off checks (else only the interval).
    public var fileEvents: Bool
    /// When the reference inventory was taken; `nil` before the first complete scan.
    public var baselineTaken: Date?
    /// Entries in the reference, without Apple's.
    public var entries: Int?
    /// When the last check ran.
    public var lastCheck: Date?
    /// Why the last scan was not compared, if so.
    public var lastSkip: String?
    /// Why the reference could not be written, if so.
    public var lastFailure: String?
    /// Whether the last check left the reporting to the app's own watch.
    public var deferring: Bool
    /// What became of the last notification, or whether macOS allows any.
    public var notifications: String?

    /// Creates a status.
    public init(pid: Int32, version: String, started: Date, heartbeat: Date, enabled: Bool, fileEvents: Bool = false,
                baselineTaken: Date? = nil, entries: Int? = nil, lastCheck: Date? = nil, lastSkip: String? = nil,
                lastFailure: String? = nil, deferring: Bool = false, notifications: String? = nil) {
        self.pid = pid
        self.version = version
        self.started = started
        self.heartbeat = heartbeat
        self.enabled = enabled
        self.fileEvents = fileEvents
        self.baselineTaken = baselineTaken
        self.entries = entries
        self.lastCheck = lastCheck
        self.lastSkip = lastSkip
        self.lastFailure = lastFailure
        self.deferring = deferring
        self.notifications = notifications
    }

    /// Whether the process that wrote this status still exists.
    public var processExists: Bool { ProcessCheck.exists(pid: pid, started: started) }
}

/// The files of the service's watch, in
/// `~/Library/Application Support/launchkeeper/watch` (0700, files 0600).
///
/// Written only as the user, never as root, never through a link — the
/// same precautions as the ledger's files.
public struct AutostartWatchStore: Sendable {
    /// The file format this version writes.
    public static let schema = 1
    /// A baseline larger than this is not read (it is not ours any more).
    public static let baselineLimit = 16 * 1024 * 1024
    /// The small files are not read beyond this size.
    public static let fileLimit = 64 * 1024

    /// The directory.
    public var directory: String
    /// The effective user id; a seam for tests.
    public var euid: @Sendable () -> uid_t = { geteuid() }

    /// The watch files of a user.
    /// - Parameter home: The user's home.
    public init(home: String = NSHomeDirectory()) {
        directory = LaunchKeeperPaths.watchState(home: home)
    }

    /// Watch files in an explicit directory (tests).
    public init(directory: String) {
        self.directory = directory
    }

    private var files: StateFiles { StateFiles(label: "watch", euid: euid) }
    private func path(_ name: String) -> String { directory + "/" + name }

    /// Makes sure the directory is there and this user's.
    /// - Returns: `nil`, or why it cannot be used.
    @discardableResult
    public func prepare() -> String? {
        guard euid() != 0 else { return "watch: not written as root" }
        return files.prepare(directory)
    }

    // MARK: Baseline

    /// The reference inventory; `nil` when there is none, it cannot be
    /// read, or a newer version wrote it.
    public func baseline() -> AutostartBaseline? {
        guard let baseline = StateFiles.decode(AutostartBaseline.self, at: path("baseline.json"), limit: Self.baselineLimit),
              baseline.schema == Self.schema else { return nil }
        return baseline
    }

    /// Writes the reference inventory.
    /// - Returns: `nil`, or why nothing was written.
    @discardableResult
    public func save(_ baseline: AutostartBaseline) -> String? {
        files.write(baseline, in: [directory], name: "baseline.json")
    }

    /// Forgets the reference: the next check takes a new one and reports
    /// nothing. For the moment the watch is turned off — what changes
    /// while nobody was asked to look is not news later.
    public func removeBaseline() {
        guard euid() != 0 else { return }
        unlink(path("baseline.json"))
    }

    // MARK: Settings

    /// The user's choice; the defaults when nothing was chosen yet.
    public func settings() -> AutostartWatchSettings {
        StateFiles.decode(AutostartWatchSettings.self, at: path("settings.json"), limit: Self.fileLimit)
            ?? AutostartWatchSettings()
    }

    /// The user's choice, or `nil` when a settings file is there but
    /// cannot be read right now. A file that is missing means the
    /// defaults; one that cannot be read means "unknown" — the service
    /// must not take a failed read for "turned off" and forget its reference.
    public func readableSettings() -> AutostartWatchSettings? {
        var info = stat()
        if lstat(path("settings.json"), &info) != 0 { return errno == ENOENT ? AutostartWatchSettings() : nil }
        return StateFiles.decode(AutostartWatchSettings.self, at: path("settings.json"), limit: Self.fileLimit)
    }

    /// Writes the user's choice.
    /// - Returns: `nil`, or why nothing was written.
    @discardableResult
    public func save(_ settings: AutostartWatchSettings) -> String? {
        files.write(settings, in: [directory], name: "settings.json")
    }

    // MARK: The app

    /// What the app last said about itself; `nil` when it wrote nothing.
    /// Whether it still runs is `WatchAppPresence.processExists`.
    public func appPresence() -> WatchAppPresence? {
        StateFiles.decode(WatchAppPresence.self, at: path("app.json"), limit: Self.fileLimit)
    }

    /// Writes the app's presence.
    @discardableResult
    public func save(_ presence: WatchAppPresence) -> String? {
        files.write(presence, in: [directory], name: "app.json")
    }

    /// Removes the app's presence — only the calling process's own.
    public func removeAppPresence() {
        guard euid() != 0 else { return }
        if let presence = appPresence(), presence.pid != getpid() { return }
        unlink(path("app.json"))
    }

    // MARK: The service

    /// What the service's watch last said about itself.
    public func status() -> AutostartWatchStatus? {
        StateFiles.decode(AutostartWatchStatus.self, at: path("agent.json"), limit: Self.fileLimit)
    }

    /// Writes the service's status.
    @discardableResult
    public func save(_ status: AutostartWatchStatus) -> String? {
        files.write(status, in: [directory], name: "agent.json")
    }

    /// Removes the service's status — only the calling process's own.
    public func removeStatus() {
        guard euid() != 0 else { return }
        if let status = status(), status.pid != getpid() { return }
        unlink(path("agent.json"))
    }
}

/// Appends watch events to the JSON-lines log `launchkeeper watch`, the
/// app and the service share (`~/Library/Logs/launchkeeper/watch.log`).
public struct WatchEventLog: Sendable {
    /// The log file.
    public var path: String

    /// The log at a path.
    public init(path: String) { self.path = path }

    /// The shared log of a user.
    public init(home: String = NSHomeDirectory()) {
        path = LaunchKeeperPaths.logs(home: home) + "/watch.log"
    }

    /// Appends one event as one line.
    /// - Returns: `false` when nothing was written (as root, a link under
    ///   the name, a full disk).
    @discardableResult
    public func append(_ event: WatchEvent) -> Bool {
        guard geteuid() != 0, let data = try? JSONEncoder().encode(event) else { return false }
        try? FileManager.default.createDirectory(atPath: (path as NSString).deletingLastPathComponent,
                                                 withIntermediateDirectories: true)
        // O_APPEND: several processes write this file; each line lands
        // whole at the end. O_NOFOLLOW: never through a link.
        // O_NONBLOCK and the type check: a pipe planted under the name
        // must not hold the writer forever.
        let fd = open(path, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0o644)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { return false }
        let line = data + Data("\n".utf8)
        return line.withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) } == line.count
    }
}

/// What one check of the service's watch found.
public struct AutostartCheck: Sendable {
    /// What differs from the reference (added, removed, changed). Empty
    /// for a first reference, a skipped scan and an unchanged system.
    public var events: [WatchEvent] = []
    /// The events that deserve a notification: new or changed, not caused
    /// by the app, notifications wanted, and the app's watch not at work.
    public var notify: [WatchEvent] = []
    /// `true` when the app's own watch runs: the reference moved on, but
    /// the events were neither logged nor notified — the app reports them.
    public var deferred = false
    /// `true` when this check took the first reference.
    public var tookBaseline = false
    /// Why the scan was not compared, if so.
    public var skipped: String?
    /// Why the reference could not be written, if so.
    public var failure: String?
    /// When the reference in use was first taken.
    public var baselineTaken: Date?
    /// Entries in the inventory, without Apple's; `nil` when the scan was skipped.
    public var entries: Int?
}

/// One check of the service's watch: scan, compare with the reference on
/// disk, move the reference on, log what changed.
public struct AutostartWatch {
    /// What the service's inventory covers. A reference with another
    /// scope is replaced, not compared.
    public static let scope = "no-btm, no-signatures, no-user-folders"
    /// How long after an action of the app a difference still counts as
    /// the app's own. The service looks late: after the quiet period, the
    /// gap since its last check, and its own scan — so this must be
    /// clearly longer than all three together.
    public static let ownActionGrace: TimeInterval = 180
    /// Changed fields that are no news for a notification: whether a file
    /// counts as orphaned depends on Spotlight answering, and right after
    /// a login it may not.
    static let quietFields: Set<String> = ["orphaned"]

    /// The inventory of the last check whose reference could not be
    /// written — kept in memory so the same changes are not reported at
    /// every check while the disk is full.
    public final class Memory: @unchecked Sendable {
        private let lock = NSLock()
        private var stored: AutostartBaseline?
        /// Creates an empty memory.
        public init() {}
        var baseline: AutostartBaseline? {
            get { lock.withLock { stored } }
            set { lock.withLock { stored = newValue } }
        }
    }

    /// The scan options of the service: no Background Task Management (it
    /// would ask for Touch ID), no signature checks and no files in the
    /// user's own folders (both can make macOS ask for access), no package
    /// receipts (they only enrich).
    public static var scanOptions: ScanOptions {
        var options = ScanOptions(scanBTM: false, scanSignatures: false, scanReceipts: false)
        options.avoidUserFolders = true
        return options
    }

    /// The watch's files.
    public var store: AutostartWatchStore
    /// The shared log; `nil` writes none (tests).
    public var log: WatchEventLog?
    /// The kit version, stored with the reference.
    public var tool: String
    /// One scan.
    public var scan: () -> ScanReport
    /// Whether the app that wrote a presence still runs.
    public var appRuns: (WatchAppPresence) -> Bool
    /// The clock.
    public var now: () -> Date
    /// What to compare with while the reference cannot be written.
    public var memory = Memory()

    /// Forgets the reference kept in memory — when the watch is turned
    /// off, like the one on disk.
    public func forget() { memory.baseline = nil }

    /// Creates a watch.
    /// - Parameters:
    ///   - store: The watch's files.
    ///   - log: The shared log; `nil` writes none.
    ///   - tool: The kit version.
    ///   - appRuns: Whether the app that wrote a presence still runs.
    ///   - now: The clock.
    ///   - scan: One scan.
    public init(store: AutostartWatchStore, log: WatchEventLog?, tool: String = QuarantineStore.toolVersion,
                appRuns: @escaping (WatchAppPresence) -> Bool = { $0.processExists },
                now: @escaping () -> Date = Date.init, scan: @escaping () -> ScanReport) {
        self.store = store
        self.log = log
        self.tool = tool
        self.scan = scan
        self.appRuns = appRuns
        self.now = now
    }

    /// The watch on the real system.
    /// - Parameter home: The user's home.
    public static func live(home: String = NSHomeDirectory()) -> AutostartWatch {
        AutostartWatch(store: AutostartWatchStore(home: home), log: WatchEventLog(home: home)) {
            ScanCoordinator(environment: ScanEnvironment(home: home)).perform(options: scanOptions)
        }
    }

    /// One check.
    /// - Parameter trigger: What set it off ("start", "fsevents: …", "interval").
    /// - Returns: What it found; nothing is reported for an incomplete
    ///   scan, a first reference, or a reference of another version.
    public func check(trigger: String) -> AutostartCheck {
        var result = AutostartCheck()
        // "Looked at" means when the scan began: what changes while it
        // runs may or may not be in it, and the app's watch is asked
        // whether its reference is older than this moment.
        let started = now()
        let report = scan()
        guard report.incompleteLayers.isEmpty else {
            // A source that did not answer would show its entries as
            // removed. Keep the reference and say why.
            result.skipped = "scan incomplete (\(report.incompleteLayers.joined(separator: ", "))) — not compared"
            return result
        }
        let date = now()
        result.entries = report.items.filter { !ListFilter.isAppleInternal($0) }.count
        // A reference that could not be written last time is the newer one.
        let previous = memory.baseline
            ?? store.baseline().flatMap { $0.tool == tool && $0.scope == Self.scope ? $0 : nil }
        let taken = previous?.taken ?? date
        result.baselineTaken = taken
        result.tookBaseline = previous == nil
        let app = store.appPresence().flatMap { appRuns($0) ? $0 : nil }
        let moved = AutostartBaseline(tool: tool, scope: Self.scope, taken: taken, checked: started, items: report.items)
        result.failure = store.save(moved)
        memory.baseline = result.failure == nil ? nil : moved
        guard let previous else { return result }
        var events = InventoryWatcher.events(before: previous.items, after: report.items, includeAll: false,
                                             includeState: false, stamp: ISO8601DateFormatter().string(from: date),
                                             trigger: trigger)
        guard !events.isEmpty else { return result }
        // Step back only when the app's watch had its reference before
        // this one last compared: then it sees everything found here. A
        // watch that was turned on later (the app opened after the change,
        // or started at login next to the service) took the change into
        // its reference and will never report it — so the service does. A
        // rare double report is better than a lost one.
        if app?.covers(since: previous.checked) == true {
            result.deferred = true
            return result
        }
        // "Shortly before" in both directions: the action may end while this check runs.
        let grace = -Self.ownActionGrace..<Self.ownActionGrace
        let own = app.map { $0.actionsActive > 0
            || ($0.lastActionEnd.map { grace.contains(date.timeIntervalSince($0)) } ?? false) } ?? false
        if own { for index in events.indices { events[index].note = WatchEvent.ownActionNote } }
        for event in events { log?.append(event) }
        result.events = events
        if !own, store.settings().notify {
            // Something that no longer starts is no risk: listed, not notified.
            result.notify = events.filter { event in
                event.kind == .added || (event.kind == .changed
                    && !event.changes.allSatisfy { Self.quietFields.contains($0.field) })
            }
        }
        return result
    }
}

/// Runs the service's watch: a check at the start, one after a file event
/// on an autostart location, one now and then for what has no file — while
/// the user's setting says so.
///
/// Everything happens on the agent's own serial queue. It takes one thing
/// from outside: the settings file the app writes into the watch's
/// directory (two switches). No XPC, no socket, no arguments.
public final class AutostartAgent: @unchecked Sendable {
    /// How the agent paces itself.
    public struct Pace: Sendable {
        /// The quiet period after the first file event — installers write in bursts.
        public var settle: TimeInterval = 5
        /// The least time between the end of one check and the start of the next.
        public var gap: TimeInterval = 60
        /// A check without any file event, this often (extensions, cron
        /// and firewall rules have no file to watch).
        public var full: TimeInterval = 1800
        /// How often the agent says it is alive and re-reads the settings.
        public var heartbeat: TimeInterval = 300

        /// The default pace.
        public init() {}
    }

    /// Starts file triggers; calls back with the path that changed.
    /// Returns how to stop them, or `nil` when they could not be started.
    public typealias Triggers = (@escaping (String) -> Void) -> (() -> Void)?
    /// Shows notifications for events; reports what became of them.
    public typealias Deliver = ([WatchEvent], @escaping @Sendable (String) -> Void) -> Void

    private let store: AutostartWatchStore
    private let version: String
    private let pace: Pace
    private let queue: DispatchQueue
    private let check: (String) -> AutostartCheck
    private let forget: () -> Void
    private let triggers: Triggers
    private let deliver: Deliver
    private let now: () -> Date
    private let log: (String) -> Void

    private lazy var settingsWatch = FolderWatch(queue: queue) { [weak self] _ in self?.settingsChanged() }
    private var stopTriggers: (() -> Void)?
    private var enabled = false
    private var fileEvents = false
    private var stopped = false
    private var started = Date()
    private var checkPending = false
    private var reasons: [String] = []
    private var lastCheckEnd: Date?
    private var last = AutostartCheck()
    private var notifications: String?
    private var timer: DispatchSourceTimer?

    /// Creates an agent (not started).
    /// - Parameters:
    ///   - home: The user's home.
    ///   - version: The version of the program that runs the agent.
    ///   - pace: How the agent paces itself.
    ///   - queue: The agent's serial queue.
    ///   - store: The watch's files (tests).
    ///   - check: One check (tests).
    ///   - forget: Drops what the check keeps in memory (tests).
    ///   - triggers: Starts the file triggers (tests).
    ///   - deliver: Shows notifications; without it none are shown.
    ///   - now: The clock.
    ///   - log: Receives one line per check.
    public init(home: String = NSHomeDirectory(), version: String, pace: Pace = Pace(),
                queue: DispatchQueue = DispatchQueue(label: "launchkeeper.autostart-agent", qos: .utility),
                store: AutostartWatchStore? = nil,
                check: ((String) -> AutostartCheck)? = nil,
                forget: (() -> Void)? = nil,
                triggers: Triggers? = nil,
                deliver: Deliver? = nil,
                now: @escaping () -> Date = Date.init,
                log: @escaping (String) -> Void = { _ in }) {
        self.store = store ?? AutostartWatchStore(home: home)
        self.version = version
        self.pace = pace
        self.queue = queue
        // One watch for the agent's life: it remembers the inventory of a
        // check whose reference could not be written.
        let live = AutostartWatch.live(home: home)
        self.check = check ?? { live.check(trigger: $0) }
        self.forget = forget ?? (check == nil ? { live.forget() } : {})
        self.triggers = triggers ?? { onChange in
            let events = FileSystemTriggers(paths: WatchPaths(home: home), queue: queue, onRelevant: onChange)
            return events.start() ? { events.stop() } : nil
        }
        self.deliver = deliver ?? { _, _ in }
        self.now = now
        self.log = log
    }

    /// Starts the agent: reads the settings, watches them, and checks at
    /// once when the watch is on.
    public func start() {
        queue.async { [self] in
            started = now()
            // The directory must exist to be watched — the app writes the
            // settings into it later.
            store.prepare()
            settingsWatch.watch([store.directory])
            apply(store.readableSettings())
            let timer = DispatchSource.makeTimerSource(queue: queue)
            timer.schedule(deadline: .now() + pace.heartbeat, repeating: pace.heartbeat, leeway: .seconds(30))
            timer.setEventHandler { [weak self] in self?.tick() }
            timer.resume()
            self.timer = timer
        }
    }

    /// Stops the agent for good. Not to be called from its own queue; a
    /// check in progress finishes first.
    public func stop() {
        queue.sync {
            stopped = true
            timer?.cancel()
            timer = nil
            settingsWatch.stop()
            stopTriggers?()
            stopTriggers = nil
            store.removeStatus()
        }
    }

    /// Takes the status file away without waiting — for a process about to exit.
    public func retireStatus() {
        store.removeStatus()
    }

    // MARK: - On the queue

    /// Something in the watch's directory changed — maybe the settings.
    func settingsChanged() {
        guard !stopped else { return }
        // A directory that was removed and made anew has lost its source.
        rearm()
        apply(store.readableSettings())
        // The app's watch just took its reference: look once now, so that
        // this watch's last look is the younger one and it can step back.
        // Otherwise both would report every change until the next check
        // here — up to the long interval. (No loop: after that check the
        // last look is younger than the app's reference.)
        if enabled, let taken = store.appPresence()?.baselineTaken, let end = lastCheckEnd, taken > end {
            request(after: pace.settle)
        }
    }

    /// Makes sure the directory is there and watched.
    private func rearm() {
        store.prepare()
        settingsWatch.watch([store.directory])
    }

    /// Follows the user's switch.
    /// - Parameter settings: What the file says; `nil` when it cannot be
    ///   read right now — then nothing changes.
    private func apply(_ settings: AutostartWatchSettings?) {
        guard let settings else {
            if !statusWritten { writeStatus() }
            return
        }
        guard settings.background != enabled || !statusWritten else { return }
        let turnedOn = settings.background && !enabled
        let turnedOff = !settings.background && enabled
        enabled = settings.background
        if turnedOn {
            stopTriggers = triggers { [weak self] path in
                guard let self else { return }
                self.queue.async { [self] in self.fileChanged(path) }
            }
            fileEvents = stopTriggers != nil
            writeStatus()
            run(reason: "start")
        } else {
            if turnedOff {
                stopTriggers?()
                stopTriggers = nil
                fileEvents = false
                reasons.removeAll()
                // What changes while the watch is off is not news later.
                store.removeBaseline()
                forget()
                last = AutostartCheck()
                log("watch turned off")
            }
            writeStatus()
        }
    }

    /// `false` until the first status was written (or tried): even an
    /// agent whose watch is off says that it is there. Kept in memory —
    /// asking the file would start a loop when it cannot be written, since
    /// every attempt changes the watched directory.
    private var statusWritten = false

    /// A file on an autostart location changed: collect, then check once.
    func fileChanged(_ path: String) {
        guard !stopped, enabled else { return }
        reasons.append("fsevents: \(path)")
        request(after: pace.settle)
    }

    /// Checks once the quiet period and the gap since the last check have passed.
    private func request(after delay: TimeInterval) {
        guard !checkPending else { return }
        checkPending = true
        // Clamped: a clock set back must not postpone the check by the jump.
        let gap = lastCheckEnd.map { LedgerAgent.wait(gap: pace.gap, sinceLast: now().timeIntervalSince($0)) } ?? 0
        queue.asyncAfter(deadline: .now() + max(delay, gap)) { [weak self] in
            guard let self else { return }
            self.checkPending = false
            let collected = self.reasons
            self.reasons.removeAll()
            guard let first = collected.first else { return self.run(reason: "interval") }
            self.run(reason: collected.count == 1 ? first : "\(first) (+\(collected.count - 1) more)")
        }
    }

    /// The periodic tick: the settings again (should an event have been
    /// missed), a sign of life, and a check when the last one is old.
    func tick() {
        guard !stopped else { return }
        rearm()
        apply(store.readableSettings())
        guard enabled else { return writeStatus() }
        // A last check "in the future" is a clock that was set back: check.
        // A skipped scan is tried again now, not after the long interval —
        // at a login a source may just not have answered yet.
        if last.skipped == nil, let end = lastCheckEnd, (0..<pace.full).contains(now().timeIntervalSince(end)) {
            writeStatus()
        } else {
            request(after: 0)
        }
    }

    /// One check.
    func run(reason: String) {
        guard !stopped, enabled else { return }
        let result = check(reason)
        lastCheckEnd = now()
        // A skipped scan keeps what the last complete one said about the reference.
        var kept = result
        if result.skipped != nil {
            kept.baselineTaken = last.baselineTaken
            kept.entries = last.entries
        }
        last = kept
        writeStatus()
        if let skipped = result.skipped {
            log("\(reason): skipped — \(skipped)")
        } else if result.tookBaseline {
            log("\(reason): reference taken, \(result.entries ?? 0) entries")
        } else if result.deferred {
            log("\(reason): changes left to the app's watch")
        } else {
            log("\(reason): \(result.events.count) changes, \(result.notify.count) notified"
                + (result.failure.map { " — \($0)" } ?? ""))
        }
        guard !result.notify.isEmpty else { return }
        deliver(result.notify) { [weak self] outcome in
            guard let self else { return }
            self.queue.async { [self] in
                guard !self.stopped else { return }
                self.notifications = outcome
                self.writeStatus()
            }
        }
    }

    private func writeStatus() {
        statusWritten = true
        store.save(AutostartWatchStatus(pid: getpid(), version: version, started: started, heartbeat: now(),
                                        enabled: enabled, fileEvents: fileEvents, baselineTaken: last.baselineTaken,
                                        entries: last.entries, lastCheck: lastCheckEnd, lastSkip: last.skipped,
                                        lastFailure: last.failure, deferring: last.deferred,
                                        notifications: notifications))
    }
}
