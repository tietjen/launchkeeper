import Foundation
#if canImport(Darwin)
import Darwin
#endif

// V0.18 — keeping the ledger up to date while nobody looks.
//
// What makes a run worthwhile is a NAME that appears or disappears in one
// of the folders the ledger's rules read: a new preferences file, a new
// container, a new launch agent, a new app. Writes INSIDE those folders'
// entries say nothing new — the entry is already on record.
//
// So the watch is not FSEvents (recursive: every cache write below
// ~/Library would wake the process) but one kqueue source per folder,
// which fires only when the folder itself changes. Even that fires often
// in ~/Library/Preferences, where every save replaces a file; the names
// are therefore compared before anything is run.

/// The folders whose direct entries the ledger's rules read.
public struct LedgerWatchFolders: Sendable {
    /// Logical home.
    public var home: String

    /// The folders of a home.
    public init(home: String = NSHomeDirectory()) { self.home = home }

    /// Absolute paths, each once, sorted. Derived from the same lists the
    /// rules use, so a new location is watched as soon as it is searched.
    public var folders: [String] {
        let relative = AppLeftoverLocations.all.map(\.directory) + AppAttribution.prefixOnly.map(\.directory)
            + AppAttribution.serviceFolders.map(\.directory) + ["Library/Group Containers"]
        let absolute = relative.map { $0.hasPrefix("/") ? $0 : home + "/" + $0 }
        return Array(Set(absolute + InstalledApps.folders(home: home))).sorted()
    }
}

/// Remembers the names in folders and says whether they changed.
public struct FolderNamesTracker: Sendable {
    private var known: [String: Set<String>] = [:]

    /// Creates an empty tracker.
    public init() {}

    /// Takes the names of a folder as the new reference.
    /// - Parameters:
    ///   - names: The folder's entries now; `nil` when it cannot be listed.
    ///   - folder: The folder.
    /// - Returns: `true` when a name appeared or disappeared since the last
    ///   call for this folder. The first call only sets the reference; a
    ///   folder that cannot be listed changes nothing — unknown is not "empty".
    public mutating func update(_ names: Set<String>?, for folder: String) -> Bool {
        guard let names else { return false }
        defer { known[folder] = names }
        guard let before = known[folder] else { return false }
        return before != names
    }
}

/// Fires when a folder's own entries change (kqueue, not recursive).
public final class FolderWatch: @unchecked Sendable {
    private let queue: DispatchQueue
    private let onChange: (String) -> Void
    /// The sources by folder. Only touched on `queue`, or before the first
    /// event can arrive.
    private var sources: [String: DispatchSourceFileSystemObject] = [:]

    /// Creates a watch (not started).
    /// - Parameters:
    ///   - queue: Where `onChange` runs; `watch(_:)` is called on it, too.
    ///   - onChange: Called with the folder that changed.
    public init(queue: DispatchQueue, onChange: @escaping (String) -> Void) {
        self.queue = queue
        self.onChange = onChange
    }

    /// Watches exactly these folders. A folder already watched keeps its
    /// source — events that are waiting are not thrown away; one that is
    /// no longer wanted is let go; a new one (or one whose source was
    /// dropped because the folder itself was deleted or renamed) is opened.
    /// - Parameter folders: Absolute paths; a missing one, a link or
    ///   anything that is not a directory is left out.
    /// - Returns: How many folders are watched.
    @discardableResult
    public func watch(_ folders: [String]) -> Int {
        let wanted = Set(folders)
        for (folder, source) in sources where !wanted.contains(folder) {
            source.cancel()
            sources[folder] = nil
        }
        for folder in folders where sources[folder] == nil {
            // O_EVTONLY: for notifications only — the descriptor reads
            // nothing and does not keep a volume from unmounting.
            let fd = open(folder, O_EVTONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)
            guard fd >= 0 else { continue }
            let source = DispatchSource.makeFileSystemObjectSource(fileDescriptor: fd,
                                                                   eventMask: [.write, .rename, .delete], queue: queue)
            source.setEventHandler { [weak self, weak source] in
                guard let self, let source else { return }
                // The folder itself went away or was renamed: the
                // descriptor now watches something else, or nothing. Drop
                // it — the next `watch(_:)` opens the folder that is there.
                if !source.data.intersection([.rename, .delete]).isEmpty, self.sources[folder] === source {
                    source.cancel()
                    self.sources[folder] = nil
                }
                self.onChange(folder)
            }
            source.setCancelHandler { close(fd) }
            source.resume()
            sources[folder] = source
        }
        return sources.count
    }

    /// Stops watching.
    public func stop() {
        sources.values.forEach { $0.cancel() }
        sources.removeAll()
    }

    deinit { stop() }
}

/// Keeps the ledger up to date: one run at the start, one whenever a name
/// appears or disappears in a watched folder, one every few hours for what
/// no folder event shows (an app updated in place, a changed signature, an
/// app in a subfolder of the application folders).
///
/// Everything happens on the agent's own serial queue. It has no interface
/// to the outside: it reads the disk and writes the ledger's directory,
/// nothing else, and takes no input from anyone.
public final class LedgerAgent: @unchecked Sendable {
    /// How the agent paces itself.
    public struct Pace: Sendable {
        /// How long after the first folder event the names are compared —
        /// an installer writes many files in a row.
        public var settle: TimeInterval = 20
        /// The least time between the end of one run and the start of the next.
        public var gap: TimeInterval = 120
        /// A run without any folder event, this often.
        public var full: TimeInterval = 6 * 3600
        /// How often the agent says it is alive.
        public var heartbeat: TimeInterval = 900

        /// The default pace.
        public init() {}
    }

    private let store: LedgerStore
    private let keeper: LedgerStore.Keeper
    private let version: String
    private let pace: Pace
    private let queue: DispatchQueue
    private let folders: () -> [String]
    private let names: (String) -> Set<String>?
    private let update: () -> LedgerUpdateSummary
    private let access: () -> String
    private let now: () -> Date
    private let log: (String) -> Void

    private lazy var watch = FolderWatch(queue: queue) { [weak self] in self?.folderChanged($0) }
    private var tracker = FolderNamesTracker()
    private var dirty: Set<String> = []
    private var checkPending = false
    private var runPending = false
    private var stopped = false
    private var started = Date()
    private var lastRunEnd: Date?
    private var watched = 0
    private var timer: DispatchSourceTimer?

    /// Creates an agent (not started).
    /// - Parameters:
    ///   - home: The user's home.
    ///   - version: The version of the program that runs the agent.
    ///   - keeper: Who this is — decides which status file is written.
    ///   - pace: How the agent paces itself.
    ///   - queue: The agent's serial queue.
    ///   - store: Where the ledger is kept (tests).
    ///   - folders: The folders to watch.
    ///   - names: The entries of a folder; `nil` when it cannot be listed.
    ///   - update: One run of the updater.
    ///   - access: Full Disk Access of this process, as `FullDiskAccess.rawValue`.
    ///   - now: The clock.
    ///   - log: Receives one line per run.
    public init(home: String = NSHomeDirectory(), version: String, keeper: LedgerStore.Keeper = .service,
                pace: Pace = Pace(),
                queue: DispatchQueue = DispatchQueue(label: "launchkeeper.ledger-agent", qos: .utility),
                store: LedgerStore? = nil,
                folders: (() -> [String])? = nil,
                names: ((String) -> Set<String>?)? = nil,
                update: (() -> LedgerUpdateSummary)? = nil,
                access: (() -> String)? = nil,
                now: @escaping () -> Date = Date.init,
                log: @escaping (String) -> Void = { _ in }) {
        self.store = store ?? LedgerStore(home: home)
        self.keeper = keeper
        self.version = version
        self.pace = pace
        self.queue = queue
        self.folders = folders ?? { LedgerWatchFolders(home: home).folders }
        self.names = names ?? { folder in
            (try? FileManager.default.contentsOfDirectory(atPath: folder)).map { Set($0) }
        }
        self.update = update ?? { LedgerUpdater.live(home: home).update() }
        self.access = access ?? { FullDiskAccess.status(home: home).rawValue }
        self.now = now
        self.log = log
    }

    /// Starts the agent: the first run, the folder watch, the timer.
    public func start() {
        queue.async { [self] in
            started = now()
            // Say "I am here" before the first run — it can take a while,
            // and a reader must not take the wait for a dead service.
            watched = watch.watch(folders())
            writeStatus()
            run(reason: "start")
            let timer = DispatchSource.makeTimerSource(queue: queue)
            timer.schedule(deadline: .now() + pace.heartbeat, repeating: pace.heartbeat, leeway: .seconds(60))
            timer.setEventHandler { [weak self] in self?.tick() }
            timer.resume()
            self.timer = timer
        }
    }

    /// Stops the agent for good: no further run, no watch, no status. Not
    /// to be called from the agent's own queue; a run in progress finishes first.
    public func stop() {
        queue.sync {
            stopped = true
            timer?.cancel()
            timer = nil
            watch.stop()
            store.removeStatus(of: keeper)
        }
    }

    /// Takes the status file away without waiting for anything — for a
    /// process that is about to exit (SIGTERM). A reader then sees "no
    /// keeper" at once instead of an old sign of life.
    public func retireStatus() {
        store.removeStatus(of: keeper)
    }

    // MARK: - On the queue

    /// A watched folder changed: remember it, and compare its names once
    /// the burst has settled. The delay counts from the FIRST event — a
    /// folder that never rests must not postpone the look forever.
    func folderChanged(_ folder: String) {
        guard !stopped else { return }
        dirty.insert(folder)
        guard !checkPending else { return }
        checkPending = true
        queue.asyncAfter(deadline: .now() + pace.settle) { [weak self] in self?.check() }
    }

    /// Compares the names of the folders that changed; a run follows only
    /// when a name appeared or disappeared.
    func check() {
        checkPending = false
        guard !stopped else { return }
        var changed = false
        for folder in dirty.sorted() where tracker.update(names(folder), for: folder) { changed = true }
        dirty.removeAll()
        // A folder that was deleted and made anew has lost its source.
        watched = watch.watch(folders())
        if changed { requestRun(reason: "folder") }
    }

    /// Runs now, or once the gap since the last run has passed.
    func requestRun(reason: String) {
        guard !stopped, !runPending else { return }
        // Clamped: a clock set back must not postpone the run by the jump.
        let wait = lastRunEnd.map { Self.wait(gap: pace.gap, sinceLast: now().timeIntervalSince($0)) } ?? 0
        guard wait > 0 else { return run(reason: reason) }
        runPending = true
        queue.asyncAfter(deadline: .now() + wait) { [weak self] in
            self?.runPending = false
            self?.run(reason: reason)
        }
    }

    /// How long to wait before the next run.
    /// - Parameters:
    ///   - gap: The least time between two runs.
    ///   - sinceLast: The time since the last run ended; negative when the clock was set back.
    /// - Returns: At most `gap`, zero or less when the run may start now.
    static func wait(gap: TimeInterval, sinceLast: TimeInterval) -> TimeInterval {
        min(gap, gap - sinceLast)
    }

    /// The periodic tick: a sign of life, and a full run when the last one is old.
    func tick() {
        guard !stopped else { return }
        // A last run "in the future" is a clock that was set back: run.
        if let last = lastRunEnd, (0..<pace.full).contains(now().timeIntervalSince(last)) {
            writeStatus()
        } else {
            requestRun(reason: "interval")
        }
    }

    /// One run of the updater.
    ///
    /// The names are taken as the reference BEFORE the run: a name that
    /// appears while the updater works differs from the reference at the
    /// next comparison and causes another run, instead of slipping in
    /// between the updater's look and a later snapshot.
    func run(reason: String) {
        guard !stopped else { return }
        let list = folders()
        watched = watch.watch(list)
        for folder in list { _ = tracker.update(names(folder), for: folder) }
        let summary = update()
        lastRunEnd = now()
        writeStatus()
        if let skipped = summary.skipped {
            log("\(reason): skipped — \(skipped)")
            // Somebody else held the ledger. Whether that run saw what
            // set this one off is unknown: try again after the gap. Any
            // other reason (a newer ledger, an unreadable folder) will not
            // change by itself — the periodic run asks again.
            if skipped == LedgerStore.busy, !reason.hasSuffix(Self.again) { requestRun(reason: reason + Self.again) }
        } else {
            log("\(reason): \(summary.apps) apps, \(summary.entries) entries, \(summary.newEntries) new, "
                + "\(summary.goneEntries) gone, \(summary.written) records written"
                + (summary.failures.isEmpty ? "" : ", \(summary.failures.count) failures: \(summary.failures[0])"))
        }
    }

    /// Marks a run that repeats one the lock turned away — it is not repeated again.
    private static let again = " (again)"

    private func writeStatus() {
        store.save(LedgerAgentStatus(pid: getpid(), version: version, started: started, heartbeat: now(),
                                     watchedFolders: watched, fullDiskAccess: access()), of: keeper)
    }
}
