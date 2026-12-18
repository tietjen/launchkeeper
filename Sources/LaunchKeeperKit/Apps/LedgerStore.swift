import Foundation
#if canImport(Darwin)
import Darwin
#endif

// V0.18 — the kept ledger: what belonged to an app, and since when.
//
// `AppAttribution` answers "what belongs to this app right now". The kept
// ledger adds time: every run of `LedgerUpdater` compares that answer with
// what was recorded before. So the ledger knows what an app laid down AFTER
// it was first seen, and it still knows what belonged to an app once the
// bundle is gone — the moment a one-time comparison has nothing left to
// start from.
//
// The rules stay the ones of V0.17. Nothing here guesses who wrote a file;
// an entry is recorded because a rule ties it to the app, and the record
// says when that was first the case.
//
// Layout: `~/Library/Application Support/launchkeeper/ledger/`
//   apps/<identifier>-<hash of the bundle path>.json   one record per app
//   state.json                                         when the ledger began, the last run
//   agent.json                                         written by a watching process
//   .lock                                              one writer at a time

/// One recorded entry: the ledger entry and its history.
public struct LedgerRecordEntry: Codable, Equatable, Sendable {
    /// The entry as the rules last described it. `firstSeen` is set: the
    /// run that first found it.
    public var entry: LedgerEntry
    /// `true` when the entry was already there in the run that created the
    /// app's record — nobody saw it appear.
    public var initial: Bool
    /// Since when the path no longer exists; `nil` while it does.
    public var goneSince: Date?
    /// Since when the path still exists but no rule ties it to the app any
    /// more (a rule that needs Full Disk Access found nothing, another app
    /// took the identifier). Such an entry is kept, never trusted: it is
    /// not preselected.
    public var unconfirmedSince: Date?

    /// Creates a recorded entry.
    public init(entry: LedgerEntry, initial: Bool, goneSince: Date? = nil, unconfirmedSince: Date? = nil) {
        self.entry = entry
        self.initial = initial
        self.goneSince = goneSince
        self.unconfirmedSince = unconfirmedSince
    }

    /// Whether the path exists, as of the last run.
    public var exists: Bool { goneSince == nil }
    /// Whether an uninstall plan may tick the entry by itself: it exists,
    /// a rule still confirms it, and the rule is certain without user data.
    public var preselected: Bool { exists && unconfirmedSince == nil && entry.preselected }
}

/// The kept ledger of one app.
public struct AppLedgerRecord: Codable, Equatable, Sendable, Identifiable {
    /// The file format; a record with a higher number is not read, and the
    /// updater does not write over it.
    public var schema: Int
    /// The app as last seen installed.
    public var app: AppIdentity
    /// When the ledger first saw the app.
    public var firstSeen: Date
    /// `true` when the app turned up between two runs that followed each
    /// other closely — the entries marked `initial` are then what the
    /// installation laid down. `false` for an app that was already there
    /// when the ledger began or after a long pause: nobody watched.
    public var sawInstall: Bool
    /// Since when the bundle is gone; `nil` while the app is installed.
    public var removedSince: Date?
    /// The entries, by path.
    public var entries: [LedgerRecordEntry]

    /// The record's file name without extension — see `LedgerStore.key(for:)`.
    public var id: String { LedgerStore.key(for: app) }

    /// Creates a record.
    public init(schema: Int = LedgerStore.schema, app: AppIdentity, firstSeen: Date, sawInstall: Bool,
                removedSince: Date? = nil, entries: [LedgerRecordEntry]) {
        self.schema = schema
        self.app = app
        self.firstSeen = firstSeen
        self.sawInstall = sawInstall
        self.removedSince = removedSince
        self.entries = entries
    }

    /// The entries whose path still exists.
    public var existing: [LedgerRecordEntry] { entries.filter(\.exists) }
}

/// Folds a fresh look at the disk into a record. Pure: no disk access but
/// the `exists` closure.
public enum LedgerMerge {
    /// How long an entry that no longer exists stays in the record.
    public static let goneRetention: TimeInterval = 30 * 24 * 3600
    /// The caveat an entry gets when no rule stands behind it any more.
    /// With a caveat an entry is never certain — wherever it is shown or
    /// read, not only where `LedgerRecordEntry.preselected` is asked.
    public static let unconfirmedCaveat = "no rule confirms it any more"

    /// The record after a run that found the app installed.
    /// - Parameters:
    ///   - previous: The kept record, `nil` for an app seen for the first time.
    ///   - app: The app as installed now.
    ///   - found: What the rules tie to the app now.
    ///   - sawInstall: For a new record: whether the app turned up between two close runs.
    ///   - now: The run's time.
    ///   - containersInspected: Whether this run could look into other
    ///     apps' containers. A run that could not says nothing about
    ///     entries only the container's metadata ties to the app.
    ///   - exists: Whether a path exists (lstat — a link counts as itself).
    /// - Returns: The new record.
    public static func installed(previous: AppLedgerRecord?, app: AppIdentity, found: [LedgerEntry],
                                 sawInstall: Bool, now: Date, containersInspected: Bool = true,
                                 exists: (String) -> Bool) -> AppLedgerRecord {
        guard let previous else {
            let entries = found.map { entry -> LedgerRecordEntry in
                var entry = entry
                entry.firstSeen = now
                return LedgerRecordEntry(entry: entry, initial: true)
            }
            return AppLedgerRecord(app: app, firstSeen: now, sawInstall: sawInstall, entries: sorted(entries))
        }
        var kept = Dictionary(previous.entries.map { ($0.entry.path, $0) }, uniquingKeysWith: { first, _ in first })
        var result: [LedgerRecordEntry] = []
        for var entry in found {
            if let old = kept.removeValue(forKey: entry.path) {
                // The rules' current word on it; its history stays.
                entry.firstSeen = old.entry.firstSeen ?? now
                result.append(LedgerRecordEntry(entry: entry, initial: old.initial))
            } else {
                entry.firstSeen = now
                result.append(LedgerRecordEntry(entry: entry, initial: false))
            }
        }
        result += aged(Array(kept.values), now: now, exists: exists, rules: .ran(containersInspected: containersInspected))
        var record = previous
        record.app = app
        record.removedSince = nil
        record.entries = sorted(result)
        return record
    }

    /// The record after a run that found the bundle gone.
    /// - Parameters:
    ///   - previous: The kept record.
    ///   - now: The run's time.
    ///   - exists: Whether a path exists.
    /// - Returns: The record, or `nil` when nothing of the app is left — the record can go.
    public static func removed(previous: AppLedgerRecord, now: Date, exists: (String) -> Bool) -> AppLedgerRecord? {
        var record = previous
        record.removedSince = previous.removedSince ?? now
        // With the bundle gone no rule runs any more: what was confirmed
        // at the last look stays as it was, only existence moves on.
        record.entries = sorted(aged(previous.entries, now: now, exists: exists, rules: .didNotRun))
        return record.existing.isEmpty ? nil : record
    }

    /// The record of an app whose place another app has taken: the same
    /// bundle path, another identifier (a rebrand by update, another app
    /// under the same file name). The old app is gone; the bundle at its
    /// path is not its own any more, and nothing it left is trusted.
    /// - Parameters:
    ///   - previous: The kept record.
    ///   - now: The run's time.
    ///   - exists: Whether a path exists.
    /// - Returns: The record, or `nil` when nothing of the old app is left.
    public static func superseded(previous: AppLedgerRecord, now: Date, exists: (String) -> Bool) -> AppLedgerRecord? {
        var stripped = previous
        stripped.entries.removeAll { $0.entry.rule == .application }
        guard var record = removed(previous: stripped, now: now, exists: exists) else { return nil }
        record.entries = record.entries.map { $0.exists ? doubted($0, now: now) : $0 }
        return record
    }

    /// A removed app's record after the installed apps had their say: an
    /// entry one of them is tied to now is no longer only the removed app's.
    /// - Parameters:
    ///   - record: The removed app's record.
    ///   - paths: Every path an installed app's record holds.
    ///   - now: The run's time.
    /// - Returns: The record, with such entries marked unconfirmed.
    public static func contested(_ record: AppLedgerRecord, by paths: Set<String>, now: Date) -> AppLedgerRecord {
        var record = record
        record.entries = record.entries.map { $0.exists && paths.contains($0.entry.path) ? doubted($0, now: now) : $0 }
        return record
    }

    /// Marks an entry as one no rule stands behind any more.
    static func doubted(_ old: LedgerRecordEntry, now: Date) -> LedgerRecordEntry {
        var entry = old
        if entry.unconfirmedSince == nil { entry.unconfirmedSince = now }
        if entry.entry.caveat == nil { entry.entry.caveat = unconfirmedCaveat }
        return entry
    }

    /// What the rules did in the run that is folded in.
    private enum Rules {
        /// They ran for the app.
        case ran(containersInspected: Bool)
        /// The app is gone: no rule ran.
        case didNotRun
    }

    /// Entries no rule named in this run. Gone ones are dated and dropped
    /// after `goneRetention`. Existing ones are kept — and doubted when
    /// the rules ran and did not name them, or when no rule ran and the
    /// path came BACK: with the app gone, somebody else made it.
    private static func aged(_ entries: [LedgerRecordEntry], now: Date, exists: (String) -> Bool,
                             rules: Rules) -> [LedgerRecordEntry] {
        entries.compactMap { old in
            var entry = old
            guard exists(old.entry.path) else {
                entry.goneSince = old.goneSince ?? now
                return now.timeIntervalSince(entry.goneSince ?? now) > goneRetention ? nil : entry
            }
            entry.goneSince = nil
            switch rules {
            case .ran(let containersInspected):
                // A run without Full Disk Access cannot read a container's
                // metadata: its silence about such an entry proves nothing.
                // What is inside may have changed unseen, though: it counts
                // as holding the user's data until a run that can look says
                // otherwise — and one that was gone and is back is doubted.
                if !containersInspected && old.entry.rule == .containerMetadata {
                    entry.entry.userData = true
                    return old.goneSince != nil ? doubted(entry, now: now) : entry
                }
                return doubted(entry, now: now)
            case .didNotRun:
                return old.goneSince != nil ? doubted(entry, now: now) : entry
            }
        }
    }

    private static func sorted(_ entries: [LedgerRecordEntry]) -> [LedgerRecordEntry] {
        entries.sorted { $0.entry.path < $1.entry.path }
    }
}

/// What the ledger knows about itself.
public struct LedgerState: Codable, Equatable, Sendable {
    /// The file format.
    public var schema: Int
    /// When the first run recorded the starting stock.
    public var started: Date
    /// When the last run ended.
    public var lastUpdate: Date
    /// What the last run did.
    public var summary: LedgerUpdateSummary

    /// Creates a state.
    public init(schema: Int = LedgerStore.schema, started: Date, lastUpdate: Date, summary: LedgerUpdateSummary) {
        self.schema = schema
        self.started = started
        self.lastUpdate = lastUpdate
        self.summary = summary
    }
}

/// What one run of the updater did.
public struct LedgerUpdateSummary: Codable, Equatable, Sendable {
    /// Installed apps looked at.
    public var apps = 0
    /// Entries that exist, over all records.
    public var entries = 0
    /// Entries that turned up in this run for apps already on record.
    public var newEntries = 0
    /// Entries that disappeared in this run.
    public var goneEntries = 0
    /// Apps on record for the first time.
    public var newApps = 0
    /// Records of apps whose bundle is gone, with something still left.
    public var removedApps = 0
    /// Record files written or deleted.
    public var written = 0
    /// What went wrong — a failure never stops the run.
    public var failures: [String] = []
    /// Why the run did nothing at all, when it did nothing.
    public var skipped: String?
    /// Whether the run could look into other apps' containers.
    public var containersInspected = true

    /// Creates an empty summary.
    public init() {}
}

/// What a process that keeps the ledger up to date says about itself.
public struct LedgerAgentStatus: Codable, Equatable, Sendable {
    /// The process.
    public var pid: Int32
    /// The version of the program that runs it.
    public var version: String
    /// When it started.
    public var started: Date
    /// When it last wrote this status — a status that stops moving on means the process is gone.
    public var heartbeat: Date
    /// How many folders it watches for new and removed names.
    public var watchedFolders: Int
    /// Whether it may look into other apps' containers (`granted`, `denied`, `unknown`).
    public var fullDiskAccess: String

    /// Creates a status.
    public init(pid: Int32, version: String, started: Date, heartbeat: Date, watchedFolders: Int,
                fullDiskAccess: String) {
        self.pid = pid
        self.version = version
        self.started = started
        self.heartbeat = heartbeat
        self.watchedFolders = watchedFolders
        self.fullDiskAccess = fullDiskAccess
    }
}

extension LedgerAgentStatus {
    /// Whether the process that wrote this status still exists: its id is
    /// taken, by a process that started no later than the status says —
    /// a process id is handed out again once its owner is gone.
    public var processExists: Bool {
        guard pid > 0 else { return false }
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        var name = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        // No answer or an empty one: there is no such process.
        guard sysctl(&name, UInt32(name.count), &info, &size, nil, 0) == 0, size > 0, info.kp_proc.p_pid == pid else {
            return false
        }
        // A minute of slack: the process notes its own start a moment
        // after the kernel does, and the status carries whole seconds.
        return Double(info.kp_proc.p_un.__p_starttime.tv_sec) <= started.timeIntervalSince1970 + 60
    }
}

/// What reading the ledger found.
public struct LedgerContents: Equatable, Sendable {
    /// The records, installed apps first, then by name.
    public var records: [AppLedgerRecord]
    /// Files that were no record (a torn write, a foreign file, a newer format).
    public var unreadable: Int
    /// Keys whose file a NEWER version wrote. Such a record is left alone:
    /// an older program must not replace what it cannot read.
    public var newer: Set<String> = []
    /// Keys whose file is there but is no record (torn, emptied).
    public var broken: Set<String> = []
    /// Why the records could not be read at all — the directory could not
    /// be listed, or it holds more files than `LedgerStore.recordLimit`.
    /// Nothing may be concluded from `records` then.
    public var failure: String?
}

/// The ledger files of one user.
///
/// One writer at a time (`withLock`), any number of readers: a record is
/// replaced by renaming a finished file over it, so a reader sees the old
/// or the new record, never half of one. Root never writes here — the rule
/// behind the root-owned tree since V0.12.
public struct LedgerStore: Sendable {
    /// The file format this version writes.
    public static let schema = 1
    /// A record file larger than this is not read (it is not ours any more).
    public static let fileLimit = 4 * 1024 * 1024
    /// More record files than this are not read.
    public static let recordLimit = 5000

    /// The ledger directory.
    public var directory: String
    /// The effective user id; a seam for tests.
    public var euid: @Sendable () -> uid_t = { geteuid() }

    /// The ledger of a user.
    /// - Parameter home: The user's home; the directory follows `LaunchKeeperPaths`.
    public init(home: String = NSHomeDirectory()) {
        self.directory = LaunchKeeperPaths.ledger(home: home)
    }

    /// A ledger in an explicit directory (tests).
    public init(directory: String) {
        self.directory = directory
    }

    /// Where the records lie.
    var recordsDirectory: String { directory + "/apps" }

    // MARK: - keys

    /// The file name of an app's record, without extension.
    ///
    /// The bundle identifier comes from an `Info.plist` anyone can write, so
    /// it is never used as it is: only letters, digits, ".", "-" and "_"
    /// survive, at most 100 of them, and never a leading dot. The hash of
    /// the bundle path keeps two bundles with the same identifier apart.
    /// - Parameter app: The app.
    /// - Returns: A name that is safe as a single path component.
    public static func key(for app: AppIdentity) -> String {
        let allowed = Set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_")
        // Lowercased: on a volume that does not tell case apart, two
        // spellings of an identifier would otherwise be one file with two names.
        var name = String(app.bundleIdentifier.lowercased().filter { allowed.contains($0) }.prefix(100))
        while name.hasPrefix(".") { name.removeFirst() }
        if name.isEmpty { name = "app" }
        return name + "-" + hash(app.path)
    }

    /// FNV-1a over the path's bytes, 16 hex digits. Not a security feature:
    /// it only tells paths apart, and a record names its app's path itself.
    static func hash(_ text: String) -> String {
        var value: UInt64 = 0xcbf29ce484222325
        for byte in text.utf8 {
            value ^= UInt64(byte)
            value = value &* 0x100000001b3
        }
        return String(format: "%016llx", value)
    }

    // MARK: - read

    /// Every record on file.
    public func contents() -> LedgerContents {
        var result = LedgerContents(records: [], unreadable: 0)
        let listed: [String]
        do {
            listed = try FileManager.default.contentsOfDirectory(atPath: recordsDirectory)
        } catch let error as NSError where error.domain == NSCocoaErrorDomain && error.code == NSFileReadNoSuchFileError {
            return result
        } catch {
            // Not "no ledger yet": the ledger is there and cannot be read.
            result.failure = "ledger: \(recordsDirectory) cannot be read — \(error.localizedDescription)"
            return result
        }
        let names = listed.filter { $0.hasSuffix(".json") && !$0.hasPrefix(".") }.sorted()
        guard names.count <= Self.recordLimit else {
            result.failure = "ledger: more than \(Self.recordLimit) records in \(recordsDirectory)"
            return result
        }
        struct Header: Decodable { var schema: Int }
        for name in names {
            let path = recordsDirectory + "/" + name
            let key = String(name.dropLast(".json".count))
            guard let record = Self.decode(AppLedgerRecord.self, at: path), record.schema <= Self.schema else {
                result.unreadable += 1
                if let header = Self.decode(Header.self, at: path), header.schema > Self.schema {
                    result.newer.insert(key)
                } else {
                    result.broken.insert(key)
                }
                continue
            }
            // The name must be the record's own key: a record copied under
            // another name would otherwise be written back under its key.
            guard record.id == key else {
                result.unreadable += 1
                continue
            }
            result.records.append(record)
        }
        result.records.sort {
            if ($0.removedSince == nil) != ($1.removedSince == nil) { return $0.removedSince == nil }
            return $0.app.name.localizedStandardCompare($1.app.name) == .orderedAscending
        }
        return result
    }

    /// The record of one app, when there is one.
    public func record(for app: AppIdentity) -> AppLedgerRecord? {
        guard let record = Self.decode(AppLedgerRecord.self, at: recordsDirectory + "/" + Self.key(for: app) + ".json"),
              record.schema <= Self.schema, record.app.path == app.path else { return nil }
        return record
    }

    /// The ledger's own state; `nil` before the first run.
    public func state() -> LedgerState? {
        Self.decode(LedgerState.self, at: directory + "/state.json").flatMap { $0.schema <= Self.schema ? $0 : nil }
    }

    /// Whether a newer version wrote the ledger's state. An older program
    /// then leaves the whole ledger alone.
    public func stateIsNewer() -> Bool {
        struct Header: Decodable { var schema: Int }
        return Self.decode(Header.self, at: directory + "/state.json").map { $0.schema > Self.schema } ?? false
    }

    /// Who keeps the ledger up to date — each writes a status file of its own.
    public enum Keeper: String, Sendable, CaseIterable {
        /// The LaunchKeeper app's per-user service.
        case service = "agent"
        /// `launchkeeper ledger watch` in a terminal.
        case terminal = "watch"
    }

    /// What a watching process last said about itself; `nil` when none
    /// runs — a process that ends takes its status with it.
    /// - Parameter keeper: Whose status.
    public func agentStatus(of keeper: Keeper = .service) -> LedgerAgentStatus? {
        Self.decode(LedgerAgentStatus.self, at: directory + "/" + keeper.rawValue + ".json")
    }

    // MARK: - write

    /// Writes a record.
    /// - Returns: `nil`, or why nothing was written.
    @discardableResult
    public func save(_ record: AppLedgerRecord) -> String? {
        write(record, to: recordsDirectory, name: record.id + ".json")
    }

    /// Deletes a record's file.
    /// - Returns: `nil`, or why it is still there.
    @discardableResult
    public func remove(_ record: AppLedgerRecord) -> String? {
        guard euid() != 0 else { return "ledger: not written as root" }
        let path = recordsDirectory + "/" + record.id + ".json"
        guard unlink(path) == 0 || errno == ENOENT else { return "ledger: \(String(cString: strerror(errno)))" }
        return nil
    }

    /// Writes the ledger's state.
    @discardableResult
    public func save(_ state: LedgerState) -> String? { write(state, to: directory, name: "state.json") }

    /// Writes a watching process's status.
    /// - Parameters:
    ///   - status: The status.
    ///   - keeper: Whose status.
    @discardableResult
    public func save(_ status: LedgerAgentStatus, of keeper: Keeper = .service) -> String? {
        write(status, to: directory, name: keeper.rawValue + ".json")
    }

    /// Removes this process's status — its last act when it ends.
    /// - Parameter keeper: Whose status.
    public func removeStatus(of keeper: Keeper = .service) {
        guard euid() != 0 else { return }
        // Only its own: a second `ledger watch` shares the file, and the
        // one that ends first must not take the other's status away.
        if let status = agentStatus(of: keeper), status.pid != getpid() { return }
        unlink(directory + "/" + keeper.rawValue + ".json")
    }

    /// Why a writer was turned away while another one works.
    public static let busy = "ledger: another update is running"

    /// Runs `body` while holding the ledger's lock.
    /// - Parameter body: The work; runs at most once.
    /// - Returns: `body`'s result, or `nil` when another process holds the
    ///   lock or the directory cannot be used — `reason` then says which.
    public func withLock<T>(_ body: () -> T) -> (value: T?, reason: String?) {
        guard euid() != 0 else { return (nil, "ledger: not written as root") }
        if let failure = prepare(directory) ?? prepare(recordsDirectory) { return (nil, failure) }
        let fd = open(directory + "/.lock", O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return (nil, "ledger: lock: \(String(cString: strerror(errno)))") }
        defer { close(fd) }
        guard flock(fd, LOCK_EX | LOCK_NB) == 0 else { return (nil, Self.busy) }
        defer { flock(fd, LOCK_UN) }
        sweep()
        return (body(), nil)
    }

    /// Removes temporary files a writer left when it was stopped between
    /// writing and renaming. Called with the lock held: no writer is at work.
    private func sweep() {
        for folder in [directory, recordsDirectory] {
            for name in (try? FileManager.default.contentsOfDirectory(atPath: folder)) ?? []
            where name.hasPrefix(".") && name.hasSuffix(".tmp") {
                unlink(folder + "/" + name)
            }
        }
    }

    /// Encodes a value and puts it in place of `name` by renaming a
    /// finished file: readers never see a half-written one.
    private func write<T: Encodable>(_ value: T, to folder: String, name: String) -> String? {
        guard euid() != 0 else { return "ledger: not written as root" }
        if let failure = prepare(directory) ?? prepare(folder) { return failure }
        guard let data = try? Self.encoder.encode(value) else { return "ledger: \(name) could not be encoded" }
        let temporary = folder + "/." + name + ".\(getpid()).tmp"
        unlink(temporary)
        // O_EXCL: the file is ours and new — a link planted under the name is not written through.
        let fd = open(temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return "ledger: \(String(cString: strerror(errno)))" }
        let written = data.withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) }
        // On disk before it takes the record's place: after a power cut
        // the name must not point at an empty file.
        fsync(fd)
        close(fd)
        guard written == data.count else {
            unlink(temporary)
            return "ledger: short write"
        }
        guard rename(temporary, folder + "/" + name) == 0 else {
            let why = String(cString: strerror(errno))
            unlink(temporary)
            return "ledger: \(why)"
        }
        return nil
    }

    /// Makes sure `path` is a real directory of this user, closed to others.
    private func prepare(_ path: String) -> String? {
        do {
            try FileManager.default.createDirectory(atPath: path, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
        } catch { return "ledger: \(error.localizedDescription)" }
        var info = stat()
        guard lstat(path, &info) == 0, info.st_mode & S_IFMT == S_IFDIR else { return "ledger: \(path) is not a directory" }
        guard info.st_uid == euid() else { return "ledger: \(path) belongs to another user" }
        if info.st_mode & 0o777 != 0o700 { chmod(path, 0o700) }
        return nil
    }

    /// Reads and decodes one file: a regular file under `fileLimit`, never
    /// through a link, never waiting for a pipe.
    private static func decode<T: Decodable>(_ type: T.Type, at path: String) -> T? {
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_size <= fileLimit,
              let data = try? handle.readToEnd() else { return nil }
        return try? decoder.decode(type, from: data)
    }

    private static var encoder: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes, .prettyPrinted]
        return encoder
    }

    private static var decoder: JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return decoder
    }
}

/// Brings the kept ledger up to date with what is on disk.
///
/// Read-only outside the ledger's own directory. One run looks at every
/// installed app with the rules of `AppAttribution`, folds the result into
/// the records and writes only the records that changed.
public struct LedgerUpdater {
    /// Where the ledger is kept.
    public var store: LedgerStore
    /// Where "/" is.
    public var disk: DiskView
    /// The clock.
    public var now: () -> Date
    /// The installed apps, with their signatures.
    public var apps: () -> [AppIdentity]
    /// What the rules tie to an app, given the other installed apps.
    public var attribution: (_ app: AppIdentity, _ others: [AppIdentity]) -> [LedgerEntry]
    /// Whether `attribution` looks into other apps' containers (it does
    /// only with Full Disk Access). A run that does not leaves alone what
    /// only a container's metadata proves.
    public var containersInspected = true

    /// Two runs further apart than this did not watch what happened in
    /// between: an app that turns up then is recorded without `sawInstall`.
    public static let closeRuns: TimeInterval = 36 * 3600

    /// Creates an updater.
    /// - Parameters:
    ///   - store: Where the ledger is kept.
    ///   - disk: Where "/" is.
    ///   - now: The clock.
    ///   - apps: The installed apps, with their signatures.
    ///   - attribution: What the rules tie to an app, given the other installed apps.
    public init(store: LedgerStore, disk: DiskView = DiskView(), now: @escaping () -> Date = Date.init,
                apps: @escaping () -> [AppIdentity],
                attribution: @escaping (_ app: AppIdentity, _ others: [AppIdentity]) -> [LedgerEntry]) {
        self.store = store
        self.disk = disk
        self.now = now
        self.apps = apps
        self.attribution = attribution
    }

    /// The updater for the live system, for ONE run: whether other apps'
    /// containers may be opened is asked once, here. A process that runs
    /// for long makes a new updater per run.
    /// - Parameters:
    ///   - home: The user's home.
    ///   - custom: Further folders the user protects.
    /// - Returns: An updater that reads the real application and library folders.
    public static func live(home: String = NSHomeDirectory(), custom: [String] = []) -> LedgerUpdater {
        // Other apps' containers are opened only with Full Disk Access —
        // without it macOS may ask the user.
        let inspect = FullDiskAccess.status(home: home) == .granted
        var updater = LedgerUpdater(store: LedgerStore(home: home),
                                    apps: { InstalledApps.list(home: home).map { $0.resolvingSignature() } },
                                    attribution: { app, others in
                                        AppAttribution(home: home, exclusions: LedgerExclusions(home: home, custom: custom),
                                                       others: others, inspectContainers: inspect).entries(for: app)
                                    })
        updater.containersInspected = inspect
        return updater
    }

    /// One run.
    /// - Returns: What it did; `skipped` is set when it did nothing.
    @discardableResult
    public func update() -> LedgerUpdateSummary {
        let locked = store.withLock { run() }
        if let summary = locked.value { return summary }
        var summary = LedgerUpdateSummary()
        summary.skipped = locked.reason
        return summary
    }

    private func run() -> LedgerUpdateSummary {
        var summary = LedgerUpdateSummary()
        summary.containersInspected = containersInspected
        // Whole seconds: a date must survive being written and read back,
        // or every record would differ from its file.
        let now = Date(timeIntervalSince1970: self.now().timeIntervalSince1970.rounded(.down))
        // A ledger a newer version keeps, or one that cannot be read, is
        // left alone as a whole: every app would look new, and writing
        // would replace its history.
        guard !store.stateIsNewer() else {
            summary.skipped = "ledger: kept by a newer version of launchkeeper — nothing written"
            return summary
        }
        let contents = store.contents()
        if let failure = contents.failure {
            summary.skipped = failure
            return summary
        }
        let state = store.state()
        let installed = apps()
        // A last run "in the future" is a clock that was set back — not close.
        let close = state.map { (0...Self.closeRuns).contains(now.timeIntervalSince($0.lastUpdate)) } ?? false
        let exists: (String) -> Bool = { Self.exists(disk.disk($0)) }
        let same: (String, String) -> Bool = { $0.caseInsensitiveCompare($1) == .orderedSame }
        var byKey = Dictionary(contents.records.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let knownIdentifiers = Set(contents.records.map { $0.app.bundleIdentifier.lowercased() })
        let knownPaths = Set(contents.records.map(\.app.path))
        let installedPaths = Set(installed.map(\.path))
        summary.apps = installed.count

        // Nothing is written before every record is worked out: what an
        // installed app is tied to decides how far a removed app's
        // leftovers are still trusted.
        var changes: [(old: AppLedgerRecord?, new: AppLedgerRecord)] = []
        var obsolete: [AppLedgerRecord] = []
        // New key → the record a moved app brought along from its old path.
        var adoptedFrom: [String: AppLedgerRecord] = [:]
        var leftBehind: [(old: AppLedgerRecord, new: AppLedgerRecord)] = []

        for app in installed {
            let key = LedgerStore.key(for: app)
            // A newer version's record: not ours to replace.
            if contents.newer.contains(key) { continue }
            var old = byKey.removeValue(forKey: key)
            var adopted = false
            if old == nil {
                // The app moved: its record lies under the old path's key.
                // Only when that is the one candidate — with two, nobody
                // can say which history is this bundle's.
                // A bundle renamed only in case still "exists" under its
                // old name on a volume that does not tell case apart.
                let candidates = byKey.values.filter {
                    same($0.app.bundleIdentifier, app.bundleIdentifier) && !installedPaths.contains($0.app.path)
                        && (!exists($0.app.path) || same($0.app.path, app.path))
                }
                if candidates.count == 1, let moved = candidates.first {
                    byKey.removeValue(forKey: moved.id)
                    adoptedFrom[key] = moved
                    old = moved
                    adopted = true
                }
            }
            let found = attribution(app, installed.filter { $0.path != app.path })
            // "The installation was seen" only for an app the ledger has
            // never met — not for one whose record was lost, that moved,
            // or that only changed its identifier in place. With any
            // unreadable file in the ledger nobody can say "never met".
            let saw = close && old == nil && !knownIdentifiers.contains(app.bundleIdentifier.lowercased())
                && !knownPaths.contains(app.path) && contents.unreadable == 0
            let record = LedgerMerge.installed(previous: old, app: app, found: found, sawInstall: saw, now: now,
                                               containersInspected: containersInspected, exists: exists)
            if old == nil { summary.newApps += 1 }
            count(record, since: now, isNew: old == nil, into: &summary)
            changes.append((adopted ? nil : old, record))
        }

        for old in byKey.values.sorted(by: { $0.id < $1.id }) {
            let record: AppLedgerRecord?
            if installedPaths.contains(old.app.path) {
                // Another app has taken the path (another identifier,
                // another key): the old app is gone, whatever lies there.
                record = LedgerMerge.superseded(previous: old, now: now, exists: exists)
            } else if exists(old.app.path) {
                // Not in the list but still there (a folder that could not
                // be read just now): leave the record alone.
                summary.entries += old.existing.count
                continue
            } else if installed.contains(where: { same($0.bundleIdentifier, old.app.bundleIdentifier) }) {
                // The app lives on elsewhere and that bundle has a record
                // of its own: this one says nothing more.
                record = nil
            } else {
                record = LedgerMerge.removed(previous: old, now: now, exists: exists)
            }
            if let record { leftBehind.append((old, record)) } else { obsolete.append(old) }
        }

        // What an installed app is tied to is no longer only the removed app's.
        let claimed = Set(changes.flatMap { $0.new.existing.map(\.entry.path) })
        for (old, record) in leftBehind {
            let record = LedgerMerge.contested(record, by: claimed, now: now)
            summary.removedApps += 1
            count(record, since: now, isNew: false, into: &summary)
            changes.append((old, record))
        }

        var failed: Set<String> = []
        for change in changes where change.new != change.old {
            let failure = store.save(change.new)
            if failure != nil { failed.insert(change.new.id) }
            note(failure, into: &summary)
        }
        // A moved app's old file goes only once the record under the new
        // key is really there — otherwise the history would be gone.
        for (key, record) in adoptedFrom.sorted(by: { $0.key < $1.key }) where !failed.contains(key) {
            note(store.remove(record), into: &summary)
        }
        for record in obsolete { note(store.remove(record), into: &summary) }

        let finished = LedgerState(started: state?.started ?? now, lastUpdate: now, summary: summary)
        if let failure = store.save(finished) { summary.failures.append(failure) }
        return summary
    }

    /// Whether a path is there, erring on the side of "yes": only a clear
    /// "no such file" counts as gone. A folder that cannot be read just
    /// now (no permission, a volume that hangs) must not make every app
    /// below it look removed.
    /// - Parameter path: The path on disk (already mapped).
    static func exists(_ path: String) -> Bool {
        var info = stat()
        if lstat(path, &info) == 0 { return true }
        return errno != ENOENT && errno != ENOTDIR
    }

    /// Adds a record's numbers to the summary.
    private func count(_ record: AppLedgerRecord, since now: Date, isNew: Bool, into summary: inout LedgerUpdateSummary) {
        summary.entries += record.existing.count
        summary.goneEntries += record.entries.filter { $0.goneSince == now }.count
        if !isNew { summary.newEntries += record.entries.filter { !$0.initial && $0.entry.firstSeen == now }.count }
    }

    /// Counts a write; keeps the failure when there was one.
    private func note(_ failure: String?, into summary: inout LedgerUpdateSummary) {
        if let failure { summary.failures.append(failure) } else { summary.written += 1 }
    }
}
