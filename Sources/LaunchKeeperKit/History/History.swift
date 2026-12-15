import Foundation

// V0.15 — the history: what launchkeeper really did, readable by a program.
//
// The audit log (operations.log) stays what it is: one text line for EVERY
// path, dry-runs included, for a human with `tail`. The history is the other
// view: only runs that were asked to change something (`--apply`), one JSON
// object per line, with the fields a list needs — so the app can show a
// history that includes CLI runs, and a restart forgets nothing.
//
// Layout: `~/Library/Application Support/launchkeeper/history/<yyyy-MM>.jsonl`,
// one file per month (UTC). Retention then never rewrites a file: a month
// that is too old is removed as a whole.

/// How a run that was asked to change something ended.
public enum HistoryOutcome: String, Codable, Sendable, CaseIterable {
    /// Executed and verified afterwards.
    case ok
    /// Started, but a step failed or the verification did not see the change.
    case failed
    /// Nothing was changed: a gate, preflight or the user's stop refused it.
    case refused
}

/// One line of the history.
public struct HistoryRecord: Codable, Equatable, Sendable, Identifiable {
    /// Unique per record, so a list can tell two equal-looking lines apart.
    public var id: String
    /// When the run ended.
    public var time: Date
    /// Who ran it: `cli`, `app`, or `helper` (the app's privileged helper —
    /// written by the app, which is told the result).
    public var tool: String
    /// The operation, in the audit log's words: `disable`, `enable`,
    /// `remove`, `uninstall`, `leftovers`, `quarantine-restore`,
    /// `quarantine-purge`, `restore`, `resetbtm`.
    public var action: String
    /// What it was aimed at, as the audit log names it.
    public var target: String
    /// How the run ended.
    public var outcome: HistoryOutcome
    /// The failure or the refusal's reason; `nil` for a success.
    public var detail: String?
    /// The quarantine entry this run created or worked on, when there is one.
    public var quarantine: String?
    /// What a program finds the record by: an inventory entry's stable key,
    /// or `pkg:<id>`, `app:<bundle id>`, `quarantine:<name>` — `nil` when the
    /// run never got as far as knowing its entry.
    public var key: String?

    /// - Parameters:
    ///   - detail: Cut to `HistoryStore.detailLimit` characters — a record
    ///     must stay one short line.
    public init(id: String = UUID().uuidString, time: Date = Date(), tool: String, action: String,
                target: String, outcome: HistoryOutcome, detail: String? = nil, quarantine: String? = nil,
                key: String? = nil) {
        self.id = id
        self.time = time
        self.tool = tool
        self.action = String(action.prefix(HistoryStore.nameLimit))
        self.target = String(target.prefix(HistoryStore.targetLimit))
        self.outcome = outcome
        self.detail = detail.map { String($0.prefix(HistoryStore.detailLimit)) }
        self.quarantine = quarantine.map { String($0.prefix(HistoryStore.nameLimit)) }
        self.key = key.map { String($0.prefix(HistoryStore.targetLimit)) }
    }
}

/// What reading the history found.
public struct HistoryPage: Equatable, Sendable {
    /// Newest first.
    public var records: [HistoryRecord]
    /// Lines that were no history record (a torn write, a foreign edit).
    /// They are skipped, never repaired — the files are append-only. A month
    /// file that could not be read at all (oversized, not a regular file)
    /// counts as one.
    public var unreadableLines: Int
}

/// The history files of one user.
///
/// Appending never throws and never blocks an operation: a lost history line
/// must not break the run it describes. Several writers (CLI, app) are fine —
/// each record is one `write` on a descriptor opened with `O_APPEND`.
public struct HistoryStore: Sendable {
    /// The history directory.
    public var directory: String
    /// Written into every record's `tool`.
    public var tool: String
    /// The effective user id; a seam for tests. Root never writes here.
    public var euid: @Sendable () -> uid_t = { geteuid() }

    /// Longest `detail` kept per record.
    public static let detailLimit = 1000
    /// Longest `target` kept per record.
    public static let targetLimit = 1000
    /// Longest `action` and `quarantine` name kept per record.
    public static let nameLimit = 255
    /// Months kept when nothing else was chosen.
    public static let defaultKeepMonths = 12
    /// A month file larger than this is not read (it is not ours any more).
    public static let fileLimit = 32 * 1024 * 1024

    /// - Parameters:
    ///   - home: The user's home; the directory follows `LaunchKeeperPaths`.
    ///   - tool: `cli`, `app` or `helper`.
    public init(home: String = NSHomeDirectory(), tool: String) {
        self.directory = LaunchKeeperPaths.history(home: home)
        self.tool = tool
    }

    /// A store in an explicit directory (tests).
    public init(directory: String, tool: String) {
        self.directory = directory
        self.tool = tool
    }

    // MARK: - write

    /// Records how a run ended — when it was a real run.
    ///
    /// A dry-run is no history: `apply == false` and a `.planned` status
    /// write nothing.
    /// - Returns: `nil`, or why nothing was written.
    @discardableResult
    public func record(action: String, target: String, status: RemediationStatus, apply: Bool,
                       quarantine: String? = nil, key: String? = nil, time: Date = Date()) -> String? {
        guard apply else { return nil }
        let outcome: HistoryOutcome, detail: String?
        switch status {
        case .planned: return nil
        case .appliedOk: (outcome, detail) = (.ok, nil)
        case .appliedFailed(let why): (outcome, detail) = (.failed, why)
        case .refused(let why): (outcome, detail) = (.refused, why)
        }
        return append(HistoryRecord(time: time, tool: tool, action: action, target: target,
                                    outcome: outcome, detail: detail, quarantine: quarantine, key: key))
    }

    /// Appends one record to its month's file.
    ///
    /// Refuses as root: root keeps no bookkeeping in a user's home, where any
    /// process of that user can swap a directory between check and write
    /// (the rule behind the root-owned tree since V0.12). The directory must
    /// be a real directory of this user, the file a regular file; neither a
    /// link nor a FIFO planted there is followed or waited for.
    /// - Returns: `nil`, or why nothing was written.
    @discardableResult
    public func append(_ record: HistoryRecord) -> String? {
        guard euid() != 0 else { return "history: not written as root" }
        guard var line = try? Self.encoder.encode(record) else { return "history: record could not be encoded" }
        line.append(0x0A)
        if let failure = prepareDirectory() { return failure }
        let path = directory + "/" + Self.fileName(for: record.time)
        let isNewMonth = !FileManager.default.fileExists(atPath: path)
        // O_NONBLOCK: a FIFO in the file's place must not hold the run up.
        let fd = open(path, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return "history: \(String(cString: strerror(errno)))" }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { return "history: not a regular file" }
        let written = line.withUnsafeBytes { write(fd, $0.baseAddress, $0.count) }
        guard written == line.count else {
            // Close the torn line, or it would swallow the next record too.
            if written > 0 { _ = [UInt8(0x0A)].withUnsafeBytes { write(fd, $0.baseAddress, 1) } }
            return "history: short write"
        }
        // A new month is the cheap moment to let an old one go.
        if isNewMonth { prune(now: record.time) }
        return nil
    }

    // MARK: - read

    /// The records between two moments, newest first.
    /// - Parameters:
    ///   - since: Oldest moment wanted; `nil` reads everything kept.
    ///   - until: Newest moment wanted; `nil` means now and later.
    public func read(since: Date? = nil, until: Date? = nil) -> HistoryPage {
        var records: [HistoryRecord] = []
        var unreadable = 0
        let decoder = Self.decoder
        let firstMonth = since.map(Self.month(of:))
        let lastMonth = until.map(Self.month(of:))
        for month in months() {
            if let firstMonth, month < firstMonth { continue }
            if let lastMonth, month > lastMonth { continue }
            let path = directory + "/" + month + ".jsonl"
            guard let data = Self.contents(of: path) else {
                unreadable += 1
                continue
            }
            for line in data.split(separator: 0x0A, omittingEmptySubsequences: true) {
                guard let record = try? decoder.decode(HistoryRecord.self, from: line) else {
                    unreadable += 1
                    continue
                }
                if let since, record.time < since { continue }
                if let until, record.time > until { continue }
                records.append(record)
            }
        }
        // Stable: equal times keep the order they were written in, reversed.
        let ordered = records.enumerated().sorted {
            $0.element.time != $1.element.time ? $0.element.time > $1.element.time : $0.offset > $1.offset
        }.map(\.element)
        return HistoryPage(records: ordered, unreadableLines: unreadable)
    }

    /// The months that have a file, oldest first, as `yyyy-MM`.
    public func months() -> [String] {
        let names = (try? FileManager.default.contentsOfDirectory(atPath: directory)) ?? []
        return names.compactMap { name -> String? in
            guard name.hasSuffix(".jsonl") else { return nil }
            let month = String(name.dropLast(6))
            return Self.isMonth(month) ? month : nil
        }.sorted()
    }

    // MARK: - retention

    /// How many months are kept; `0` keeps everything.
    ///
    /// Read from `settings.json` in the history directory, so the CLI and the
    /// app share one answer. Anything unreadable means the default.
    public var keepMonths: Int {
        if case .value(let months) = storedRetention { return months }
        return Self.defaultKeepMonths
    }

    /// What `settings.json` says. "Unreadable" is kept apart from "none":
    /// a broken file may have said "keep everything", so nothing is removed
    /// on its account.
    private enum StoredRetention { case none, value(Int), unreadable }

    private var storedRetention: StoredRetention {
        var info = stat()
        guard lstat(settingsPath, &info) == 0 else { return .none }
        guard let data = Self.contents(of: settingsPath),
              let settings = try? JSONDecoder().decode(Settings.self, from: data),
              (0...1200).contains(settings.keepMonths) else { return .unreadable }
        return .value(settings.keepMonths)
    }

    /// Chooses how many months are kept (`0` = everything) and lets go of
    /// what is older right away.
    /// - Returns: `nil`, or why the choice was not saved.
    @discardableResult
    public func setKeepMonths(_ months: Int, now: Date = Date()) -> String? {
        guard euid() != 0 else { return "history: not written as root" }
        guard (0...1200).contains(months) else { return "history: months must be 0…1200" }
        if let failure = prepareDirectory() { return failure }
        do {
            try JSONEncoder().encode(Settings(keepMonths: months))
                .write(to: URL(fileURLWithPath: settingsPath), options: .atomic)
        } catch { return "history: \(error.localizedDescription)" }
        chmod(settingsPath, 0o600)
        prune(now: now)
        return nil
    }

    /// The months a retention of `months` would remove right now — for
    /// asking before a shorter retention deletes them.
    /// - Returns: The months, oldest first; empty for `0` (keep everything).
    public func monthsRemoved(byKeeping months: Int, now: Date = Date()) -> [String] {
        guard months > 0, let cutoff = Self.cutoff(keeping: months, now: now) else { return [] }
        return self.months().filter { $0 < cutoff }
    }

    /// Removes the month files older than the retention allows.
    ///
    /// With `keepMonths == 12` in December 2026, January 2026 and later stay.
    /// Only regular files named `<yyyy-MM>.jsonl` are touched. A settings
    /// file that exists but cannot be read removes nothing.
    /// - Returns: The months removed.
    @discardableResult
    public func prune(now: Date = Date()) -> [String] {
        let keep: Int
        switch storedRetention {
        case .unreadable: return []
        case .none: keep = Self.defaultKeepMonths
        case .value(let months): keep = months
        }
        guard keep > 0, euid() != 0, let cutoff = Self.cutoff(keeping: keep, now: now) else { return [] }
        var removed: [String] = []
        for month in months() where month < cutoff {
            let path = directory + "/" + month + ".jsonl"
            var info = stat()
            guard lstat(path, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { continue }
            if unlink(path) == 0 { removed.append(month) }
        }
        return removed
    }

    // MARK: - pieces

    private struct Settings: Codable { var keepMonths: Int }

    private var settingsPath: String { directory + "/settings.json" }

    /// The oldest month a retention keeps, as `yyyy-MM`.
    private static func cutoff(keeping months: Int, now: Date) -> String? {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC")!
        return calendar.date(byAdding: .month, value: -(months - 1), to: now).map(month(of:))
    }

    /// Creates the history directory when missing and makes sure it is what
    /// it should be: a real directory (no link) of this user, closed to others.
    /// - Returns: `nil`, or why nothing may be written there.
    private func prepareDirectory() -> String? {
        do {
            try FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
        } catch { return "history: \(error.localizedDescription)" }
        var info = stat()
        guard lstat(directory, &info) == 0, info.st_mode & S_IFMT == S_IFDIR else {
            return "history: \(directory) is not a directory"
        }
        guard info.st_uid == euid() else { return "history: \(directory) belongs to another user" }
        if info.st_mode & 0o777 != 0o700 { chmod(directory, 0o700) }
        return nil
    }

    /// The file a record of that moment belongs to.
    static func fileName(for time: Date) -> String { month(of: time) + ".jsonl" }

    /// `yyyy-MM` in UTC.
    static func month(of time: Date) -> String {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC")!
        let parts = calendar.dateComponents([.year, .month], from: time)
        return String(format: "%04d-%02d", parts.year ?? 0, parts.month ?? 0)
    }

    private static func isMonth(_ text: String) -> Bool {
        let bytes = Array(text.utf8)
        guard bytes.count == 7, bytes[4] == UInt8(ascii: "-") else { return false }
        return bytes.enumerated().allSatisfy { $0.offset == 4 || ($0.element >= 0x30 && $0.element <= 0x39) }
    }

    /// A regular file's contents — no link followed, nothing oversized read.
    private static func contents(of path: String) -> Data? {
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_size <= fileLimit else { return nil }
        return try? handle.readToEnd()
    }

    private static var encoder: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        // One line per record: no pretty printing; sorted keys keep it diffable.
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return encoder
    }

    private static var decoder: JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return decoder
    }
}
