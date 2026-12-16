import Foundation

// V0.16 — how much a quarantine entry holds, and when it is old enough to
// be suggested for deletion. Both only describe: nothing here deletes, and
// nothing is ever deleted because of its age alone — `quarantine purge`
// stays the one real deletion, per entry, asked for by the user.

/// What an entry takes up on disk.
public struct EntrySize: Codable, Equatable, Sendable {
    /// Bytes allocated on disk (blocks, not logical lengths) — what a purge frees, at most:
    /// files that share their blocks (APFS clones) are counted in full.
    public var bytes: Int64
    /// Everything that is not a directory: files, links, sockets.
    public var files: Int
    /// `false` when part of the tree could not be read or a limit was
    /// reached — `bytes` and `files` are then a lower bound ("at least").
    public var complete: Bool

    /// Creates a size.
    public init(bytes: Int64, files: Int, complete: Bool) {
        self.bytes = bytes; self.files = files; self.complete = complete
    }

    /// Nothing, measured completely.
    public static let zero = EntrySize(bytes: 0, files: 0, complete: true)

    /// The sum of two sizes; a lower bound as soon as one of them is. Never
    /// traps: a sum beyond what fits stays at the largest value, as a lower bound.
    public static func + (left: EntrySize, right: EntrySize) -> EntrySize {
        let bytes = left.bytes.addingReportingOverflow(right.bytes)
        let files = left.files.addingReportingOverflow(right.files)
        return EntrySize(bytes: bytes.overflow ? .max : bytes.partialValue,
                         files: files.overflow ? .max : files.partialValue,
                         complete: left.complete && right.complete && !bytes.overflow && !files.overflow)
    }

    /// Adds the blocks of one file or folder as its volume reports them.
    /// The number comes from a file system — possibly one a user mounted —
    /// so it is not trusted: negative counts as nothing, and a value that
    /// would overflow turns the size into a lower bound instead of a trap
    /// (the walk also runs in the privileged helper; review 2026-12-15).
    mutating func add(blocks: Int64) {
        let (size, tooLarge) = max(0, blocks).multipliedReportingOverflow(by: 512)
        let (sum, overflow) = bytes.addingReportingOverflow(tooLarge ? 0 : size)
        if tooLarge || overflow { complete = false; return }
        bytes = sum
    }
}

/// Measures a directory tree without following a single link.
///
/// Written for the privileged helper as much as for the user: a quarantined
/// directory keeps its owner, so inside the root-owned quarantine a user can
/// still swap one of their own folders for a link. The walk therefore opens
/// every directory relative to its parent with `O_NOFOLLOW` and reads sizes
/// with `fstatat(AT_SYMLINK_NOFOLLOW)` — a link is counted as a link and
/// never entered, whoever runs the walk.
public enum DiskUsage {
    /// More nodes than this and the measurement stops as "at least".
    public static let defaultNodeLimit = 500_000
    /// Nested deeper than this is not entered (one open descriptor per level).
    public static let depthLimit = 96

    private struct FileID: Hashable { var device: dev_t; var inode: ino_t }

    private struct Walk {
        var size = EntrySize.zero
        var nodes = 0
        var limit: Int
        var device: dev_t
        var deadline: Date?
        var hardLinks = Set<FileID>()
    }

    /// Measures the tree at `path`, the directory itself included.
    /// - Parameters:
    ///   - path: A directory. A link in its place is not followed.
    ///   - nodeLimit: Upper bound of files and directories looked at.
    ///   - deadline: When to stop at the latest; `nil` sets no limit in time.
    /// - Returns: The size; `complete == false` when anything was unreadable,
    ///   too deep, on another volume, swapped during the walk, or beyond a
    ///   limit. A missing or unopenable `path` is zero and incomplete.
    public static func measure(_ path: String, nodeLimit: Int = defaultNodeLimit, deadline: Date? = nil) -> EntrySize {
        let descriptor = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard descriptor >= 0 else { return EntrySize(bytes: 0, files: 0, complete: false) }
        var info = stat()
        guard fstat(descriptor, &info) == 0 else {
            close(descriptor)
            return EntrySize(bytes: 0, files: 0, complete: false)
        }
        var walk = Walk(limit: max(1, nodeLimit), device: info.st_dev, deadline: deadline)
        walk.nodes = 1
        walk.size.add(blocks: Int64(info.st_blocks))
        descend(descriptor, depth: 0, into: &walk)
        return walk.size
    }

    /// Reads one directory; takes over (and closes) `descriptor`.
    private static func descend(_ descriptor: Int32, depth: Int, into walk: inout Walk) {
        guard let directory = fdopendir(descriptor) else {
            close(descriptor)
            walk.size.complete = false
            return
        }
        defer { closedir(directory) }
        while true {
            // `readdir` answers nil for "no more" and for an error alike.
            errno = 0
            guard let entry = readdir(directory) else {
                if errno != 0 { walk.size.complete = false }
                return
            }
            let name = withUnsafeBytes(of: &entry.pointee.d_name) {
                String(cString: $0.baseAddress!.assumingMemoryBound(to: CChar.self))
            }
            if name == "." || name == ".." { continue }
            guard walk.nodes < walk.limit else { walk.size.complete = false; return }
            // The clock is read every 256 nodes — often enough for a deadline in seconds.
            if let deadline = walk.deadline, walk.nodes & 0xFF == 0, Date() >= deadline {
                walk.limit = 0
                walk.size.complete = false
                return
            }
            walk.nodes += 1
            var info = stat()
            guard fstatat(descriptor, name, &info, AT_SYMLINK_NOFOLLOW) == 0 else {
                walk.size.complete = false
                continue
            }
            let isDirectory = (info.st_mode & S_IFMT) == S_IFDIR
            if !isDirectory {
                // A file with several names is one file: count its blocks once.
                if info.st_nlink > 1,
                   !walk.hardLinks.insert(FileID(device: info.st_dev, inode: info.st_ino)).inserted { continue }
                walk.size.add(blocks: Int64(info.st_blocks))
                walk.size.files += 1
                continue
            }
            // Another volume mounted inside is not part of the entry — not
            // even with the blocks its root reports.
            guard info.st_dev == walk.device else { walk.size.complete = false; continue }
            walk.size.add(blocks: Int64(info.st_blocks))
            guard depth + 1 < depthLimit else { walk.size.complete = false; continue }
            let child = openat(descriptor, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            guard child >= 0 else { walk.size.complete = false; continue }
            // Between the look and the open the name may have been given to
            // another folder (or a volume mounted on it): enter only what
            // was looked at.
            var opened = stat()
            guard fstat(child, &opened) == 0, opened.st_dev == info.st_dev, opened.st_ino == info.st_ino else {
                close(child)
                walk.size.complete = false
                continue
            }
            descend(child, depth: depth + 1, into: &walk)
        }
    }
}

extension QuarantineStore {
    /// What one entry takes up on disk — its whole folder: the moved files,
    /// the receipt copies and the manifest.
    /// - Parameters:
    ///   - name: The entry's name.
    ///   - nodeLimit: See `DiskUsage.measure`.
    /// - Returns: The size, or `nil` for a name that is not an entry's.
    ///   - deadline: See `DiskUsage.measure`.
    public func size(of name: String, nodeLimit: Int = DiskUsage.defaultNodeLimit, deadline: Date? = nil) -> EntrySize? {
        guard Self.isValidName(name) else { return nil }
        return DiskUsage.measure(directory(name), nodeLimit: nodeLimit, deadline: deadline)
    }

    /// The size of every listed entry, by name.
    /// - Parameters:
    ///   - nodeLimit: Per entry — see `DiskUsage.measure`.
    ///   - deadline: For all entries together; what is not reached by then
    ///     comes back as zero and incomplete.
    public func sizes(nodeLimit: Int = DiskUsage.defaultNodeLimit, deadline: Date? = nil) -> [String: EntrySize] {
        var result: [String: EntrySize] = [:]
        for entry in list() {
            if let deadline, Date() >= deadline {
                result[entry.name] = EntrySize(bytes: 0, files: 0, complete: false)
            } else {
                result[entry.name] = size(of: entry.name, nodeLimit: nodeLimit, deadline: deadline)
            }
        }
        return result
    }
}

extension QuarantineManifest {
    /// When the entry was made: `createdAt`, or the timestamp its name starts with.
    public var created: Date? {
        if let date = ISO8601DateFormatter().date(from: createdAt) { return date }
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(identifier: "UTC")
        formatter.dateFormat = "yyyy-MM-dd-HHmmss"
        return formatter.date(from: String(name.prefix(17)))
    }

    /// Whole days since the entry was made; `nil` when its date cannot be read.
    public func ageInDays(now: Date = Date()) -> Int? {
        guard let created else { return nil }
        return max(0, Int(now.timeIntervalSince(created) / 86_400))
    }

    /// `true` when the entry is old enough to be suggested for deletion.
    ///
    /// Never for a run that is still "planned" (it may be in progress), for
    /// a restored entry (it holds nothing) or for an entry without a
    /// readable date — when in doubt, nothing is suggested.
    /// - Parameters:
    ///   - days: The threshold; `0` or less suggests nothing.
    ///   - now: The clock.
    public func isDue(afterDays days: Int, now: Date = Date()) -> Bool {
        guard days > 0, status != "planned", status != "restored", let age = ageInDays(now: now) else { return false }
        return age >= days
    }
}

/// After how many days a quarantine entry is suggested for deletion — one
/// setting for the CLI and the app, kept beside the user's quarantine.
///
/// A suggestion only: nothing is deleted when the time is up.
public struct QuarantineExpiry: Sendable {
    /// Suggested after this many days unless the user chose otherwise.
    public static let defaultDays = 90
    /// The longest threshold that can be set (ten years).
    public static let maximumDays = 3650

    /// The settings file.
    public var path: String
    /// Who runs — a seam for tests; root writes nothing into a home.
    public var euid: @Sendable () -> uid_t = { geteuid() }

    /// Creates the setting for a home.
    public init(home: String = NSHomeDirectory()) {
        path = LaunchKeeperPaths.quarantineSettings(home: home)
    }

    private struct Settings: Codable { var suggestAfterDays: Int }

    /// The threshold in days; `0` = never suggest. A missing or unreadable
    /// file means the default — harmless, since a suggestion deletes nothing.
    public var suggestAfterDays: Int {
        var info = stat()
        guard lstat(path, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_size < 65_536,
              let data = FileManager.default.contents(atPath: path),
              let settings = try? JSONDecoder().decode(Settings.self, from: data),
              (0...Self.maximumDays).contains(settings.suggestAfterDays) else { return Self.defaultDays }
        return settings.suggestAfterDays
    }

    /// Saves the threshold (`0` = never suggest).
    /// - Returns: `nil`, or why it was not saved.
    @discardableResult
    public func setSuggestAfterDays(_ days: Int) -> String? {
        guard euid() != 0 else { return "quarantine settings: not written as root" }
        guard (0...Self.maximumDays).contains(days) else {
            return "quarantine settings: days must be 0…\(Self.maximumDays)"
        }
        do {
            let folder = (path as NSString).deletingLastPathComponent
            try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
            // Atomic: the new file replaces whatever sits at the path — a link is not written through.
            try JSONEncoder().encode(Settings(suggestAfterDays: days))
                .write(to: URL(fileURLWithPath: path), options: .atomic)
        } catch { return "quarantine settings: \(error.localizedDescription)" }
        chmod(path, 0o600)
        return nil
    }
}
