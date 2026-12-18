import Foundation
#if canImport(Darwin)
import Darwin
#endif

// V0.19 — how launchkeeper's long-lived processes (the ledger, the autostart
// watch) keep small JSON files in the user's Application Support folder.
// Taken out of the ledger's store (V0.18) so that a second store does not
// grow a second, slightly different copy of the same precautions.

/// Reads and writes small JSON state files of one user: only as that user,
/// only in a directory that is really theirs, never through a link, and
/// never a half-written file.
struct StateFiles: Sendable {
    /// Prefix of every failure text ("ledger", "watch").
    var label: String
    /// The effective user id; a seam for tests.
    var euid: @Sendable () -> uid_t = { geteuid() }

    /// Makes sure `path` is a real directory of this user, closed to others.
    /// - Returns: `nil`, or why the directory cannot be used.
    func prepare(_ path: String) -> String? {
        do {
            try FileManager.default.createDirectory(atPath: path, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
        } catch { return "\(label): \(error.localizedDescription)" }
        var info = stat()
        guard lstat(path, &info) == 0, info.st_mode & S_IFMT == S_IFDIR else { return "\(label): \(path) is not a directory" }
        guard info.st_uid == euid() else { return "\(label): \(path) belongs to another user" }
        if info.st_mode & 0o777 != 0o700 { chmod(path, 0o700) }
        return nil
    }

    /// Encodes a value and puts it in place of `name` by renaming a
    /// finished file: readers never see a half-written one.
    /// - Parameters:
    ///   - value: What to write.
    ///   - folders: The directories from the store's root down to the one
    ///     that takes the file; each is prepared.
    ///   - name: The file's name.
    /// - Returns: `nil`, or why nothing was written.
    func write<T: Encodable>(_ value: T, in folders: [String], name: String) -> String? {
        guard euid() != 0 else { return "\(label): not written as root" }
        for folder in folders { if let failure = prepare(folder) { return failure } }
        guard let folder = folders.last, let data = try? Self.encoder.encode(value) else {
            return "\(label): \(name) could not be encoded"
        }
        let temporary = folder + "/." + name + ".\(getpid()).tmp"
        unlink(temporary)
        // O_EXCL: the file is ours and new — a link planted under the name is not written through.
        let fd = open(temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return "\(label): \(String(cString: strerror(errno)))" }
        let written = data.withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) }
        // On disk before it takes the old file's place: after a power cut
        // the name must not point at an empty file.
        fsync(fd)
        close(fd)
        guard written == data.count else {
            unlink(temporary)
            return "\(label): short write"
        }
        guard rename(temporary, folder + "/" + name) == 0 else {
            let why = String(cString: strerror(errno))
            unlink(temporary)
            return "\(label): \(why)"
        }
        return nil
    }

    /// Reads and decodes one file: a regular file of at most `limit` bytes,
    /// never through a link, never waiting for a pipe.
    static func decode<T: Decodable>(_ type: T.Type, at path: String, limit: Int) -> T? {
        contents(atPath: path, limit: limit).flatMap { try? decoder.decode(type, from: $0) }
    }

    /// The bytes of one file: a regular file of at most `limit` bytes,
    /// never through a link, never waiting for a pipe.
    static func contents(atPath path: String, limit: Int) -> Data? {
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_size <= limit else { return nil }
        return try? handle.readToEnd()
    }

    /// Removes temporary files a writer left when it was stopped between
    /// writing and renaming. Only safe while no writer is at work.
    static func sweep(_ folder: String) {
        for name in (try? FileManager.default.contentsOfDirectory(atPath: folder)) ?? []
        where name.hasPrefix(".") && name.hasSuffix(".tmp") {
            unlink(folder + "/" + name)
        }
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

/// Whether a process a status file names is still the one that wrote it.
public enum ProcessCheck {
    /// Whether a process exists under this id that started no later than
    /// `started` — a process id is handed out again once its owner is gone.
    /// - Parameters:
    ///   - pid: The process id from a status file.
    ///   - started: When the process said it started.
    /// - Returns: `false` when there is no such process, or a younger one.
    public static func exists(pid: Int32, started: Date) -> Bool {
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
