import Foundation
#if canImport(Darwin)
import Darwin
#endif

// V0.14 — preflight: look at a plan before it runs and say which step
// cannot work, and why. Until now a plan was executed to find out: on
// 2026-11-01 one run produced 26 failed moves and 40 empty quarantine
// entries, all for the same reason (containers of other apps without Full
// Disk Access). The check changes nothing on disk: it reads file status,
// flags and permissions, lists directories and asks launchd whether a job
// is loaded. Engines run it on every plan; a dry-run shows the findings,
// `--apply` refuses a plan with a blocking finding before the first step —
// and before a quarantine entry exists.

/// What preflight found for one step of a plan.
public enum PreflightFinding: Equatable, Sendable, Codable {
    /// Nothing stands in the way (as far as a check without side effects can tell).
    case ok
    /// The path the step works on is not there anymore — nothing to do.
    case gone(path: String)
    /// macOS privacy protection (TCC) keeps this process out of `path`;
    /// Full Disk Access for the app or the terminal lifts it.
    case needsFullDiskAccess(path: String)
    /// The step runs as the user, but `path` can only be changed by root.
    case needsRoot(path: String)
    /// `path` carries an immutable or append-only flag (`chflags uchg`,
    /// `schg`, …) — not even root moves or deletes it before the flag is gone.
    case immutable(path: String)
    /// The step takes away the plist of a job launchd still has loaded
    /// (`target`, e.g. "gui/501/com.vendor.agent"). The step works, the job
    /// keeps running until logout or restart — a warning, not a blocker.
    case serviceStillLoaded(target: String)

    /// `true` when the step cannot succeed and the plan must not start.
    public var blocks: Bool {
        switch self {
        case .ok, .serviceStillLoaded: return false
        case .gone, .needsFullDiskAccess, .needsRoot, .immutable: return true
        }
    }

    /// The finding in the CLI's words; `nil` for `.ok`.
    public var text: String? {
        switch self {
        case .ok: return nil
        case .gone(let path): return "already gone: \(path) — nothing to do (scan again)"
        case .needsFullDiskAccess(let path):
            return "needs Full Disk Access: macOS does not let this process move or change \(path)"
        case .needsRoot(let path): return "needs root: \(path) cannot be changed as this user"
        case .immutable(let path):
            return "locked: \(path) carries an immutable flag that stops this step — unlock it first "
                + "(chflags nouchg, or noschg as root)"
        case .serviceStillLoaded(let target):
            return "still loaded: \(target) keeps running until logout — unload it first (launchkeeper disable)"
        }
    }
}

/// Preflight's answer for a whole plan.
public struct PreflightReport: Equatable, Sendable, Codable {
    /// One finding per plan step, in plan order.
    public var findings: [PreflightFinding]

    /// Creates a report.
    /// - Parameter findings: One finding per plan step, in plan order.
    public init(findings: [PreflightFinding]) { self.findings = findings }

    /// `true` when no step is blocked.
    public var isRunnable: Bool { !findings.contains(where: \.blocks) }

    /// The first blocking finding, with its 1-based step number.
    public var firstBlocker: (step: Int, finding: PreflightFinding)? {
        findings.enumerated().first(where: { $0.element.blocks }).map { ($0.offset + 1, $0.element) }
    }

    /// `true` when any step is kept out by macOS privacy protection.
    public var needsFullDiskAccess: Bool {
        findings.contains { if case .needsFullDiskAccess = $0 { return true }; return false }
    }

    /// One line per step that is not `.ok`: "preflight: step 2 — …".
    public var messages: [String] {
        findings.enumerated().compactMap { index, finding in
            finding.text.map { "preflight: step \(index + 1) — \($0)" }
        }
    }

    /// The reason a blocked plan is refused with, or `nil` when it may run.
    ///
    /// "Already gone" is named only when nothing else blocks: a caller may
    /// drop such a plan as done, and must not when another step still
    /// needs something (review 2026-12-13).
    public var refusal: String? {
        let blockers = findings.filter(\.blocks)
        guard let first = blockers.first else { return nil }
        let count = blockers.count
        let deciding = blockers.first { if case .gone = $0 { return false }; return true } ?? first
        let what: String
        switch deciding {
        case .needsFullDiskAccess: what = "needs Full Disk Access"
        case .needsRoot: what = "needs root"
        case .immutable: what = "a file is locked (immutable flag)"
        case .gone: what = "already gone"
        case .ok, .serviceStillLoaded: what = "blocked"
        }
        return "preflight: \(what) — \(count) of \(findings.count) step(s) cannot run, nothing changed"
    }
}

/// What `lstat` says about a path — the part preflight needs.
public struct PreflightStat: Equatable, Sendable {
    /// `true` for a directory (a link to one is not).
    public var isDirectory: Bool
    /// BSD file flags (`st_flags`).
    public var flags: UInt32
    /// Owner (`st_uid`).
    public var owner: UInt32

    /// Creates a status.
    /// - Parameters:
    ///   - isDirectory: `true` for a directory.
    ///   - flags: BSD file flags.
    ///   - owner: Owning user id.
    public init(isDirectory: Bool, flags: UInt32 = 0, owner: UInt32 = 0) {
        self.isDirectory = isDirectory; self.flags = flags; self.owner = owner
    }

    /// `true` when an immutable or append-only flag is set (user or system).
    public var isLocked: Bool {
        flags & UInt32(UF_IMMUTABLE | UF_APPEND | SF_IMMUTABLE | SF_APPEND) != 0
    }

    /// `true` when a system flag (`schg`, `sappnd`) is set — the lock `rm`
    /// cannot lift even as root. User flags (`uchg`, `uappnd`) it clears
    /// itself when it runs as root, which is why a purge with locked files
    /// goes through sudo (kit 0.13).
    public var isSystemLocked: Bool {
        flags & UInt32(SF_IMMUTABLE | SF_APPEND) != 0
    }

    /// `true` for a path under System Integrity Protection (`restricted`):
    /// "Operation not permitted" there has nothing to do with privacy access.
    public var isRestricted: Bool { flags & UInt32(SF_RESTRICTED) != 0 }
}

/// Whether this process has Full Disk Access.
public enum FullDiskAccess: String, Sendable, Codable {
    /// A folder only Full Disk Access opens could be read.
    case granted
    /// macOS refused that folder ("Operation not permitted").
    case denied
    /// The probe folder could not be judged (missing, another error).
    case unknown

    /// Folders macOS opens only with Full Disk Access; the first that
    /// answers decides. Listing them never prompts — macOS just refuses.
    static func probePaths(home: String) -> [String] {
        ["/Library/Application Support/com.apple.TCC", home + "/Library/Safari", home + "/Library/Mail"]
    }

    /// Asks macOS by trying to list a protected folder. The answer is for
    /// THIS process: the CLI inherits the terminal's permission, the app has
    /// its own, the privileged helper again its own.
    /// - Parameter home: The user's home directory.
    /// - Returns: The status.
    public static func status(home: String = NSHomeDirectory()) -> FullDiskAccess {
        for path in probePaths(home: home) {
            switch PreflightProbe.listErrno(path) {
            case 0: return .granted
            case EPERM, EACCES: return .denied
            default: continue
            }
        }
        return .unknown
    }

    /// Opens the Full Disk Access pane of System Settings.
    public static let settingsURL = "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"
}

/// The questions preflight asks the system — a seam, so tests can play a
/// Mac without Full Disk Access or with locked files.
public struct PreflightProbe {
    /// `lstat`: the status, or the `errno` it failed with.
    public var status: (String) -> Result<PreflightStat, PreflightErrno>
    /// The entries of a directory, or the `errno` listing it failed with.
    public var list: (String) -> Result<[String], PreflightErrno>
    /// `access(W_OK|X_OK)` on a directory: 0, or the `errno`.
    public var writableErrno: (String) -> Int32
    /// Full Disk Access of this process.
    public var fullDiskAccess: () -> FullDiskAccess
    /// The launchd target ("gui/501/label", "system/label") of a launch
    /// plist whose job is loaded right now, or `nil`.
    public var loadedService: (String) -> String?
    /// The effective user; 0 skips the permission checks.
    public var euid: UInt32

    /// An `errno` as an error value.
    public struct PreflightErrno: Error, Equatable, Sendable {
        /// The `errno`.
        public var code: Int32
        /// Wraps an `errno`.
        public init(_ code: Int32) { self.code = code }
    }

    /// Creates a probe from its parts.
    public init(status: @escaping (String) -> Result<PreflightStat, PreflightErrno>,
                list: @escaping (String) -> Result<[String], PreflightErrno>,
                writableErrno: @escaping (String) -> Int32,
                fullDiskAccess: @escaping () -> FullDiskAccess,
                loadedService: @escaping (String) -> String?,
                euid: UInt32) {
        self.status = status; self.list = list; self.writableErrno = writableErrno
        self.fullDiskAccess = fullDiskAccess; self.loadedService = loadedService; self.euid = euid
    }

    /// `errno` of listing a directory (0 when it opens).
    static func listErrno(_ path: String) -> Int32 {
        guard let dir = opendir(path) else { return errno }
        closedir(dir)
        return 0
    }

    /// The probe that asks the real system.
    /// - Parameters:
    ///   - runner: Runs `launchctl print` for the loaded-job question.
    ///   - home: The user's home (Full Disk Access probe).
    ///   - uid: The user whose gui domain LaunchAgents load into.
    /// - Returns: The live probe.
    public static func live(runner: CommandRunner, home: String = NSHomeDirectory(),
                            uid: Int = Int(getuid())) -> PreflightProbe {
        PreflightProbe(
            status: { path in
                var info = stat()
                guard lstat(path, &info) == 0 else { return .failure(PreflightErrno(errno)) }
                return .success(PreflightStat(isDirectory: (info.st_mode & S_IFMT) == S_IFDIR,
                                              flags: info.st_flags, owner: info.st_uid))
            },
            list: { path in
                guard let dir = opendir(path) else { return .failure(PreflightErrno(errno)) }
                defer { closedir(dir) }
                var names: [String] = []
                while let entry = readdir(dir) {
                    let name = withUnsafePointer(to: &entry.pointee.d_name) {
                        $0.withMemoryRebound(to: CChar.self, capacity: Int(MAXNAMLEN) + 1) { String(cString: $0) }
                    }
                    if name != ".", name != ".." { names.append(name) }
                }
                return .success(names)
            },
            writableErrno: { access($0, W_OK | X_OK) == 0 ? 0 : errno },
            fullDiskAccess: { FullDiskAccess.status(home: home) },
            loadedService: { plist in
                let directory = ((plist as NSString).deletingLastPathComponent as NSString).lastPathComponent
                // A launch plist is a small regular file: no link is followed,
                // no pipe or device opened, nothing huge read (this also runs
                // as root in the helper).
                var info = stat()
                guard directory == "LaunchAgents" || directory == "LaunchDaemons",
                      lstat(plist, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_size <= 1_048_576,
                      let data = FileManager.default.contents(atPath: plist),
                      let object = try? PropertyListSerialization.propertyList(from: data, format: nil),
                      let label = (object as? [String: Any])?["Label"] as? String, !label.isEmpty else { return nil }
                let target = (directory == "LaunchDaemons" ? "system" : "gui/\(uid)") + "/" + label
                let result = runner.run(command: "/bin/launchctl", arguments: ["print", target], timeout: 10)
                return result.exitCode == 0 ? target : nil
            },
            euid: geteuid())
    }
}

/// Checks a plan step by step without changing anything.
public struct Preflight {
    /// The system as preflight sees it.
    public var probe: PreflightProbe
    /// The user's home — its privacy-protected folders are known by name.
    public var home: String

    /// How many entries of a tree `rm -r` is about to delete are looked at
    /// for locks before the check gives up and lets the step try.
    static let treeLimit = 20_000
    /// How many subfolders of a folder that is about to move are opened to
    /// see whether macOS keeps this process out (a container's `Data`).
    static let childLimit = 32

    /// Folders below the home that macOS protects as a whole: creating,
    /// replacing or taking away something in there needs Full Disk Access,
    /// and no probe can ask that without writing. Reading says nothing —
    /// the containers whose move macOS refused on 2026-11-01 list and read
    /// fine without it (checked 2026-12-13).
    ///
    /// Only what was seen to fail is listed. Other protected folders
    /// (Group Containers, Mail, Messages, Safari) differ between macOS
    /// versions; a wrong blocker there would stop a plan that works, and
    /// the engines plan nothing in them anyway (review 2026-12-13).
    static let protectedHomeFolders = ["Library/Containers"]

    /// Creates the checker.
    /// - Parameters:
    ///   - probe: Answers the questions about the system.
    ///   - home: The user's home directory.
    public init(probe: PreflightProbe, home: String = NSHomeDirectory()) {
        self.probe = probe
        self.home = home
    }

    /// Checks every step of a plan.
    ///
    /// Understood are the file steps the engines plan — `mkdir -p`, `mv`,
    /// `rm`, `cp`, each directly or behind `sudo`, paths after `--`. Every
    /// other step (launchctl, pluginkit, defaults, pkgutil …) is `.ok`: its
    /// preconditions are the gate's and the engine's business.
    /// - Parameter plan: The plan, as the engine built it.
    /// - Returns: One finding per step.
    public func check(_ plan: [PlannedCommand]) -> PreflightReport {
        var findings: [PreflightFinding] = []
        for (index, step) in plan.enumerated() {
            findings.append(check(step, earlier: plan[..<index]))
        }
        return PreflightReport(findings: findings)
    }

    // MARK: - one step

    /// A step reduced to tool, flags and paths.
    private struct FileStep {
        var tool: String
        var flags: [String]
        var paths: [String]
        var asRoot: Bool
    }

    /// Reduces a step to tool, flags and paths; `nil` for everything that is
    /// not a file step with `--` before its paths.
    private func parse(_ step: PlannedCommand) -> FileStep? {
        var argv = [step.command] + step.arguments
        var asRoot = probe.euid == 0
        if argv.first == "/usr/bin/sudo" {
            argv.removeFirst()
            asRoot = true
        }
        guard let tool = argv.first.map({ ($0 as NSString).lastPathComponent }),
              ["mkdir", "mv", "rm", "cp"].contains(tool) else { return nil }
        let rest = Array(argv.dropFirst())
        // Engines always put `--` before the paths; without it, be careful
        // and call nothing a path.
        guard let separator = rest.firstIndex(of: "--") else { return nil }
        return FileStep(tool: tool, flags: Array(rest[..<separator]), paths: Array(rest[(separator + 1)...]),
                        asRoot: asRoot)
    }

    /// Checks one step; `earlier` are the steps before it (a `bootout`
    /// there takes the "still loaded" warning away).
    private func check(_ step: PlannedCommand, earlier: ArraySlice<PlannedCommand>) -> PreflightFinding {
        guard let file = parse(step), !file.paths.isEmpty else { return .ok }
        switch file.tool {
        case "mkdir":
            for path in file.paths {
                if let finding = creatable(path, asRoot: file.asRoot) { return finding }
            }
        case "mv":
            let destination = file.paths.last!
            for source in file.paths.dropLast() {
                if let finding = movable(source, asRoot: file.asRoot) { return finding }
            }
            if let finding = creatable(destination, asRoot: file.asRoot) { return finding }
            for source in file.paths.dropLast() {
                if let finding = loaded(source, earlier: earlier) { return finding }
            }
        case "rm":
            let recursive = file.flags.contains { $0.hasPrefix("-") && $0.contains("r") }
            let force = file.flags.contains { $0.hasPrefix("-") && $0.contains("f") }
            for path in file.paths {
                if let finding = deletable(path, recursive: recursive, force: force, asRoot: file.asRoot) {
                    return finding
                }
            }
            for path in file.paths {
                if let finding = loaded(path, earlier: earlier) { return finding }
            }
        case "cp":
            for source in file.paths.dropLast() {
                if case .failure(let error) = probe.status(source), error.code == ENOENT { return .gone(path: source) }
            }
            if let finding = creatable(file.paths.last!, asRoot: file.asRoot) { return finding }
        default:
            break
        }
        return .ok
    }

    // MARK: - checks

    /// What a refused permission means for a step that runs as the user:
    /// plain Unix permissions answer "Permission denied" (root would do
    /// it); "Operation not permitted" is macOS privacy protection — but
    /// only when this process really lacks Full Disk Access and the path is
    /// not under System Integrity Protection, which answers the same
    /// (`/Library/Apple`, `/System`; review 2026-12-13). Everything else is
    /// trouble preflight cannot name: the step may try and report itself.
    /// A step behind sudo is never judged by the user's permissions.
    private func refusal(_ code: Int32, _ path: String, asRoot: Bool) -> PreflightFinding? {
        guard !asRoot else { return nil }
        switch code {
        case EACCES: return .needsRoot(path: path)
        case EPERM:
            if case .success(let info) = probe.status(path), info.isRestricted { return nil }
            return probe.fullDiskAccess() == .denied ? .needsFullDiskAccess(path: path) : nil
        default: return nil
        }
    }

    /// `true` when `path` lies inside a folder macOS protects as a whole.
    private func isProtected(_ path: String) -> Bool {
        Self.protectedHomeFolders.contains { path.hasPrefix(home + "/" + $0 + "/") }
    }

    /// Can something be created at `path` (or inside it, when it exists)?
    private func creatable(_ path: String, asRoot: Bool) -> PreflightFinding? {
        // The nearest directory that exists decides — `mkdir -p` and an
        // earlier step of the same plan create the rest.
        var existing = path.hasSuffix("/") && path.count > 1 ? String(path.dropLast()) : path
        while existing != "/", !existing.isEmpty {
            if case .success = probe.status(existing) { break }
            existing = (existing as NSString).deletingLastPathComponent
        }
        if case .success(let info) = probe.status(existing), info.isLocked { return .immutable(path: existing) }
        if !asRoot, let finding = refusal(probe.writableErrno(existing), existing, asRoot: asRoot) { return finding }
        // A protected folder looks writable to `access` — macOS refuses the
        // write itself. Without Full Disk Access, say so now.
        if !asRoot, isProtected(path), probe.fullDiskAccess() == .denied { return .needsFullDiskAccess(path: path) }
        return nil
    }

    /// Can `source` be moved away?
    private func movable(_ source: String, asRoot: Bool) -> PreflightFinding? {
        let info: PreflightStat
        switch probe.status(source) {
        case .failure(let error):
            if error.code == ENOENT { return .gone(path: source) }
            return refusal(error.code, source, asRoot: asRoot)
        case .success(let value): info = value
        }
        if info.isLocked { return .immutable(path: source) }
        let parent = (source as NSString).deletingLastPathComponent
        if case .success(let parentInfo) = probe.status(parent), parentInfo.isLocked { return .immutable(path: parent) }
        guard !asRoot else { return nil }
        if let finding = refusal(probe.writableErrno(parent), parent, asRoot: asRoot) { return finding }
        // A protected folder looks writable to `access`; macOS refuses the
        // rename out of it. Without Full Disk Access, say so now.
        if isProtected(source), probe.fullDiskAccess() == .denied { return .needsFullDiskAccess(path: source) }
        guard info.isDirectory else { return nil }
        // A directory that changes its parent is written itself ("..").
        if let finding = refusal(probe.writableErrno(source), source, asRoot: asRoot) { return finding }
        // Elsewhere privacy protection shows when the content is opened
        // ("Operation not permitted" for the folder or a subfolder) — what
        // macOS keeps this process out of, it will not move either.
        switch probe.list(source) {
        case .failure(let error):
            if let finding = refusal(error.code == EPERM ? EPERM : 0, source, asRoot: asRoot) { return finding }
        case .success(let names):
            for name in names.sorted().prefix(Self.childLimit) {
                let child = source + "/" + name
                guard case .success(let childInfo) = probe.status(child), childInfo.isDirectory else { continue }
                if case .failure(let error) = probe.list(child), error.code == EPERM,
                   refusal(EPERM, child, asRoot: asRoot) != nil {
                    return .needsFullDiskAccess(path: source)
                }
            }
        }
        return nil
    }

    /// Can `path` be deleted?
    private func deletable(_ path: String, recursive: Bool, force: Bool, asRoot: Bool) -> PreflightFinding? {
        let info: PreflightStat
        switch probe.status(path) {
        case .failure(let error):
            if error.code == ENOENT { return force ? nil : .gone(path: path) }
            return refusal(error.code, path, asRoot: asRoot)
        case .success(let value): info = value
        }
        // `rm` as root clears user flags (uchg, uappnd) on what it deletes —
        // only a system flag stops it there. The folder the target lies in
        // is not touched by rm: any lock on it blocks, for root too.
        func locked(_ status: PreflightStat) -> Bool { asRoot ? status.isSystemLocked : status.isLocked }
        if locked(info) { return .immutable(path: path) }
        let parent = (path as NSString).deletingLastPathComponent
        if case .success(let parentInfo) = probe.status(parent), parentInfo.isLocked { return .immutable(path: parent) }
        if !asRoot, let finding = refusal(probe.writableErrno(parent), parent, asRoot: asRoot) { return finding }
        if !asRoot, isProtected(path), probe.fullDiskAccess() == .denied { return .needsFullDiskAccess(path: path) }
        guard recursive, info.isDirectory else { return nil }
        // Walk the tree for locks and — as the user — for directories that
        // are not ours to empty. Links are not followed; what cannot be
        // listed is left for the step itself to report.
        var pending = [path]
        var seen = 0
        while let current = pending.popLast(), seen < Self.treeLimit {
            seen += 1
            guard case .success(let currentInfo) = probe.status(current) else { continue }
            if locked(currentInfo) { return .immutable(path: current) }
            guard currentInfo.isDirectory else { continue }
            if !asRoot, let finding = refusal(probe.writableErrno(current), current, asRoot: asRoot) { return finding }
            if case .success(let names) = probe.list(current) { pending += names.map { current + "/" + $0 } }
        }
        return nil
    }

    /// Is `path` the plist of a job that is still loaded — and no earlier
    /// step of this plan unloads it?
    private func loaded(_ path: String, earlier: ArraySlice<PlannedCommand>) -> PreflightFinding? {
        guard path.hasSuffix(".plist"), let target = probe.loadedService(path) else { return nil }
        let unloaded = earlier.contains { $0.arguments.contains("bootout") && $0.arguments.contains(target) }
        return unloaded ? nil : .serviceStillLoaded(target: target)
    }
}
