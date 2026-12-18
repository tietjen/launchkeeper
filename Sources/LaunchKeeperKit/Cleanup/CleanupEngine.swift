import Foundation

// V0.8 orchestration: gate → analysis → plan → (dry-run | quarantine +
// execute + verify) → audit. Same promises as every write path since V0.2:
// dry-run by default, argv only (`--` before every path), sudo only through
// the interactive seam, success only when a re-read of the disk agrees.

public struct CleanupEnvironment {
    public var runner: CommandRunner
    public var disk: DiskView
    public var home: String
    /// Where this process writes quarantine entries: the user's quarantine
    /// (CLI, app) or the root-owned tree (the privileged helper).
    public var quarantineRoot: String
    /// V0.12: the privileged helper's root-owned quarantine — only READ by
    /// other processes (listing, restore planning). Defaults to
    /// `quarantineRoot` when that was set explicitly (tests: one store).
    public var systemQuarantineRoot: String
    /// Logical directory of the receipts database.
    public var receiptsDirectory: String
    public var interactiveTimeout: TimeInterval
    /// `purge` of a big tree can take a while.
    public var purgeTimeout: TimeInterval
    /// V0.12.1: prefixes `uninstall` never moves from. Root moving files out
    /// of a directory a user can write (homes, /Users/Shared, temp dirs) is a
    /// rename/symlink race; the privileged helper sets
    /// `CleanupEnvironment.userWritablePrefixes` (review 2026-09-27, C-2).
    public var forbiddenMovePrefixes: [String] = []

    /// V0.12.1: also refuse moves whose parent chain a non-root user could
    /// change (`PathUtils.userWritableAncestor`) — catches user-owned places no
    /// static list knows: /opt/homebrew, /usr/local on Intel Homebrew Macs,
    /// /Library/Caches (1777). Set by the privileged helper.
    public var requireRootOwnedParents = false

    /// V0.14: how preflight asks the system; `nil` asks the real one
    /// (tests play a Mac without Full Disk Access or with locked files).
    public var preflightProbe: PreflightProbe?

    /// Checks a plan without changing anything (V0.14) — every engine does
    /// before it shows or runs one.
    /// - Parameter plan: The plan as built.
    /// - Returns: One finding per step.
    public func preflight(_ plan: [PlannedCommand]) -> PreflightReport {
        // Plans carry disk paths — the home is compared in the same form.
        return Preflight(probe: preflightProbe ?? .live(runner: runner, home: home), home: disk.disk(home)).check(plan)
    }

    /// Directories other users (or everyone) can write into.
    public static let userWritablePrefixes = ["/Users/", "/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/",
                                              "/Volumes/", "/opt/homebrew/"]

    /// Why root must not move `path`, or `nil` (forbidden prefix, or a
    /// user-changeable directory on the way when `requireRootOwnedParents`).
    public func unsafeMoveReason(_ path: String) -> String? {
        if forbiddenMovePrefixes.contains(where: { path.hasPrefix($0) }) { return "\(path) lies where users can write" }
        if requireRootOwnedParents, let dir = PathUtils.userWritableAncestor(of: path, rootPrefix: disk.rootPrefix) {
            return "\(path): \(dir) can be changed by a non-root user"
        }
        return nil
    }

    public init(runner: CommandRunner = SystemCommandRunner(), disk: DiskView = DiskView(),
                home: String = NSHomeDirectory(), quarantineRoot: String? = nil,
                systemQuarantineRoot: String? = nil,
                receiptsDirectory: String = "/var/db/receipts",
                interactiveTimeout: TimeInterval = 180, purgeTimeout: TimeInterval = 1800) {
        self.runner = runner
        self.disk = disk
        self.home = home
        self.quarantineRoot = quarantineRoot ?? LaunchKeeperPaths.quarantine(home: home)
        self.systemQuarantineRoot = systemQuarantineRoot
            ?? (quarantineRoot == nil ? LaunchKeeperPaths.systemQuarantine : self.quarantineRoot)
        self.receiptsDirectory = receiptsDirectory
        self.interactiveTimeout = interactiveTimeout
        self.purgeTimeout = purgeTimeout
    }
}

public struct CleanupResult {
    public var operation: String
    public var target: String
    public var status: RemediationStatus
    public var messages: [String]
    public var plan: [PlannedCommand]
    public var executed: [String]
    public var analysis: UninstallAnalysis?
    public var quarantine: String?
    public var undoHint: String?
    /// V0.14: what preflight found for `plan`, step by step; `nil` when no
    /// plan was built (refused earlier).
    public var preflight: PreflightReport? = nil

    /// The same result carrying preflight's findings.
    func with(_ preflight: PreflightReport) -> CleanupResult {
        var copy = self
        copy.preflight = preflight
        return copy
    }

    /// The lines a dry-run adds for a plan preflight would stop.
    static func blockedNote(_ preflight: PreflightReport) -> [String] {
        preflight.isRunnable ? [] : ["blocked: --apply refuses this plan until that is solved"]
    }

    public var auditStatus: String {
        switch status {
        case .planned: return "planned"
        case .appliedOk: return "applied-ok"
        case .appliedFailed(let detail): return "applied-fail(\(detail))"
        case .refused(let reason): return "refused(\(reason))"
        }
    }
}

public struct CleanupEngine {
    public var environment: CleanupEnvironment
    public var audit: AuditLog
    /// V0.15: where real runs (`apply`) are recorded for the history; `nil`
    /// records nothing. The caller decides — the CLI and the app pass their
    /// store, the privileged helper passes none (root keeps no bookkeeping
    /// in a home; the app records what the helper reports).
    public var history: HistoryStore?

    public init(environment: CleanupEnvironment = CleanupEnvironment(), audit: AuditLog? = nil,
                history: HistoryStore? = nil) {
        self.environment = environment
        self.audit = audit ?? AuditLog(directory: LaunchKeeperPaths.logs(home: environment.home))
        self.history = history
    }

    public var store: QuarantineStore {
        QuarantineStore(root: environment.quarantineRoot, fileManager: environment.disk.fileManager)
    }

    /// V0.12: the privileged helper's root-owned quarantine — READ here
    /// (list, locate, restore planning), written only by the helper (root),
    /// whose `quarantineRoot` is that tree. The CLI writes only into the
    /// user's quarantine: a second writer would make "root-owned" no proof
    /// of "written by the helper" (review 2026-09-27).
    public var systemStore: QuarantineStore {
        QuarantineStore(root: environment.systemQuarantineRoot, fileManager: environment.disk.fileManager)
    }

    /// The store that holds an existing entry — the root-owned one first.
    public func locate(_ name: String) -> QuarantineStore? {
        guard QuarantineStore.isValidName(name) else { return nil }
        for candidate in [systemStore, store] where candidate.load(name) != nil { return candidate }
        return nil
    }

    /// Every entry of both stores, newest first.
    public func listAll() -> [QuarantineManifest] {
        let system = environment.systemQuarantineRoot == environment.quarantineRoot ? [] : systemStore.list()
        return (system + store.list()).sorted { $0.name > $1.name }
    }


    /// Arguments per `mv` — far below ARG_MAX even with long bundle paths.
    static let batchSize = 200

    // MARK: - gate

    /// Exact package identifiers only (decision 2026-09-22): no fragments,
    /// no display ids — the receipt is addressed by the name pkgutil knows.
    public static func evaluatePackage(_ identifier: String) -> GateDecision {
        guard !identifier.isEmpty, !identifier.hasPrefix("-"), !identifier.hasPrefix("."),
              !identifier.contains("/"), !identifier.contains(where: { $0.isWhitespace }) else {
            return .denied(reason: "'\(identifier)' is not a package identifier — use the exact id from "
                + "`launchkeeper receipts`")
        }
        if identifier.hasPrefix("com.apple.") {
            return .denied(reason: "Apple package (com.apple.*) — never uninstalled by policy")
        }
        return .allowed
    }

    // MARK: - uninstall

    /// `verifyAsRoot`: prove root-only files with `sudo -n cksum` (one
    /// `sudo -v` prompt first). --apply always does it, so a dry-run with
    /// this flag shows exactly what --apply will move.
    public func uninstall(packageIdentifier id: String, apply: Bool, verifyAsRoot: Bool = false) -> CleanupResult {
        let target = "pkg:" + id
        func finish(_ status: RemediationStatus, _ messages: [String], plan: [PlannedCommand] = [],
                    executed: [String] = [], analysis: UninstallAnalysis? = nil, quarantine: String? = nil,
                    undo: String? = nil) -> CleanupResult {
            let result = CleanupResult(operation: "uninstall", target: target, status: status, messages: messages,
                                       plan: plan, executed: executed, analysis: analysis,
                                       quarantine: quarantine, undoHint: undo)
            audit.append(operation: "uninstall", target: target + (quarantine.map { " → \($0)" } ?? ""),
                         status: result.auditStatus)
            history?.record(action: "uninstall", target: target, status: status, apply: apply, quarantine: quarantine,
                            key: target)
            return result
        }
        if case .denied(let reason) = Self.evaluatePackage(id) {
            return finish(.refused(reason), ["refused: \(reason)", "this is a hard gate — no flag bypasses it"])
        }
        let runner = environment.runner
        let infoRun = runner.run(command: "/usr/sbin/pkgutil", arguments: ["--pkg-info-plist", id], timeout: 20)
        guard infoRun.exitCode == 0, let info = ReceiptInfoParser.parse(infoRun.stdout) else {
            return finish(.refused("no such package receipt"),
                          ["refused: no receipt '\(id)' — exact ids: `launchkeeper receipts --all`"])
        }
        guard info.volume == "/" else {
            return finish(.refused("receipt for another volume (\(info.volume))"),
                          ["refused: only packages installed on / are uninstalled"])
        }
        let bomPath = environment.receiptsDirectory + "/" + id + ".bom"
        let bomRun = runner.run(command: "/usr/bin/lsbom", arguments: [environment.disk.disk(bomPath)], timeout: 60)
        guard bomRun.exitCode == 0 else {
            return finish(.refused("bill of materials unreadable"),
                          ["refused: lsbom \(bomPath) failed (exit \(bomRun.exitCode)) — without the BOM "
                           + "nothing can be proven unchanged"])
        }
        let (bom, bomWarnings) = BOMParser.parse(bomRun.stdout)
        let receipts = ReceiptScanner(runner: runner).scan()
        guard !receipts.failed else {
            return finish(.refused("receipt index unavailable"),
                          ["refused: pkgutil could not index the other receipts — shared paths cannot be told apart"])
        }
        let claims = ClaimCache(runner: runner)
        func analyze(_ checksums: [String: UInt32]) -> UninstallAnalysis {
            PackageUninstallAnalyzer.analyze(packageIdentifier: id, version: info.version, volume: info.volume,
                                             location: info.location, bom: bom, index: receipts.index,
                                             disk: environment.disk, claimants: claims.claimants,
                                             rootChecksums: checksums)
        }
        var analysis = analyze([:])
        var rootNotes: [String] = []
        let unreadable = analysis.paths.filter { $0.status == .unreadable }.map(\.path)
        // Before anything is read as root (checksums): nothing that could move
        // may lie where users can write (review 2026-09-27).
        if let reason = (analysis.moveRoots + unreadable).lazy.compactMap(environment.unsafeMoveReason).first {
            return finish(.refused("package moves files from a user-writable place"),
                          ["refused: \(reason) — root does not move files from there; "
                           + "uninstall this package in Terminal (launchkeeper uninstall)"], analysis: analysis)
        }
        if !unreadable.isEmpty {
            if apply || verifyAsRoot {
                switch rootChecksums(unreadable) {
                case .success(let sums):
                    analysis = analyze(sums)
                    rootNotes.append("verified as root: \(sums.count) of \(unreadable.count) root-only file(s)")
                case .failure(let refusal):
                    return finish(.refused(refusal.reason), ["refused: \(refusal.reason) — nothing moved"],
                                  analysis: analysis)
                }
            } else {
                rootNotes.append("\(unreadable.count) root-only file(s) unproven and staying — "
                    + "--verify-as-root proves them now (sudo), --apply always does")
            }
        }
        var messages = bomWarnings.prefix(5).map { "warning: \($0)" } + analysis.warnings.map { "warning: \($0)" }
            + rootNotes
        if !analysis.canForget {
            messages.append("receipt stays: " + analysis.forgetBlockers.joined(separator: "; "))
        }
        if let reason = analysis.moveRoots.lazy.compactMap(environment.unsafeMoveReason).first {
            return finish(.refused("package moves files from a user-writable place"),
                          messages + ["refused: \(reason) — root does not move files from there; "
                                      + "uninstall this package in Terminal (launchkeeper uninstall)"],
                          analysis: analysis)
        }
        guard !analysis.moveRoots.isEmpty || analysis.canForget else {
            return finish(.refused("nothing to uninstall"),
                          messages + ["refused: nothing of '\(id)' can be moved and the receipt must stay"],
                          analysis: analysis)
        }

        // The plan uses the quarantine name it WILL have; dry-run shows it.
        let name = store.makeName(kind: "uninstall", subject: id)
        let plan = uninstallPlan(analysis: analysis, quarantine: name)
        let preflight = environment.preflight(plan)
        messages += preflight.messages
        guard apply else {
            messages += CleanupResult.blockedNote(preflight)
            messages.append("dry-run: nothing moved (add --apply). Moves go to the quarantine, "
                + "restorable with `launchkeeper quarantine restore`")
            return finish(.planned, messages, plan: plan, analysis: analysis).with(preflight)
        }
        // V0.14: a step that cannot work stops the run here — before the
        // manifest, so no entry is left behind for a move that never happened.
        if let refusal = preflight.refusal {
            return finish(.refused(refusal), messages + ["refused: \(refusal)"], plan: plan, analysis: analysis)
                .with(preflight)
        }

        // --apply: manifest + receipt copies BEFORE the first move.
        let fm = environment.disk.fileManager
        var manifest = QuarantineManifest(
            name: name, kind: "uninstall", createdAt: ISO8601DateFormatter().string(from: Date()),
            toolVersion: QuarantineStore.toolVersion, packageIdentifier: id, version: info.version,
            moves: analysis.moveRoots.map { root in
                QuarantineMove(original: root, quarantined: store.quarantinedPath(name, original: root),
                               kind: analysis.paths.first(where: { $0.path == root })?.kind.rawValue ?? "other")
            },
            receiptCopies: [], forgot: false, status: "planned", notes: messages)
        if let failure = store.write(manifest) {
            return finish(.refused(failure.reason), ["refused: \(failure.reason) — nothing moved"])
        }
        if analysis.canForget {
            let receiptDir = store.directory(name) + "/receipt"
            do {
                try fm.createDirectory(atPath: receiptDir, withIntermediateDirectories: true)
                for suffix in [".bom", ".plist"] {
                    let source = environment.disk.disk(environment.receiptsDirectory + "/" + id + suffix)
                    let copy = receiptDir + "/" + id + suffix
                    try fm.copyItem(atPath: source, toPath: copy)
                    guard fm.contents(atPath: copy) == fm.contents(atPath: source) else {
                        throw ControlRefusal("receipt copy differs")
                    }
                    manifest.receiptCopies.append(copy)
                }
            } catch {
                return finish(.refused("cannot save the receipt"),
                              ["refused: could not copy the receipt into the quarantine (\(error)) — nothing moved"],
                              quarantine: name)
            }
            _ = store.write(manifest)
        }
        audit.append(operation: "quarantine", target: name, status: "created")

        let (executed, failure) = run(plan, timeout: environment.interactiveTimeout)
        var problems = failure.map { [$0] } ?? []
        for move in manifest.moves {
            if environment.disk.exists(move.original) { problems.append("still in place: \(move.original)") }
            if (try? fm.attributesOfItem(atPath: move.quarantined)) == nil {
                problems.append("not in the quarantine: \(move.quarantined)")
            }
        }
        if analysis.canForget, failure == nil {
            let check = runner.run(command: "/usr/sbin/pkgutil", arguments: ["--pkg-info", id], timeout: 20)
            if check.exitCode == 0 { problems.append("pkgutil still knows '\(id)'") } else { manifest.forgot = true }
        }
        let undo = "launchkeeper quarantine restore \(name)"
        if problems.isEmpty {
            manifest.status = "applied-ok"
            _ = store.write(manifest)
            messages.append("verified: \(manifest.moves.count) path(s) in the quarantine, gone from their place"
                + (manifest.forgot ? "; receipt forgotten (copy kept)" : ""))
            return finish(.appliedOk, messages, plan: plan, executed: executed, analysis: analysis,
                          quarantine: name, undo: undo)
        }
        manifest.status = "applied-fail(\(problems.count))"
        manifest.notes += problems
        _ = store.write(manifest)
        return finish(.appliedFailed(problems.first!), messages + problems, plan: plan, executed: executed,
                      analysis: analysis, quarantine: name, undo: undo)
    }

    /// Root-only files: one interactive `sudo -v`, then `sudo -n cksum` in
    /// batches (non-interactive, output captured). Paths from the BOM only.
    func rootChecksums(_ paths: [String]) -> Result<[String: UInt32], ControlRefusal> {
        let runner = environment.runner
        guard runner.runInteractive(command: "/usr/bin/sudo", arguments: ["-v"],
                                    timeout: environment.interactiveTimeout) == 0 else {
            return .failure(ControlRefusal("sudo authentication failed — root-only files cannot be proven"))
        }
        var sums: [String: UInt32] = [:]
        let byDisk = Dictionary(uniqueKeysWithValues: paths.map { (environment.disk.disk($0), $0) })
        let diskPaths = byDisk.keys.sorted()
        for start in stride(from: 0, to: diskPaths.count, by: Self.batchSize) {
            let batch = Array(diskPaths[start..<min(start + Self.batchSize, diskPaths.count)])
            let result = runner.run(command: "/usr/bin/sudo", arguments: ["-n", "/usr/bin/cksum", "--"] + batch,
                                    timeout: 120)
            // "<crc> <size> <path>" — the path may contain spaces.
            for line in result.stdout.components(separatedBy: "\n") {
                let parts = line.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: false)
                guard parts.count == 3, let crc = UInt32(parts[0]), let logical = byDisk[String(parts[2])] else { continue }
                sums[logical] = crc
            }
        }
        return .success(sums)
    }

    /// `sudo mkdir -p` the parent inside the quarantine, then `sudo mv` the
    /// roots that share it — one pair per parent, batched. Paths come from
    /// the BOM and the analysis, never from the user; `--` guards them.
    func uninstallPlan(analysis: UninstallAnalysis, quarantine name: String) -> [PlannedCommand] {
        var plan: [PlannedCommand] = []
        let byParent = Dictionary(grouping: analysis.moveRoots) { ($0 as NSString).deletingLastPathComponent }
        for parent in byParent.keys.sorted() {
            let destination = store.quarantinedPath(name, original: parent)
            plan.append(PlannedCommand(command: "/usr/bin/sudo", arguments: ["/bin/mkdir", "-p", "--", destination],
                                       description: "quarantine directory for \(parent)"))
            let roots = byParent[parent]!.sorted()
            for start in stride(from: 0, to: roots.count, by: Self.batchSize) {
                let batch = roots[start..<min(start + Self.batchSize, roots.count)]
                plan.append(PlannedCommand(command: "/usr/bin/sudo",
                    arguments: ["/bin/mv", "--"] + batch.map { environment.disk.disk($0) } + [destination + "/"],
                    description: "move \(batch.count) item(s) from \(parent) into the quarantine"))
            }
        }
        if analysis.canForget {
            plan.append(PlannedCommand(command: "/usr/bin/sudo",
                                       arguments: ["/usr/sbin/pkgutil", "--forget", analysis.packageIdentifier],
                                       description: "forget the receipt (a copy of .bom/.plist is kept in the quarantine)"))
        }
        return plan
    }

    // MARK: - leftover items (V0.8.1)

    /// `remove` for a provable leftover file (gate already passed): re-check
    /// it on disk, ask every receipt whether Apple claims it, then move it
    /// into the quarantine — one `sudo mkdir -p` + one `sudo mv`.
    public func quarantineItem(_ item: BackgroundItem, apply: Bool) -> CleanupResult {
        func result(_ status: RemediationStatus, _ messages: [String], plan: [PlannedCommand] = [],
                    executed: [String] = [], quarantine: String? = nil, undo: String? = nil) -> CleanupResult {
            CleanupResult(operation: "remove", target: "file:" + (item.path ?? item.key), status: status,
                          messages: messages, plan: plan, executed: executed, analysis: nil,
                          quarantine: quarantine, undoHint: undo)
        }
        guard let path = item.path else { return result(.refused("no path"), ["refused: no path to move"]) }
        let disk = environment.disk
        let expected: FileAttributeType = item.type == .startupItem ? .typeDirectory : .typeRegular
        guard let type = disk.type(path) else {
            return result(.refused("not on disk anymore"), ["refused: \(path) is not on disk anymore"])
        }
        guard type == expected else {
            return result(.refused("unexpected file type"),
                          ["refused: \(path) is a \(type.rawValue), expected \(expected.rawValue) — never followed"])
        }
        let claims = ClaimCache(runner: environment.runner).claimants(path)
        if let apple = claims.first(where: { $0.hasPrefix("com.apple.") }) {
            return result(.refused("claimed by Apple (\(apple))"), ["refused: an Apple receipt lists \(path)"])
        }
        var messages: [String] = []
        if let owner = claims.sorted().first {
            messages.append("note: receipt \(owner) lists this file — `launchkeeper uninstall \(owner)` "
                + "would take the rest of that package as well")
        }
        // paths.d: every entry must still be gone NOW, not only at scan time.
        if item.type == .pathEntry {
            let text = (disk.fileManager.contents(atPath: disk.disk(path))).map { String(decoding: $0, as: UTF8.self) } ?? ""
            let entries = text.components(separatedBy: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty && !$0.hasPrefix("#") }
            let alive = entries.filter { disk.exists($0) }
            guard !entries.isEmpty, alive.isEmpty else {
                return result(.refused("a PATH entry exists"),
                              ["refused: \(alive.first ?? "an entry") exists — only a file whose every entry is gone is a leftover"])
            }
        }

        let name = store.makeName(kind: "remove", subject: (path as NSString).lastPathComponent)
        let parent = (path as NSString).deletingLastPathComponent
        let destination = store.quarantinedPath(name, original: parent)
        // V0.10: a file in the user's own home moves without sudo (the working
        // removal of a ~/Library/LaunchAgents plist); everything else needs root.
        let inHome = path.hasPrefix(environment.home + "/")
        func step(_ tool: String, _ arguments: [String], _ description: String) -> PlannedCommand {
            inHome ? PlannedCommand(command: tool, arguments: arguments, description: description)
                   : PlannedCommand(command: "/usr/bin/sudo", arguments: [tool] + arguments, description: description)
        }
        let plan = [
            step("/bin/mkdir", ["-p", "--", destination], "quarantine directory for \(parent)"),
            step("/bin/mv", ["--", disk.disk(path), destination + "/"],
                 item.orphaned ? "move the leftover into the quarantine (restorable)"
                               : "move the plist into the quarantine (restorable)"),
        ]
        let preflight = environment.preflight(plan)
        messages += preflight.messages
        guard apply else {
            return result(.planned, messages + CleanupResult.blockedNote(preflight)
                          + ["dry-run: nothing moved (add --apply)"], plan: plan,
                          undo: "launchkeeper quarantine restore <the new quarantine entry>").with(preflight)
        }
        if let refusal = preflight.refusal {
            return result(.refused(refusal), messages + ["refused: \(refusal)"], plan: plan).with(preflight)
        }
        var manifest = QuarantineManifest(
            name: name, kind: "remove", createdAt: ISO8601DateFormatter().string(from: Date()),
            toolVersion: QuarantineStore.toolVersion, packageIdentifier: nil, version: nil,
            moves: [QuarantineMove(original: path, quarantined: store.quarantinedPath(name, original: path),
                                   kind: item.type.rawValue)],
            receiptCopies: [], forgot: false, status: "planned", notes: [item.key] + item.orphanReasons)
        if let failure = store.write(manifest) {
            return result(.refused(failure.reason), ["refused: \(failure.reason) — nothing moved"])
        }
        audit.append(operation: "quarantine", target: name, status: "created")
        let (executed, failure) = run(plan, timeout: environment.interactiveTimeout)
        var problems = failure.map { [$0] } ?? []
        if disk.exists(path) { problems.append("still in place: \(path)") }
        if (try? disk.fileManager.attributesOfItem(atPath: manifest.moves[0].quarantined)) == nil {
            problems.append("not in the quarantine: \(manifest.moves[0].quarantined)")
        }
        let undo = "launchkeeper quarantine restore \(name)"
        manifest.status = problems.isEmpty ? "applied-ok" : "applied-fail(\(problems.count))"
        _ = store.write(manifest)
        guard problems.isEmpty else {
            return result(.appliedFailed(problems[0]), messages + problems, plan: plan, executed: executed,
                          quarantine: name, undo: undo)
        }
        return result(.appliedOk, messages + ["verified: \(path) is in the quarantine (\(name))"], plan: plan,
                      executed: executed, quarantine: name, undo: undo)
    }

    // MARK: - app leftovers (V0.8.2)

    public func leftoverScanner() -> AppLeftoverScanner {
        AppLeftoverScanner(disk: environment.disk, home: environment.home)
    }

    /// `leftovers <bundle-id>`: re-scan that one id NOW, require the gone
    /// verdict of all sources, then move every leftover path into the
    /// quarantine — as the user for ~/Library, via sudo for /Library.
    public func removeAppLeftovers(bundleIdentifier id: String, sources: AppPresenceSources,
                                   apply: Bool) -> CleanupResult {
        let target = "app:" + id
        func finish(_ status: RemediationStatus, _ messages: [String], plan: [PlannedCommand] = [],
                    executed: [String] = [], quarantine: String? = nil, undo: String? = nil) -> CleanupResult {
            let result = CleanupResult(operation: "leftovers", target: target, status: status, messages: messages,
                                       plan: plan, executed: executed, analysis: nil, quarantine: quarantine,
                                       undoHint: undo)
            audit.append(operation: "leftovers", target: target + (quarantine.map { " → \($0)" } ?? ""),
                         status: result.auditStatus)
            history?.record(action: "leftovers", target: target, status: status, apply: apply, quarantine: quarantine,
                            key: target)
            return result
        }
        guard AppLeftoverLocations.isBundleIdentifier(id), !AppLeftoverLocations.isExcluded(id) else {
            return finish(.refused("not a bundle identifier"),
                          ["refused: '\(id)' is not a (non-Apple) bundle identifier — exact ids: `launchkeeper leftovers`"])
        }
        let scanner = leftoverScanner()
        let paths = scanner.candidates(only: id)[id] ?? []
        guard !paths.isEmpty else {
            return finish(.refused("no leftovers"), ["refused: nothing named '\(id)' in the leftover locations"])
        }
        let candidate = scanner.verdict(id, paths: paths, sources: sources)
        switch candidate.presence {
        case .noAppEvidence:
            return finish(.refused("no sign it was an app"),
                          ["refused: no app found — but nothing shows '\(id)' ever was one (no container, saved "
                           + "state, WebKit data or app preferences); a tool's or framework's data stays"])
        case .present(let why):
            return finish(.refused("app present (\(why))"),
                          ["refused: the app is not gone — \(why). Leftovers of installed apps are their data"])
        case .unknown(let why):
            return finish(.refused("presence unknown"), ["refused: \(why)"])
        case .gone(let proofs):
            var messages = ["app gone: " + proofs.joined(separator: "; "),
                            "was an app: " + candidate.appEvidence.joined(separator: ", ")]
            let total = paths.reduce(UInt64(0)) { $0 + $1.bytes }
            messages.append("\(paths.count) path(s), \(ByteCountFormatter.string(fromByteCount: Int64(total), countStyle: .file))")
            let name = store.makeName(kind: "leftovers", subject: id)
            var plan: [PlannedCommand] = []
            for path in paths {
                let parent = (path.path as NSString).deletingLastPathComponent
                let destination = store.quarantinedPath(name, original: parent)
                let mkdir = ["/bin/mkdir", "-p", "--", destination]
                let mv = ["/bin/mv", "--", environment.disk.disk(path.path), destination + "/"]
                if path.needsRoot {
                    plan.append(PlannedCommand(command: "/usr/bin/sudo", arguments: mkdir, description: "quarantine directory"))
                    plan.append(PlannedCommand(command: "/usr/bin/sudo", arguments: mv,
                                               description: "move \(path.kind) (\(path.bytes) bytes) — via sudo"))
                } else {
                    plan.append(PlannedCommand(command: mkdir[0], arguments: Array(mkdir.dropFirst()),
                                               description: "quarantine directory"))
                    plan.append(PlannedCommand(command: mv[0], arguments: Array(mv.dropFirst()),
                                               description: "move \(path.kind) (\(path.bytes) bytes)"))
                }
            }
            let preflight = environment.preflight(plan)
            messages += preflight.messages
            if preflight.needsFullDiskAccess {
                messages.append("Full Disk Access: System Settings › Privacy & Security › Full Disk Access — "
                    + "add the terminal (or LaunchKeeper.app), then run this again")
            }
            guard apply else {
                return finish(.planned, messages + CleanupResult.blockedNote(preflight)
                              + ["dry-run: nothing moved (add --apply)"], plan: plan).with(preflight)
            }
            // V0.14: the run of 2026-11-01 (containers without Full Disk
            // Access) stops here — no failed move, no quarantine entry.
            if let refusal = preflight.refusal {
                return finish(.refused(refusal), messages + ["refused: \(refusal)"], plan: plan).with(preflight)
            }
            var manifest = QuarantineManifest(
                name: name, kind: "app-leftovers", createdAt: ISO8601DateFormatter().string(from: Date()),
                toolVersion: QuarantineStore.toolVersion, packageIdentifier: nil, version: nil,
                moves: paths.map { QuarantineMove(original: $0.path,
                                                  quarantined: store.quarantinedPath(name, original: $0.path),
                                                  kind: $0.kind) },
                receiptCopies: [], forgot: false, status: "planned", notes: [id] + proofs)
            if let failure = store.write(manifest) {
                return finish(.refused(failure.reason), ["refused: \(failure.reason) — nothing moved"])
            }
            audit.append(operation: "quarantine", target: name, status: "created")
            let (executed, failure) = run(plan, timeout: environment.interactiveTimeout)
            var problems = failure.map { [$0] } ?? []
            for move in manifest.moves {
                if environment.disk.exists(move.original) { problems.append("still in place: \(move.original)") }
                if (try? environment.disk.fileManager.attributesOfItem(atPath: move.quarantined)) == nil {
                    problems.append("not in the quarantine: \(move.original)")
                }
            }
            let undo = "launchkeeper quarantine restore \(name)"
            // V0.13.1: nothing reached the quarantine (macOS refused the first
            // move — typically another app's container without Full Disk
            // Access): an empty entry is no way back, only clutter that piles
            // up with every retry. Drop it when it is the user's to drop.
            let fm = environment.disk.fileManager
            let nothingMoved = !problems.isEmpty
                && manifest.moves.allSatisfy { (try? fm.attributesOfItem(atPath: $0.quarantined)) == nil }
                && Self.onlyDirectories(below: store.directory(name) + "/files", fileManager: fm)
            let containerHint = problems.contains { $0.contains("/Library/Containers/") || $0.contains("/Library/Group Containers/") }
                ? ["containers of other apps may need App Data / Full Disk Access for your terminal"] : []
            if nothingMoved, Self.userCanDelete(store.directory(name), root: store.root, fileManager: fm),
               (try? fm.removeItem(atPath: store.directory(name))) != nil {
                audit.append(operation: "quarantine", target: name, status: "dropped-empty")
                return finish(.appliedFailed(problems[0]), messages + problems
                              + ["nothing moved — no quarantine entry kept"] + containerHint,
                              plan: plan, executed: executed)
            }
            manifest.status = problems.isEmpty ? "applied-ok" : "applied-fail(\(problems.count))"
            _ = store.write(manifest)
            guard problems.isEmpty else {
                return finish(.appliedFailed(problems[0]), messages + problems + containerHint,
                              plan: plan, executed: executed, quarantine: name, undo: undo)
            }
            return finish(.appliedOk, messages + ["verified: \(paths.count) path(s) in the quarantine"], plan: plan,
                          executed: executed, quarantine: name, undo: undo).with(preflight)
        }
    }

    // MARK: - restore

    public func restore(name: String, apply: Bool) -> CleanupResult {
        let target = "quarantine:" + name
        func finish(_ status: RemediationStatus, _ messages: [String], plan: [PlannedCommand] = [],
                    executed: [String] = []) -> CleanupResult {
            let result = CleanupResult(operation: "quarantine-restore", target: target, status: status,
                                       messages: messages, plan: plan, executed: executed, analysis: nil,
                                       quarantine: name, undoHint: nil)
            audit.append(operation: "quarantine-restore", target: name, status: result.auditStatus)
            history?.record(action: "quarantine-restore", target: target, status: status, apply: apply, quarantine: name,
                            key: target)
            return result
        }
        guard let store = locate(name), var manifest = store.load(name) else {
            return finish(.refused("no such quarantine"), ["refused: no quarantine '\(name)' — see `launchkeeper quarantine list`"])
        }
        let fm = environment.disk.fileManager
        var plan: [PlannedCommand] = []
        var messages: [String] = []
        var restoring: [QuarantineMove] = []
        for move in manifest.moves {
            let inQuarantine = (try? fm.attributesOfItem(atPath: move.quarantined)) != nil
            if !inQuarantine { messages.append("skipped (not in the quarantine): \(move.original)"); continue }
            if environment.disk.exists(move.original) {
                messages.append("skipped (something is at the original place again — never overwritten): \(move.original)")
                continue
            }
            let parent = (move.original as NSString).deletingLastPathComponent
            // V0.9.5: a path in the user's own home whose quarantined copy the
            // user may move goes back without sudo (app leftovers) — the app
            // cannot answer a password prompt, and root is not needed there.
            let asUser = move.original.hasPrefix(environment.home + "/")
                && fm.isWritableFile(atPath: (move.quarantined as NSString).deletingLastPathComponent)
                && (!environment.disk.exists(parent) || fm.isWritableFile(atPath: environment.disk.disk(parent)))
            if !environment.disk.exists(parent) {
                let mkdir = ["/bin/mkdir", "-p", "--", environment.disk.disk(parent)]
                plan.append(asUser
                    ? PlannedCommand(command: mkdir[0], arguments: Array(mkdir.dropFirst()), description: "recreate \(parent)")
                    : PlannedCommand(command: "/usr/bin/sudo", arguments: mkdir, description: "recreate \(parent)"))
            }
            let mv = ["/bin/mv", "--", move.quarantined, environment.disk.disk(move.original)]
            plan.append(asUser
                ? PlannedCommand(command: mv[0], arguments: Array(mv.dropFirst()), description: "move back to \(move.original)")
                : PlannedCommand(command: "/usr/bin/sudo", arguments: mv, description: "move back to \(move.original)"))
            restoring.append(move)
        }
        var receiptBack = false
        if manifest.forgot, let id = manifest.packageIdentifier {
            let known = environment.runner.run(command: "/usr/sbin/pkgutil", arguments: ["--pkg-info", id], timeout: 20)
            if known.exitCode != 0 {
                for copy in manifest.receiptCopies {
                    let destination = environment.disk.disk(environment.receiptsDirectory + "/"
                                                            + (copy as NSString).lastPathComponent)
                    plan.append(PlannedCommand(command: "/usr/bin/sudo", arguments: ["/bin/cp", "-p", "--", copy, destination],
                                               description: "put the receipt back"))
                }
                receiptBack = true
            }
        }
        guard !plan.isEmpty else {
            return finish(.refused("nothing to restore"), messages + ["refused: nothing left to move back"])
        }
        let preflight = environment.preflight(plan)
        messages += preflight.messages
        guard apply else {
            return finish(.planned, messages + CleanupResult.blockedNote(preflight)
                          + ["dry-run: nothing moved (add --apply)"], plan: plan).with(preflight)
        }
        if let refusal = preflight.refusal {
            return finish(.refused(refusal), messages + ["refused: \(refusal)"], plan: plan).with(preflight)
        }
        let (executed, failure) = run(plan, timeout: environment.interactiveTimeout)
        var problems = failure.map { [$0] } ?? []
        for move in restoring {
            if !environment.disk.exists(move.original) { problems.append("not back: \(move.original)") }
            if (try? fm.attributesOfItem(atPath: move.quarantined)) != nil { problems.append("still quarantined: \(move.original)") }
        }
        if receiptBack, let id = manifest.packageIdentifier,
           environment.runner.run(command: "/usr/sbin/pkgutil", arguments: ["--pkg-info", id], timeout: 20).exitCode != 0 {
            problems.append("pkgutil does not know '\(id)' again")
        }
        if problems.isEmpty {
            manifest.status = "restored"
            if receiptBack { manifest.forgot = false }
            if let failure = store.write(manifest) {
                // The helper's root-owned entries are read-only for the CLI: the
                // files are back, only the entry's status could not be recorded.
                messages.append("note: status not recorded (\(failure.reason)) — the entry still reads "
                    + "\"\(manifest.name)\" as quarantined; `sudo launchkeeper quarantine restore \(name)` records it")
            }
            return finish(.appliedOk, messages + ["verified: \(restoring.count) path(s) back in place"
                                                  + (receiptBack ? ", receipt known again" : "")],
                          plan: plan, executed: executed)
        }
        manifest.status = "restore-fail(\(problems.count))"
        _ = store.write(manifest)
        return finish(.appliedFailed(problems.first!), messages + problems, plan: plan, executed: executed)
    }

    // MARK: - purge (the one real deletion)

    public func purge(name: String, apply: Bool) -> CleanupResult {
        let target = "quarantine:" + name
        func finish(_ status: RemediationStatus, _ messages: [String], plan: [PlannedCommand] = [],
                    executed: [String] = []) -> CleanupResult {
            let result = CleanupResult(operation: "quarantine-purge", target: target, status: status,
                                       messages: messages, plan: plan, executed: executed, analysis: nil,
                                       quarantine: name, undoHint: nil)
            audit.append(operation: "quarantine-purge", target: name, status: result.auditStatus)
            history?.record(action: "quarantine-purge", target: target, status: status, apply: apply, quarantine: name,
                            key: target)
            return result
        }
        guard let store = locate(name), let manifest = store.load(name) else {
            return finish(.refused("no such quarantine"), ["refused: no quarantine '\(name)' — see `launchkeeper quarantine list`"])
        }
        let fm = environment.disk.fileManager
        let directory = store.directory(name)
        // The target must be a direct child of the quarantine root, after
        // resolving links on both sides — `rm -rf` never leaves this box.
        let canonicalRoot = PathUtils.canonicalize(store.root, fileManager: fm)
        let canonicalDir = PathUtils.canonicalize(directory, fileManager: fm)
        guard (canonicalDir as NSString).deletingLastPathComponent == canonicalRoot,
              (try? fm.attributesOfItem(atPath: directory))?[.type] as? FileAttributeType == .typeDirectory else {
            return finish(.refused("quarantine path escapes its root"), ["refused: \(directory) is not a quarantine entry"])
        }
        // V0.13: an entry of the user's own quarantine that is the user's
        // through and through goes without sudo — the app cannot answer a
        // password prompt, and root is not needed there (as for restores
        // since V0.9.5). The root-owned store (and an environment where both
        // roots are one, as in the helper) always plans sudo.
        let rm = ["/bin/rm", "-rf", "--", directory]
        let description = "delete the quarantine entry for good — NOT restorable"
        let asUser = store.root == environment.quarantineRoot
            && environment.quarantineRoot != environment.systemQuarantineRoot
            && Self.userCanDelete(directory, root: store.root, fileManager: fm)
        let plan = [asUser
            ? PlannedCommand(command: rm[0], arguments: Array(rm.dropFirst()), description: description)
            : PlannedCommand(command: "/usr/bin/sudo", arguments: rm, description: description)]
        // V0.14: "would be" only where nothing is deleted yet — an applied
        // run used to say it too (seen 2026-12-13).
        let subject = "\(manifest.moves.count) path(s) of \(manifest.packageIdentifier ?? manifest.kind) "
            + "(\(manifest.status))"
        var messages = [subject + (apply ? " — deleting for good" : " would be deleted for good")]
        if manifest.status == "planned" || manifest.status.hasPrefix("applied-fail") {
            messages.append("warning: this entry did not complete (\(manifest.status)) — check `quarantine restore` first")
        }
        let preflight = environment.preflight(plan)
        messages += preflight.messages
        guard apply else {
            return finish(.planned, messages + CleanupResult.blockedNote(preflight)
                          + ["dry-run: nothing deleted (add --apply)"], plan: plan).with(preflight)
        }
        if let refusal = preflight.refusal {
            return finish(.refused(refusal), messages + ["refused: \(refusal)"], plan: plan).with(preflight)
        }
        let (executed, failure) = run(plan, timeout: environment.purgeTimeout)
        if let failure {
            // rm -rf stops partway on a locked file or a deny ACL: once the
            // manifest is gone the entry no longer lists — name what is left.
            var notes = messages + [failure]
            if (try? fm.attributesOfItem(atPath: directory)) != nil, store.load(name) == nil {
                notes.append("partly deleted: the rest is still at \(directory) and no longer listed — "
                             + "delete it in Finder or with rm -rf after unlocking (chflags -R nouchg)")
            }
            return finish(.appliedFailed(failure), notes, plan: plan, executed: executed)
        }
        guard (try? fm.attributesOfItem(atPath: directory)) == nil else {
            return finish(.appliedFailed("quarantine entry still exists"), messages, plan: plan, executed: executed)
        }
        return finish(.appliedOk, messages + ["verified: \(directory) is gone"], plan: plan, executed: executed)
    }

    /// Whether the running user can delete a quarantine entry without root:
    /// the root lets them remove the entry, and every directory inside it
    /// (links are never followed) is theirs with read, write and search
    /// permission — deleting a file needs only its directory's permission.
    /// An immutable or append-only flag anywhere sends it to sudo too.
    /// - Parameters:
    ///   - directory: The entry's directory.
    ///   - root: The quarantine root holding it.
    ///   - fileManager: Lists the directories (the environment's).
    /// - Returns: `true` when a plain `rm -rf` as the user can succeed.
    public static func userCanDelete(_ directory: String, root: String, fileManager: FileManager = .default) -> Bool {
        guard access(root, W_OK | X_OK) == 0 else { return false }
        let uid = geteuid()
        let blocking = UInt32(UF_IMMUTABLE | UF_APPEND | SF_IMMUTABLE | SF_APPEND)
        var pending = [directory]
        while let path = pending.popLast() {
            var info = stat()
            guard lstat(path, &info) == 0 else { return false }
            if info.st_flags & blocking != 0 { return false }
            guard (info.st_mode & S_IFMT) == S_IFDIR else { continue }
            guard info.st_uid == uid, info.st_mode & S_IRWXU == S_IRWXU,
                  let children = try? fileManager.contentsOfDirectory(atPath: path) else { return false }
            pending += children.map { path + "/" + $0 }
        }
        return true
    }

    /// `true` when nothing but directories lies below a folder (or it is
    /// missing) — the proof an entry holds no file before it is dropped.
    /// Links are not followed; anything unreadable counts as a file.
    static func onlyDirectories(below folder: String, fileManager: FileManager) -> Bool {
        var info = stat()
        guard lstat(folder, &info) == 0 else { return errno == ENOENT }
        var pending = [folder]
        while let path = pending.popLast() {
            guard lstat(path, &info) == 0, (info.st_mode & S_IFMT) == S_IFDIR,
                  let children = try? fileManager.contentsOfDirectory(atPath: path) else { return false }
            pending += children.map { path + "/" + $0 }
        }
        return true
    }

    // MARK: - execution

    /// Runs a plan in order, stops at the first failure. sudo steps go
    /// through the interactive seam (the password prompt needs the tty).
    func run(_ plan: [PlannedCommand], timeout: TimeInterval) -> (executed: [String], failure: String?) {
        var executed: [String] = []
        for command in plan {
            let exit: Int32 = command.command == "/usr/bin/sudo"
                ? environment.runner.runInteractive(command: command.command, arguments: command.arguments,
                                                    timeout: timeout)
                : environment.runner.run(command: command.command, arguments: command.arguments,
                                         timeout: timeout).exitCode
            executed.append(command.display)
            if exit != 0 { return (executed, "stopped at: \(command.display) (exit \(exit))") }
        }
        return (executed, nil)
    }
}

/// Every package that lists a path, Apple's included — `pkgutil --file-info`,
/// asked once per path.
final class ClaimCache: @unchecked Sendable {
    let runner: CommandRunner
    private var cache: [String: Set<String>] = [:]

    init(runner: CommandRunner) { self.runner = runner }

    func claimants(_ path: String) -> Set<String> {
        if let hit = cache[path] { return hit }
        let result = runner.run(command: "/usr/sbin/pkgutil", arguments: ["--file-info", path], timeout: 20)
        var ids = Set<String>()
        for line in result.stdout.components(separatedBy: "\n") where line.hasPrefix("pkgid: ") {
            ids.insert(String(line.dropFirst(7)).trimmingCharacters(in: .whitespaces))
        }
        cache[path] = ids
        return ids
    }
}
