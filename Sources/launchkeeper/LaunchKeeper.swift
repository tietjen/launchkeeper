import ArgumentParser
import LaunchKeeperKit
import Foundation
import AppKit

// launchkeeper V0.4 — read-only inventory (now with app correlation) + GATED
// remediation, including the one file-deleting command — kept deliberately
// narrow.
//
// V0.4 adds app context to the READ-ONLY half only: each item learns its
// parent application (deepest .app bundle around its executable/path,
// bundle Info.plist for id/team/name) and, only when that bundle is provably
// gone, a Spotlight lookup answers "is the app installed anywhere else?".
// Spotlight is read-only; the scan pipeline stays write-free, and a wedged
// index degrades to "unknown", never to a guess.
//
// The scan pipeline keeps its write-free design — remediation only READS it
// (target resolution). `remove` deletes exactly ONE orphaned launch .plist
// inside the launch directories, and only after a full launch-dir snapshot
// was written: no backup, no delete. Non-orphaned entries leave via
// `disable` (reversible), never via deletion — that rule is what keeps this
// tool out of rm-wrapper territory. Dry-run is the DEFAULT: mutation requires
// --apply. com.apple.* labels and anything under /System are refused by the
// gate — there is no flag that bypasses it. `sfltool resetbtm` (V0.4b) is
// guarded the same way — no snapshot, no reset — and says in words that its
// snapshot is an audit artifact, not a backup: sfltool has no import.

/// Always the FULL scan: display ids are positional per scan run, so every
/// command that prints or resolves an id must see the same item set. `--user`
/// and `--system` narrow the ROWS, never the scan (V0.4.3 — before, `list
/// --user` renumbered the inventory and its ids meant something else to
/// `disable`/`remove`).
private func runScan(root: String? = nil) throws -> ScanReport {
    guard let root else { return ScanCoordinator().perform(options: ScanOptions()) }
    // V0.9.1: offline analysis. The root must look like a system: a
    // directory with Library or Users (a Time Machine "… - Data" folder,
    // a mounted volume in target disk mode, a disk image).
    let expanded = (root as NSString).expandingTildeInPath
    var isDir: ObjCBool = false
    guard FileManager.default.fileExists(atPath: expanded, isDirectory: &isDir), isDir.boolValue else {
        throw ValidationError("--root \(root): no such directory")
    }
    guard (try? FileManager.default.contentsOfDirectory(atPath: expanded)) != nil else {
        throw ValidationError("--root \(root): not readable — Time Machine backups need Full Disk Access for "
            + "your terminal (System Settings › Privacy & Security › Full Disk Access)")
    }
    guard ["Library", "Users"].contains(where: { FileManager.default.fileExists(atPath: expanded + "/" + $0) }) else {
        throw ValidationError("--root \(root): no Library or Users folder — point at the system's root "
            + "(for Time Machine the \"… - Data\" folder of a backup)")
    }
    return ScanCoordinator(environment: ScanEnvironment(offlineRoot: expanded)).perform(options: ScanOptions())
}

private func emitWarnings(_ report: ScanReport) {
    guard !report.warnings.isEmpty else { return }
    let text = "warnings:\n" + report.warnings.map { "  - " + $0 }.joined(separator: "\n") + "\n"
    FileHandle.standardError.write(Data(text.utf8))
}

struct ListCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "list",
        abstract: "Show the background-service inventory (read-only).")

    @Flag(name: .customLong("json"), help: "JSON output instead of a table")
    var json = false
    @Flag(name: .customLong("csv"), help: "CSV export (V0.6)")
    var csv = false
    @Flag(name: .customLong("markdown"), help: "Markdown table export (V0.6)")
    var markdown = false
    @Flag(name: .customLong("orphans"), help: "show only orphaned entries (reason column)")
    var orphans = false
    @Flag(name: .customLong("running"), help: "show only entries with a live process")
    var running = false
    @Flag(name: .customLong("disabled"), help: "show only disabled entries")
    var disabled = false
    @Flag(name: .customLong("user"), help: "user domain only")
    var user = false
    @Flag(name: .customLong("system"), help: "system domain only")
    var system = false
    @Flag(name: .customLong("all"), help: "include Apple-internal entries")
    var all = false
    @Option(name: .customLong("category"),
            help: ArgumentHelp("only this category: "
                               + ItemCategory.allCases.map(\.rawValue).joined(separator: ", ")))
    var category: String?
    @Option(name: .customLong("origin"),
            help: ArgumentHelp("only this provenance: apple, homebrew, app-store, receipt, manual, unknown"))
    var origin: String?
    private var originFilter: ProvenanceKind?
    @Option(name: .customLong("root"),
            help: ArgumentHelp("offline analysis of another system below this folder (V0.9.1): a Time Machine "
                + "backup's \"… - Data\" folder, a volume in target disk mode — files only, no live state"))
    var root: String?
    @Flag(name: .customLong("by-app"),
          help: "group the entries by the installed app they belong to, each with the rule that ties it there (V0.17)")
    var byApp = false

    mutating func run() throws {
        if byApp {
            guard !csv, !markdown else { throw ValidationError("--by-app goes with the table or --json, not with --csv/--markdown") }
            guard root == nil else { throw ValidationError("--by-app describes this Mac's installed apps — not with --root") }
        }
        if let origin {
            guard let parsed = ProvenanceKind(rawValue: origin) else {
                throw ValidationError("unknown origin '\(origin)' — one of: apple, homebrew, app-store, receipt, manual, unknown")
            }
            originFilter = parsed
        }
        let userOnly = user && !system
        let systemOnly = system && !user
        var filter = ListFilter()
        filter.orphansOnly = orphans
        filter.runningOnly = running
        filter.disabledOnly = disabled
        filter.userOnly = userOnly
        filter.systemOnly = systemOnly
        filter.includeAll = all
        filter.origin = originFilter
        if let category {
            guard let parsed = ItemCategory(rawValue: category) else {
                throw ValidationError("unknown category '\(category)' — one of: "
                    + ItemCategory.allCases.map(\.rawValue).joined(separator: ", "))
            }
            filter.category = parsed
        }

        let report = try runScan(root: root)
        let rows = filter.apply(to: report.items)
        if byApp {
            // The team rule needs every app's signature — read in process, no codesign run.
            let groups = AppGrouping.group(rows, apps: InstalledApps.list().map { $0.resolvingSignature() })
            if json {
                print(try JSONRenderer.encode(groups))
            } else {
                print(AppGroupRenderer.render(groups, items: rows))
                emitWarnings(report)
            }
        } else if json {
            print(try JSONRenderer.encode(rows))
        } else if csv {
            print(ExportRenderer.csv(rows))
        } else if markdown {
            print(ExportRenderer.markdown(rows))
        } else {
            print(TableRenderer.render(rows, mode: orphans ? .orphans : .table))
            emitWarnings(report)
        }
    }
}

struct SnapshotCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "snapshot",
        abstract: "Save or list whole-inventory snapshots for `diff` (V0.6).",
        subcommands: [SnapshotSaveCommand.self, SnapshotListCommand.self],
        defaultSubcommand: SnapshotSaveCommand.self)
}

struct SnapshotSaveCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "save",
        abstract: "Scan and save the full inventory as a snapshot (default).")

    @Option(name: .customLong("name"), help: "a name for the snapshot (letters, digits, - and _)")
    var name: String?
    @Option(name: .customLong("root"), help: "snapshot another system offline (see `list --root`)")
    var root: String?
    @Flag(name: .customLong("json"), help: "machine-readable result")
    var json = false

    mutating func run() throws {
        let report = try runScan(root: root)
        let snapshot = InventorySnapshot(version: LaunchKeeper.configuration.version,
                                         host: root.map { "offline:" + $0 } ?? ProcessInfo.processInfo.hostName,
                                         name: name,
                                         incompleteLayers: report.incompleteLayers, items: report.items)
        let store = InventorySnapshotStore(home: NSHomeDirectory())
        let path = try store.save(snapshot)
        if json {
            struct Saved: Codable { var file: String; var items: Int; var incomplete: [String] }
            print(try JSONRenderer.encode(Saved(file: path, items: report.items.count, incomplete: report.incompleteLayers)))
        } else {
            print("saved \(report.items.count) items to \(path)")
            if !report.incompleteLayers.isEmpty {
                print("note: inventory incomplete (\(report.incompleteLayers.joined(separator: ", "))) — "
                    + "a diff against this snapshot will show those layers as removed")
            }
            emitWarnings(report)
        }
    }
}

struct SnapshotListCommand: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "list", abstract: "List saved snapshots, newest first.")

    @Flag(name: .customLong("json"), help: "machine-readable list")
    var json = false

    mutating func run() throws {
        let entries = InventorySnapshotStore(home: NSHomeDirectory()).list()
        if json {
            print(try JSONRenderer.encode(entries))
        } else if entries.isEmpty {
            print("no snapshots — `launchkeeper snapshot` saves one")
        } else {
            for entry in entries {
                let flags = entry.incomplete ? " (incomplete)" : ""
                print("\(entry.createdAt)  \(entry.itemCount) items  v\(entry.version)\(flags)  "
                    + (entry.name.map { $0 + "  " } ?? "") + entry.file)
            }
        }
    }
}

struct DiffCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "diff",
        abstract: """
        What changed since a snapshot (V0.6).

        Compares a saved snapshot (default: the latest) with a fresh scan —
        or two snapshots — by entry key: added, removed, and changed
        configuration (enabled, path, executable, signature, origin,
        control, schedule, listening …). Running/loaded state only with
        --state. Apple internals hidden unless --all.
        """)

    @Argument(help: "snapshot file, file name or name (default: the latest snapshot)")
    var before: String?
    @Argument(help: "second snapshot to compare against instead of a fresh scan")
    var after: String?
    @Flag(name: .customLong("state"), help: "also compare loaded/running state")
    var state = false
    @Flag(name: .customLong("all"), help: "include Apple internals")
    var all = false
    @Flag(name: .customLong("json"), help: "machine-readable diff")
    var json = false
    @Flag(name: .customLong("exit-code"), help: "exit 1 when there are differences (for scripts)")
    var exitCode = false

    mutating func run() throws {
        let store = InventorySnapshotStore(home: NSHomeDirectory())
        guard let beforePath = store.resolve(before) else {
            throw ValidationError(before.map { "snapshot not found: \($0)" }
                ?? "no snapshots yet — `launchkeeper snapshot` saves one")
        }
        let beforeSnapshot = try store.load(path: beforePath)
        let afterItems: [BackgroundItem]
        let afterLabel: String
        var report: ScanReport?
        if let after {
            guard let afterPath = store.resolve(after) else { throw ValidationError("snapshot not found: \(after)") }
            afterItems = try store.load(path: afterPath).items
            afterLabel = (afterPath as NSString).lastPathComponent
        } else {
            let scan = try runScan()
            report = scan
            afterItems = scan.items
            afterLabel = "now"
        }
        let diff = InventoryDiff.compare(before: beforeSnapshot.items, after: afterItems, includeState: state,
                                         beforeLabel: (beforePath as NSString).lastPathComponent, afterLabel: afterLabel)
            .filtered(includeAll: all)
        if json {
            print(try JSONRenderer.encode(diff))
        } else {
            print(diff.renderText())
            if let report {
                if !report.incompleteLayers.isEmpty {
                    print("note: this scan is incomplete (\(report.incompleteLayers.joined(separator: ", "))) — "
                        + "entries of those layers show as removed, and entries that merge with them "
                        + "(BTM + pluginkit) may change their key; run again when the layer answers")
                }
                emitWarnings(report)
            }
        }
        if exitCode, !diff.isEmpty { throw ExitCode(1) }
    }
}

struct InspectCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "inspect",
        abstract: "Full details for one entry by display id (e.g. 07) or unique name fragment.")

    @Argument(help: "display id, launchd label, name or key fragment")
    var id: String
    @Flag(name: .customLong("json"), help: "JSON output")
    var json = false
    @Flag(name: .customLong("verify"),
          help: "verify the signature in depth: codesign --verify --strict, the authority chain, spctl (notarization), SHA-256 (V0.6)")
    var verify = false

    private struct Inspection: Codable {
        var item: BackgroundItem
        var verification: SignatureVerification?
    }

    mutating func run() throws {
        let env = ScanEnvironment()
        let report = ScanCoordinator(environment: env).perform()
        let needle = id.trimmingCharacters(in: .whitespaces).lowercased()

        var candidates: [BackgroundItem] = []
        if let n = Int(needle), needle.allSatisfy({ $0.isNumber }) {
            candidates = report.items.filter { $0.id == String(format: "%02d", n) }
        }
        if candidates.isEmpty {
            candidates = report.items.filter {
                $0.displayName.lowercased().contains(needle)
                    || $0.label?.lowercased().contains(needle) == true
                    || $0.key.lowercased().contains(needle)
            }
        }

        switch candidates.count {
        case 0:
            throw ValidationError("no entry matches '\(id)' — start with `launchkeeper list`")
        case 1:
            let item = candidates[0]
            var verification: SignatureVerification?
            if verify {
                let bundleTypes: Set<ItemType> = [.systemExtension, .kernelExtension, .plugin]
                if let target = item.executable ?? (bundleTypes.contains(item.type) ? item.path : nil) {
                    verification = SignatureVerifier(runner: env.runner, fileManager: env.fileManager).verify(path: target)
                }
            }
            if json {
                print(try JSONRenderer.encode(verify ? Inspection(item: item, verification: verification)
                                                     : Inspection(item: item, verification: nil)))
            } else {
                print(InspectRenderer.render(item, uid: env.uid))
                if verify {
                    print(verification?.renderText() ?? "  verification: nothing to verify — no executable or bundle on this entry")
                }
            }
        default:
            let preview = candidates.prefix(6)
                .map { "[\($0.id)] \($0.displayName)" }
                .joined(separator: "\n  ")
            throw ValidationError("ambiguous '\(id)' — \(candidates.count) matches:\n  \(preview)")
        }
    }
}

struct DoctorCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "doctor",
        abstract: "Environment health check and inventory summary (read-only).")

    @Flag(name: .customLong("json"), help: "machine-readable output (checks, warnings, orphans)")
    var json = false

    private struct DoctorJSON: Codable {
        var checks: [String]
        var warnings: [String]
        var orphanCount: Int
        var orphans: [BackgroundItem]
        /// V0.14: granted | denied | unknown — for the terminal this runs in.
        var fullDiskAccess: String
    }

    /// The Full Disk Access line of the report (V0.14).
    private static func accessLine(_ access: FullDiskAccess) -> String {
        switch access {
        case .granted: return "Full Disk Access: granted to this terminal"
        case .denied:
            return "Full Disk Access: NOT granted to this terminal — moving containers of other apps "
                + "(leftovers) is refused until it is (System Settings › Privacy & Security › Full Disk Access)"
        case .unknown: return "Full Disk Access: could not be determined"
        }
    }

    /// The line about the app service's autostart watch (V0.19).
    private static func watchLine(_ store: AutostartWatchStore) -> String {
        guard let status = store.status(), status.processExists else {
            return "Background watch: no service runs (the LaunchKeeper app brings it)"
        }
        guard status.enabled else { return "Background watch: off (process \(status.pid), \(status.version))" }
        var line = "Background watch: on (process \(status.pid), \(status.version))"
        if let entries = status.entries { line += ", \(entries) entries in the reference" }
        if let last = status.lastCheck { line += ", last check " + LedgerCommand.day(last) }
        if let skip = status.lastSkip { line += " — last scan skipped: \(skip)" }
        if !status.fileEvents { line += " — no file events, interval only" }
        return line
    }

    /// The ledger line of the report (V0.18).
    private static func ledgerLine(_ store: LedgerStore) -> String {
        guard let state = store.state() else { return "Ledger: not started (`launchkeeper ledger update`)" }
        var line = "Ledger: \(state.summary.apps) apps, \(state.summary.entries) entries, last update "
            + LedgerCommand.day(state.lastUpdate)
        // A keeper counts while its process exists — its sign of life can
        // be old after the Mac slept, and a status file can outlive a crash.
        let keepers = LedgerStore.Keeper.allCases.compactMap { store.agentStatus(of: $0) }
            .filter(\.processExists)
        if let keeper = keepers.first {
            line += " — kept up to date by process \(keeper.pid) (\(keeper.version))"
        } else {
            line += " — nothing keeps it up to date"
        }
        return line
    }

    mutating func run() throws {
        let report = try runScan()
        let access = FullDiskAccess.status()
        if json {
            let orphans = report.items.filter { $0.orphaned }
            print(try JSONRenderer.encode(DoctorJSON(
                checks: report.checks, warnings: report.warnings,
                orphanCount: orphans.count, orphans: orphans, fullDiskAccess: access.rawValue)))
            return
        }
        print("launchkeeper doctor — read-only checks")
        for check in report.checks {
            print("  . \(check)")
        }
        print("  \(access == .denied ? "!" : ".") \(Self.accessLine(access))")
        print("  . \(Self.ledgerLine(LedgerStore()))")
        print("  . \(Self.watchLine(AutostartWatchStore()))")
        if report.warnings.isEmpty {
            print("  no warnings")
        } else {
            print("  warnings (\(report.warnings.count)):")
            for warning in report.warnings {
                print("    ! \(warning)")
            }
        }
        let orphans = report.items.filter { $0.orphaned }.count
        if orphans > 0 {
            print("\n\(orphans) orphaned entries — inspect with: launchkeeper list --orphans")
        }
    }
}

struct BackgroundCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "background",
        abstract: """
        The Login Items & Extensions pane, rebuilt from the inventory (read-only).

        "Open at Login" and "Allow in the Background" as System Settings shows
        them: one row per app or developer with its switch state and the
        components beneath. The switch is derived from the components; the
        switch itself lives in System Settings — launchkeeper never writes
        to Background Task Management.
        """)

    @Flag(name: .customLong("json"), help: "machine-readable view")
    var json = false

    mutating func run() throws {
        let report = try runScan()
        let view = BackgroundView.build(from: report)
        if json {
            print(try JSONRenderer.encode(view))
        } else {
            print(view.renderText())
            emitWarnings(report)
        }
    }
}

struct ReceiptsCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "receipts",
        abstract: """
        Package receipts behind the inventory (read-only, V0.6).

        One row per installer package pkgutil knows: version, install date,
        how many of its files are still on disk, and the inventory entries
        attributed to it. Apple's own packages with --all.
        """)

    @Flag(name: .customLong("json"), help: "machine-readable view")
    var json = false
    @Flag(name: .customLong("all"), help: "include Apple's packages")
    var all = false
    @Flag(name: .customLong("missing"), help: "only receipts with missing files")
    var missing = false

    mutating func run() throws {
        let report = try runScan()
        var view = ReceiptsView.build(from: report, includeApple: all)
        if missing { view.rows = view.rows.filter { $0.missingFiles > 0 } }
        if json {
            print(try JSONRenderer.encode(view))
        } else {
            print(view.renderText())
            emitWarnings(report)
        }
    }
}

// MARK: - V0.8 cleanup commands

struct UninstallCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "uninstall",
        abstract: """
        Uninstall an installer package by its receipt (V0.8; dry-run by default).

        Expert tool — you have been warned. Only files that still match the
        package's bill of materials (size + checksum, link target) and that no
        other receipt lists are taken away, and they are MOVED into the
        quarantine, not deleted: `launchkeeper quarantine restore` puts them
        back. Edited files, shared folders and /System stay. The receipt is
        forgotten only when nothing of the package stays on disk (a copy is
        kept). Address the package by its exact id — see `launchkeeper receipts`.
        """)

    @Argument(help: "exact package identifier, e.g. com.vendor.tool.pkg")
    var packageIdentifier: String
    @Flag(name: .customLong("apply"), help: "move into the quarantine (sudo) instead of only showing the plan")
    var apply = false
    @Flag(name: .customLong("list"), help: "print every file that would move, not just the move roots")
    var list = false
    @Flag(name: .customLong("verify-as-root"),
          help: "prove root-only files now (sudo) so the dry-run shows exactly what --apply moves")
    var verifyAsRoot = false
    @Flag(name: .customLong("json"), help: "machine-readable output (includes every classified path)")
    var json = false

    mutating func run() throws {
        let engine = CleanupEngine(history: cliHistory())
        let result = engine.uninstall(packageIdentifier: packageIdentifier, apply: apply, verifyAsRoot: verifyAsRoot)
        try printCleanup(result, engine: engine, list: list, json: json)
    }
}

// MARK: - V0.9 observe

struct WatchCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "watch",
        abstract: """
        Report new, removed and changed autostart entries as they happen (V0.9, read-only).

        The first complete scan is the baseline. File-system events on the
        autostart locations (launch directories, helpers, StartupItems,
        system extensions, paths.d, loginwindow, /Applications) trigger a
        rescan after a short quiet period; a full rescan also runs every
        --interval seconds for what has no file to watch (Background Task
        Management, extensions, crontab, firewall). An incomplete scan is
        skipped, never reported as "removed". Events go to the terminal and,
        as JSON lines, to ~/Library/Logs/launchkeeper/watch.log. Ctrl-C ends it.
        """)

    @Option(name: .customLong("interval"), help: "seconds between full rescans (default 300, minimum 30)")
    var interval: Int = 300
    @Flag(name: .customLong("notify"), help: "also post a macOS notification for every change")
    var notify = false
    @Flag(name: .customLong("json"), help: "print events as JSON lines")
    var json = false
    @Flag(name: .customLong("all"), help: "include Apple internals")
    var all = false
    @Flag(name: .customLong("state"), help: "also report loaded/running changes (noisy)")
    var state = false
    @Flag(name: .customLong("no-fsevents"), help: "rescan on the interval only")
    var noFSEvents = false
    @Flag(name: .customLong("verbose"), help: "also print rescans that found no change")
    var verbose = false

    mutating func run() throws {
        let session = WatchSession(includeAll: all, includeState: state, json: json, notify: notify, verbose: verbose)
        print("launchkeeper watch — baseline scan first (a cold Background Task Management dump can take minutes)…")
        fflush(stdout)
        session.start(interval: max(30, interval), fsevents: !noFSEvents)
        withExtendedLifetime(session) { dispatchMain() }
    }
}

/// All state lives on one serial queue: FSEvents callbacks, the interval
/// timer and the scans themselves — so a scan never overlaps another and
/// events that arrive while scanning collapse into one rescan.
final class WatchSession: @unchecked Sendable {
    private let queue = DispatchQueue(label: "launchkeeper.watch")
    private let watcher: InventoryWatcher
    private let log = WatchEventLog()
    private let runner = SystemCommandRunner()
    private let json: Bool
    private let notify: Bool
    private let verbose: Bool
    private var pending: DispatchWorkItem?
    private var reasons: [String] = []
    private var timer: DispatchSourceTimer?
    private var triggers: FileSystemTriggers?
    /// Rescans set off by files reuse the last BTM dump (a cold one takes
    /// minutes); the interval rescan refreshes it.
    private let btmCache = BTMDumpCache()

    init(includeAll: Bool, includeState: Bool, json: Bool, notify: Bool, verbose: Bool) {
        self.json = json
        self.notify = notify
        self.verbose = verbose
        let cache = btmCache
        watcher = InventoryWatcher(includeAll: includeAll, includeState: includeState) {
            ScanCoordinator(environment: ScanEnvironment(btmCache: cache)).perform(options: ScanOptions())
        }
    }

    func start(interval: Int, fsevents: Bool) {
        queue.async { self.emit(self.watcher.tick(trigger: "start")) }
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + .seconds(interval), repeating: .seconds(interval))
        timer.setEventHandler { self.schedule("interval", after: 0) }
        timer.resume()
        self.timer = timer
        guard fsevents else { return }
        let fs = FileSystemTriggers(paths: WatchPaths(), queue: queue) { path in
            self.schedule("fsevents: \(path)", after: 5)
        }
        if !fs.start() {
            FileHandle.standardError.write(Data("FSEvents unavailable — interval rescans only\n".utf8))
        }
        triggers = fs
    }

    /// On the queue: collect reasons, restart the quiet period.
    private func schedule(_ reason: String, after delay: TimeInterval) {
        reasons.append(reason)
        pending?.cancel()
        let work = DispatchWorkItem { [self] in
            let trigger = reasons.count == 1 ? reasons[0] : "\(reasons[0]) (+\(reasons.count - 1) more)"
            btmCache.preferCached = !reasons.contains("interval")
            reasons.removeAll()
            let events = watcher.tick(trigger: trigger)
            if events.isEmpty, verbose {
                print("[\(ISO8601DateFormatter().string(from: Date()))] rescan after \(trigger): no change")
                fflush(stdout)
            }
            emit(events)
        }
        pending = work
        queue.asyncAfter(deadline: .now() + delay, execute: work)
    }

    private func emit(_ events: [WatchEvent]) {
        for event in events {
            log.append(event)
            if json {
                if let data = try? JSONEncoder().encode(event) { print(String(decoding: data, as: UTF8.self)) }
            } else {
                print("[\(event.timestamp)] \(event.summary)")
            }
            if notify, event.kind != .baseline, event.kind != .skipped {
                // The text travels as argv, never inside the AppleScript source.
                _ = runner.run(command: "/usr/bin/osascript",
                               arguments: ["-e", "on run argv", "-e",
                                           "display notification (item 2 of argv) with title (item 1 of argv)",
                                           "-e", "end run", "launchkeeper", event.summary], timeout: 10)
            }
        }
        fflush(stdout)
    }
}

/// The CLI's history store. As root nothing is recorded (root writes nothing
/// into a home) — a real run says so once, on stderr, instead of leaving a
/// silent gap in the history.
func cliHistory() -> HistoryStore {
    if geteuid() == 0, CommandLine.arguments.contains("--apply"), !rootHistoryNoteShown {
        rootHistoryNoteShown = true
        FileHandle.standardError.write(Data("note: running as root — this run is not recorded in the history\n".utf8))
    }
    return HistoryStore(tool: "cli")
}
nonisolated(unsafe) private var rootHistoryNoteShown = false

struct HistoryCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "history",
        abstract: """
        What launchkeeper really did (V0.15): every run with --apply, newest first.

        Dry-runs are not history — they stay in the audit log. Runs of the
        LaunchKeeper app are listed too. A run started as root (sudo
        launchkeeper …) is not recorded: root writes nothing into a home.
        Kept for 12 months unless --keep-months says otherwise (0 = keep
        everything).
        """)

    @Option(name: .customLong("days"), help: "only the last N days (default 30; 0 = everything kept)")
    var days: Int = 30
    @Option(name: .customLong("action"), help: "only this action, e.g. remove, leftovers, quarantine-purge")
    var action: String?
    @Option(name: .customLong("outcome"), help: "only this outcome: ok, failed or refused")
    var outcome: String?
    @Option(name: .customLong("keep-months"), help: "set how many months are kept (0 = everything) and exit")
    var keepMonths: Int?
    @Flag(name: .customLong("json"), help: "machine-readable output")
    var json = false

    func run() throws {
        let store = HistoryStore(tool: "cli")
        if let keepMonths {
            if let failure = store.setKeepMonths(keepMonths) {
                FileHandle.standardError.write(Data((failure + "\n").utf8))
                throw ExitCode(1)
            }
            print(keepMonths == 0 ? "history: everything is kept" : "history: kept for \(keepMonths) month(s)")
            return
        }
        guard days >= 0 else { throw ValidationError("--days must not be negative") }
        var wanted: HistoryOutcome?
        if let outcome {
            guard let parsed = HistoryOutcome(rawValue: outcome) else {
                throw ValidationError("--outcome is ok, failed or refused")
            }
            wanted = parsed
        }
        let since = days == 0 ? nil : Date().addingTimeInterval(-Double(days) * 86_400)
        let page = store.read(since: since)
        let records = page.records.filter {
            (action == nil || $0.action == action) && (wanted == nil || $0.outcome == wanted)
        }
        if json {
            struct HistoryJSON: Codable {
                var records: [HistoryRecord]
                var unreadableLines: Int
                var keepMonths: Int
                var directory: String
            }
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            encoder.dateEncodingStrategy = .iso8601
            print(String(decoding: try encoder.encode(HistoryJSON(
                records: records, unreadableLines: page.unreadableLines, keepMonths: store.keepMonths,
                directory: store.directory)), as: UTF8.self))
            return
        }
        if records.isEmpty {
            print(days == 0 ? "no history yet" : "nothing in the last \(days) day(s)")
        }
        let formatter = DateFormatter()
        // Fixed format: the user's calendar and locale must not change the digits.
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyy-MM-dd HH:mm"
        for record in records {
            let mark: String
            switch record.outcome {
            case .ok: mark = "ok     "
            case .failed: mark = "FAILED "
            case .refused: mark = "refused"
            }
            print("\(formatter.string(from: record.time))  \(mark)  \(record.action)  \(record.target)  [\(record.tool)]")
            if let detail = record.detail { print("      \(detail)") }
            if let quarantine = record.quarantine { print("      quarantine: \(quarantine)") }
        }
        if page.unreadableLines > 0 { print("\(page.unreadableLines) unreadable line(s) skipped") }
        print("history: \(store.directory)")
    }
}

// MARK: - V0.17 app ledger

struct AppsCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "apps",
        abstract: """
        The installed apps and what belongs to each (V0.17). Read-only.

        Without an argument: the apps in /Applications and ~/Applications.
        With a bundle identifier, a path or an exact name: that app's ledger —
        every entry with the rule that ties it to the app. Only entries a rule
        proves (named by the exact bundle identifier, a service that runs the
        app's own code) are marked as certain; a name alone is never enough.
        Documents, Desktop, Downloads, Pictures, Music, Movies, iCloud Drive,
        other volumes and other users are never searched.
        """)

    @Argument(help: "bundle identifier, path of the .app, or its exact name")
    var app: String?
    @Option(name: .customLong("exclude"), help: "a further folder that is never listed (absolute, or relative to the home); repeatable")
    var exclude: [String] = []
    @Flag(name: .customLong("json"), help: "machine-readable output")
    var json = false

    mutating func run() throws {
        let installed = InstalledApps.list()
        guard let query = app else {
            guard exclude.isEmpty else { throw ValidationError("--exclude goes with an app: `launchkeeper apps <bundle-id> --exclude …`") }
            if json {
                // Machine-readable means complete: with team and app groups.
                print(try JSONRenderer.encode(installed.map { $0.resolvingSignature() }))
            } else {
                for app in installed { print("\(app.name)  \(app.bundleIdentifier)  \(app.path)") }
                print("\(installed.count) apps — `launchkeeper apps <bundle-id>` shows what belongs to one")
            }
            return
        }
        // Anything that names a bundle is a path — made absolute first, so
        // it matches the installed app it may be.
        let looksLikePath = query.contains("/") || query.hasSuffix(".app")
        let absolute = looksLikePath
            ? URL(fileURLWithPath: (query as NSString).expandingTildeInPath).standardizedFileURL.path : query
        var matches = InstalledApps.find(absolute, in: installed)
        if matches.isEmpty, looksLikePath { matches = InstalledApps.find(query, in: installed) }
        // A path works for an app outside the application folders, too.
        if matches.isEmpty, looksLikePath, let direct = AppIdentity.read(bundlePath: absolute) { matches = [direct] }
        guard let match = matches.first else {
            throw ValidationError("no installed app matches '\(query)' — start with `launchkeeper apps`")
        }
        guard matches.count == 1 else {
            throw ValidationError("ambiguous '\(query)' — \(matches.count) apps:\n  "
                                  + matches.map(\.path).joined(separator: "\n  ") + "\nname one by its path")
        }
        let found = match.resolvingSignature()
        // Other apps' containers are opened only with Full Disk Access —
        // without it macOS may ask the user, and a read-only list must not.
        let access = FullDiskAccess.status()
        let entries = AppAttribution(exclusions: LedgerExclusions(custom: exclude),
                                     others: installed.filter { $0.path != found.path },
                                     inspectContainers: access == .granted)
            .entries(for: found)
        if json {
            struct Row: Codable {
                var path: String; var kind: String; var rule: String; var detail: String
                var confidence: String; var preselected: Bool; var userData: Bool; var needsRoot: Bool
                var caveat: String?
            }
            struct Report: Codable { var app: AppIdentity; var entries: [Row] }
            print(try JSONRenderer.encode(Report(app: found, entries: entries.map {
                Row(path: $0.path, kind: $0.kind, rule: $0.rule.rawValue, detail: $0.detail,
                    confidence: $0.confidence.rawValue, preselected: $0.preselected, userData: $0.userData,
                    needsRoot: $0.needsRoot, caveat: $0.caveat)
            })))
            return
        }
        print("\(found.name) \(found.version ?? "")  \(found.bundleIdentifier)"
              + (found.teamIdentifier.map { "  team \($0)" } ?? "  no signing team"))
        for confidence in LedgerConfidence.allCases {
            let group = entries.filter { $0.confidence == confidence }
            guard !group.isEmpty else { continue }
            print("\n\(confidence.rawValue) (\(group.count))")
            for entry in group {
                let marks = (entry.userData ? " [user data]" : "") + (entry.needsRoot ? " [root]" : "")
                print("  \(entry.path)\(marks)")
                print("      \(entry.kind) — \(entry.detail)")
                if let caveat = entry.caveat { print("      but: \(caveat)") }
            }
        }
        let preselected = entries.filter(\.preselected).count
        print("\n\(entries.count) entries, \(preselected) certain and free of user data. Nothing was changed.")
        if access != .granted {
            print("Without Full Disk Access the containers were not looked into: a container counts as user data, "
                  + "and one named by a UUID is not found.")
        }
    }
}

// MARK: - V0.20 updates

struct UpdatesCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "updates",
        abstract: """
        Which installed apps have a newer version (V0.20). Read-only.

        Each app is asked at the source its own bundle points to: its
        Sparkle feed, the Mac App Store (a store receipt), or the Homebrew
        cask that installed it. Nothing is downloaded or replaced. For every
        update the pre-check says whether it could be verified before it
        replaces the app: feed and download over HTTPS, an update key in the
        installed app, a signature at the feed's entry.

        Asking tells each vendor's server that its app is installed here —
        what the app's own updater tells it, too. `--offline` asks nobody
        and lists the source and the host each app would be asked at.
        """)

    @Argument(help: "bundle identifier, path of the .app, or its exact name; without it all installed apps")
    var app: String?
    @Flag(name: .customLong("offline"), help: "ask nobody: only the source and the host that would be asked")
    var offline = false
    @Flag(name: .customLong("all"), help: "also list apps that are current or have no known source")
    var all = false
    @Flag(name: .customLong("json"), help: "machine-readable output")
    var json = false

    mutating func run() throws {
        var installed = InstalledApps.list()
        if let query = app {
            let looksLikePath = query.contains("/") || query.hasSuffix(".app")
            let absolute = looksLikePath
                ? URL(fileURLWithPath: (query as NSString).expandingTildeInPath).standardizedFileURL.path : query
            installed = InstalledApps.find(absolute, in: installed)
            guard !installed.isEmpty else { throw ValidationError("no installed app matches “\(query)” — see `launchkeeper apps`") }
        }
        let facts = UpdateChecker.facts(for: installed)
        let checker = UpdateChecker(fetch: .live(client: "launchkeeper/" + LaunchKeeper.configuration.version))
        let statuses = offline ? checker.plan(facts) : checker.check(facts)
        if json {
            print(try JSONRenderer.encode(statuses))
        } else {
            print(UpdateRenderer.render(statuses, all: all || app != nil))
            if !offline { print("Nothing was downloaded or changed.") }
        }
    }
}

struct UpdateCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "update",
        abstract: """
        Replace one app with its newer version — verified first (V0.21).

        Without a flag the run only plans: local checks and the answer of
        the app's source, nothing downloaded. `--verify` also downloads and
        runs every check, and discards the download. `--apply` replaces the
        app.

        An app with a Sparkle feed is replaced only when the download
        carries the signature of the key in the INSTALLED app, is the same
        app from the same maker in a newer version, and Gatekeeper accepts
        it as notarized. The old version goes into the quarantine;
        `--undo <entry>` brings it back. A Homebrew cask is upgraded by
        `brew upgrade --cask` — the cask's own steps run, no password is
        asked for or passed on (where sudo needs none, a cask's step can
        still run as administrator), and Homebrew keeps no old version.
        App Store apps are left to the App Store.

        Never touched: apps that are running, apps you do not own,
        installer packages.
        """)

    @Argument(help: "bundle identifier, path of the .app, or its exact name")
    var app: String?
    @Flag(name: .customLong("verify"), help: "download and verify, then discard — the app is not touched")
    var verify = false
    @Flag(name: .customLong("apply"), help: "replace the app (with --undo: bring the old version back)")
    var apply = false
    @Option(name: .customLong("undo"), help: "the quarantine entry of an update: bring the replaced version back")
    var undo: String?
    @Flag(name: .customLong("json"), help: "machine-readable output")
    var json = false

    mutating func run() throws {
        let installer = AppUpdateInstaller.live(client: "launchkeeper/" + LaunchKeeper.configuration.version, tool: "cli")
        let result: UpdateInstallResult
        if let undo {
            guard app == nil, !verify else { throw ValidationError("--undo takes the quarantine entry only (and --apply)") }
            guard QuarantineStore.isValidName(undo) else { throw ValidationError("not a quarantine entry's name") }
            result = installer.undo(name: undo, apply: apply)
        } else {
            guard let query = app else { throw ValidationError("name the app to update — see `launchkeeper updates`") }
            guard !(verify && apply) else { throw ValidationError("--verify or --apply, not both") }
            let looksLikePath = query.contains("/") || query.hasSuffix(".app")
            let absolute = looksLikePath
                ? URL(fileURLWithPath: (query as NSString).expandingTildeInPath).standardizedFileURL.path : query
            let found = InstalledApps.find(absolute, in: InstalledApps.list())
            guard found.count == 1 else {
                throw ValidationError(found.isEmpty ? "no installed app matches “\(query)” — see `launchkeeper apps`"
                                                    : "“\(query)” matches \(found.count) apps — name one by its path")
            }
            result = installer.install(UpdateChecker.facts(for: found)[0], mode: apply ? .apply : verify ? .verify : .plan)
        }
        print(json ? try JSONRenderer.encode(result) : UpdateInstallRenderer.render(result))
        switch result.outcome {
        case .refused: throw ExitCode(2)
        case .failed: throw ExitCode(1)
        default: break
        }
    }
}

// MARK: - V0.18 the kept ledger

struct LedgerCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "ledger",
        abstract: """
        The kept ledger: what belonged to each app, and since when (V0.18).

        `apps <id>` compares once. The ledger keeps the result: every
        `ledger update` folds what the rules find now into one record per
        app, so an entry carries the date it was first seen, and what a
        deleted app left behind stays on record. Nothing outside
        ~/Library/Application Support/launchkeeper/ledger is written.
        """,
        subcommands: [LedgerListCommand.self, LedgerShowCommand.self, LedgerUpdateCommand.self,
                      LedgerWatchCommand.self],
        defaultSubcommand: LedgerListCommand.self)

    /// A date as the terminal shows it.
    static func day(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyy-MM-dd HH:mm"
        return formatter.string(from: date)
    }

    /// JSON with dates as ISO 8601 — the ledger's output is mostly dates.
    static func json(_ value: some Encodable) throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        return String(decoding: try encoder.encode(value), as: UTF8.self)
    }

    /// One line on what a run did.
    static func line(_ summary: LedgerUpdateSummary) -> String {
        if let skipped = summary.skipped { return "nothing done — \(skipped)" }
        return "\(summary.apps) apps, \(summary.entries) entries on record; \(summary.newApps) new apps, "
            + "\(summary.newEntries) new entries, \(summary.goneEntries) gone, \(summary.removedApps) removed apps "
            + "with something left; \(summary.written) records written"
            + (summary.failures.isEmpty ? "" : "\n  ! " + summary.failures.joined(separator: "\n  ! "))
    }
}

struct LedgerListCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "list", abstract: "The apps on record, removed ones last (read-only).")

    @Flag(name: .customLong("removed"), help: "only apps whose bundle is gone but that left something behind")
    var removed = false
    @Flag(name: .customLong("json"), help: "machine-readable output")
    var json = false

    mutating func run() throws {
        let store = LedgerStore()
        let contents = store.contents()
        if let failure = contents.failure { throw ValidationError(failure) }
        let records = contents.records.filter { !removed || $0.removedSince != nil }
        if json {
            struct Report: Codable {
                var state: LedgerState?
                var agent: LedgerAgentStatus?
                var terminal: LedgerAgentStatus?
                var unreadable: Int
                var records: [AppLedgerRecord]
            }
            print(try LedgerCommand.json(Report(state: store.state(), agent: store.agentStatus(of: .service),
                                                 terminal: store.agentStatus(of: .terminal),
                                                 unreadable: contents.unreadable, records: records)))
            return
        }
        guard let state = store.state() else {
            print("No ledger yet — `launchkeeper ledger update` records the starting stock.")
            return
        }
        for record in records {
            let later = record.existing.filter { !$0.initial }.count
            let status = record.removedSince.map { "  REMOVED \(LedgerCommand.day($0))" } ?? ""
            print("\(record.app.name)  \(record.app.bundleIdentifier)  \(record.existing.count) entries"
                  + (later > 0 ? ", \(later) since first seen" : "") + status)
        }
        print("\n\(records.count) apps on record since \(LedgerCommand.day(state.started)), "
              + "last update \(LedgerCommand.day(state.lastUpdate)).")
        if contents.unreadable > 0 { print("\(contents.unreadable) files in the ledger are no record and were skipped.") }
    }
}

struct LedgerShowCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "show", abstract: "One app's record: every entry with its rule and its dates (read-only).")

    @Argument(help: "bundle identifier, path of the .app, or its exact name — removed apps included")
    var app: String
    @Flag(name: .customLong("json"), help: "machine-readable output")
    var json = false

    mutating func run() throws {
        let contents = LedgerStore().contents()
        // "Cannot read the ledger" must not come out as "no such app".
        if let failure = contents.failure { throw ValidationError(failure) }
        let records = contents.records
        let matches = InstalledApps.find(app, in: records.map(\.app))
        let found = records.filter { matches.contains($0.app) }
        guard let record = found.first else {
            throw ValidationError("no app on record matches '\(app)' — see `launchkeeper ledger`")
        }
        guard found.count == 1 else {
            throw ValidationError("ambiguous '\(app)' — \(found.count) apps:\n  "
                                  + found.map(\.app.path).joined(separator: "\n  ") + "\nname one by its path")
        }
        if json {
            // With what a program would otherwise have to work out itself:
            // the effective confidence and whether the entry would be ticked.
            struct Row: Codable {
                var path: String; var kind: String; var rule: String; var detail: String
                var confidence: String; var preselected: Bool; var exists: Bool
                var userData: Bool; var needsRoot: Bool; var caveat: String?
                var initial: Bool; var firstSeen: Date?; var goneSince: Date?; var unconfirmedSince: Date?
            }
            struct Report: Codable {
                var app: AppIdentity; var firstSeen: Date; var sawInstall: Bool; var removedSince: Date?
                var entries: [Row]
            }
            print(try LedgerCommand.json(Report(
                app: record.app, firstSeen: record.firstSeen, sawInstall: record.sawInstall,
                removedSince: record.removedSince,
                entries: record.entries.map {
                    Row(path: $0.entry.path, kind: $0.entry.kind, rule: $0.entry.rule.rawValue, detail: $0.entry.detail,
                        confidence: $0.entry.confidence.rawValue, preselected: $0.preselected, exists: $0.exists,
                        userData: $0.entry.userData, needsRoot: $0.entry.needsRoot, caveat: $0.entry.caveat,
                        initial: $0.initial, firstSeen: $0.entry.firstSeen, goneSince: $0.goneSince,
                        unconfirmedSince: $0.unconfirmedSince)
                })))
            return
        }
        print("\(record.app.name) \(record.app.version ?? "")  \(record.app.bundleIdentifier)  \(record.app.path)")
        print("on record since \(LedgerCommand.day(record.firstSeen))"
              + (record.sawInstall ? " (the app was new then)" : " (it was already installed)")
              + (record.removedSince.map { " — REMOVED \(LedgerCommand.day($0))" } ?? ""))
        for confidence in LedgerConfidence.allCases {
            let group = record.entries.filter { $0.entry.confidence == confidence }
            guard !group.isEmpty else { continue }
            print("\n\(confidence.rawValue) (\(group.count))")
            for item in group {
                let entry = item.entry
                let marks = (entry.userData ? " [user data]" : "") + (entry.needsRoot ? " [root]" : "")
                    + (item.goneSince.map { " [gone \(LedgerCommand.day($0))]" } ?? "")
                    + (item.unconfirmedSince.map { " [no rule confirms it since \(LedgerCommand.day($0))]" } ?? "")
                print("  \(entry.path)\(marks)")
                let since = item.initial ? "there when the app came on record" : "first seen \(entry.firstSeen.map(LedgerCommand.day) ?? "?")"
                print("      \(entry.kind) — \(entry.detail) — \(since)")
                if let caveat = entry.caveat { print("      but: \(caveat)") }
            }
        }
        print("\n\(record.existing.count) entries exist, \(record.entries.filter(\.preselected).count) certain, "
              + "confirmed and free of user data. Nothing was changed.")
    }
}

struct LedgerUpdateCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "update",
        abstract: """
        Bring the ledger up to date with what is on disk.

        Reads the application and library folders, writes only the ledger's
        own files. The first run records the starting stock.
        """)

    @Option(name: .customLong("exclude"), help: "a further folder that is never listed (absolute, or relative to the home); repeatable")
    var exclude: [String] = []
    @Flag(name: .customLong("json"), help: "machine-readable output")
    var json = false

    mutating func run() throws {
        guard geteuid() != 0 else { throw ValidationError("run `ledger update` as yourself, not with sudo — the ledger is per user") }
        let summary = LedgerUpdater.live(custom: exclude).update()
        if json {
            print(try JSONRenderer.encode(summary))
        } else {
            print(LedgerCommand.line(summary))
        }
        // A run that wrote only part of what it found is no success either.
        if summary.skipped != nil || !summary.failures.isEmpty { throw ExitCode(1) }
    }
}

struct LedgerWatchCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "watch",
        abstract: """
        Keep the ledger up to date until Ctrl-C.

        One update at the start, one whenever a name appears or disappears
        in a folder the rules read, one every six hours. Installs nothing:
        the LaunchKeeper app can run the same as a service from login on.
        """)

    mutating func run() throws {
        guard geteuid() != 0 else { throw ValidationError("run `ledger watch` as yourself, not with sudo — the ledger is per user") }
        // A status file of its own: the app's service writes another one,
        // and neither is taken for the other.
        let agent = LedgerAgent(version: LaunchKeeper.configuration.version, keeper: .terminal, log: { line in
            print("\(LedgerCommand.day(Date()))  \(line)")
            fflush(stdout)
        })
        // Ctrl-C and SIGTERM: take the status away, then leave.
        var sources: [DispatchSourceSignal] = []
        for number in [SIGINT, SIGTERM] {
            signal(number, SIG_IGN)
            let source = DispatchSource.makeSignalSource(signal: number, queue: .main)
            source.setEventHandler {
                agent.retireStatus()
                Foundation.exit(0)
            }
            source.resume()
            sources.append(source)
        }
        agent.start()
        withExtendedLifetime(sources) { dispatchMain() }
    }
}

struct LeftoversCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "leftovers",
        abstract: """
        What gone apps left behind (V0.8.2): preferences, caches, support folders, containers.

        Without an argument: a read-only list. An entry counts only when its
        name is a bundle id, and the app counts as gone only when the
        application folders, LaunchServices and Spotlight all agree and no
        running app or same-vendor app claims it. With a bundle id: move that
        app's leftovers into the quarantine (dry-run by default; sudo only
        for /Library). `launchkeeper quarantine restore` brings them back.
        """)

    @Argument(help: "exact bundle identifier of a gone app — see `launchkeeper leftovers`")
    var bundleIdentifier: String?
    @Flag(name: .customLong("apply"), help: "move into the quarantine instead of only showing the plan")
    var apply = false
    @Flag(name: .customLong("all"), help: "list also entries whose app is present or unknown, with the reason")
    var all = false
    @Flag(name: .customLong("json"), help: "machine-readable output")
    var json = false

    mutating func run() throws {
        let engine = CleanupEngine(history: cliHistory())
        let sources = liveAppPresenceSources()
        if let id = bundleIdentifier {
            try printCleanup(engine.removeAppLeftovers(bundleIdentifier: id, sources: sources, apply: apply),
                             engine: engine, list: false, json: json)
            return
        }
        let candidates = engine.leftoverScanner().scan(sources: sources)
        let shown = all ? candidates : candidates.filter { $0.presence.label == "gone" }
        if json {
            struct Row: Codable {
                var bundleIdentifier: String; var presence: String; var reason: String
                var bytes: UInt64; var paths: [LeftoverPath]
            }
            print(try JSONRenderer.encode(shown.map { candidate -> Row in
                let reason: String
                switch candidate.presence {
                case .present(let why), .unknown(let why): reason = why
                case .noAppEvidence: reason = "no sign it was an app"
                case .gone(let proofs): reason = proofs.joined(separator: "; ")
                    + "; was an app: " + candidate.appEvidence.joined(separator: ", ")
                }
                return Row(bundleIdentifier: candidate.bundleIdentifier, presence: candidate.presence.label,
                           reason: reason, bytes: candidate.totalBytes, paths: candidate.paths)
            }))
            return
        }
        for candidate in shown {
            let size = ByteCountFormatter.string(fromByteCount: Int64(candidate.totalBytes), countStyle: .file)
            var line = "\(candidate.bundleIdentifier)  [\(candidate.presence.label)]  \(size)"
            if case .present(let why) = candidate.presence { line += " — \(why)" }
            if case .unknown(let why) = candidate.presence { line += " — \(why)" }
            if case .gone = candidate.presence { line += " — was an app: " + candidate.appEvidence.joined(separator: ", ") }
            print(line)
            for path in candidate.paths { print("    \(path.kind): \(path.path)" + (path.needsRoot ? "  (sudo)" : "")) }
        }
        let gone = candidates.filter { $0.presence.label == "gone" }
        print("\n\(gone.count) gone app(s) with leftovers, \(candidates.count) bundle-id entries checked"
              + (all ? "" : " (--all shows the rest)"))
        if !gone.isEmpty { print("take them away (dry-run first): launchkeeper leftovers <bundle-id>") }
    }
}

/// LaunchServices and the running apps through AppKit — only the CLI links it.
private func liveAppPresenceSources() -> AppPresenceSources {
    let runner = SystemCommandRunner()
    var installed = SystemAppPresence.installedBundleIdentifiers(home: NSHomeDirectory())
    installed.formUnion(SystemAppPresence.extensionIdentifiers(runner: runner))
    installed.formUnion(NSWorkspace.shared.runningApplications.compactMap(\.bundleIdentifier))
    return AppPresenceSources(
        installed: installed,
        launchServices: { id in NSWorkspace.shared.urlsForApplications(withBundleIdentifier: id).first?.path },
        spotlight: SystemAppPresence.spotlight(runner: runner))
}

struct QuarantineCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "quarantine",
        abstract: "What cleanup took away (V0.8): list, restore, or purge for good.",
        subcommands: [QuarantineListCommand.self, QuarantineRestoreCommand.self, QuarantinePurgeCommand.self],
        defaultSubcommand: QuarantineListCommand.self)
}

struct QuarantineListCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "list",
        abstract: """
        Quarantine entries, newest first — with what each takes up on disk (V0.16).

        An entry older than 90 days is marked "due": a suggestion to delete
        it with `quarantine purge`, nothing more — launchkeeper never deletes
        on its own. --suggest-after-days changes the threshold (0 = never
        suggest). A size with "≥" is a lower bound: part of the entry is not
        readable for you (the root-owned quarantine; `sudo` shows all of it).
        """)
    @Flag(name: .customLong("due"), help: "only entries old enough to be suggested for deletion")
    var due = false
    @Option(name: .customLong("suggest-after-days"),
            help: "set after how many days an entry counts as due (0 = never) and exit")
    var suggestAfterDays: Int?
    @Flag(name: .customLong("json"), help: "machine-readable output")
    var json = false

    /// A manifest with what `list` adds to it — the manifest's own keys stay
    /// where they were, so the output of earlier versions is a subset.
    struct Listed: Encodable {
        var manifest: QuarantineManifest
        var size: EntrySize
        var ageDays: Int?
        var due: Bool
        var system: Bool

        enum Keys: String, CodingKey { case size, ageDays, due, system }

        func encode(to encoder: Encoder) throws {
            try manifest.encode(to: encoder)
            var container = encoder.container(keyedBy: Keys.self)
            try container.encode(size, forKey: .size)
            try container.encodeIfPresent(ageDays, forKey: .ageDays)
            try container.encode(due, forKey: .due)
            try container.encode(system, forKey: .system)
        }
    }

    mutating func run() throws {
        let expiry = QuarantineExpiry()
        if let suggestAfterDays {
            if let failure = expiry.setSuggestAfterDays(suggestAfterDays) {
                FileHandle.standardError.write(Data((failure + "\n").utf8))
                throw ExitCode(1)
            }
            print(suggestAfterDays == 0 ? "quarantine: no entry is suggested for deletion"
                                        : "quarantine: entries are suggested for deletion after \(suggestAfterDays) day(s)")
            return
        }
        let engine = CleanupEngine(history: cliHistory())
        let days = expiry.suggestAfterDays
        let now = Date()
        // V0.12: the user's and the root-owned quarantine — each entry
        // measured in the store it was listed from (a name may exist in both).
        let twoStores = engine.environment.systemQuarantineRoot != engine.environment.quarantineRoot
        var entries: [Listed] = []
        for (store, system) in [(engine.systemStore, true), (engine.store, false)] where twoStores || !system {
            for manifest in store.list() {
                entries.append(Listed(manifest: manifest,
                                      size: store.size(of: manifest.name) ?? EntrySize(bytes: 0, files: 0, complete: false),
                                      ageDays: manifest.ageInDays(now: now),
                                      due: manifest.isDue(afterDays: days, now: now), system: system))
            }
        }
        entries.sort { $0.manifest.name > $1.manifest.name }
        if due { entries.removeAll { !$0.due } }
        if json {
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            print(String(decoding: try encoder.encode(entries), as: UTF8.self))
            return
        }
        guard !entries.isEmpty else {
            print(due ? "no quarantine entry is due" + (days == 0 ? " (suggestions are off)" : " (older than \(days) days)")
                      : "quarantine is empty (\(engine.environment.quarantineRoot) and \(engine.environment.systemQuarantineRoot))")
            return
        }
        for entry in entries {
            let manifest = entry.manifest
            print("\(manifest.name)" + (entry.due ? "  [due]" : ""))
            print("  \(manifest.kind) \(manifest.packageIdentifier ?? "-") \(manifest.version ?? "") — \(manifest.status), "
                  + "\(manifest.moves.count) path(s)" + (manifest.forgot ? ", receipt forgotten (copy kept)" : ""))
            print("  \(Self.text(entry.size))" + (entry.ageDays.map { ", \($0) day(s) old" } ?? "")
                  + (entry.system ? ", root-owned quarantine" : ""))
        }
        let total = entries.reduce(EntrySize.zero) { $0 + $1.size }
        let dueEntries = entries.filter(\.due)
        print("\n\(entries.count) entr\(entries.count == 1 ? "y" : "ies"), \(Self.text(total))")
        if !due, !dueEntries.isEmpty {
            print("\(dueEntries.count) due (older than \(days) days), "
                  + "\(Self.text(dueEntries.reduce(EntrySize.zero) { $0 + $1.size })) — `launchkeeper quarantine list --due`")
        }
        print("restore: launchkeeper quarantine restore <name> · delete for good: launchkeeper quarantine purge <name>")
    }

    /// "≥ 1.2 MB in 34 file(s)" — decimal units as Finder counts them, and
    /// always with a point: the user's locale must not change the digits.
    static func text(_ size: EntrySize) -> String {
        (size.complete ? "" : "≥ ") + bytes(size.bytes) + " in \(size.files) file(s)"
    }

    /// A byte count in B, KB, MB, GB or TB (powers of 1000).
    static func bytes(_ count: Int64) -> String {
        guard count >= 1000 else { return "\(max(0, count)) B" }
        var value = Double(count)
        var unit = "B"
        // 999.5 and up would print as "1000": such a value belongs to the next unit.
        for next in ["KB", "MB", "GB", "TB"] where value >= 999.5 { value /= 1000; unit = next }
        return String(format: value >= 99.95 ? "%.0f %@" : "%.1f %@", locale: Locale(identifier: "en_US_POSIX"), value, unit)
    }
}

struct QuarantineRestoreCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "restore",
        abstract: "Move everything of one quarantine entry back (dry-run by default; never overwrites).")
    @Argument(help: "quarantine entry name — see `launchkeeper quarantine list`")
    var name: String
    @Flag(name: .customLong("apply"), help: "move back (sudo) instead of only showing the plan")
    var apply = false
    @Flag(name: .customLong("json"), help: "machine-readable output")
    var json = false

    mutating func run() throws {
        let engine = CleanupEngine(history: cliHistory())
        try printCleanup(engine.restore(name: name, apply: apply), engine: engine, list: false, json: json)
    }
}

struct QuarantinePurgeCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "purge",
        abstract: "Delete one quarantine entry for good — the only real deletion (dry-run by default).")
    @Argument(help: "quarantine entry name — see `launchkeeper quarantine list`")
    var name: String
    @Flag(name: .customLong("apply"), help: "delete (sudo rm -rf inside the quarantine) — NOT restorable")
    var apply = false
    @Flag(name: .customLong("json"), help: "machine-readable output")
    var json = false

    mutating func run() throws {
        let engine = CleanupEngine(history: cliHistory())
        try printCleanup(engine.purge(name: name, apply: apply), engine: engine, list: false, json: json)
    }
}

/// Prints preflight's finding under a plan step (V0.14): "✗" blocks, "!" warns.
private func printFinding(_ preflight: PreflightReport?, step index: Int) {
    guard let preflight, index < preflight.findings.count, let text = preflight.findings[index].text else { return }
    print("      \(preflight.findings[index].blocks ? "✗" : "!") \(text)")
}

/// `true` for a "preflight: step N — …" line whose finding already stands under its step.
private func isShownFinding(_ line: String, shownSteps: Int) -> Bool {
    guard line.hasPrefix("preflight: step ") else { return false }
    let number = line.dropFirst("preflight: step ".count).prefix(while: \.isNumber)
    return (Int(number) ?? .max) <= shownSteps
}

private func printCleanup(_ result: CleanupResult, engine: CleanupEngine, list: Bool, json: Bool) throws {
    if json {
        struct PathJSON: Codable { var path: String; var kind: String; var status: String; var detail: String? }
        struct CleanupJSON: Codable {
            var operation: String
            var target: String
            var status: String
            var planned: [String]
            var applied: [String]
            var notes: [String]
            var quarantine: String?
            var moveRoots: [String]?
            var canForget: Bool?
            var paths: [PathJSON]?
            var undo: String?
            var auditPath: String
            /// V0.14: one finding per planned step ("ok" or the reason).
            var preflight: [String]?
        }
        print(try JSONRenderer.encode(CleanupJSON(
            operation: result.operation, target: result.target, status: result.auditStatus,
            planned: result.plan.map(\.display), applied: result.executed, notes: result.messages,
            quarantine: result.quarantine, moveRoots: result.analysis?.moveRoots,
            canForget: result.analysis?.canForget,
            paths: result.analysis?.paths.map {
                PathJSON(path: $0.path, kind: $0.kind.rawValue, status: $0.status.label, detail: $0.status.detail)
            },
            undo: result.undoHint, auditPath: engine.audit.url.path,
            preflight: result.preflight?.findings.map { $0.text ?? "ok" })))
    } else {
        if let analysis = result.analysis {
            print("\(analysis.packageIdentifier) \(analysis.version ?? "")")
            let labels = ["intact", "removable-directory", "missing", "modified", "unreadable", "foreign-content",
                          "shared", "protected"]
            print("  " + labels.map { "\($0) \(analysis.count($0))" }.joined(separator: " · "))
            if !analysis.moveRoots.isEmpty {
                print("would move into the quarantine (\(analysis.moveRoots.count) root(s), "
                      + "\(analysis.movingFiles.count) file(s)/link(s)):")
                for root in analysis.moveRoots {
                    let inside = analysis.movingFiles.filter { $0 == root || $0.hasPrefix(root + "/") }.count
                    print("  \(root)" + (inside > 1 ? "   (\(inside) files)" : ""))
                }
                if list {
                    print("every file/link:")
                    for file in analysis.movingFiles { print("    \(file)") }
                }
            }
            let kept = analysis.paths.filter {
                if case .modified = $0.status { return true }
                if case .foreignContent = $0.status { return true }
                if $0.status == .unreadable { return true }
                if case .protected(let why) = $0.status, why.hasPrefix("a parent") { return true }
                return false
            }
            if !kept.isEmpty {
                print("stays (\(kept.count)):")
                for path in kept.prefix(25) { print("  \(path.path) — \(path.status.label): \(path.status.detail ?? "")") }
                if kept.count > 25 { print("  … \(kept.count - 25) more (--json)") }
            }
            print(analysis.canForget ? "receipt: would be forgotten (a copy goes into the quarantine)"
                                     : "receipt: stays")
        }
        switch result.status {
        case .planned:
            print("\nDRY-RUN — nothing executed (dry-run is the default).")
            print("plan:")
            for (index, command) in result.plan.enumerated() where index < 30 || list {
                print("  \(index + 1). \(command.display.count > 240 ? String(command.display.prefix(240)) + " …" : command.display)")
                print("      \(command.description)")
                printFinding(result.preflight, step: index)
            }
            if result.plan.count > 30 && !list { print("  … \(result.plan.count - 30) more steps (--list)") }
            // The findings stand under their steps; beyond step 30 the lines do it.
            let shown = list ? result.plan.count : min(result.plan.count, 30)
            for line in result.messages where !isShownFinding(line, shownSteps: shown) { print("  \(line)") }
            print(result.preflight?.isRunnable == false
                  ? "NOT runnable as it stands — see the marked step(s)" : "execute for real with: --apply")
        case .appliedOk:
            print("applied (\(result.executed.count) command(s)), verified afterwards.")
            for line in result.messages { print("  \(line)") }
            if let undo = result.undoHint { print("undo with: \(undo)") }
        case .appliedFailed(let detail):
            print("FAILED (\(detail)) after \(result.executed.count) command(s):")
            for line in result.messages { print("  \(line)") }
            if let undo = result.undoHint { print("whatever moved comes back with: \(undo)") }
        case .refused(let reason):
            print("REFUSED — \(reason)")
            for line in result.messages where !line.hasPrefix("refused:") { print("  \(line)") }
        }
        print("audit: \(engine.audit.url.path)")
    }
    switch result.status {
    case .appliedFailed, .refused: throw ExitCode(1)
    case .planned, .appliedOk: break
    }
}

// MARK: - V0.2 remediation commands

/// Engine-backed display + JSON for disable/enable. All decisions already
/// happened in LaunchKeeperKit (gate/plan/executor); this only renders and audits.
private func performRemediation(operation: RemediationOperation, targets: [String],
                                apply: Bool, now: Bool, json: Bool, allowWorking: Bool = false) throws {
    let engine = RemediationEngine(history: cliHistory())
    let results: [RemediationResult]
    if targets.count == 1 {
        results = [engine.run(operation: operation, target: targets[0], apply: apply, now: now,
                              allowWorking: allowWorking)]
        if !json { printRemediation(results[0]) }
    } else {
        // V0.11: one scan for all targets; results print as they come, so a
        // long batch shows its progress (and sudo prompts land in context).
        let requests = targets.map { RemediationRequest(operation: operation, target: $0, now: now,
                                                        allowWorking: allowWorking) }
        results = engine.runBatch(requests, apply: apply, progress: { index, result in
            guard !json else { return }
            print("== [\(index + 1)/\(targets.count)] \(operation.rawValue) \(targets[index])")
            printRemediation(result)
            print("")
            fflush(stdout)
        })
    }

    if json {
        struct RemediationJSON: Codable {
            var operation: String
            var target: String
            var status: String
            var applied: [String]
            var planned: [String]
            var notes: [String]
            var undo: String?
            var auditPath: String
            /// V0.14: one finding per planned step ("ok" or the reason).
            var preflight: [String]?
        }
        let rows = results.map { result in
            RemediationJSON(operation: operation.rawValue, target: result.target,
                            status: result.auditStatus, applied: result.executed,
                            planned: result.plan.map { $0.display }, notes: result.messages,
                            undo: result.undoHint, auditPath: engine.audit.url.path,
                            preflight: result.preflight?.findings.map { $0.text ?? "ok" })
        }
        // One target keeps the pre-V0.11 shape (an object); several print an array.
        if rows.count == 1 { print(try JSONRenderer.encode(rows[0])) } else { print(try JSONRenderer.encode(rows)) }
    } else {
        if targets.count > 1 {
            let ok = results.filter { if case .appliedOk = $0.status { return true }; if case .planned = $0.status { return true }; return false }.count
            print("batch: \(ok) of \(results.count) \(apply ? "applied and verified" : "planned"), "
                  + "\(results.count - ok) refused or failed")
        }
        print("audit: \(engine.audit.url.path)")
    }

    if results.contains(where: { if case .appliedFailed = $0.status { return true }; if case .refused = $0.status { return true }; return false }) {
        throw ExitCode(1)
    }
}

/// Prints one remediation result (plan, verified steps, failure or refusal).
private func printRemediation(_ result: RemediationResult) {
    switch result.status {
    case .planned:
        print("DRY-RUN — nothing executed (dry-run is the default).")
        print("plan:")
        for (index, command) in result.plan.enumerated() {
            print("  \(index + 1). \(command.display)")
            print("      \(command.description)")
            printFinding(result.preflight, step: index)
        }
        for line in result.messages where !line.hasPrefix("dry-run: nothing executed")
            && !isShownFinding(line, shownSteps: result.plan.count) {
            print("  \(line)")
        }
        if let undo = result.undoHint {
            print("\nundo later with: \(undo)")
        }
        print(result.preflight?.isRunnable == false
              ? "NOT runnable as it stands — see the marked step(s)" : "execute for real with: --apply")
    case .appliedOk:
        print("applied (\(result.executed.count) command(s)), verified after execution:")
        for line in result.executed { print("  ok  \(line)") }
        if let undo = result.undoHint {
            print("undo with: \(undo)")
        }
    case .appliedFailed(let detail):
        print("FAILED (\(detail)) after \(result.executed.count) command(s):")
        for line in result.executed { print("  \(line)") }
        for line in result.messages { print("  \(line)") }
        print("partial state — inspect with: launchkeeper inspect <id>")
    case .refused(let reason):
        print("REFUSED — \(reason)")
        for line in result.messages where !line.hasPrefix("refused:") {
            print("  \(line)")
        }
    }
}

struct DisableCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "disable",
        abstract: "Disable one item — launchd override, extension election, crontab line, login hook or firewall rule (gated, reversible; dry-run by default).")

    @Argument(help: "display id, launchd label, name or key fragment — one or more targets (V0.11: several run as one batch against a single scan)")
    var ids: [String]

    /// `[String]` arguments accept zero values; without a target a batch
    /// would scan and report "0 of 0" with exit 0 (review 2026-09-27).
    func validate() throws {
        if ids.isEmpty { throw ValidationError("give at least one target (display id, label, name or key)") }
    }
    @Flag(name: .customLong("apply"), help: "execute the plan instead of only showing it")
    var apply = false
    @Flag(name: .customLong("json"), help: "machine-readable output")
    var json = false

    mutating func run() throws {
        try performRemediation(operation: .disable, targets: ids, apply: apply, now: false, json: json)
    }
}

struct EnableCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "enable",
        abstract: "Undo a disable (dry-run by default). --now also reloads a launchd job.")

    @Argument(help: "display id, launchd label, name or key fragment — one or more targets (V0.11: several run as one batch against a single scan)")
    var ids: [String]

    /// `[String]` arguments accept zero values; without a target a batch
    /// would scan and report "0 of 0" with exit 0 (review 2026-09-27).
    func validate() throws {
        if ids.isEmpty { throw ValidationError("give at least one target (display id, label, name or key)") }
    }
    @Flag(name: .customLong("apply"), help: "execute the plan instead of only showing it")
    var apply = false
    @Flag(name: .customLong("now"), help: "bootstrap the job again after enabling")
    var now = false
    @Flag(name: .customLong("json"), help: "machine-readable output")
    var json = false

    mutating func run() throws {
        try performRemediation(operation: .enable, targets: ids, apply: apply, now: now, json: json)
    }
}

struct BackupCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "backup",
        abstract: "Snapshot launch-dir plists + disabled-override state (read-only; always safe).")

    @Option(name: .customLong("label"), help: "suffix for the backup directory name")
    var label: String?
    @Flag(name: .customLong("json"), help: "machine-readable output")
    var json = false

    mutating func run() throws {
        let service = BackupService()
        let audit = AuditLog(directory: LaunchKeeperPaths.logs(home: NSHomeDirectory()))
        switch service.create(label: label) {
        case .failure(let message):
            print("backup failed: \(message)")
            throw ExitCode(1)

        case .success(let report):
            audit.append(operation: "backup", target: report.backupName, status: "applied-ok")
            if json {
                struct BackupJSON: Codable {
                    var name: String
                    var directory: String
                    var copied: Int
                    var notes: [String]
                }
                print(try JSONRenderer.encode(BackupJSON(
                    name: report.backupName, directory: report.backupDir,
                    copied: report.copied, notes: report.notes)))
            } else {
                print("snapshot: \(report.backupDir)")
                print("  \(report.copied) plist(s) + disabled-override dumps")
                for note in report.notes { print("  ! \(note)") }
                print("\nrestore with: launchkeeper restore \(report.backupName)")
            }
        }
    }
}

struct RestoreCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "restore",
        abstract: "Copy launch-dir files back from a snapshot (allowlisted dirs; dry-run by default).")

    @Argument(help: "backup name — see ~/Library/Application Support/launchkeeper/backups (btmctl-era snapshots are found too)")
    var name: String
    @Flag(name: .customLong("apply"), help: "actually copy files back")
    var apply = false
    @Flag(name: .customLong("json"), help: "machine-readable output")
    var json = false

    mutating func run() throws {
        // Defense-in-depth: BackupService also guards, but reject early with a
        // clean CLI error instead of a thrown failure.
        guard !name.contains(".."), !name.contains("/"), !name.contains("\\") else {
            throw ValidationError("backup name must not contain path separators")
        }
        let service = BackupService()
        let audit = AuditLog(directory: LaunchKeeperPaths.logs(home: NSHomeDirectory()))

        switch service.restore(name: name, apply: apply) {
        case .failure(let message):
            audit.append(operation: "restore", target: name, status: "refused(\(message))")
            cliHistory().record(action: "restore", target: name, status: .refused("\(message)"), apply: apply)
            print("restore failed: \(message)")
            throw ExitCode(1)

        case .success(let report):
            audit.append(operation: "restore", target: name, status: report.auditStatus)
            // Every file refused: nothing changed, so a refusal, not a failure.
            let problems = report.refused.count + report.failed.count
            let nothingChanged = report.restored.isEmpty && report.failed.isEmpty && !report.refused.isEmpty
            cliHistory().record(
                action: "restore", target: name,
                status: problems == 0 ? .appliedOk
                    : nothingChanged ? .refused("\(problems) file(s) refused")
                    : .appliedFailed("\(problems) file(s) not restored"),
                apply: apply)
            if json {
                struct RestoreJSON: Codable {
                    var name: String
                    var status: String
                    var restored: [String]
                    var unchanged: [String]
                    var planned: [String]
                    var refused: [String]
                    var failed: [String]
                }
                print(try JSONRenderer.encode(RestoreJSON(
                    name: name, status: report.auditStatus, restored: report.restored,
                    unchanged: report.unchanged, planned: report.wouldRestore,
                    refused: report.refused, failed: report.failed)))
            } else if !apply {
                if report.wouldRestore.isEmpty {
                    print("nothing to restore — backup matches current state")
                } else {
                    print("DRY-RUN — nothing copied (\(report.wouldRestore.count) file(s) differ):")
                    for path in report.wouldRestore { print("  would restore: \(path)") }
                    if !report.unchanged.isEmpty {
                        print("  unchanged: \(report.unchanged.count)")
                    }
                    for path in report.refused { print("  REFUSED: \(path)") }
                    for path in report.failed { print("  FAILED: \(path)") }
                    print("\nexecute for real with: --apply")
                }
            } else {
                print("restored \(report.restored.count), unchanged \(report.unchanged.count).")
                for path in report.refused { print("  REFUSED: \(path)") }
                for path in report.failed { print("  FAILED: \(path)") }
                if !report.restored.isEmpty {
                    print("verify: launchkeeper list   (and re-check state for restarts yourself)")
                }
            }
            if apply, !report.refused.isEmpty || !report.failed.isEmpty {
                throw ExitCode(1)
            }
        }
    }
}

struct RemoveCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "remove",
        abstract: """
        Take away one ORPHANED entry (gated).

        An orphaned launch .plist is deleted — refused unless all locks pass
        (a .plist inside the launch directories, no symlink escape, no Apple
        or /System target), and --apply writes a launch-dir backup first.
        Since V0.8.1 provable leftovers — a privileged helper no job starts,
        a StartupItem, a paths.d file whose every entry is gone — are MOVED
        into the quarantine instead (`launchkeeper quarantine restore`).
        A working component is disabled (reversible) — or, with --working
        (V0.10), disabled AND its plist moved into the quarantine: the way
        to take away an unwanted agent whose program is still there. The
        disable override stays, so a re-written plist cannot start.
        """)

    @Argument(help: "display id, launchd label, name or key fragment — one or more targets (V0.11: several run as one batch against a single scan)")
    var ids: [String]

    /// `[String]` arguments accept zero values; without a target a batch
    /// would scan and report "0 of 0" with exit 0 (review 2026-09-27).
    func validate() throws {
        if ids.isEmpty { throw ValidationError("give at least one target (display id, label, name or key)") }
    }
    @Flag(name: .customLong("apply"), help: "execute the plan instead of only showing it")
    var apply = false
    @Flag(name: .customLong("json"), help: "machine-readable output")
    var json = false
    @Flag(name: .customLong("working"),
          help: "also a working launch plist: disable it, then move the plist into the quarantine (never deleted)")
    var working = false

    mutating func run() throws {
        try performRemediation(operation: .remove, targets: ids, apply: apply, now: false, json: json,
                               allowWorking: working)
    }
}

struct ResetBtmCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "resetbtm",
        abstract: """
        Reset the Background Task Management database (sfltool resetbtm, gated).

        NOT RESTORABLE: sfltool has no import — the pre-reset snapshot is an
        audit artifact (what was destroyed), not a backup. No snapshot, no
        reset; unreadable database, no reset; the end state is verified by a
        post-dump. Registrations re-establish as their apps run again.
        Dry-run by default.
        """)

    @Flag(name: .customLong("apply"), help: "execute the reset instead of only showing it")
    var apply = false
    @Flag(name: .customLong("json"), help: "machine-readable output")
    var json = false

    mutating func run() throws {
        let env = BTMResetEnvironment()
        let service = BTMResetService(env: env)
        let audit = AuditLog(directory: LaunchKeeperPaths.logs(home: NSHomeDirectory()))
        let outcome = service.run(apply: apply)

        let status: String
        switch outcome {
        case .dryRun: status = "planned"
        case .applied: status = "applied-ok"
        case .appliedFailed: status = "applied-fail"
        case .refused(let r): status = "refused(\(r))"
        }
        switch outcome {
        case .applied(_, let after, let snap, _):
            audit.append(operation: "resetbtm", target: "btm-database",
                         status: "applied-ok (after \(after) records, snapshot \(snap))")
        case .appliedFailed(let detail, _, _):
            audit.append(operation: "resetbtm", target: "btm-database",
                         status: "applied-fail(\(detail.prefix(80)))")
        case .refused(let reason):
            audit.append(operation: "resetbtm", target: "btm-database",
                         status: "refused(\(reason.prefix(80)))")
        case .dryRun:
            audit.append(operation: "resetbtm", target: "btm-database", status: "planned")
        }
        let history = cliHistory()
        switch outcome {
        case .applied:
            history.record(action: "resetbtm", target: "btm-database", status: .appliedOk, apply: true)
        case .appliedFailed(let detail, _, _):
            history.record(action: "resetbtm", target: "btm-database", status: .appliedFailed(detail), apply: true)
        case .refused(let reason):
            history.record(action: "resetbtm", target: "btm-database", status: .refused(reason), apply: apply)
        case .dryRun: break
        }

        if json {
            struct ResetJSON: Codable {
                var operation: String
                var status: String
                var beforeRecords: Int?
                var afterRecords: Int?
                var snapshot: String?
                var notes: [String]
                var auditPath: String
            }
            var before: Int?; var after: Int?; var snap: String?; var notes: [String] = []
            switch outcome {
            case .dryRun(let b, _, let n): (before, after, snap, notes) = (b, nil, nil, n)
            case .applied(let b, let a, let s, let n): (before, after, snap, notes) = (b, a, s, n)
            case .appliedFailed(_, let b, let s): (before, after, snap, notes) = (b, nil, s, [])
            case .refused(let r): (before, after, snap, notes) = (nil, nil, nil, [r])
            }
            print(try JSONRenderer.encode(ResetJSON(operation: "resetbtm", status: status,
                beforeRecords: before, afterRecords: after, snapshot: snap,
                notes: notes, auditPath: audit.url.path)))
        } else {
            switch outcome {
            case .dryRun(let before, let wouldSnapshot, let notes):
                print("DRY-RUN — nothing executed (dry-run is the default).")
                print("current BTM database: \(before) record(s)")
                print("plan:")
                print("  1. audit snapshot → \(env.snapshotsRoot)/\(wouldSnapshot).btmdump.txt")
                print("      + sfltool archive (SharedFileList storage copy)")
                print("  2. /usr/bin/sfltool resetbtm")
                print("  3. verify: sfltool dumpbtm again (exit codes prove nothing)")
                for note in notes { print("\n  \(note)") }
                print("execute for real with: --apply")
            case .applied(let before, let after, let snapshot, let notes):
                print("applied, verified after execution:")
                print("  BTM records: \(before) -> \(after)")
                print("  audit snapshot: \(snapshot)")
                for note in notes { print("  \(note)") }
            case .appliedFailed(let detail, let before, let snapshot):
                print("FAILED after \(before) record(s) were read: \(detail)")
                if let snapshot { print("  audit snapshot: \(snapshot)") }
                print("  \(btmResetIrreversibilityNote)")
                print("partial state — inspect with: sfltool dumpbtm")
            case .refused(let reason):
                print("REFUSED — \(reason)")
            }
            print("audit: \(audit.url.path)")
        }

        switch outcome {
        case .appliedFailed, .refused: throw ExitCode(1)
        case .dryRun, .applied: break
        }
    }

}

@main
struct LaunchKeeper: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "launchkeeper",
        abstract: """
        Background-service inventory + app correlation + gated remediation + cleanup + watch (V\(QuarantineStore.toolVersion)).

        Dry-run is the default: disable/enable/remove/restore only show a plan
        unless --apply is given. `remove` deletes only an orphaned launch
        .plist inside the launch directories, and only after a pre-delete
        backup — working components are disabled instead, never deleted.
        com.apple.* labels and /System are refused by construction, no flag
        bypasses the gate. `uninstall` (V0.8) moves only files that still
        match a package's bill of materials into a quarantine — restorable;
        `quarantine purge` is the one real deletion.
        """,
        // One number for the whole tool — the kit states it.
        version: QuarantineStore.toolVersion,
        subcommands: [ListCommand.self, InspectCommand.self, DoctorCommand.self, ReceiptsCommand.self,
                      SnapshotCommand.self, DiffCommand.self,
                      BackgroundCommand.self,
                      DisableCommand.self, EnableCommand.self,
                      BackupCommand.self, RestoreCommand.self,
                      RemoveCommand.self, ResetBtmCommand.self,
                      UninstallCommand.self, LeftoversCommand.self, AppsCommand.self, UpdatesCommand.self, UpdateCommand.self, LedgerCommand.self, QuarantineCommand.self,
                      HistoryCommand.self,
                      WatchCommand.self],
        defaultSubcommand: ListCommand.self
    )
}