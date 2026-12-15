import XCTest
@testable import LaunchKeeperKit

/// V0.15: the history — only real runs, one JSON line each, month files,
/// retention by whole months, and the engines writing it themselves.
final class HistoryTests: XCTestCase {
    private var base = ""
    private let fm = FileManager.default

    override func setUpWithError() throws {
        base = fm.temporaryDirectory.appendingPathComponent("lk-history-\(UUID().uuidString)", isDirectory: true).path
        try fm.createDirectory(atPath: base, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? fm.removeItem(atPath: base)
    }

    private func store(_ tool: String = "cli") -> HistoryStore {
        HistoryStore(directory: base + "/history", tool: tool)
    }

    private func date(_ text: String) -> Date {
        ISO8601DateFormatter().date(from: text)!
    }

    private func write(_ path: String) {
        try? fm.createDirectory(atPath: (path as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
        fm.createFile(atPath: path, contents: Data("x".utf8))
    }

    // MARK: - the store

    func testADryRunIsNoHistory() {
        let history = store()
        XCTAssertNil(history.record(action: "remove", target: "a", status: .planned, apply: false))
        XCTAssertNil(history.record(action: "remove", target: "a", status: .refused("no match"), apply: false))
        XCTAssertNil(history.record(action: "remove", target: "a", status: .planned, apply: true))
        XCTAssertFalse(fm.fileExists(atPath: history.directory), "not even the directory")
        XCTAssertEqual(history.read(), HistoryPage(records: [], unreadableLines: 0))
    }

    func testRealRunsAreReadBackNewestFirstWithEveryField() {
        let history = store("app")
        XCTAssertNil(history.record(action: "disable", target: "gui/501/a", status: .appliedOk, apply: true,
                                    time: date("2026-12-01T10:00:00Z")))
        XCTAssertNil(history.record(action: "leftovers", target: "app:b", status: .appliedFailed("mv: denied"),
                                    apply: true, quarantine: "2026-12-02-x", time: date("2026-12-02T10:00:00Z")))
        XCTAssertNil(history.record(action: "remove", target: "c", status: .refused("preflight: needs root"),
                                    apply: true, time: date("2026-12-02T10:00:00Z")))
        let page = history.read()
        XCTAssertEqual(page.unreadableLines, 0)
        XCTAssertEqual(page.records.map(\.action), ["remove", "leftovers", "disable"],
                       "newest first; the same second keeps the written order, reversed")
        XCTAssertEqual(page.records.map(\.outcome), [.refused, .failed, .ok])
        XCTAssertEqual(page.records.map(\.detail), ["preflight: needs root", "mv: denied", nil])
        XCTAssertEqual(page.records[1].quarantine, "2026-12-02-x")
        XCTAssertEqual(Set(page.records.map(\.tool)), ["app"])
        XCTAssertEqual(Set(page.records.map(\.id)).count, 3)

        XCTAssertEqual(history.read(since: date("2026-12-02T00:00:00Z")).records.count, 2)
        XCTAssertEqual(history.read(until: date("2026-12-01T23:00:00Z")).records.map(\.action), ["disable"])
    }

    func testEachRecordIsOneLineInItsMonthsFileReadableOnlyForTheUser() throws {
        let history = store()
        history.record(action: "remove", target: "line\nbreak /Library/x", status: .appliedFailed(String(repeating: "é", count: 5000)),
                       apply: true, time: date("2026-11-30T23:59:59Z"))
        history.record(action: "remove", target: "b", status: .appliedOk, apply: true, time: date("2026-12-01T00:00:00Z"))
        XCTAssertEqual(history.months(), ["2026-11", "2026-12"])
        let november = try String(contentsOfFile: history.directory + "/2026-11.jsonl", encoding: .utf8)
        XCTAssertEqual(november.filter { $0 == "\n" }.count, 1, "a line break in a target must not tear the line")
        XCTAssertTrue(november.hasSuffix("\n"))
        XCTAssertEqual(history.read().records.last?.detail?.count, HistoryStore.detailLimit)
        XCTAssertEqual(history.read().records.last?.target, "line\nbreak /Library/x")

        let file = try fm.attributesOfItem(atPath: history.directory + "/2026-11.jsonl")
        XCTAssertEqual((file[.posixPermissions] as? NSNumber)?.intValue, 0o600)
        let directory = try fm.attributesOfItem(atPath: history.directory)
        XCTAssertEqual((directory[.posixPermissions] as? NSNumber)?.intValue, 0o700)
    }

    func testForeignLinesAreSkippedAndCounted() throws {
        let history = store()
        history.record(action: "enable", target: "a", status: .appliedOk, apply: true, time: date("2026-12-03T10:00:00Z"))
        let path = history.directory + "/2026-12.jsonl"
        let handle = try XCTUnwrap(FileHandle(forWritingAtPath: path))
        try handle.seekToEnd()
        try handle.write(contentsOf: Data("not json\n{\"action\":\"x\"}\n".utf8))
        try handle.close()
        history.record(action: "disable", target: "b", status: .appliedOk, apply: true, time: date("2026-12-04T10:00:00Z"))
        let page = history.read()
        XCTAssertEqual(page.records.map(\.action), ["disable", "enable"])
        XCTAssertEqual(page.unreadableLines, 2)
        // Files that are not a month are not ours.
        fm.createFile(atPath: history.directory + "/notes.jsonl", contents: Data("x\n".utf8))
        XCTAssertEqual(history.months(), ["2026-12"])
    }

    func testRootWritesNothingAndALinkIsNotFollowed() throws {
        var asRoot = store()
        asRoot.euid = { 0 }
        XCTAssertEqual(asRoot.record(action: "remove", target: "a", status: .appliedOk, apply: true),
                       "history: not written as root")
        XCTAssertEqual(asRoot.setKeepMonths(3), "history: not written as root")
        XCTAssertFalse(fm.fileExists(atPath: asRoot.directory))

        // A planted link in place of the month file: refused, the target untouched.
        let history = store()
        try fm.createDirectory(atPath: history.directory, withIntermediateDirectories: true)
        let victim = base + "/victim"
        fm.createFile(atPath: victim, contents: Data("keep".utf8))
        try fm.createSymbolicLink(atPath: history.directory + "/2026-12.jsonl", withDestinationPath: victim)
        XCTAssertNotNil(history.record(action: "remove", target: "a", status: .appliedOk, apply: true,
                                       time: date("2026-12-05T10:00:00Z")))
        XCTAssertEqual(try String(contentsOfFile: victim, encoding: .utf8), "keep")
        XCTAssertTrue(history.read().records.isEmpty, "and reading does not follow it either")
        XCTAssertEqual(history.read().unreadableLines, 1, "a month file that is not read is counted")

        // A FIFO in the file's place neither blocks nor is written to.
        try fm.removeItem(atPath: history.directory + "/2026-12.jsonl")
        XCTAssertEqual(mkfifo(history.directory + "/2026-12.jsonl", 0o600), 0)
        XCTAssertNotNil(history.record(action: "remove", target: "a", status: .appliedOk, apply: true,
                                       time: date("2026-12-05T10:00:00Z")))
        XCTAssertTrue(history.read().records.isEmpty)
    }

    func testTheDirectoryMustBeARealOneAndIsClosedToOthers() throws {
        // A link in the directory's place: nothing is written through it.
        let elsewhere = base + "/elsewhere"
        try fm.createDirectory(atPath: elsewhere, withIntermediateDirectories: true)
        try fm.createSymbolicLink(atPath: base + "/history", withDestinationPath: elsewhere)
        let history = store()
        XCTAssertNotNil(history.record(action: "remove", target: "a", status: .appliedOk, apply: true))
        XCTAssertNotNil(history.setKeepMonths(3))
        XCTAssertEqual(try fm.contentsOfDirectory(atPath: elsewhere), [])

        // An existing directory open to others is closed before the first write.
        try fm.removeItem(atPath: base + "/history")
        try fm.createDirectory(atPath: base + "/history", withIntermediateDirectories: true,
                               attributes: [.posixPermissions: 0o755])
        XCTAssertNil(history.record(action: "remove", target: "a", status: .appliedOk, apply: true))
        let directory = try fm.attributesOfItem(atPath: history.directory)
        XCTAssertEqual((directory[.posixPermissions] as? NSNumber)?.intValue, 0o700)
    }

    func testTwoWritersAtOnceLeaveEveryLineReadable() {
        let cli = store("cli"), app = store("app")
        let time = date("2026-12-06T10:00:00Z")
        DispatchQueue.concurrentPerform(iterations: 200) { index in
            (index % 2 == 0 ? cli : app).record(action: "disable", target: "entry-\(index)", status: .appliedOk,
                                                apply: true, time: time)
        }
        let page = cli.read()
        XCTAssertEqual(page.unreadableLines, 0)
        XCTAssertEqual(Set(page.records.map(\.target)).count, 200)
    }

    func testRetentionLetsWholeMonthsGo() throws {
        let history = store()
        XCTAssertEqual(history.keepMonths, HistoryStore.defaultKeepMonths)
        for month in ["2025-11", "2025-12", "2026-01", "2026-06", "2026-11"] {
            history.record(action: "disable", target: month, status: .appliedOk, apply: true,
                           time: date(month + "-15T10:00:00Z"))
        }
        // December 2026 with 12 months: January 2026 is the oldest month kept.
        // The first record of a new month prunes on its own.
        history.record(action: "disable", target: "now", status: .appliedOk, apply: true, time: date("2026-12-14T10:00:00Z"))
        XCTAssertEqual(history.months(), ["2026-01", "2026-06", "2026-11", "2026-12"])

        XCTAssertNil(history.setKeepMonths(2, now: date("2026-12-14T10:00:00Z")))
        XCTAssertEqual(history.keepMonths, 2)
        XCTAssertEqual(history.months(), ["2026-11", "2026-12"])
        XCTAssertNotNil(history.setKeepMonths(-1))
        XCTAssertEqual(history.keepMonths, 2)

        // 0 keeps everything; a broken settings file means the default.
        XCTAssertNil(history.setKeepMonths(0))
        history.record(action: "disable", target: "old", status: .appliedOk, apply: true, time: date("2020-01-15T10:00:00Z"))
        XCTAssertEqual(history.prune(now: date("2026-12-14T10:00:00Z")), [])
        XCTAssertEqual(history.months().first, "2020-01")
        // A broken settings file shows the default but removes nothing: it
        // may have said "keep everything".
        try Data("{".utf8).write(to: URL(fileURLWithPath: history.directory + "/settings.json"))
        XCTAssertEqual(history.keepMonths, HistoryStore.defaultKeepMonths)
        XCTAssertEqual(history.prune(now: date("2026-12-14T10:00:00Z")), [])
        // No settings file at all is the default, 12 months.
        try fm.removeItem(atPath: history.directory + "/settings.json")
        XCTAssertEqual(history.monthsRemoved(byKeeping: 12, now: date("2026-12-14T10:00:00Z")), ["2020-01"])
        XCTAssertEqual(history.monthsRemoved(byKeeping: 0, now: date("2026-12-14T10:00:00Z")), [])
        XCTAssertEqual(history.prune(now: date("2026-12-14T10:00:00Z")), ["2020-01"])
        // One month keeps the current month only — also across the year's end.
        history.record(action: "disable", target: "dec", status: .appliedOk, apply: true, time: date("2026-12-31T23:59:59Z"))
        history.record(action: "disable", target: "jan", status: .appliedOk, apply: true, time: date("2027-01-01T00:00:00Z"))
        XCTAssertNil(history.setKeepMonths(1, now: date("2027-01-01T00:00:00Z")))
        XCTAssertEqual(history.months(), ["2027-01"])
        let settings = try fm.attributesOfItem(atPath: history.directory + "/settings.json")
        XCTAssertEqual((settings[.posixPermissions] as? NSNumber)?.intValue, 0o600)
        // A directory named like a month is not removed.
        try fm.createDirectory(atPath: history.directory + "/2019-01.jsonl", withIntermediateDirectories: true)
        XCTAssertEqual(history.prune(now: date("2027-01-01T00:00:00Z")), [])
    }

    // MARK: - the engines write it

    func testTheCleanupEngineRecordsRealRunsWithTheQuarantineEntry() throws {
        let root = base + "/root", home = "/Users/alice", quarantine = base + "/quarantine", id = "org.vim.MacVim"
        let prefs = try PropertyListSerialization.data(fromPropertyList: ["NSWindow Frame Main": "0 0 1 1"], format: .binary, options: 0)
        write(root + home + "/Library/Preferences/\(id).plist")
        fm.createFile(atPath: root + home + "/Library/Preferences/\(id).plist", contents: prefs)
        write(root + home + "/Library/Caches/\(id)/cache.db")
        let fake = FakeInstaller(root: root)
        var environment = CleanupEnvironment(runner: fake, disk: DiskView(rootPrefix: root), home: home,
                                             quarantineRoot: quarantine)
        var probe = PreflightProbe.live(runner: ScriptedCommandRunner(responses: [:]), home: base)
        probe.fullDiskAccess = { .granted }
        probe.loadedService = { _ in nil }
        environment.preflightProbe = probe
        let history = store()
        let engine = CleanupEngine(environment: environment, audit: AuditLog(directory: base + "/logs"), history: history)
        let sources = AppPresenceSources(installed: [], launchServices: { _ in nil }, spotlight: { _ in false })

        XCTAssertEqual(engine.removeAppLeftovers(bundleIdentifier: id, sources: sources, apply: false).status, .planned)
        XCTAssertTrue(history.read().records.isEmpty, "the dry-run left no record")

        let applied = engine.removeAppLeftovers(bundleIdentifier: id, sources: sources, apply: true)
        XCTAssertEqual(applied.status, .appliedOk, "\(applied.messages)")
        let name = try XCTUnwrap(applied.quarantine)
        var records = history.read().records
        XCTAssertEqual(records.count, 1)
        XCTAssertEqual(records[0].action, "leftovers")
        XCTAssertEqual(records[0].target, "app:" + id)
        XCTAssertEqual(records[0].outcome, .ok)
        XCTAssertEqual(records[0].quarantine, name)
        XCTAssertEqual(records[0].tool, "cli")
        XCTAssertEqual(records[0].key, "app:" + id)

        // Restore, then a refused second restore: both are history.
        XCTAssertEqual(engine.restore(name: name, apply: true).status, .appliedOk)
        _ = engine.restore(name: "no-such-entry", apply: true)
        records = history.read().records
        XCTAssertEqual(records.count, 3)
        XCTAssertEqual(Set(records.map(\.action)), ["leftovers", "quarantine-restore"])
        XCTAssertEqual(records.filter { $0.outcome == .refused }.map(\.target), ["quarantine:no-such-entry"])
        XCTAssertEqual(records.filter { $0.action == "quarantine-restore" && $0.outcome == .ok }.map(\.quarantine), [name])

        // Without a store the engine records nothing — the helper's case.
        let silent = CleanupEngine(environment: environment, audit: AuditLog(directory: base + "/logs"))
        _ = silent.purge(name: "no-such-entry", apply: true)
        XCTAssertEqual(history.read().records.count, 3)
    }

    func testTheRemediationEngineRecordsARefusedRunButNoStoppedEntry() throws {
        let home = base + "/home"
        try fm.createDirectory(atPath: home + "/Library/LaunchAgents", withIntermediateDirectories: true)
        let env = RemediationEnvironment(runner: ScriptedCommandRunner(responses: [:]), home: home, uid: 501,
                                         launchDirs: [home + "/Library/LaunchAgents"], backupsRoot: base + "/backups")
        let history = store()
        let engine = RemediationEngine(environment: env, audit: AuditLog(directory: base + "/logs"), history: history)
        let userOnly = ScanOptions(includeUser: true, includeSystem: false,
                                   scanBTM: false, scanSignatures: false, scanExtensions: false, scanSystemExtensions: false, scanHelpers: false, scanScheduled: false, scanLegacy: false, scanPlugins: false, scanShell: false, scanNetwork: false, scanReceipts: false)

        _ = engine.run(operation: .disable, target: "no.such.entry", apply: false, scanOptions: userOnly)
        XCTAssertTrue(history.read().records.isEmpty)

        _ = engine.run(operation: .disable, target: "no.such.entry", apply: true, scanOptions: userOnly)
        _ = engine.runBatch([RemediationRequest(operation: .remove, target: "other.entry")], apply: true,
                            scanOptions: userOnly, shouldContinue: { false })
        let records = history.read().records
        XCTAssertEqual(records.map(\.action), ["disable"], "an entry the batch was stopped before never ran")
        XCTAssertEqual(records.map(\.outcome), [.refused])
        XCTAssertEqual(records[0].target, "no.such.entry")
        XCTAssertEqual(records.map(\.key), [nil], "no entry resolved, no key")
    }
}
