import XCTest
@testable import LaunchKeeperKit

// V0.14: preflight — one test per finding, then the engines: a plan that
// cannot work is shown as such by a dry-run and refused by --apply before
// anything is written. Hermetic: a temp tree, the live probe with single
// answers replaced (macOS privacy protection cannot be switched on in a test).

final class PreflightTests: XCTestCase {
    private var base = ""
    private let fm = FileManager.default

    override func setUpWithError() throws {
        base = fm.temporaryDirectory.appendingPathComponent("lk-preflight-\(UUID().uuidString)", isDirectory: true).path
        try fm.createDirectory(atPath: base, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        // Locked test files must be unlocked before they can go.
        if let all = fm.enumerator(atPath: base) {
            for case let name as String in all { chflags(base + "/" + name, 0) }
        }
        try? fm.removeItem(atPath: base)
    }

    private func write(_ path: String) {
        try? fm.createDirectory(atPath: (path as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
        fm.createFile(atPath: path, contents: Data("x".utf8))
    }

    private func live() -> PreflightProbe {
        var probe = PreflightProbe.live(runner: ScriptedCommandRunner(responses: [:]), home: base)
        probe.fullDiskAccess = { .granted }
        probe.loadedService = { _ in nil }
        return probe
    }

    private func mv(_ source: String, _ destination: String, sudo: Bool = false) -> PlannedCommand {
        sudo ? PlannedCommand(command: "/usr/bin/sudo", arguments: ["/bin/mv", "--", source, destination], description: "")
             : PlannedCommand(command: "/bin/mv", arguments: ["--", source, destination], description: "")
    }

    private func finding(_ step: PlannedCommand, probe: PreflightProbe? = nil, home: String? = nil) -> PreflightFinding {
        Preflight(probe: probe ?? live(), home: home ?? base).check([step]).findings[0]
    }

    // MARK: - findings

    func testAPlanThatCanRunIsOk() {
        write(base + "/a/file")
        let plan = [PlannedCommand(command: "/bin/mkdir", arguments: ["-p", "--", base + "/q/a"], description: ""),
                    mv(base + "/a/file", base + "/q/a/"),
                    PlannedCommand(command: "/bin/launchctl", arguments: ["disable", "gui/501/x"], description: "")]
        let report = Preflight(probe: live(), home: base).check(plan)
        XCTAssertEqual(report.findings, [.ok, .ok, .ok])
        XCTAssertTrue(report.isRunnable)
        XCTAssertNil(report.refusal)
        XCTAssertTrue(report.messages.isEmpty)
    }

    func testAMissingSourceIsGone() {
        XCTAssertEqual(finding(mv(base + "/nothing", base + "/q/")), .gone(path: base + "/nothing"))
        let rm = PlannedCommand(command: "/bin/rm", arguments: ["--", base + "/nothing"], description: "")
        XCTAssertEqual(finding(rm), .gone(path: base + "/nothing"))
        // `rm -rf` of something that is not there succeeds — nothing to report.
        let force = PlannedCommand(command: "/bin/rm", arguments: ["-rf", "--", base + "/nothing"], description: "")
        XCTAssertEqual(finding(force), .ok)
    }

    func testAContainerMacOSKeepsUsOutOfNeedsFullDiskAccess() {
        // A container reads fine without Full Disk Access — macOS refuses
        // the move out of ~/Library/Containers (2026-11-01). The folder's
        // name and the access status decide, not a read.
        let container = base + "/Library/Containers/com.vendor.app"
        write(container + "/Data/file")
        var probe = live()
        probe.fullDiskAccess = { .denied }
        XCTAssertEqual(finding(mv(container, base + "/q/"), probe: probe), .needsFullDiskAccess(path: container))
        probe.fullDiskAccess = { .granted }
        XCTAssertEqual(finding(mv(container, base + "/q/"), probe: probe), .ok)
        probe.fullDiskAccess = { .denied }
        // The same name outside the protected folders moves without it.
        write(base + "/Library/Caches/com.vendor.app/file")
        XCTAssertEqual(finding(mv(base + "/Library/Caches/com.vendor.app", base + "/q/"), probe: probe), .ok)

        // Anywhere: a folder macOS will not open ("Operation not permitted")
        // — itself or a subfolder — will not move either.
        let other = base + "/Library/Other/com.vendor.app"
        write(other + "/Data/file")
        let list = probe.list
        // (only without Full Disk Access — see the EPERM test)
        probe.list = { $0 == other + "/Data" ? .failure(.init(EPERM)) : list($0) }
        XCTAssertEqual(finding(mv(other, base + "/q/"), probe: probe), .needsFullDiskAccess(path: other))
        probe.list = { $0 == other ? .failure(.init(EPERM)) : list($0) }
        XCTAssertEqual(finding(mv(other, base + "/q/"), probe: probe), .needsFullDiskAccess(path: other))

        // Behind sudo the step is the helper's — its rights are not this process's.
        XCTAssertEqual(finding(mv(container, base + "/q/", sudo: true), probe: probe), .ok)
    }

    func testPuttingSomethingBackIntoAProtectedFolderNeedsFullDiskAccess() {
        // `access` calls ~/Library/Containers writable; macOS refuses the write.
        try? fm.createDirectory(atPath: base + "/Library/Containers", withIntermediateDirectories: true)
        write(base + "/q/com.vendor.app/file")
        let step = mv(base + "/q/com.vendor.app", base + "/Library/Containers/com.vendor.app")
        var probe = live()
        probe.fullDiskAccess = { .denied }
        XCTAssertEqual(finding(step, probe: probe),
                       .needsFullDiskAccess(path: base + "/Library/Containers/com.vendor.app"))
        probe.fullDiskAccess = { .granted }
        XCTAssertEqual(finding(step, probe: probe), .ok)
        // Not known is not denied: the step may try.
        probe.fullDiskAccess = { .unknown }
        XCTAssertEqual(finding(step, probe: probe), .ok)
    }

    func testAPlaceOnlyRootChangesNeedsRootUnlessTheStepRunsThroughSudo() {
        write(base + "/system/file")
        var probe = live()
        let writable = probe.writableErrno
        probe.writableErrno = { $0 == self.base + "/system" ? EACCES : writable($0) }
        XCTAssertEqual(finding(mv(base + "/system/file", base + "/q/"), probe: probe), .needsRoot(path: base + "/system"))
        XCTAssertEqual(finding(mv(base + "/system/file", base + "/q/", sudo: true), probe: probe), .ok)
        let mkdir = PlannedCommand(command: "/bin/mkdir", arguments: ["-p", "--", base + "/system/new/deep"], description: "")
        XCTAssertEqual(finding(mkdir, probe: probe), .needsRoot(path: base + "/system"))
        // Root itself is asked nothing about permissions.
        probe.euid = 0
        XCTAssertEqual(finding(mv(base + "/system/file", base + "/q/"), probe: probe), .ok)
    }

    func testALockedFileIsImmutableEvenForRoot() throws {
        write(base + "/a/locked")
        XCTAssertEqual(chflags(base + "/a/locked", UInt32(UF_IMMUTABLE)), 0)
        XCTAssertEqual(finding(mv(base + "/a/locked", base + "/q/")), .immutable(path: base + "/a/locked"))
        XCTAssertEqual(finding(mv(base + "/a/locked", base + "/q/", sudo: true)), .immutable(path: base + "/a/locked"))

        // `rm -rf` as the user finds the lock inside the tree it would delete.
        write(base + "/entry/files/deep/locked")
        XCTAssertEqual(chflags(base + "/entry/files/deep/locked", UInt32(UF_IMMUTABLE)), 0)
        let asUser = PlannedCommand(command: "/bin/rm", arguments: ["-rf", "--", base + "/entry"], description: "")
        XCTAssertEqual(finding(asUser), .immutable(path: base + "/entry/files/deep/locked"))
    }

    func testRootsRmLiftsUserLocksButNotSystemLocks() {
        // Kit 0.13 sends an entry with locked files to sudo because root's
        // rm clears uchg itself — preflight must not stop exactly that.
        write(base + "/entry/files/deep/locked")
        XCTAssertEqual(chflags(base + "/entry/files/deep/locked", UInt32(UF_IMMUTABLE)), 0)
        let purge = PlannedCommand(command: "/usr/bin/sudo", arguments: ["/bin/rm", "-rf", "--", base + "/entry"], description: "")
        XCTAssertEqual(finding(purge), .ok)

        // A system flag (schg) cannot be set in a test without root: played.
        var probe = live()
        let status = probe.status
        probe.status = { path in
            path == self.base + "/entry/files/deep/locked"
                ? .success(PreflightStat(isDirectory: false, flags: UInt32(SF_IMMUTABLE))) : status(path)
        }
        XCTAssertEqual(finding(purge, probe: probe), .immutable(path: base + "/entry/files/deep/locked"))

        // The folder the entry lies in is not rm's to unlock.
        probe.status = { path in
            path == self.base ? .success(PreflightStat(isDirectory: true, flags: UInt32(UF_IMMUTABLE))) : status(path)
        }
        XCTAssertEqual(finding(purge, probe: probe), .immutable(path: base))
    }

    func testOperationNotPermittedIsOnlyCalledFullDiskAccessWhenThatIsMissing() {
        write(base + "/place/file")
        var probe = live()
        let writable = probe.writableErrno, status = probe.status
        probe.writableErrno = { $0 == self.base + "/place" ? EPERM : writable($0) }
        let step = mv(base + "/place/file", base + "/q/")
        probe.fullDiskAccess = { .denied }
        XCTAssertEqual(finding(step, probe: probe), .needsFullDiskAccess(path: base + "/place"))
        // With the access (or when it cannot be told) EPERM is something
        // else — the step may try.
        probe.fullDiskAccess = { .granted }
        XCTAssertEqual(finding(step, probe: probe), .ok)
        probe.fullDiskAccess = { .unknown }
        XCTAssertEqual(finding(step, probe: probe), .ok)
        // System Integrity Protection answers EPERM too — not a privacy matter.
        probe.fullDiskAccess = { .denied }
        probe.status = { path in
            path == self.base + "/place" ? .success(PreflightStat(isDirectory: true, flags: UInt32(SF_RESTRICTED))) : status(path)
        }
        XCTAssertEqual(finding(step, probe: probe), .ok)
        // A step behind sudo is not judged by what the user may see.
        probe.status = { path in path == self.base + "/place/file" ? .failure(.init(EPERM)) : status(path) }
        XCTAssertEqual(finding(mv(base + "/place/file", base + "/q/", sudo: true), probe: probe), .ok)
    }

    func testLinksInATreeAreNotFollowedAndOddPathsTerminate() throws {
        write(base + "/outside/locked")
        XCTAssertEqual(chflags(base + "/outside/locked", UInt32(UF_IMMUTABLE)), 0)
        try fm.createDirectory(atPath: base + "/entry", withIntermediateDirectories: true)
        try fm.createSymbolicLink(atPath: base + "/entry/link", withDestinationPath: base + "/outside")
        let rm = PlannedCommand(command: "/bin/rm", arguments: ["-rf", "--", base + "/entry"], description: "")
        XCTAssertEqual(finding(rm), .ok, "the lock behind the link is none of this tree's")
        for odd in ["/", "", "relative/path"] {
            let mkdir = PlannedCommand(command: "/usr/bin/sudo", arguments: ["/bin/mkdir", "-p", "--", odd], description: "")
            XCTAssertEqual(finding(mkdir), .ok, odd)
        }
    }

    func testTakingAwayThePlistOfALoadedJobWarnsButDoesNotBlock() {
        let plist = base + "/Library/LaunchAgents/com.vendor.agent.plist"
        write(plist)
        var probe = live()
        probe.loadedService = { $0 == plist ? "gui/501/com.vendor.agent" : nil }
        let move = mv(plist, base + "/q/")
        let report = Preflight(probe: probe, home: base).check([move])
        XCTAssertEqual(report.findings, [.serviceStillLoaded(target: "gui/501/com.vendor.agent")])
        XCTAssertTrue(report.isRunnable, "a warning — the move itself works")
        XCTAssertEqual(report.messages.count, 1)

        // A plan that unloads the job first has nothing to warn about.
        let bootout = PlannedCommand(command: "/bin/launchctl", arguments: ["bootout", "gui/501/com.vendor.agent"], description: "")
        XCTAssertEqual(Preflight(probe: probe, home: base).check([bootout, move]).findings, [.ok, .ok])
    }

    func testTheLiveProbeReadsTheLabelAndAsksLaunchd() {
        let plist = base + "/Library/LaunchAgents/whatever.plist"
        write(plist)
        let data = try! PropertyListSerialization.data(fromPropertyList: ["Label": "com.vendor.agent"], format: .xml, options: 0)
        fm.createFile(atPath: plist, contents: data)
        let loaded = ScriptedCommandRunner(responses: [
            "/bin/launchctl print gui/501/com.vendor.agent": CommandResult(exitCode: 0, stdout: "", stderr: "")])
        XCTAssertEqual(PreflightProbe.live(runner: loaded, home: base, uid: 501).loadedService(plist),
                       "gui/501/com.vendor.agent")
        let notLoaded = ScriptedCommandRunner(responses: [:])
        XCTAssertNil(PreflightProbe.live(runner: notLoaded, home: base, uid: 501).loadedService(plist))
        // Only launch directories hold launch plists.
        write(base + "/Library/Preferences/com.vendor.agent.plist")
        XCTAssertNil(PreflightProbe.live(runner: loaded, home: base, uid: 501)
            .loadedService(base + "/Library/Preferences/com.vendor.agent.plist"))
    }

    func testStepsWithoutThePathSeparatorAndOtherToolsAreLeftAlone() {
        let odd = PlannedCommand(command: "/bin/mv", arguments: [base + "/nothing", base + "/q"], description: "")
        XCTAssertEqual(finding(odd), .ok, "no `--`: nothing is taken for a path")
        let other = PlannedCommand(command: "/usr/bin/sudo", arguments: ["/usr/sbin/pkgutil", "--forget", "x"], description: "")
        XCTAssertEqual(finding(other), .ok)
    }

    func testTheReportNamesTheFirstBlockerAndSurvivesJSON() throws {
        let report = PreflightReport(findings: [.ok, .needsFullDiskAccess(path: "/c"), .immutable(path: "/l"),
                                                .serviceStillLoaded(target: "system/x")])
        XCTAssertFalse(report.isRunnable)
        XCTAssertTrue(report.needsFullDiskAccess)
        XCTAssertEqual(report.firstBlocker?.step, 2)
        XCTAssertEqual(report.refusal, "preflight: needs Full Disk Access — 2 of 4 step(s) cannot run, nothing changed")
        XCTAssertEqual(report.messages.count, 3)
        XCTAssertTrue(report.messages[0].hasPrefix("preflight: step 2 — needs Full Disk Access"))
        // "Already gone" names the refusal only when nothing else blocks.
        XCTAssertEqual(PreflightReport(findings: [.gone(path: "/a"), .needsFullDiskAccess(path: "/c")]).refusal,
                       "preflight: needs Full Disk Access — 2 of 2 step(s) cannot run, nothing changed")
        XCTAssertEqual(PreflightReport(findings: [.gone(path: "/a"), .ok]).refusal,
                       "preflight: already gone — 1 of 2 step(s) cannot run, nothing changed")
        let decoded = try JSONDecoder().decode(PreflightReport.self, from: JSONEncoder().encode(report))
        XCTAssertEqual(decoded, report)
    }

    // MARK: - engines

    /// The run of 2026-11-01: leftovers with a container, no Full Disk Access.
    func testLeftoversWithAProtectedContainerAreRefusedWithoutAFailedMoveOrAnEntry() throws {
        let root = base + "/root", home = "/Users/alice", quarantine = base + "/quarantine", id = "org.vim.MacVim"
        let prefs = try PropertyListSerialization.data(fromPropertyList: ["NSWindow Frame Main": "0 0 1 1"],
                                                       format: .binary, options: 0)
        write(root + home + "/Library/Preferences/\(id).plist")
        fm.createFile(atPath: root + home + "/Library/Preferences/\(id).plist", contents: prefs)
        write(root + home + "/Library/Caches/\(id)/cache.db")
        let container = root + home + "/Library/Containers/\(id)"
        write(container + "/Data/Library/file")

        let fake = FakeInstaller(root: root)
        var environment = CleanupEnvironment(runner: fake, disk: DiskView(rootPrefix: root), home: home,
                                             quarantineRoot: quarantine)
        var probe = live()
        probe.fullDiskAccess = { .denied }
        environment.preflightProbe = probe
        let engine = CleanupEngine(environment: environment, audit: AuditLog(directory: base + "/logs"))
        let sources = AppPresenceSources(installed: [], launchServices: { _ in nil }, spotlight: { _ in false })

        let dry = engine.removeAppLeftovers(bundleIdentifier: id, sources: sources, apply: false)
        XCTAssertEqual(dry.status, .planned, "\(dry.messages)")
        XCTAssertEqual(dry.preflight?.isRunnable, false)
        XCTAssertEqual(dry.preflight?.findings.count, dry.plan.count)
        XCTAssertTrue(dry.messages.contains { $0.hasPrefix("blocked:") }, "\(dry.messages)")
        XCTAssertTrue(dry.messages.contains { $0.hasPrefix("Full Disk Access:") }, "\(dry.messages)")

        let applied = engine.removeAppLeftovers(bundleIdentifier: id, sources: sources, apply: true)
        guard case .refused(let reason) = applied.status else { return XCTFail("\(applied.status)") }
        XCTAssertTrue(reason.hasPrefix("preflight: needs Full Disk Access"), reason)
        XCTAssertTrue(fake.log.isEmpty, "not one command ran: \(fake.log)")
        XCTAssertNil(applied.quarantine)
        XCTAssertFalse(fm.fileExists(atPath: quarantine), "no quarantine entry, not even an empty one")
        XCTAssertTrue(fm.fileExists(atPath: root + home + "/Library/Caches/\(id)/cache.db"), "nothing moved")

        // With access the same run goes through.
        environment.preflightProbe = live()
        let granted = CleanupEngine(environment: environment, audit: AuditLog(directory: base + "/logs"))
            .removeAppLeftovers(bundleIdentifier: id, sources: sources, apply: true)
        XCTAssertEqual(granted.status, .appliedOk, "\(granted.messages)")
        XCTAssertEqual(granted.preflight?.isRunnable, true)
        XCTAssertFalse(fm.fileExists(atPath: container))
    }

    func testPurgeSaysWouldOnlyInADryRunAndRefusesALockedEntry() throws {
        let quarantine = base + "/quarantine"
        let store = QuarantineStore(root: quarantine)
        let name = store.makeName(kind: "remove", subject: "x")
        write(store.quarantinedPath(name, original: "/Library/file"))
        XCTAssertNil(store.write(QuarantineManifest(
            name: name, kind: "remove", createdAt: "", toolVersion: "t", packageIdentifier: nil, version: nil,
            moves: [QuarantineMove(original: "/Library/file", quarantined: store.quarantinedPath(name, original: "/Library/file"),
                                   kind: "other")],
            receiptCopies: [], forgot: false, status: "applied-ok", notes: [])))
        let fake = FakeInstaller(root: base + "/root")
        let engine = CleanupEngine(environment: CleanupEnvironment(runner: fake, home: base + "/home", quarantineRoot: quarantine),
                                   audit: AuditLog(directory: base + "/logs"))
        let dry = engine.purge(name: name, apply: false)
        XCTAssertTrue(dry.messages[0].hasSuffix("would be deleted for good"), dry.messages[0])

        // A system lock (schg) stops even root's rm — played, a test cannot set it.
        var environment = engine.environment
        var probe = live()
        let status = probe.status
        let file = store.quarantinedPath(name, original: "/Library/file")
        probe.status = { $0 == file ? .success(PreflightStat(isDirectory: false, flags: UInt32(SF_IMMUTABLE))) : status($0) }
        environment.preflightProbe = probe
        let locked = CleanupEngine(environment: environment, audit: AuditLog(directory: base + "/logs"))
            .purge(name: name, apply: true)
        guard case .refused(let reason) = locked.status else { return XCTFail("\(locked.status)") }
        XCTAssertTrue(reason.contains("locked"), reason)
        XCTAssertTrue(fake.log.isEmpty)
        XCTAssertNotNil(store.load(name), "the entry is whole — rm never started")

        // A user lock (uchg) sends the purge to sudo (kit 0.13), and root's
        // rm lifts it: preflight lets that through.
        XCTAssertEqual(chflags(file, UInt32(UF_IMMUTABLE)), 0)
        let planned = engine.purge(name: name, apply: false)
        XCTAssertEqual(planned.plan.first?.command, "/usr/bin/sudo")
        XCTAssertEqual(planned.preflight?.isRunnable, true, "\(planned.messages)")
        XCTAssertEqual(chflags(file, 0), 0)
        let done = engine.purge(name: name, apply: true)
        XCTAssertEqual(done.status, .appliedOk, "\(done.messages)")
        XCTAssertTrue(done.messages[0].hasSuffix("deleting for good"), done.messages[0])
        XCTAssertFalse(done.messages[0].contains("would"))
    }

    func testFullDiskAccessProbesNeverLeaveTheKnownFolders() {
        XCTAssertEqual(FullDiskAccess.probePaths(home: "/Users/a"),
                       ["/Library/Application Support/com.apple.TCC", "/Users/a/Library/Safari", "/Users/a/Library/Mail"])
        XCTAssertTrue([.granted, .denied, .unknown].contains(FullDiskAccess.status(home: base)))
    }
}
