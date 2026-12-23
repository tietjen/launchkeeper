import Foundation
import Security
#if canImport(CryptoKit)
import CryptoKit
#endif

// V0.21 — replacing an installed app with its newer version, verified.
//
// The trust anchor is the INSTALLED app: a download replaces it only when it
// provably comes from the same maker. In order, and each step must hold:
//
//   1. the installed app's own seal holds (else its update key proves nothing)
//   2. the download's bytes carry the Ed25519 signature the feed states, made
//      with the key the INSTALLED app carries — checked before anything is
//      unpacked or mounted
//   3. the unpacked app has the same bundle identifier, a newer version, a
//      valid seal, and satisfies the installed app's designated requirement
//   4. Gatekeeper accepts it as notarized Developer ID software
//
// Then the two bundles are swapped in one atomic step and the old one goes
// into the quarantine, from where `undo` brings it back. Everything runs as
// the user; an app the user does not own is not touched. Homebrew casks are
// upgraded by Homebrew itself (`brew upgrade --cask`), one cask per run.
//
// What this does NOT cover, on purpose: installer packages, delta updates,
// feeds without an Ed25519 key, running apps, apps owned by root.

/// One check of an update run and how it came out.
public struct UpdateCheckLine: Codable, Equatable, Sendable {
    /// What was checked, in plain words.
    public var name: String
    /// Whether it held.
    public var passed: Bool
    /// What was found, when that says more than the name.
    public var detail: String?

    /// Creates a line.
    public init(_ name: String, passed: Bool, detail: String? = nil) {
        self.name = name; self.passed = passed; self.detail = detail
    }
}

/// How far an update run goes.
public enum UpdateInstallMode: String, Sendable {
    /// Local checks and the source's answer; nothing is downloaded.
    case plan
    /// Also downloads and verifies; the installed app is not touched.
    case verify
    /// Replaces the installed app.
    case apply
}

/// How an update run ended.
public struct UpdateInstallResult: Codable, Equatable, Sendable {
    /// Where the run stopped.
    public enum Outcome: String, Codable, Sendable {
        /// Would run; nothing was downloaded or changed.
        case planned
        /// Downloaded and verified; nothing was changed.
        case verified
        /// The app was replaced.
        case installed
        /// The earlier version is back.
        case restored
        /// Not done, because a check did not hold. Nothing was changed.
        case refused
        /// Started and did not complete.
        case failed
    }

    /// The app the run was about.
    public var app: AppIdentity
    /// Where the update comes from.
    public var source: UpdateSource
    /// Where the run stopped.
    public var outcome: Outcome
    /// The version that was installed before.
    public var from: String?
    /// The version that is offered or now installed.
    public var to: String?
    /// Why it stopped, when it did not complete.
    public var reason: String?
    /// Every check, in the order it ran.
    public var checks: [UpdateCheckLine]
    /// The quarantine entry that holds the replaced version.
    public var quarantine: String?
    /// The command that runs or ran (Homebrew).
    public var command: [String]?
    /// The end of what the command printed — foreign text, cleaned.
    public var output: [String]
    /// What the user should know besides.
    public var notes: [String]

    /// Creates a result.
    public init(app: AppIdentity, source: UpdateSource, outcome: Outcome = .refused) {
        self.app = app; self.source = source; self.outcome = outcome
        self.checks = []; self.output = []; self.notes = []
    }
}

/// What the Security framework and Gatekeeper say about a bundle.
public struct CodeChecks {
    /// Whether the seal holds, strictly and with nested code. `nil` = it holds, else why not.
    public var validity: (_ path: String) -> String?
    /// The signing team; `nil` for ad-hoc and unsigned code.
    public var team: (_ path: String) -> String?
    /// Whether `candidate` satisfies the designated requirement of
    /// `installed` — what macOS itself uses to call two versions the same
    /// app. `nil` = it does, else why not.
    public var sameMaker: (_ candidate: String, _ installed: String) -> String?
    /// Whether Gatekeeper accepts it as notarized Developer ID software. `nil` = yes.
    public var gatekeeper: (_ path: String) -> String?

    /// Creates the checks (tests answer from memory).
    public init(validity: @escaping (String) -> String?, team: @escaping (String) -> String?,
                sameMaker: @escaping (String, String) -> String?, gatekeeper: @escaping (String) -> String?) {
        self.validity = validity; self.team = team; self.sameMaker = sameMaker; self.gatekeeper = gatekeeper
    }

    private static let strict = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSCheckNestedCode
                                           | kSecCSStrictValidate)

    private static func code(_ path: String) -> SecStaticCode? {
        var code: SecStaticCode?
        let url = URL(fileURLWithPath: path, isDirectory: true) as CFURL
        return SecStaticCodeCreateWithPath(url, [], &code) == errSecSuccess ? code : nil
    }

    private static func words(_ status: OSStatus) -> String {
        (SecCopyErrorMessageString(status, nil) as String?) ?? "error \(status)"
    }

    /// The real checks.
    /// - Parameter run: Runs `spctl` (see `UpdateInstallTools.run`).
    public static func live(run: @escaping UpdateInstallTools.Run) -> CodeChecks {
        CodeChecks(
            validity: { path in
                guard let code = code(path) else { return "not signed code" }
                let status = SecStaticCodeCheckValidity(code, strict, nil)
                return status == errSecSuccess ? nil : words(status)
            },
            team: { AppSignature.read(bundlePath: $0)?.teamIdentifier },
            sameMaker: { candidate, installed in
                guard let old = code(installed), let new = code(candidate) else { return "not signed code" }
                var requirement: SecRequirement?
                guard SecCodeCopyDesignatedRequirement(old, [], &requirement) == errSecSuccess, let requirement else {
                    return "the installed app states no requirement"
                }
                let status = SecStaticCodeCheckValidity(new, strict, requirement)
                return status == errSecSuccess ? nil : words(status)
            },
            gatekeeper: { path in
                let result = run("/usr/sbin/spctl", ["-a", "-t", "exec", "-vv", path], nil, 120)
                let text = result.stdout + result.stderr
                guard result.exitCode == 0 else {
                    let first = text.split(separator: "\n").first.map(String.init) ?? "exit \(result.exitCode)"
                    return "rejected (" + (UpdateChecker.clean(first, limit: 120) ?? "no reason given") + ")"
                }
                return text.contains("source=Notarized Developer ID") ? nil : "accepted, but not as notarized Developer ID software"
            })
    }
}

/// Everything an update run does to the outside world — one seam, so no
/// test downloads, runs a command or asks the Security framework.
public struct UpdateInstallTools {
    /// Runs a command with an argument list (never a shell), with stdin
    /// closed. `environment == nil` inherits ours.
    public typealias Run = (_ command: String, _ arguments: [String], _ environment: [String: String]?,
                            _ timeout: TimeInterval) -> CommandResult

    /// Runs a command.
    public var run: Run
    /// The signature checks.
    public var code: CodeChecks
    /// Downloads `url` into the file `to`, reading at most `limit` bytes. `nil` = done.
    public var download: (_ url: URL, _ to: String, _ limit: Int64) -> UpdateFetcher.Failure?
    /// Whether `signature` is the Ed25519 signature of the file's bytes under `key`.
    public var signed: (_ file: String, _ signature: Data, _ key: Data) -> Bool
    /// Whether a process runs from inside the bundle at this path on disk.
    public var isRunning: (_ bundle: String) -> Bool
    /// Whether something is mounted at exactly this folder.
    public var isMounted: (_ folder: String) -> Bool = UpdateInstallTools.isMountPoint
    /// The user the run acts as.
    public var user: uid_t
    /// The user's home — what Homebrew is told.
    public var home: String
    /// Where `brew` may be.
    public var brewCandidates: [String]
    /// Whether the new version gets the quarantine mark, so that macOS
    /// assesses it once more at its first launch.
    public var marksQuarantine: Bool

    /// Creates the tools.
    public init(run: @escaping Run, code: CodeChecks,
                download: @escaping (URL, String, Int64) -> UpdateFetcher.Failure?,
                signed: @escaping (String, Data, Data) -> Bool, isRunning: @escaping (String) -> Bool,
                user: uid_t = getuid(), home: String = NSHomeDirectory(),
                brewCandidates: [String] = ["/opt/homebrew/bin/brew", "/usr/local/bin/brew"],
                marksQuarantine: Bool = true) {
        self.run = run; self.code = code; self.download = download; self.signed = signed
        self.isRunning = isRunning; self.user = user; self.home = home
        self.brewCandidates = brewCandidates; self.marksQuarantine = marksQuarantine
    }

    /// The real tools.
    /// - Parameter client: The client name sent as `User-Agent`.
    public static func live(client: String = "launchkeeper") -> UpdateInstallTools {
        UpdateInstallTools(run: quietRun, code: .live(run: quietRun),
                           download: { UpdateDownload.fetch($0, to: $1, limit: $2, client: client) },
                           signed: ed25519, isRunning: { runs(from: $0, run: quietRun) })
    }

    /// Runs a command with stdin closed, so nothing it starts can wait for
    /// an answer (a disk image's licence, a password).
    public static func quietRun(command: String, arguments: [String], environment: [String: String]?,
                                timeout: TimeInterval) -> CommandResult {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: command)
        process.arguments = arguments
        if let environment { process.environment = environment }
        process.standardInput = FileHandle.nullDevice
        let pipe = Pipe()
        // One pipe for both: the order of what was printed is kept.
        process.standardOutput = pipe
        process.standardError = pipe
        do { try process.run() } catch {
            return CommandResult(exitCode: -1, stdout: "", stderr: "spawn failed: \(error.localizedDescription)")
        }
        // Read piece by piece: something the command started may keep the
        // pipe open long after the command itself is gone (a cask's
        // background process) — the run must not wait for that.
        final class Box: @unchecked Sendable {
            private let lock = NSLock()
            private var data = Data()
            func add(_ more: Data) { lock.withLock { data.append(more) } }
            var text: String { lock.withLock { String(decoding: data, as: UTF8.self) } }
        }
        let box = Box()
        let group = DispatchGroup()
        group.enter()
        let reader = pipe.fileHandleForReading
        let descriptor = reader.fileDescriptor
        DispatchQueue.global().async {
            // read(2) itself: it hands over what is there. FileHandle's
            // read waits for the whole count or the end — with the pipe held
            // open that end never comes, and nothing would be kept.
            var buffer = [UInt8](repeating: 0, count: 65_536)
            while true {
                let count = Darwin.read(descriptor, &buffer, buffer.count)
                if count > 0 {
                    box.add(Data(buffer[0..<count]))
                } else if count == 0 || errno != EINTR {
                    break
                }
            }
            group.leave()
        }
        func drain() {
            if group.wait(timeout: .now() + 5) == .timedOut {
                try? reader.close()
                _ = group.wait(timeout: .now() + 1)
            }
        }
        func text() -> String { box.text }
        let deadline = Date().addingTimeInterval(timeout)
        while process.isRunning && Date() < deadline { usleep(50_000) }
        if process.isRunning {
            SystemCommandRunner.terminateForSure(process)
            drain()
            return CommandResult(exitCode: -2, stdout: text(), stderr: "timeout after \(Int(timeout))s")
        }
        process.waitUntilExit()
        drain()
        return CommandResult(exitCode: process.terminationStatus, stdout: text(), stderr: "")
    }

    /// Verifies an Ed25519 signature over a file's bytes.
    public static func ed25519(file: String, signature: Data, key: Data) -> Bool {
        #if canImport(CryptoKit)
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: file), options: .mappedIfSafe),
              let publicKey = try? Curve25519.Signing.PublicKey(rawRepresentation: key) else { return false }
        return publicKey.isValidSignature(signature, for: data)
        #else
        return false
        #endif
    }

    /// Whether something is mounted at exactly this folder.
    public static func isMountPoint(_ folder: String) -> Bool {
        var info = statfs()
        guard statfs(folder, &info) == 0 else { return false }
        let name = withUnsafeBytes(of: &info.f_mntonname) { raw in
            String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self)
        }
        return URL(fileURLWithPath: name).resolvingSymlinksInPath().path == URL(fileURLWithPath: folder).resolvingSymlinksInPath().path
    }

    /// Whether a process's executable lies inside the bundle.
    static func runs(from bundle: String, run: Run) -> Bool {
        let result = run("/bin/ps", ["-axww", "-o", "comm="], nil, 20)
        // Cannot tell → say it runs: a running app is never replaced.
        guard result.exitCode == 0 else { return true }
        let prefix = bundle.hasSuffix("/") ? bundle : bundle + "/"
        // macOS may run an app from a copy-like place of its own ("app
        // translocation"); the path then ends with the bundle's name only.
        // Such a process counts as this app: rather refuse than replace.
        let moved = "/" + (bundle as NSString).lastPathComponent + "/Contents/"
        return result.stdout.split(separator: "\n").contains {
            $0.hasPrefix(prefix) || ($0.contains("/AppTranslocation/") && $0.contains(moved))
        }
    }
}

/// Downloads an update into a file, piece by piece, with a hard limit.
enum UpdateDownload {
    /// The largest download that is ever read, whatever the feed states.
    static let ceiling: Int64 = 8 * 1024 * 1024 * 1024

    /// - Parameter protocols: URL protocols to answer in place of the network (tests).
    static func fetch(_ url: URL, to file: String, limit: Int64, client: String,
                      protocols: [AnyClass]? = nil) -> UpdateFetcher.Failure? {
        guard UpdateFetcher.allowed(url), UpdateFetcher.isPublic(host: url.host ?? "") else {
            return UpdateFetcher.Failure("not a public HTTPS address")
        }
        guard FileManager.default.createFile(atPath: file, contents: nil, attributes: [.posixPermissions: 0o600]),
              let handle = FileHandle(forWritingAtPath: file) else {
            return UpdateFetcher.Failure("cannot create the download file")
        }
        defer { try? handle.close() }
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.urlCache = nil
        configuration.urlCredentialStorage = nil
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        configuration.timeoutIntervalForRequest = 60
        configuration.timeoutIntervalForResource = 3_600
        configuration.httpAdditionalHeaders = ["User-Agent": client, "Accept": "*/*", "Accept-Language": "en"]
        if let protocols { configuration.protocolClasses = protocols }
        let writer = Writer(handle: handle, limit: min(limit, ceiling))
        let session = URLSession(configuration: configuration, delegate: writer, delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        let task = session.dataTask(with: url)
        task.resume()
        if writer.done.wait(timeout: .now() + 3_660) == .timedOut {
            task.cancel()
            return UpdateFetcher.Failure("timed out")
        }
        return writer.failure
    }

    private final class Writer: NSObject, URLSessionDataDelegate, @unchecked Sendable {
        let done = DispatchSemaphore(value: 0)
        private let lock = NSLock()
        private let handle: FileHandle
        private let limit: Int64
        private var written: Int64 = 0
        private var stopped: String?
        private var outcome: UpdateFetcher.Failure? = UpdateFetcher.Failure("no answer")

        var failure: UpdateFetcher.Failure? { lock.withLock { outcome } }

        init(handle: FileHandle, limit: Int64) { self.handle = handle; self.limit = limit }

        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
            guard let target = request.url, UpdateFetcher.allowed(target),
                  UpdateFetcher.isPublic(host: target.host ?? "") else {
                lock.withLock { stopped = "redirected away from public HTTPS" }
                completionHandler(nil)
                return task.cancel()
            }
            completionHandler(request)
        }

        func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                        completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
            let code = (response as? HTTPURLResponse)?.statusCode ?? 0
            if !(200...299).contains(code) {
                lock.withLock { stopped = "HTTP \(code)" }
                return completionHandler(.cancel)
            }
            if response.expectedContentLength > limit {
                lock.withLock { stopped = "larger than expected" }
                return completionHandler(.cancel)
            }
            completionHandler(.allow)
        }

        func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive chunk: Data) {
            let problem: String? = lock.withLock {
                guard stopped == nil else { return stopped }
                written += Int64(chunk.count)
                if written > limit { stopped = "larger than expected"; return stopped }
                do { try handle.write(contentsOf: chunk) } catch { stopped = "cannot write the download"; return stopped }
                return nil
            }
            if problem != nil { dataTask.cancel() }
        }

        func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
            lock.withLock {
                if let stopped {
                    outcome = UpdateFetcher.Failure(stopped)
                } else if let error = error as NSError? {
                    outcome = UpdateFetcher.Failure(error.code == NSURLErrorTimedOut ? "timed out" : "download failed (\(error.code))")
                } else {
                    outcome = nil
                }
            }
            done.signal()
        }
    }
}

/// Replaces an installed app with its newer version — or refuses, with the reason.
public struct AppUpdateInstaller {
    /// Asks the sources.
    public var checker: UpdateChecker
    /// Where "/" is.
    public var disk: DiskView
    /// The folder downloads are verified in — a real path on disk, private
    /// to the user, on the volume of the apps.
    public var staging: String
    /// Where a replaced version goes.
    public var quarantine: QuarantineStore
    /// The outside world.
    public var tools: UpdateInstallTools
    /// Where real runs are recorded.
    public var history: HistoryStore?
    /// Apps that are never replaced: LaunchKeeper updates itself.
    public var own: Set<String> = ["de.paranoidsecurity.launchkeeper"]

    /// A work folder that holds this file is never swept.
    static let keepMarker = "KEEP"
    /// How long Homebrew may take.
    public static let brewTimeout: TimeInterval = 1_800
    /// How long Homebrew's download alone may take.
    public static let brewFetchTimeout: TimeInterval = 3_600

    /// Creates an installer.
    public init(checker: UpdateChecker, disk: DiskView = DiskView(), staging: String, quarantine: QuarantineStore,
                tools: UpdateInstallTools, history: HistoryStore? = nil) {
        self.checker = checker; self.disk = disk; self.staging = staging
        self.quarantine = quarantine; self.tools = tools; self.history = history
    }

    /// The installer for this Mac.
    /// - Parameters:
    ///   - home: The user's home.
    ///   - client: The client name sent as `User-Agent`.
    ///   - tool: `cli` or `app`, for the history.
    public static func live(home: String = NSHomeDirectory(), client: String, tool: String) -> AppUpdateInstaller {
        AppUpdateInstaller(checker: UpdateChecker(fetch: .live(client: client)),
                           staging: LaunchKeeperPaths.updateStaging(home: home),
                           quarantine: QuarantineStore(root: LaunchKeeperPaths.quarantine(home: home)),
                           tools: .live(client: client), history: HistoryStore(home: home, tool: tool))
    }

    // MARK: - entry

    /// Updates one app. Blocks until the run is over — a download can take
    /// long; call it off the main thread.
    /// - Parameters:
    ///   - fact: The app's facts, read just now.
    ///   - mode: How far to go.
    public func install(_ fact: AppUpdateFacts, mode: UpdateInstallMode) -> UpdateInstallResult {
        var result = UpdateInstallResult(app: fact.app, source: fact.source)
        result.from = UpdateChecker.clean(fact.app.version ?? fact.build)
        switch fact.source {
        case .sparkle: sparkle(fact, mode: mode, into: &result)
        case .homebrew: brew(fact, mode: mode, into: &result)
        case .appStore:
            result.reason = "App Store apps are updated by the App Store"
        case .unknown:
            result.reason = "no known source for this app's updates"
        }
        if mode == .apply, result.outcome != .planned {
            let status: RemediationStatus
            switch result.outcome {
            case .installed: status = .appliedOk
            case .failed: status = .appliedFailed(result.reason ?? "failed")
            default: status = .refused(result.reason ?? "refused")
            }
            let target = "app:" + fact.app.bundleIdentifier
            history?.record(action: "update", target: target, status: status, apply: true,
                            quarantine: result.quarantine, key: target)
        }
        return result
    }

    // MARK: - checks both ways share

    /// Records a check; returns whether it held.
    @discardableResult
    private func note(_ result: inout UpdateInstallResult, _ name: String, _ problem: String?,
                      detail: String? = nil) -> Bool {
        // Names, versions, file names and tool output are foreign text.
        let name = UpdateChecker.clean(name, limit: 160) ?? "?"
        let said = UpdateChecker.clean(problem ?? detail, limit: 200)
        result.checks.append(UpdateCheckLine(name, passed: problem == nil, detail: said))
        if problem != nil, result.reason == nil { result.reason = name + ": " + (said ?? "failed") }
        return problem == nil
    }

    private func owner(_ path: String) -> uid_t? {
        ((try? disk.fileManager.attributesOfItem(atPath: path))?[.ownerAccountID] as? NSNumber)?.uint32Value
    }

    /// The app's place: a real bundle the user owns, in a folder the user
    /// may change, and not running.
    private func place(_ fact: AppUpdateFacts, into result: inout UpdateInstallResult) -> Bool {
        let path = fact.app.path
        let onDisk = disk.disk(path)
        let parent = (onDisk as NSString).deletingLastPathComponent
        if own.contains(fact.app.bundleIdentifier.lowercased()) {
            return note(&result, "the app is not LaunchKeeper itself", "LaunchKeeper updates itself")
        }
        var problem: String?
        if !path.hasPrefix("/") || !path.hasSuffix(".app") || path.contains("/../") {
            problem = "not the path of an app"
        } else if PackageUninstallAnalyzer.isProtected(path) {
            problem = "a system location"
        } else if disk.type(path) != .typeDirectory {
            problem = "not a folder (a link is not followed)"
        } else if disk.type(path + "/Contents") != .typeDirectory {
            problem = "no bundle"
        }
        guard note(&result, "the app is a bundle at its place", problem) else { return false }
        let mine = owner(onDisk) == tools.user && owner(onDisk + "/Contents") == tools.user
        guard note(&result, "the app belongs to you", mine ? nil : "it belongs to another user or to root — not touched")
        else { return false }
        guard note(&result, "you may change the folder it lies in",
                   access(parent, W_OK) == 0 ? nil : "no write access to \((path as NSString).deletingLastPathComponent)")
        else { return false }
        return note(&result, "the app is not running",
                    tools.isRunning(onDisk) ? "quit it first — a running app is not replaced" : nil)
    }

    private func info(_ bundle: String) -> [String: Any] {
        (try? PlistReader.readDictionary(fromFile: bundle + "/Contents/Info.plist", fileManager: disk.fileManager)) ?? [:]
    }

    private static func text(_ value: Any?) -> String? {
(value as? String).map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.flatMap { $0.isEmpty ? nil : $0 }
    }

    // MARK: - Sparkle

    private func sparkle(_ fact: AppUpdateFacts, mode: UpdateInstallMode, into result: inout UpdateInstallResult) {
        let installed = disk.disk(fact.app.path)
        guard place(fact, into: &result) else { return }

        // 1 — the installed app is the anchor; its key counts only if its seal holds.
        guard note(&result, "the installed app's signature holds", tools.code.validity(installed)) else { return }
        guard let team = tools.code.team(installed) else {
            note(&result, "the installed app is signed by a developer team", "ad-hoc or unsigned")
            return
        }
        note(&result, "the installed app is signed by a developer team", nil, detail: team)
        guard let key = Self.text(info(installed)["SUPublicEDKey"]).flatMap({ Data(base64Encoded: $0) }), key.count == 32 else {
            note(&result, "the installed app carries an update key", "no Ed25519 key — its updates cannot be verified")
            return
        }
        note(&result, "the installed app carries an update key", nil)

        // 2 — what the feed offers, asked now.
        let (status, picked) = checker.sparkleOffer(fact)
        result.to = status.available
        guard status.state == .available, let item = picked else {
            let why = status.state == .current ? "the installed version is current" : (status.reason ?? "no answer")
            note(&result, "the app's feed offers a newer version", why)
            return
        }
        note(&result, "the app's feed offers a newer version", nil, detail: status.available)
        guard status.verification == .passed else {
            let why = status.concerns.map(UpdateRenderer.words).joined(separator: "; ")
            note(&result, "feed and download are over HTTPS and the entry is signed", why.isEmpty ? "not verifiable" : why)
            return
        }
        guard let url = item.url.flatMap({ URL(string: $0) }), UpdateFetcher.allowed(url),
              UpdateFetcher.isPublic(host: url.host ?? ""),
              let signature = item.signature.flatMap({ Data(base64Encoded: $0) }), signature.count == 64 else {
            note(&result, "feed and download are over HTTPS and the entry is signed", "the download is not usable")
            return
        }
        note(&result, "feed and download are over HTTPS and the entry is signed", nil, detail: url.host)
        if mode == .plan {
            result.outcome = .planned
            result.notes.append("Next: download from \(url.host ?? "?"), verify the signature with the installed app's key, "
                                + "compare maker and version, ask Gatekeeper — then swap, the old version goes into the quarantine.")
            return
        }

        // 3 — download into a private folder and verify the bytes before anything reads them.
        let fm = disk.fileManager
        let work = staging + "/" + UUID().uuidString
        do {
            try fm.createDirectory(atPath: staging, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            guard (try? fm.attributesOfItem(atPath: staging))?[.type] as? FileAttributeType == .typeDirectory,
                  owner(staging) == tools.user else { throw CocoaError(.fileWriteNoPermission) }
            try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: staging)
            sweep()
            try fm.createDirectory(atPath: work, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        } catch {
            note(&result, "a private folder for the download", "cannot create it")
            return
        }
        let mount = work + "/mount"
        var attached = false
        var keepWork = false
        defer {
            if attached, tools.isMounted(mount) { _ = tools.run("/usr/bin/hdiutil", ["detach", mount, "-force"], nil, 60) }
            if keepWork {
                // The folder holds something that must survive this run.
            } else if tools.isMounted(mount) {
                // Still open: removing would walk into the image. Leave the
                // mount, take the rest; a later run sweeps the folder.
                try? fm.removeItem(atPath: work + "/download")
                try? fm.removeItem(atPath: work + "/unpacked")
                result.notes.append("The disk image could not be closed; it stays open at \(mount) until it is ejected.")
            } else {
                try? fm.removeItem(atPath: work)
            }
        }
        let archive = work + "/download"
        // The stated size plus some slack: the signature decides, the limit only keeps the disk from filling.
        let limit = item.length.map { min($0, UpdateDownload.ceiling) + 16 * 1024 * 1024 } ?? UpdateDownload.ceiling
        if let failure = tools.download(url, archive, limit) {
            note(&result, "the download", failure.reason)
            result.outcome = .failed
            return
        }
        note(&result, "the download", nil)
        guard note(&result, "the download carries the maker's signature (Ed25519, the installed app's key)",
                   tools.signed(archive, signature, key) ? nil : "the signature does not match — the download is discarded")
        else { return }

        // 4 — unpack with the system's own tools; exactly one app is expected.
        let unpacked = work + "/unpacked"
        try? fm.createDirectory(atPath: unpacked, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        switch Self.kind(ofArchive: archive) {
        case .zip:
            let run = tools.run("/usr/bin/ditto", ["-x", "-k", archive, unpacked], nil, 900)
            guard note(&result, "unpacking the archive", run.exitCode == 0 ? nil : "ditto failed (\(run.exitCode))") else {
                result.outcome = .failed
                return
            }
        case .diskImage:
            try? fm.createDirectory(atPath: mount, withIntermediateDirectories: false)
            // From here on a detach is always tried: an attach that ran
            // into its time limit may still have opened the image.
            attached = true
            let run = tools.run("/usr/bin/hdiutil", ["attach", "-nobrowse", "-readonly", "-noautoopen",
                                                     "-mountpoint", mount, archive], nil, 300)
            guard note(&result, "opening the disk image (read-only)", run.exitCode == 0 ? nil : "hdiutil failed (\(run.exitCode))")
            else {
                result.outcome = .failed
                return
            }
            let apps = Self.apps(in: mount, fileManager: fm)
            guard apps.count == 1 else {
                note(&result, "the download holds exactly one app", "found \(apps.count)")
                return
            }
            let copy = tools.run("/usr/bin/ditto", [mount + "/" + apps[0], unpacked + "/" + apps[0]], nil, 900)
            guard note(&result, "copying the app out of the disk image", copy.exitCode == 0 ? nil : "ditto failed (\(copy.exitCode))")
            else {
                result.outcome = .failed
                return
            }
        case .other:
            note(&result, "the download is a zip archive or a disk image",
                 "neither — not supported (an installer package is never run)")
            return
        }
        let apps = Self.apps(in: unpacked, fileManager: fm)
        guard apps.count == 1 else {
            note(&result, "the download holds exactly one app", "found \(apps.count)")
            return
        }
        note(&result, "the download holds exactly one app", nil, detail: apps[0])
        let candidate = unpacked + "/" + apps[0]

        // 5 — same app, newer, same maker, accepted by Gatekeeper.
        let new = info(candidate)
        let identifier = Self.text(new["CFBundleIdentifier"])
        guard note(&result, "it is the same app (bundle identifier)",
                   identifier == fact.app.bundleIdentifier ? nil : "it is “\(UpdateChecker.clean(identifier) ?? "?")”")
        else { return }
        let newBuild = Self.text(new["CFBundleVersion"]), newShown = Self.text(new["CFBundleShortVersionString"])
        let newer: Bool
        if let newBuild, let build = fact.build {
            newer = VersionOrder.isNewer(newBuild, than: build)
        } else if let newShown, let shown = fact.app.version {
            newer = VersionOrder.isNewer(newShown, than: shown)
        } else {
            newer = false
        }
        result.to = UpdateChecker.clean(newShown ?? newBuild) ?? result.to
        guard note(&result, "its version is newer than the installed one", newer ? nil : "it is not — no downgrade",
                   detail: result.to) else { return }
        guard note(&result, "its signature holds", tools.code.validity(candidate)) else { return }
        guard note(&result, "it comes from the same maker (the installed app's requirement, team \(team))",
                   tools.code.team(candidate) == team ? tools.code.sameMaker(candidate, installed) : "another team")
        else { return }
        guard note(&result, "Gatekeeper accepts it as notarized", tools.code.gatekeeper(candidate)) else { return }
        if mode == .verify {
            result.outcome = .verified
            result.notes.append("Verified and discarded: the installed app was not touched.")
            return
        }

        // 6 — swap. The app's place holds an app at every moment.
        guard note(&result, "the app is still not running",
                   tools.isRunning(installed) ? "it was started meanwhile — nothing replaced" : nil) else { return }
        let now = info(installed)
        guard note(&result, "the installed app is still the one that was checked",
                   Self.text(now["CFBundleVersion"]) == fact.build && Self.text(now["CFBundleShortVersionString"]) == fact.app.version
                       ? nil : "it changed meanwhile — nothing replaced") else { return }
        let name = quarantine.makeName(kind: "update", subject: fact.app.bundleIdentifier)
        let kept = quarantine.quarantinedPath(name, original: fact.app.path)
        var manifest = QuarantineManifest(name: name, kind: "update", createdAt: ISO8601DateFormatter().string(from: Date()),
                                          toolVersion: QuarantineStore.toolVersion, packageIdentifier: fact.app.bundleIdentifier,
                                          version: fact.app.version ?? fact.build,
                                          moves: [QuarantineMove(original: fact.app.path, quarantined: kept, kind: "app")],
                                          receiptCopies: [], forgot: false, status: "planned",
                                          notes: ["replaced by version \(result.to ?? "?") — `launchkeeper update --undo \(name)` brings this one back"])
        do {
            try fm.createDirectory(atPath: (kept as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
        } catch {
            note(&result, "a place in the quarantine for the old version", "cannot create it")
            return
        }
        if let refusal = quarantine.write(manifest) {
            note(&result, "a place in the quarantine for the old version", refusal.description)
            return
        }
        let marked = tools.marksQuarantine && Self.markQuarantined(candidate)
        guard renamex_np(candidate, installed, UInt32(RENAME_SWAP)) == 0 else {
            let code = errno
            // Nothing was moved: an empty entry would only confuse.
            try? fm.removeItem(atPath: quarantine.directory(name))
            note(&result, "swapping the two versions", Self.swapProblem(code))
            return
        }
        // `candidate` now holds the OLD version.
        guard rename(candidate, kept) == 0 else {
            let code = errno
            // The old version cannot be kept — so nothing is replaced: swap back.
            let back = renamex_np(candidate, installed, UInt32(RENAME_SWAP)) == 0
            note(&result, "moving the old version into the quarantine",
                 (code == EXDEV ? "the quarantine lies on another volume" : "error \(code)")
                     + (back ? " — swapped back, nothing replaced" : " — AND swapping back failed"))
            if back {
                try? fm.removeItem(atPath: quarantine.directory(name))
            } else {
                // The new version is installed and the old one lies in the
                // work folder — which therefore must survive this run.
                keepWork = true
                // Marked and renamed: a later run's sweep takes neither.
                fm.createFile(atPath: work + "/" + Self.keepMarker, contents: nil)
                let named = staging + "/kept-" + name
                let lies = (rename(work, named) == 0 ? named : work) + "/unpacked/" + apps[0]
                manifest.status = "applied-fail(old version kept outside the quarantine)"
                manifest.notes.append("the old version lies at \(lies)")
                _ = quarantine.write(manifest)
                result.outcome = .failed
                result.notes.append("The new version is installed. The old version lies at \(lies) — move it away yourself; nothing deletes it.")
            }
            return
        }
        note(&result, "the old version is in the quarantine", nil, detail: name)
        manifest.status = "applied-ok"
        let recorded = quarantine.write(manifest) == nil
        result.quarantine = name
        let after = info(installed)
        result.to = UpdateChecker.clean(Self.text(after["CFBundleShortVersionString"]) ?? Self.text(after["CFBundleVersion"])) ?? result.to
        result.outcome = .installed
        if recorded {
            result.notes.append("The old version is kept: `launchkeeper update --undo \(name)` brings it back. "
                                + "Data the new version has already converted does not come back with it.")
        } else {
            result.notes.append("The old version lies at \(kept), but the entry's record could not be written: "
                                + "`update --undo` will not know it — move it back yourself if you need it.")
        }
        if marked {
            result.notes.append("macOS checks the new version once more at its first start and asks you to confirm.")
        } else if tools.marksQuarantine {
            result.notes.append("The quarantine mark could not be set: macOS will not check the new version again at its first start.")
        }
    }

    private enum ArchiveKind { case zip, diskImage, other }

    /// What a download is, by its bytes — a name proves nothing.
    private static func kind(ofArchive file: String) -> ArchiveKind {
        guard let handle = FileHandle(forReadingAtPath: file) else { return .other }
        defer { try? handle.close() }
        let head = (try? handle.read(upToCount: 4)) ?? Data()
        if head == Data([0x50, 0x4B, 0x03, 0x04]) { return .zip }
        // A disk image ends with a 512-byte trailer that starts with "koly".
        guard let size = try? handle.seekToEnd(), size >= 512, (try? handle.seek(toOffset: size - 512)) != nil,
              let tail = try? handle.read(upToCount: 4) else { return .other }
        return tail == Data("koly".utf8) ? .diskImage : .other
    }

    /// The apps directly in a folder: real folders named `*.app`, never a link.
    private static func apps(in folder: String, fileManager: FileManager) -> [String] {
        ((try? fileManager.contentsOfDirectory(atPath: folder)) ?? []).filter { name in
            name.hasSuffix(".app") && !name.hasPrefix(".")
                && (try? fileManager.attributesOfItem(atPath: folder + "/" + name))?[.type] as? FileAttributeType == .typeDirectory
        }.sorted()
    }

    /// Puts the quarantine mark on a bundle (the bundle itself, no link followed).
    ///
    /// The flags are the ones Homebrew writes for a cask's app: "downloaded"
    /// plus bit 8, which tells macOS not to run the app from a translocated
    /// copy — an app placed here is where it belongs, and its own updater
    /// refuses to work from such a copy.
    /// - Returns: Whether the mark is on.
    private static func markQuarantined(_ bundle: String) -> Bool {
        let value = String(format: "0181;%08x;LaunchKeeper;", Int(Date().timeIntervalSince1970))
        return value.withCString { setxattr(bundle, "com.apple.quarantine", $0, strlen($0), 0, XATTR_NOFOLLOW) } == 0
    }

    /// Why a swap did not happen, in plain words.
    private static func swapProblem(_ code: Int32) -> String {
        switch code {
        case EXDEV: return "the app lies on another volume than the download folder — not supported"
        case EPERM, EACCES:
            return "macOS did not allow it (error \(code)) — the program that runs this may need “App Management” "
                + "in System Settings › Privacy & Security"
        default: return "error \(code)"
        }
    }

    /// Clears work folders an earlier run left behind (a crash, an image
    /// that would not close). Only folders of our own naming, and only old
    /// ones — another run may be at work right now.
    private func sweep() {
        let fm = disk.fileManager
        for name in (try? fm.contentsOfDirectory(atPath: staging)) ?? [] where UUID(uuidString: name) != nil {
            let folder = staging + "/" + name
            guard let attributes = try? fm.attributesOfItem(atPath: folder), attributes[.type] as? FileAttributeType == .typeDirectory,
                  let changed = attributes[.modificationDate] as? Date, changed < Date().addingTimeInterval(-6 * 3_600),
                  !fm.fileExists(atPath: folder + "/" + Self.keepMarker) else { continue }
            if tools.isMounted(folder + "/mount") {
                _ = tools.run("/usr/bin/hdiutil", ["detach", folder + "/mount", "-force"], nil, 60)
                if tools.isMounted(folder + "/mount") { continue }
            }
            try? fm.removeItem(atPath: folder)
        }
    }

    // MARK: - undo

    /// Brings the version back that an update replaced. The version that
    /// is installed now takes its place in the quarantine entry.
    /// - Parameters:
    ///   - name: The quarantine entry the update wrote.
    ///   - apply: `false` only says what would happen.
    public func undo(name: String, apply: Bool) -> UpdateInstallResult {
        let none = AppIdentity(bundleIdentifier: "", name: name, path: "")
        guard var manifest = quarantine.load(name), manifest.kind == "update", manifest.moves.count == 1,
              let identifier = manifest.packageIdentifier else {
            var result = UpdateInstallResult(app: none, source: .unknown)
            result.reason = "no update with this name in the quarantine — see `launchkeeper quarantine list`"
            return result
        }
        let move = manifest.moves[0]
        let installed = disk.disk(move.original)
        let current = info(installed)
        var fact = AppUpdateFacts(app: AppIdentity(bundleIdentifier: identifier,
                                                   name: ((move.original as NSString).lastPathComponent as NSString).deletingPathExtension,
                                                   path: move.original, version: Self.text(current["CFBundleShortVersionString"])))
        fact.build = Self.text(current["CFBundleVersion"])
        var result = UpdateInstallResult(app: fact.app, source: .sparkle)
        result.quarantine = name
        result.from = UpdateChecker.clean(fact.app.version ?? fact.build)
        result.to = UpdateChecker.clean(manifest.version)
        defer {
            if apply, result.outcome != .planned {
                let target = "app:" + identifier
                history?.record(action: "update-undo", target: target,
                                status: result.outcome == .restored ? .appliedOk : .refused(result.reason ?? "refused"),
                                apply: true, quarantine: name, key: target)
            }
        }
        guard note(&result, "the update is on record as applied",
                   manifest.status == "applied-ok" ? nil : "its state is “\(manifest.status)”") else { return result }
        // The entry must lie where the store puts it — a manifest is a file anyone with the home can edit.
        guard note(&result, "the old version is in the quarantine",
                   move.quarantined == quarantine.quarantinedPath(name, original: move.original)
                       && (try? disk.fileManager.attributesOfItem(atPath: move.quarantined))?[.type] as? FileAttributeType == .typeDirectory
                       && Self.text(info(move.quarantined)["CFBundleIdentifier"]) == identifier
                       ? nil : "not there any more") else { return result }
        guard note(&result, "the app at its place is still this app",
                   Self.text(current["CFBundleIdentifier"]) == identifier ? nil : "another app or none — nothing moved")
        else { return result }
        guard place(fact, into: &result) else { return result }
        // What comes back into the apps folder is checked like what goes in.
        guard note(&result, "the old version's signature holds", tools.code.validity(move.quarantined)) else { return result }
        guard note(&result, "both versions come from the same maker", tools.code.sameMaker(move.quarantined, installed))
        else { return result }
        guard apply else {
            result.outcome = .planned
            return result
        }
        guard renamex_np(move.quarantined, installed, UInt32(RENAME_SWAP)) == 0 else {
            note(&result, "swapping the two versions", Self.swapProblem(errno))
            return result
        }
        note(&result, "swapping the two versions", nil)
        manifest.status = "restored"
        manifest.notes.append("undone: version \(result.from ?? "?") now lies in this entry — `launchkeeper quarantine purge \(name)` removes it")
        manifest.version = result.from
        if let refusal = quarantine.write(manifest) {
            result.notes.append("The entry's record could not be updated (\(refusal.description)): it still says “applied” — "
                                + "do not undo \(name) again.")
        }
        result.outcome = .restored
        result.notes.append("The newer version now lies in the quarantine entry \(name).")
        return result
    }

    // MARK: - Homebrew

    /// The group Homebrew's installer gives its folders to.
    private static let adminGroup: UInt32 = 80

    /// The `brew` to run: the user's own, and no stranger may change it.
    ///
    /// Checked are the program, its folder, and what it loads first
    /// (`Library/Homebrew`, `brew.sh`). Each must belong to the user and
    /// must not be writable by everybody. Writable by the group is accepted
    /// for the group `admin` only: that is how Homebrew's own installer
    /// sets its folders up, and an administrator may change any app anyway.
    /// - Returns: The program itself — a link to it is resolved, so what
    ///   was checked is what runs.
    private func brewPath() -> String? {
        tools.brewCandidates.lazy.map { URL(fileURLWithPath: $0).resolvingSymlinksInPath().path }.first { real in
            let folder = (real as NSString).deletingLastPathComponent
            let repository = (folder as NSString).deletingLastPathComponent
            let loaded = [real, folder, repository, repository + "/Library", repository + "/Library/Homebrew",
                          repository + "/Library/Homebrew/brew.sh"]
            return loaded.allSatisfy { path in
                guard let attributes = try? disk.fileManager.attributesOfItem(atPath: path),
                      (attributes[.ownerAccountID] as? NSNumber)?.uint32Value == tools.user,
                      let mode = (attributes[.posixPermissions] as? NSNumber)?.intValue else { return false }
                let group = (attributes[.groupOwnerAccountID] as? NSNumber)?.uint32Value
                return mode & 0o002 == 0 && (mode & 0o020 == 0 || group == Self.adminGroup)
            } && disk.fileManager.isExecutableFile(atPath: real)
        }
    }

    private func brew(_ fact: AppUpdateFacts, mode: UpdateInstallMode, into result: inout UpdateInstallResult) {
        guard let token = fact.cask, HomebrewCasks.isToken(token) else {
            note(&result, "the cask's name is usable", "not a cask name")
            return
        }
        guard place(fact, into: &result) else { return }
        guard let brew = brewPath() else {
            note(&result, "Homebrew is yours", "no `brew` that belongs to you and that no stranger may change")
            return
        }
        note(&result, "Homebrew is yours", nil, detail: brew)
        let command = [brew, "upgrade", "--cask", token]
        result.command = command
        result.notes.append("A cask runs its maker's own install steps — the same trust as `brew upgrade` in a terminal. "
                            + "Homebrew replaces the app itself: the old version does not go into the quarantine.")
        guard mode == .apply else {
            result.outcome = .planned
            if mode == .verify { result.notes.append("Homebrew verifies the download itself (checksum); nothing was downloaded here.") }
            return
        }
        // A fixed environment: nothing of ours reaches the cask. An askpass
        // that always fails makes a cask that wants root stop at once
        // instead of asking for a password on some terminal. (It stops the
        // QUESTION only: where sudo needs no password — a NOPASSWD rule, a
        // fresh sudo timestamp — the cask's step still runs as root, as it
        // would in a terminal.)
        let environment = ["HOME": tools.home, "USER": NSUserName(), "LOGNAME": NSUserName(),
                           "PATH": (brew as NSString).deletingLastPathComponent + ":/usr/bin:/bin:/usr/sbin:/sbin",
                           "LANG": "en_US.UTF-8", "HOMEBREW_NO_ANALYTICS": "1", "HOMEBREW_NO_ENV_HINTS": "1",
                           "HOMEBREW_NO_COLOR": "1", "SUDO_ASKPASS": "/usr/bin/false"]
        func lines(_ run: CommandResult) -> [String] {
            (run.stdout + run.stderr).split(separator: "\n").compactMap { UpdateChecker.clean(String($0), limit: 200) }
        }
        // First the download alone: it can take long, and stopping it harms nothing.
        let fetch = tools.run(brew, ["fetch", "--cask", token], environment, Self.brewFetchTimeout)
        guard fetch.exitCode == 0 else {
            result.output = Array(lines(fetch).suffix(12))
            note(&result, "Homebrew downloads the cask", fetch.exitCode == -2 ? "not finished in time" : "brew exit \(fetch.exitCode)")
            result.outcome = .failed
            return
        }
        note(&result, "Homebrew downloads the cask", nil)
        // The download may have taken long: look again before anything is replaced.
        guard note(&result, "the app is still not running",
                   tools.isRunning(disk.disk(fact.app.path)) ? "it was started meanwhile — nothing replaced" : nil) else { return }
        let before = info(disk.disk(fact.app.path))
        guard note(&result, "the installed app is still the one that was checked",
                   Self.text(before["CFBundleVersion"]) == fact.build && Self.text(before["CFBundleShortVersionString"]) == fact.app.version
                       ? nil : "it changed meanwhile — nothing replaced") else { return }
        let run = tools.run(brew, Array(command.dropFirst()), environment, Self.brewTimeout)
        let said = lines(run)
        result.output = Array(said.suffix(12))
        // Homebrew's exit code is not the answer — the app at its place is.
        let after = info(disk.disk(fact.app.path))
        let shown = Self.text(after["CFBundleShortVersionString"]), build = Self.text(after["CFBundleVersion"])
        let check = "the app at its place is a newer version"
        guard !after.isEmpty else {
            note(&result, check, "the app is no longer at its place — see Homebrew's output")
            result.outcome = .failed
            return
        }
        result.to = UpdateChecker.clean(shown ?? build)
        // Either number may say it: builds are not always counted upwards.
        let newerBuild = build.flatMap { new in fact.build.map { VersionOrder.isNewer(new, than: $0) } } ?? false
        let newerShown = shown.flatMap { new in fact.app.version.map { VersionOrder.isNewer(new, than: $0) } } ?? false
        if newerBuild || newerShown {
            note(&result, check, nil, detail: result.to)
            result.outcome = .installed
            if run.exitCode != 0 {
                result.notes.append("Homebrew did not end cleanly (\(run.exitCode == -2 ? "time limit" : "exit \(run.exitCode)")) — see its output.")
            }
            return
        }
        let unchanged = shown == fact.app.version && build == fact.build
        let wantsRoot = run.exitCode != 0
            && said.contains { $0.lowercased().contains("sudo") || $0.lowercased().contains("password") }
        if run.exitCode == -2 {
            note(&result, check, "Homebrew did not finish in time")
            result.outcome = .failed
        } else if !unchanged {
            note(&result, check, "it changed, but not to a newer version")
            result.outcome = .failed
        } else if wantsRoot {
            note(&result, check, "the cask wants administrator rights — run `brew upgrade --cask \(token)` in a terminal")
            result.outcome = .failed
        } else if run.exitCode == 0 {
            // Nothing went wrong: Homebrew saw no newer version to install.
            note(&result, check, "Homebrew left it as it is — it offers no newer version")
        } else {
            note(&result, check, "unchanged (brew exit \(run.exitCode))")
            result.outcome = .failed
        }
    }
}

/// Renders an update run for the terminal.
public enum UpdateInstallRenderer {
    /// The run as text.
    public static func render(_ result: UpdateInstallResult) -> String {
        var lines: [String] = []
        let name = UpdateChecker.clean(result.app.name, limit: 80) ?? "?"
        let versions = [result.from, result.to].compactMap { $0 }.joined(separator: " → ")
        lines.append(name + (versions.isEmpty ? "" : "  " + versions))
        func clean(_ text: String) -> String { UpdateChecker.clean(text, limit: 400) ?? "" }
        for check in result.checks {
            lines.append("  " + (check.passed ? "ok  " : "NO  ") + clean(check.name) + (check.detail.map { " — " + clean($0) } ?? ""))
        }
        if let command = result.command { lines.append("  command: " + command.joined(separator: " ")) }
        for line in result.output { lines.append("  | " + line) }
        switch result.outcome {
        case .planned: lines.append("Planned — nothing was downloaded or changed.")
        case .verified: lines.append("Verified — the update holds every check. Nothing was changed.")
        case .installed: lines.append("Installed" + (result.to.map { " version " + $0 } ?? "") + ".")
        case .restored: lines.append("Restored" + (result.to.map { " version " + $0 } ?? "") + ".")
        case .refused: lines.append("Refused: " + (result.reason ?? "a check did not hold") + ". Nothing was changed.")
        case .failed: lines.append("Failed: " + (result.reason ?? "did not complete") + ".")
        }
        lines += result.notes.map { "  " + clean($0) }
        return lines.joined(separator: "\n")
    }
}
