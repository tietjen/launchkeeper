import Foundation

// Is there a newer version of an installed app? (V0.20, read-only.)
//
// Three sources, and for each app the one its own bundle points to:
// - Sparkle: the app names its feed (`SUFeedURL`) and the key its updates
//   are signed with (`SUPublicEDKey`). The feed is the vendor's own word.
// - Mac App Store: a store receipt in the bundle; Apple's public lookup
//   tells the current version.
// - Homebrew: the cask that put the app there; Homebrew's public API tells
//   the cask's current version.
//
// Nothing here downloads or replaces an app. What it adds over a plain
// version comparison is the pre-check: would an update of this app be
// verifiable at all — feed and download over HTTPS, a key in the
// installed app, a signature at the feed's entry? Only what passes may
// later be replaced by LaunchKeeper; the rest is shown, with the reason.
//
// Asking has a price: the vendor's server learns that its app is
// installed here — the same its own updater tells it. So nothing in this
// file runs unless it is called for, the requests carry nothing personal
// (no cookies, no cache, a neutral client name), and every answer is
// foreign data: parsed, bounded in size, never executed.

/// Where an app's updates come from.
public enum UpdateSource: String, Codable, Sendable, CaseIterable {
    /// The app's own Sparkle feed.
    case sparkle
    /// The Mac App Store.
    case appStore = "app-store"
    /// A Homebrew cask.
    case homebrew
    /// Nothing in the bundle or on disk says where updates come from.
    case unknown
}

/// Compares version strings the way Sparkle does: runs of digits as
/// numbers, runs of letters as text, separators ignored.
public enum VersionOrder {
    private enum Part: Equatable {
        case number(String)   // digits, compared by length then text: no overflow
        case text(String)
    }

    private static func parts(_ raw: String) -> [Part] {
        // "v1.2" is 1.2: a tag name that made it into a version field.
        var version = raw.trimmingCharacters(in: .whitespaces)
        if let first = version.first, first == "v" || first == "V",
           let second = version.dropFirst().first, second.isASCII, second.isNumber {
            version.removeFirst()
        }
        var out: [Part] = []
        var digits = "", letters = ""
        func flush() {
            if !digits.isEmpty {
                let trimmed = String(digits.drop { $0 == "0" })
                out.append(.number(trimmed))
                digits = ""
            }
            if !letters.isEmpty { out.append(.text(letters.lowercased())); letters = "" }
        }
        for character in version.unicodeScalars {
            if ("0"..."9").contains(character) {
                if !letters.isEmpty { flush() }
                digits.unicodeScalars.append(character)
            } else if CharacterSet.letters.contains(character) {
                if !digits.isEmpty { flush() }
                letters.unicodeScalars.append(character)
            } else {
                flush()
            }
        }
        flush()
        return out
    }

    /// Orders two versions.
    /// - Returns: `.orderedAscending` when `lhs` is the older one.
    public static func compare(_ lhs: String, _ rhs: String) -> ComparisonResult {
        let left = parts(lhs), right = parts(rhs)
        for index in 0..<max(left.count, right.count) {
            // A missing part counts as zero: 1.2 == 1.2.0. A text part
            // where the other ends is a pre-release: 1.0b1 < 1.0.
            guard index < left.count else {
                if case .text = right[index] { return .orderedDescending }
                if right[index] == .number("") { continue }
                return .orderedAscending
            }
            guard index < right.count else {
                if case .text = left[index] { return .orderedAscending }
                if left[index] == .number("") { continue }
                return .orderedDescending
            }
            switch (left[index], right[index]) {
            case let (.number(a), .number(b)):
                if a.count != b.count { return a.count < b.count ? .orderedAscending : .orderedDescending }
                if a != b { return a < b ? .orderedAscending : .orderedDescending }
            case let (.text(a), .text(b)):
                if a != b { return a < b ? .orderedAscending : .orderedDescending }
            case (.number, .text): return .orderedDescending
            case (.text, .number): return .orderedAscending
            }
        }
        return .orderedSame
    }

    /// Whether `candidate` is newer than `installed`.
    public static func isNewer(_ candidate: String, than installed: String) -> Bool {
        compare(installed, candidate) == .orderedAscending
    }
}

/// What an installed app's bundle and the disk say about its updates —
/// read without any network.
public struct AppUpdateFacts: Codable, Equatable, Sendable {
    /// The app.
    public var app: AppIdentity
    /// `CFBundleVersion` — what Sparkle compares.
    public var build: String?
    /// `SUFeedURL`, as the bundle states it.
    public var feed: String?
    /// Whether the bundle carries `SUPublicEDKey` — without it an update
    /// cannot be verified against the installed app.
    public var hasUpdateKey: Bool
    /// Whether the bundle holds a Mac App Store receipt (or is an iPhone
    /// or iPad app from the store).
    public var storeReceipt: Bool
    /// Whether the app is an iPhone or iPad app from the store, run on
    /// the Mac in a wrapper — the store lists it as an iOS app.
    public var mobile: Bool
    /// The Homebrew cask that installed the app.
    public var cask: String?
    /// The version Homebrew noted when it installed the cask.
    public var caskVersion: String?

    /// Creates facts.
    public init(app: AppIdentity, build: String? = nil, feed: String? = nil, hasUpdateKey: Bool = false,
                storeReceipt: Bool = false, mobile: Bool = false, cask: String? = nil, caskVersion: String? = nil) {
        self.app = app
        self.build = build
        self.feed = feed
        self.hasUpdateKey = hasUpdateKey
        self.storeReceipt = storeReceipt
        self.mobile = mobile
        self.cask = cask
        self.caskVersion = caskVersion
    }

    /// The source to ask. The store comes first (a store app is updated
    /// by the store, whatever else its bundle says), then the app's own
    /// feed, then the cask.
    public var source: UpdateSource {
        if storeReceipt { return .appStore }
        if feed != nil { return .sparkle }
        if cask != nil { return .homebrew }
        return .unknown
    }

    /// Reads the facts of one app.
    /// - Parameters:
    ///   - app: The installed app.
    ///   - casks: The installed casks by app path (`HomebrewCasks.installed`).
    ///   - disk: Where "/" is.
    public static func read(app: AppIdentity, casks: [String: HomebrewCasks.Installed] = [:],
                            disk: DiskView = DiskView()) -> AppUpdateFacts {
        var facts = AppUpdateFacts(app: app)
        let contents = app.path + "/Contents"
        if let info = PropertyLists.dictionary(atPath: disk.disk(contents + "/Info.plist")) {
            facts.build = (info["CFBundleVersion"] as? String).flatMap { $0.isEmpty ? nil : $0 }
            facts.feed = (info["SUFeedURL"] as? String).flatMap { $0.isEmpty ? nil : $0 }
            // An Ed25519 public key is 32 bytes; a placeholder is no key.
            facts.hasUpdateKey = Self.decodes(info["SUPublicEDKey"] as? String, bytes: 32)
        }
        // A receipt is a regular file; iPhone and iPad apps on the Mac
        // come from the store as well and keep theirs in the wrapper.
        facts.mobile = disk.type(app.path + "/Wrapper/iTunesMetadata.plist") == .typeRegular
        facts.storeReceipt = facts.mobile || disk.type(contents + "/_MASReceipt/receipt") == .typeRegular
        if let cask = casks[app.path] {
            facts.cask = cask.token
            facts.caskVersion = cask.version
        }
        return facts
    }
}

extension AppUpdateFacts {
    /// Whether a string is Base64 for exactly `bytes` bytes.
    static func decodes(_ value: String?, bytes: Int) -> Bool {
        guard let value = value?.trimmingCharacters(in: .whitespacesAndNewlines), !value.isEmpty,
              let data = Data(base64Encoded: value) else { return false }
        return data.count == bytes
    }
}

/// The casks Homebrew installed, read from its own records on disk.
public enum HomebrewCasks {
    /// One installed cask.
    public struct Installed: Equatable, Sendable {
        /// The cask's name.
        public var token: String
        /// The version Homebrew installed.
        public var version: String?

        /// Creates a record.
        public init(token: String, version: String?) {
            self.token = token
            self.version = version
        }
    }

    /// Where Homebrew keeps its casks (Apple silicon, Intel).
    public static let caskrooms = ["/opt/homebrew/Caskroom", "/usr/local/Caskroom"]

    /// A cask token as Homebrew writes them — also what may go into a URL.
    static func isToken(_ name: String) -> Bool {
        !name.isEmpty && name.count <= 128 && name.first != "." && name.first != "-"
            && name.unicodeScalars.allSatisfy {
                ("a"..."z").contains($0) || ("0"..."9").contains($0) || "-_.@+".unicodeScalars.contains($0)
            }
    }

    /// The installed casks, by the path of the app each one placed.
    ///
    /// Two records are read, both Homebrew's own:
    /// - the link Homebrew leaves in the cask's version folder
    ///   (`Caskroom/<cask>/<version>/X.app → /Applications/X.app`) — it
    ///   names the app's exact place;
    /// - the install receipt, which lists the app's file name (and its
    ///   target name when the cask renames it). Such a name is looked for
    ///   in `/Applications` only, Homebrew's default.
    ///
    /// An app path two casks claim is given to neither — rather no source
    /// than the wrong one.
    /// - Parameters:
    ///   - disk: Where "/" is.
    ///   - caskrooms: The folders to look through.
    public static func installed(disk: DiskView = DiskView(),
                                 caskrooms: [String] = HomebrewCasks.caskrooms) -> [String: Installed] {
        var out: [String: Installed] = [:]
        var contested: Set<String> = []
        func claim(_ path: String, _ cask: Installed) {
            guard !contested.contains(path) else { return }
            if let other = out[path], other.token != cask.token {
                out[path] = nil
                contested.insert(path)
            } else if out[path] == nil {
                out[path] = cask
            }
        }
        func names(in folder: String) -> [String] {
            ((try? disk.fileManager.contentsOfDirectory(atPath: disk.disk(folder))) ?? []).sorted()
        }
        for room in caskrooms {
            for token in names(in: room) where isToken(token) {
                let folder = room + "/" + token
                var recorded: String?
                var placed: [String] = []
                if let data = StateFiles.contents(atPath: disk.disk(folder + "/.metadata/INSTALL_RECEIPT.json"),
                                                  limit: 4 * 1024 * 1024),
                   let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
                    recorded = (json["source"] as? [String: Any])?["version"] as? String
                    for artifact in (json["uninstall_artifacts"] as? [[String: Any]]) ?? [] {
                        guard let list = artifact["app"] as? [Any] else { continue }
                        // `app "X.app", target: "Y.app"`: the name, then an options
                        // hash — the app lies on disk under its target name.
                        let target = list.compactMap { ($0 as? [String: Any])?["target"] as? String }.first
                        let name = target ?? list.compactMap { $0 as? String }.first
                        // A name with a folder in it is placed somewhere else: only the link knows where.
                        if let name, name.hasSuffix(".app"), !name.contains("/") { placed.append(name) }
                    }
                }
                for name in placed { claim("/Applications/" + name, Installed(token: token, version: recorded)) }
                // The links: one folder per installed version.
                for version in names(in: folder) where !version.hasPrefix(".") {
                    for name in names(in: folder + "/" + version) where name.hasSuffix(".app") {
                        let link = folder + "/" + version + "/" + name
                        guard disk.type(link) == .typeSymbolicLink,
                              let raw = try? disk.fileManager.destinationOfSymbolicLink(atPath: disk.disk(link)),
                              raw.hasPrefix("/"), raw.hasSuffix(".app") else { continue }
                        claim(AppAttribution.lexical(raw), Installed(token: token, version: recorded ?? version))
                    }
                }
            }
        }
        return out
    }
}

/// One entry of a Sparkle feed.
public struct AppcastItem: Equatable, Sendable {
    /// `sparkle:version` — the build Sparkle compares.
    public var version: String?
    /// `sparkle:shortVersionString` — what is shown.
    public var shortVersion: String?
    /// The download.
    public var url: String?
    /// `sparkle:edSignature` of the download.
    public var signature: String?
    /// The download's size in bytes as the feed states it (`length`).
    public var length: Int64?
    /// `sparkle:minimumSystemVersion`.
    public var minimumSystem: String?
    /// `sparkle:maximumSystemVersion`.
    public var maximumSystem: String?
    /// `sparkle:channel` — set for beta and other side channels.
    public var channel: String?
    /// `sparkle:os` of the download; empty means macOS.
    public var os: String?
    /// The entry's date, as written.
    public var published: String?
    /// Where the release notes are.
    public var notes: String?

    /// Creates an empty entry.
    public init() {}
}

/// Reads a Sparkle feed.
public enum Appcast {
    /// The entries of a feed; nothing for anything that is not one.
    ///
    /// The parser resolves no external entities and loads nothing: the
    /// feed is the vendor's text and stays text.
    public static func items(in data: Data) -> [AppcastItem] {
        let parser = XMLParser(data: data)
        parser.shouldResolveExternalEntities = false
        let reader = Reader()
        parser.delegate = reader
        parser.parse()
        return reader.items
    }

    /// The entry an installed app would be offered: the highest version on
    /// the default channel that runs on this system and is for macOS.
    /// - Parameters:
    ///   - items: The feed's entries.
    ///   - system: This Mac's macOS version ("14.5").
    public static func best(_ items: [AppcastItem], system: String) -> AppcastItem? {
        items.filter { item in
            guard item.version != nil || item.shortVersion != nil, item.channel == nil else { return false }
            if let os = item.os, !os.isEmpty, os.lowercased() != "macos" { return false }
            if let minimum = item.minimumSystem, !minimum.isEmpty, VersionOrder.isNewer(minimum, than: system) { return false }
            if let maximum = item.maximumSystem, !maximum.isEmpty, VersionOrder.isNewer(system, than: maximum) { return false }
            return true
        }.max { lhs, rhs in
            VersionOrder.isNewer(rhs.version ?? rhs.shortVersion ?? "", than: lhs.version ?? lhs.shortVersion ?? "")
        }
    }

    private final class Reader: NSObject, XMLParserDelegate {
        var items: [AppcastItem] = []
        private var current: AppcastItem?
        private var text = ""
        /// Inside `<sparkle:deltas>`: patches from older versions, not the download.
        private var deltas = 0
        /// Feeds are small; a huge one is not read to the end.
        private static let limit = 2_000

        func parser(_ parser: XMLParser, didStartElement name: String, namespaceURI: String?,
                    qualifiedName: String?, attributes: [String: String] = [:]) {
            text = ""
            if name == "item" {
                current = AppcastItem()
                deltas = 0
            } else if name == "sparkle:deltas" {
                deltas += 1
            } else if name == "enclosure", deltas == 0, current != nil, current?.url == nil {
                // Only the full download counts; what a delta's enclosure
                // says (its signature, its version) is about the patch.
                current?.url = attributes["url"]
                current?.signature = attributes["sparkle:edSignature"]
                current?.length = attributes["length"].flatMap { Int64($0) }.flatMap { $0 > 0 ? $0 : nil }
                current?.os = attributes["sparkle:os"]
                if let version = attributes["sparkle:version"] { current?.version = version }
                if let short = attributes["sparkle:shortVersionString"] { current?.shortVersion = short }
            }
        }

        func parser(_ parser: XMLParser, foundCharacters string: String) {
            if text.utf8.count < 4_096 { text += string }
        }

        func parser(_ parser: XMLParser, didEndElement name: String, namespaceURI: String?, qualifiedName: String?) {
            let value = text.trimmingCharacters(in: .whitespacesAndNewlines)
            text = ""
            if name == "sparkle:deltas" { deltas = max(0, deltas - 1) }
            guard current != nil, deltas == 0 else { return }
            switch name {
            case "sparkle:version": current?.version = value
            case "sparkle:shortVersionString": current?.shortVersion = value
            case "sparkle:minimumSystemVersion": current?.minimumSystem = value
            case "sparkle:maximumSystemVersion": current?.maximumSystem = value
            case "sparkle:channel": current?.channel = value.isEmpty ? nil : value
            case "sparkle:releaseNotesLink": current?.notes = value
            case "pubDate": current?.published = value
            case "item":
                if let item = current { items.append(item) }
                current = nil
                if items.count >= Self.limit { parser.abortParsing() }
            default: break
            }
        }
    }
}

/// Why an update of this app could not be verified before it replaces
/// the installed one.
public enum UpdateConcern: String, Codable, Sendable, CaseIterable {
    /// The feed is not fetched over HTTPS: someone on the way could hide or forge an update.
    case feedNotSecure = "feed-not-https"
    /// The installed app carries no update key (`SUPublicEDKey`).
    case noKey = "no-update-key"
    /// The download is not over HTTPS.
    case downloadNotSecure = "download-not-https"
    /// The feed's entry carries no signature for the download.
    case noSignature = "no-signature"
    /// The cask states no checksum for its download.
    case noChecksum = "no-checksum"
    /// The feed's entry names no download.
    case noDownload = "no-download"
}

/// What the check found for one app.
public struct AppUpdateStatus: Codable, Equatable, Sendable {
    /// What was found.
    public enum State: String, Codable, Sendable {
        /// The source offers a newer version.
        case available
        /// The installed version is the current one.
        case current
        /// The source could not be asked or gave no usable answer.
        case unknown
        /// Nothing says where this app's updates come from.
        case noSource = "no-source"
        /// Not asked (offline run).
        case notChecked = "not-checked"
    }

    /// Whether an offered update could be verified before it replaces the app.
    public enum Verification: String, Codable, Sendable {
        /// No update is offered, or nothing was asked: there is nothing to judge.
        case notAssessed = "not-assessed"
        /// Everything the sources state fits: HTTPS, a key in the installed
        /// app, a signature (or checksum) for the download. Nothing was
        /// downloaded — the signature itself is not checked yet.
        case passed
        /// Something stands in the way; `concerns` names it.
        case failed
        /// The App Store installs and verifies its own updates.
        case store
    }

    /// The local facts.
    public var facts: AppUpdateFacts
    /// The source that was (or would be) asked.
    public var source: UpdateSource
    /// What was found.
    public var state: State
    /// The version the source offers, as shown to people.
    public var available: String?
    /// The build the source offers (Sparkle).
    public var availableBuild: String?
    /// Why the state is `unknown`.
    public var reason: String?
    /// The host that was (or would be) asked — what the check reveals, and to whom.
    public var asks: String?
    /// The download the source names.
    public var download: String?
    /// Where the release notes are.
    public var notes: String?
    /// When the offered version was published, as the source writes it.
    public var published: String?
    /// The cask says the app updates itself; Homebrew's version then lags.
    public var updatesItself: Bool
    /// What stands in the way of a verified update. Empty says nothing by
    /// itself — read `verification`.
    public var concerns: [UpdateConcern]
    /// The pre-check's verdict.
    public var verification: Verification
    /// How an update would go.
    public var how: String?

    /// Whether LaunchKeeper could verify an update before it replaces the
    /// app: a newer version is offered and the pre-check passed.
    public var verifiable: Bool { state == .available && verification == .passed }

    /// Sets the verdict from the state and the concerns found.
    mutating func judge() {
        if !concerns.isEmpty {
            verification = .failed
        } else if state != .available {
            verification = .notAssessed
        } else {
            verification = source == .appStore ? .store : .passed
        }
    }

    /// Creates a status.
    public init(facts: AppUpdateFacts, state: State, reason: String? = nil) {
        self.facts = facts
        self.source = facts.source
        self.state = state
        self.reason = reason
        self.updatesItself = false
        self.concerns = []
        self.verification = .notAssessed
    }
}

/// Fetches what the sources say. HTTPS only.
public struct UpdateFetcher: Sendable {
    /// Why nothing was fetched.
    public struct Failure: Error, Equatable, Sendable {
        /// In plain words.
        public var reason: String
        /// Creates a failure.
        public init(_ reason: String) { self.reason = reason }
    }

    /// Fetches one URL.
    public var get: @Sendable (URL) -> Result<Data, Failure>

    /// Creates a fetcher (tests answer from memory).
    public init(get: @escaping @Sendable (URL) -> Result<Data, Failure>) { self.get = get }

    /// The largest answer that is read — the biggest real feeds are a few megabytes.
    public static let limit = 16 * 1024 * 1024
    /// How long one request may take.
    public static let timeout: TimeInterval = 15

    /// A URL that may be asked: HTTPS, with a host, without credentials.
    public static func allowed(_ url: URL) -> Bool {
        url.scheme?.lowercased() == "https" && !(url.host ?? "").isEmpty && url.user == nil && url.password == nil
    }

    /// Whether a host an app names for its feed is one out on the
    /// internet: not this Mac, not a bare address, not a name of the
    /// local network. An installed app chooses its feed address; it must
    /// not make this tool knock on services of the home network.
    public static func isPublic(host: String) -> Bool {
        // "localhost." is localhost: the dots at the end go first.
        var name = host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        while name.hasSuffix(".") { name.removeLast() }
        // Only what a public DNS name is made of — nothing else goes to a resolver.
        guard !name.isEmpty, name.count <= 253,
              name.unicodeScalars.allSatisfy({ ("a"..."z").contains($0) || ("0"..."9").contains($0) || $0 == "." || $0 == "-" })
        else { return false }
        let labels = name.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2, !labels.contains(where: \.isEmpty) else { return false }   // no dot: a local name
        if ["local", "localhost", "internal", "lan", "home", "corp", "test", "invalid"].contains(String(labels.last ?? ""))
            || name.hasSuffix(".home.arpa") { return false }
        // Numbers only, in any spelling ("127.0.0.1", "0x7f.1"): an address, not a name.
        func isNumber(_ label: Substring) -> Bool {
            label.allSatisfy(\.isNumber) || (label.hasPrefix("0x") && label.dropFirst(2).allSatisfy(\.isHexDigit))
        }
        return !labels.allSatisfy(isNumber)
        // A public name that resolves to a private address is not caught
        // here — that would need a resolver of its own. Accepted: it is a
        // GET without credentials whose answer only goes through a parser.
    }

    /// The real one: no cookies, no cache, no stored credentials, a
    /// neutral client name and language, redirects only to HTTPS, bounded
    /// in size and time. Each request has its own session, closed when
    /// the answer is in.
    ///
    /// `get` blocks until the answer is in — never call it on the main thread.
    /// - Parameters:
    ///   - client: The client name sent as `User-Agent`.
    ///   - protocols: URL protocols to answer in place of the network (tests).
    public static func live(client: String = "launchkeeper", protocols: [AnyClass]? = nil) -> UpdateFetcher {
        UpdateFetcher { url in
            guard allowed(url) else { return .failure(Failure("not an HTTPS address")) }
            let configuration = URLSessionConfiguration.ephemeral
            configuration.httpCookieStorage = nil
            configuration.httpShouldSetCookies = false
            configuration.urlCache = nil
            configuration.urlCredentialStorage = nil
            configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
            configuration.timeoutIntervalForRequest = timeout
            configuration.timeoutIntervalForResource = timeout * 2
            // The language header would otherwise carry the user's languages.
            configuration.httpAdditionalHeaders = ["User-Agent": client, "Accept": "*/*", "Accept-Language": "en"]
            if let protocols { configuration.protocolClasses = protocols }
            let collector = Collector()
            let session = URLSession(configuration: configuration, delegate: collector, delegateQueue: nil)
            // The session keeps its delegate until it is invalidated.
            defer { session.invalidateAndCancel() }
            let task = session.dataTask(with: url)
            task.resume()
            if collector.done.wait(timeout: .now() + timeout * 2 + 5) == .timedOut {
                task.cancel()
                return .failure(Failure("timed out"))
            }
            return collector.result
        }
    }

    /// Takes one answer in, piece by piece, and stops it when it grows
    /// too large — a task with a completion handler would buffer whatever
    /// the server sends. Also refuses a redirect that leaves HTTPS.
    private final class Collector: NSObject, URLSessionDataDelegate, @unchecked Sendable {
        let done = DispatchSemaphore(value: 0)
        private let lock = NSLock()
        private var data = Data()
        private var status = 0
        private var tooLarge = false
        private var refused = false
        private var outcome: Result<Data, Failure> = .failure(Failure("no answer"))

        var result: Result<Data, Failure> { lock.withLock { outcome } }

        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
            guard let target = request.url, UpdateFetcher.allowed(target),
                  UpdateFetcher.isPublic(host: target.host ?? "") else {
                // Away from HTTPS, or from a public server into the local
                // network: not followed, and not waited for either.
                lock.withLock { refused = true }
                completionHandler(nil)
                return task.cancel()
            }
            completionHandler(request)
        }

        func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                        completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
            let code = (response as? HTTPURLResponse)?.statusCode ?? 0
            let large = response.expectedContentLength > Int64(UpdateFetcher.limit)
            lock.withLock {
                status = code
                if large { tooLarge = true }
            }
            completionHandler(large || code != 200 ? .cancel : .allow)
        }

        func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive chunk: Data) {
            let over: Bool = lock.withLock {
                // Counted after decompression: a small answer that unpacks to gigabytes stops here.
                if data.count + chunk.count > UpdateFetcher.limit {
                    tooLarge = true
                    data = Data()
                    return true
                }
                data.append(chunk)
                return false
            }
            if over { dataTask.cancel() }
        }

        func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
            lock.withLock {
                if refused {
                    outcome = .failure(Failure("redirect refused (not HTTPS, or to a local address)"))
                } else if tooLarge {
                    outcome = .failure(Failure("answer too large"))
                } else if status != 0, status != 200 {
                    outcome = .failure(Failure("HTTP \(status)"))
                } else if let error = error as NSError? {
                    // Not the localized text: the output is English, and stable.
                    outcome = .failure(Failure(Self.words(error)))
                } else if status == 200 {
                    outcome = .success(data)
                } else {
                    outcome = .failure(Failure("no HTTP answer"))
                }
            }
            done.signal()
        }

        private static func words(_ error: NSError) -> String {
            guard error.domain == NSURLErrorDomain else { return "network error (\(error.domain) \(error.code))" }
            switch error.code {
            case NSURLErrorTimedOut: return "timed out"
            case NSURLErrorCannotFindHost, NSURLErrorDNSLookupFailed: return "host not found"
            case NSURLErrorCannotConnectToHost: return "cannot connect"
            case NSURLErrorNotConnectedToInternet, NSURLErrorNetworkConnectionLost: return "no connection"
            case NSURLErrorSecureConnectionFailed, NSURLErrorServerCertificateUntrusted,
                 NSURLErrorServerCertificateHasBadDate, NSURLErrorServerCertificateHasUnknownRoot,
                 NSURLErrorServerCertificateNotYetValid: return "no secure connection (certificate)"
            case NSURLErrorHTTPTooManyRedirects: return "too many redirects"
            case NSURLErrorCancelled: return "cancelled"
            default: return "network error (\(error.code))"
            }
        }
    }
}

/// Asks each app's source whether there is a newer version.
public struct UpdateChecker: Sendable {
    /// Fetches the answers.
    public var fetch: UpdateFetcher
    /// This Mac's macOS version ("14.5").
    public var system: String
    /// The App Store country to ask ("de").
    public var country: String
    /// How many sources are asked at the same time.
    public var parallel = 6
    /// The store's number of an installed app, as this Mac noted it at
    /// installation (`nil` when it is not known). Asked only where the
    /// store's answer alone does not say whether an entry is this app's.
    public var storeNumber: @Sendable (_ appPath: String) -> Int? = UpdateChecker.spotlightStoreNumber

    /// Reads the store's number of an app from Spotlight's record
    /// (`kMDItemAppStoreAdamID`). Local; `nil` when Spotlight has none.
    public static func spotlightStoreNumber(_ appPath: String) -> Int? {
        let result = SystemCommandRunner().run(command: "/usr/bin/mdls",
                                               arguments: ["-name", "kMDItemAppStoreAdamID", "-raw", appPath], timeout: 5)
        guard result.exitCode == 0 else { return nil }
        return Int(result.stdout.trimmingCharacters(in: .whitespacesAndNewlines)).flatMap { $0 > 0 ? $0 : nil }
    }

    /// Creates a checker.
    public init(fetch: UpdateFetcher = .live(), system: String = UpdateChecker.systemVersion(),
                country: String = UpdateChecker.storeCountry()) {
        self.fetch = fetch
        self.system = system
        self.country = country
    }

    /// This Mac's macOS version.
    public static func systemVersion() -> String {
        let version = ProcessInfo.processInfo.operatingSystemVersion
        return "\(version.majorVersion).\(version.minorVersion).\(version.patchVersion)"
    }

    /// The region of the current locale, as the store's country code.
    public static func storeCountry() -> String {
        let region = Locale.current.region?.identifier.lowercased() ?? "us"
        return region.count == 2 && region.allSatisfy { $0.isASCII && $0.isLetter } ? region : "us"
    }

    /// The local facts of every app — no network.
    public static func facts(for apps: [AppIdentity], disk: DiskView = DiskView(),
                             caskrooms: [String] = HomebrewCasks.caskrooms) -> [AppUpdateFacts] {
        let casks = HomebrewCasks.installed(disk: disk, caskrooms: caskrooms)
        return apps.map { AppUpdateFacts.read(app: $0, casks: casks, disk: disk) }
    }

    /// What an offline run says: the source, and whom a check would ask.
    public func plan(_ facts: [AppUpdateFacts]) -> [AppUpdateStatus] {
        facts.map { fact in
            var status = AppUpdateStatus(facts: fact, state: fact.source == .unknown ? .noSource : .notChecked)
            status.asks = Self.host(asked: fact)
            status.judge()
            return status
        }
    }

    /// The host a check of this app would ask.
    static func host(asked fact: AppUpdateFacts) -> String? {
        switch fact.source {
        case .sparkle:
            // `URL.host` decodes percent escapes: shown cleaned, like all foreign text.
            return clean(fact.feed.flatMap { URL(string: $0.trimmingCharacters(in: .whitespaces))?.host }, limit: 253)
        case .appStore: return "itunes.apple.com"
        case .homebrew: return "formulae.brew.sh"
        case .unknown: return nil
        }
    }

    /// Foreign text as it may be shown: one line, no control characters,
    /// bounded. A feed must not be able to write lines of its own into
    /// the output.
    static func clean(_ text: String?, limit: Int = 64) -> String? {
        guard let text else { return nil }
        // Scalars are capped first: a few "characters" can carry thousands of marks.
        let kept = text.unicodeScalars.prefix(limit * 8).filter { scalar in
            switch scalar.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator, .surrogate, .privateUse, .unassigned: return false
            default: return true
            }
        }
        let line = String(String.UnicodeScalarView(kept)).trimmingCharacters(in: .whitespaces)
        return line.isEmpty ? nil : String(String.UnicodeScalarView(line.unicodeScalars.prefix(limit)))
    }

    /// Asks the sources. Store apps go out as one question; feeds and
    /// casks one each, a few at a time. Blocks until every answer is in —
    /// never call it on the main thread.
    /// - Parameter facts: The apps' local facts.
    /// - Returns: One status per app, in the given order.
    public func check(_ facts: [AppUpdateFacts]) -> [AppUpdateStatus] {
        let results = Collected(count: facts.count)
        let store = lookupStore(facts.filter { $0.source == .appStore })
        let gate = DispatchSemaphore(value: max(1, parallel))
        DispatchQueue.concurrentPerform(iterations: facts.count) { index in
            let fact = facts[index]
            let status: AppUpdateStatus
            switch fact.source {
            case .unknown: status = AppUpdateStatus(facts: fact, state: .noSource)
            case .appStore: status = storeStatus(fact, lookup: store)
            case .sparkle:
                gate.wait()
                status = sparkleStatus(fact)
                gate.signal()
            case .homebrew:
                gate.wait()
                status = caskStatus(fact)
                gate.signal()
            }
            var judged = status
            judged.available = Self.clean(status.available)
            judged.availableBuild = Self.clean(status.availableBuild)
            judged.published = Self.clean(status.published)
            judged.reason = Self.clean(status.reason, limit: 160)
            judged.judge()
            results.set(judged, at: index)
        }
        return results.values
    }

    /// Asks one app's own feed and also returns the entry that is offered —
    /// what the installer downloads and verifies (V0.21).
    /// - Returns: The judged status, and the feed's entry when there is an update.
    func sparkleOffer(_ fact: AppUpdateFacts) -> (status: AppUpdateStatus, item: AppcastItem?) {
        var item: AppcastItem?
        var judged = sparkleStatus(fact) { item = $0 }
        judged.available = Self.clean(judged.available)
        judged.availableBuild = Self.clean(judged.availableBuild)
        judged.published = Self.clean(judged.published)
        judged.reason = Self.clean(judged.reason, limit: 160)
        judged.judge()
        return (judged, judged.state == .available ? item : nil)
    }

    /// The answers as they come in, each at its app's place.
    private final class Collected: @unchecked Sendable {
        private let lock = NSLock()
        private var stored: [AppUpdateStatus?]
        init(count: Int) { stored = Array(repeating: nil, count: count) }
        func set(_ status: AppUpdateStatus, at index: Int) { lock.withLock { stored[index] = status } }
        var values: [AppUpdateStatus] { lock.withLock { stored.compactMap { $0 } } }
    }

    // MARK: - Sparkle

    /// Asks an app's own feed. (Private: only `check` returns a judged status.)
    /// - Parameter picked: Handed the feed's entry the status was read from
    ///   (the installer needs its signature, which a status does not carry).
    private func sparkleStatus(_ fact: AppUpdateFacts, picked: ((AppcastItem) -> Void)? = nil) -> AppUpdateStatus {
        var status = AppUpdateStatus(facts: fact, state: .unknown)
        guard let raw = fact.feed, let url = URL(string: raw.trimmingCharacters(in: .whitespaces)),
              let host = url.host else {
            status.reason = "the feed address is not usable"
            return status
        }
        status.asks = Self.clean(host, limit: 253)
        status.how = "the app's own updater (Sparkle)"
        guard UpdateFetcher.allowed(url) else {
            // Not asked at all: an answer over plain HTTP proves nothing.
            status.concerns = [.feedNotSecure]
            status.reason = "the feed is not served over HTTPS — not asked"
            return status
        }
        guard UpdateFetcher.isPublic(host: host) else {
            status.reason = "the feed points at a local address — not asked"
            return status
        }
        let data: Data
        switch fetch.get(url) {
        case let .failure(failure):
            status.reason = "feed: " + failure.reason
            return status
        case let .success(answer): data = answer
        }
        guard let item = Appcast.best(Appcast.items(in: data), system: system) else {
            status.reason = "the feed has no entry for this system"
            return status
        }
        // Sparkle compares builds. Only like is compared with like: a build
        // against a shown version ("3710" against "3.7.9") would invent updates.
        let newer: Bool
        if let offered = item.version, !offered.isEmpty, let installed = fact.build {
            newer = VersionOrder.isNewer(offered, than: installed)
        } else if let offered = item.shortVersion, !offered.isEmpty, let installed = fact.app.version {
            newer = VersionOrder.isNewer(offered, than: installed)
        } else {
            status.reason = "the versions cannot be compared"
            return status
        }
        guard newer else {
            status.state = .current
            return status
        }
        picked?(item)
        status.state = .available
        status.available = item.shortVersion ?? item.version
        status.availableBuild = item.version
        status.published = item.published
        // Only an HTTPS link is passed on — the feed is foreign text.
        status.notes = item.notes.flatMap { URL(string: $0) }.flatMap { UpdateFetcher.allowed($0) ? $0.absoluteString : nil }
        if !fact.hasUpdateKey { status.concerns.append(.noKey) }
        if let download = item.url.flatMap({ URL(string: $0) }) {
            status.download = download.absoluteString
            if !UpdateFetcher.allowed(download) { status.concerns.append(.downloadNotSecure) }
        } else {
            status.concerns.append(.noDownload)
        }
        // An Ed25519 signature is 64 bytes; anything else is no signature.
        if !AppUpdateFacts.decodes(item.signature, bytes: 64) { status.concerns.append(.noSignature) }
        return status
    }

    // MARK: - Mac App Store

    /// One answer of the store's lookup.
    fileprivate struct StoreEntry {
        /// The store's current version.
        var version: String
        /// The store's number of the app.
        var id: Int?
        /// When that version came out.
        var released: String?
        /// The system it needs — macOS for a Mac entry, iOS for a mobile one.
        var minimumSystem: String?
    }

    /// A bundle identifier that may go into a request: a reverse-DNS name.
    static func isStoreIdentifier(_ id: String) -> Bool {
        !id.isEmpty && id.count <= 155 && id.unicodeScalars.allSatisfy {
            CharacterSet.alphanumerics.contains($0) && $0.isASCII || $0 == "." || $0 == "-"
        }
    }

    /// What the store said: the entries by bundle identifier, and for the
    /// identifiers of a question that failed, why.
    fileprivate struct StoreLookup {
        /// Mac entries (`kind == "mac-software"`).
        var entries: [String: StoreEntry] = [:]
        /// iPhone and iPad entries. An app sold for both under one bundle
        /// identifier has one of each, with versions of their own.
        var mobile: [String: StoreEntry] = [:]
        var failures: [String: UpdateFetcher.Failure] = [:]
    }

    /// Asks the store about several apps at once, forty to a question. A
    /// question that fails does not cost the answers of the others.
    private func lookupStore(_ facts: [AppUpdateFacts]) -> StoreLookup {
        // Bundle identifiers are reverse-DNS names; anything else is not sent.
        let ids = Array(Set(facts.map(\.app.bundleIdentifier).filter(Self.isStoreIdentifier))).sorted()
        var found = StoreLookup()
        for start in stride(from: 0, to: ids.count, by: 40) {
            let asked = ids[start..<min(start + 40, ids.count)]
            func fail(_ failure: UpdateFetcher.Failure) { asked.forEach { found.failures[$0.lowercased()] = failure } }
            var components = URLComponents()
            components.scheme = "https"
            components.host = "itunes.apple.com"
            components.path = "/lookup"
            components.queryItems = [URLQueryItem(name: "bundleId", value: asked.joined(separator: ",")),
                                     URLQueryItem(name: "country", value: country)]
            guard let url = components.url else { continue }
            switch fetch.get(url) {
            case let .failure(failure): fail(failure)
            case let .success(data):
                guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                      let list = json["results"] as? [[String: Any]] else {
                    fail(UpdateFetcher.Failure("the store's answer is not readable"))
                    continue
                }
                for entry in list {
                    guard let id = entry["bundleId"] as? String, let version = entry["version"] as? String else { continue }
                    let read = StoreEntry(version: version, id: entry["trackId"] as? Int,
                                          released: entry["currentVersionReleaseDate"] as? String,
                                          minimumSystem: entry["minimumOsVersion"] as? String)
                    // Any other kind is nothing an app is read from.
                    switch entry["kind"] as? String {
                    case "mac-software": found.entries[id.lowercased()] = read
                    case "software": found.mobile[id.lowercased()] = read
                    default: break
                    }
                }
            }
        }
        return found
    }

    /// Reads one app's answer out of the store's lookup.
    private func storeStatus(_ fact: AppUpdateFacts,
                     lookup: StoreLookup) -> AppUpdateStatus {
        var status = AppUpdateStatus(facts: fact, state: .unknown)
        status.asks = "itunes.apple.com"
        status.how = "the App Store"
        do {
            // Each app is read from the entry of its own kind. A Mac app
            // without a Mac entry may be a universal one (Catalyst, or sold
            // for all devices as one): the store lists it once, under the
            // mobile kind, with one version for all. Seen on a real
            // system: Kindle, AusweisApp, Prime Video.
            let key = fact.app.bundleIdentifier.lowercased()
            let universal = !fact.mobile && lookup.entries[key] == nil && lookup.mobile[key] != nil
            let entries = fact.mobile || universal ? lookup.mobile : lookup.entries
            guard Self.isStoreIdentifier(fact.app.bundleIdentifier) else {
                status.reason = "the bundle identifier is not a plain name — not asked"
                return status
            }
            if let failure = lookup.failures[fact.app.bundleIdentifier.lowercased()] {
                status.reason = "App Store: " + failure.reason
                return status
            }
            guard let entry = entries[fact.app.bundleIdentifier.lowercased()] else {
                status.reason = "not in the App Store of “\(country)” (no longer offered there, or another country's store)"
                return status
            }
            // … but the same identifier can also belong to a separate
            // iPhone app while the Mac app left the store. Only the
            // store's number tells them apart: the entry must be the one
            // this Mac installed the app from.
            if universal {
                guard let number = entry.id, storeNumber(fact.app.path) == number else {
                    status.reason = "the store lists this identifier only for other devices — not compared"
                    return status
                }
            }
            guard let installed = fact.app.version else {
                status.reason = "the installed app states no version"
                return status
            }
            status.published = entry.released
            // The store offers this Mac only what runs on it.
            // (A mobile entry states an iOS version — not comparable with this Mac's.)
            if !fact.mobile, !universal, let minimum = entry.minimumSystem, !minimum.isEmpty,
               VersionOrder.isNewer(minimum, than: system) {
                status.state = .current
                status.reason = "\(entry.version) needs macOS \(minimum)"
            } else if VersionOrder.isNewer(entry.version, than: installed) {
                status.state = .available
                status.available = entry.version
                if let id = entry.id { status.download = "macappstore://apps.apple.com/app/id\(id)" }
            } else {
                status.state = .current
            }
        }
        return status
    }

    // MARK: - Homebrew

    /// Asks Homebrew about the cask that installed an app.
    private func caskStatus(_ fact: AppUpdateFacts) -> AppUpdateStatus {
        var status = AppUpdateStatus(facts: fact, state: .unknown)
        status.asks = "formulae.brew.sh"
        guard let token = fact.cask, HomebrewCasks.isToken(token),
              let url = URL(string: "https://formulae.brew.sh/api/cask/\(token).json") else {
            status.reason = "the cask's name is not usable"
            return status
        }
        status.how = "brew upgrade --cask \(token)"
        let json: [String: Any]
        switch fetch.get(url) {
        case let .failure(failure):
            status.reason = "Homebrew: " + failure.reason
            return status
        case let .success(data):
            guard let parsed = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                status.reason = "Homebrew's answer is not readable"
                return status
            }
            json = parsed
        }
        guard let offered = json["version"] as? String, !offered.isEmpty, offered != "latest" else {
            status.reason = "the cask states no version"
            return status
        }
        status.updatesItself = (json["auto_updates"] as? Bool) ?? false
        // "1.2.3,456": the shown version, then the build. The app on disk
        // is the truth — an app that updates itself is ahead of Homebrew's record.
        func shownPart(_ version: String) -> String { version.split(separator: ",").first.map(String.init) ?? version }
        let shown = shownPart(offered)
        // What Homebrew installed is what it still offers: `brew upgrade`
        // would do nothing. Asked first, because a cask's version scheme
        // need not be the app's ("4192" against "Build 4192").
        if let recorded = fact.caskVersion, recorded == offered || shownPart(recorded) == shown {
            // Same shown version, another build after the comma — both in
            // Homebrew's own scheme, so they compare. An app that updates
            // itself is left alone, as `brew upgrade` leaves it.
            func build(_ version: String) -> String { version.split(separator: ",").dropFirst().joined(separator: ",") }
            guard recorded != offered, !status.updatesItself,
                  VersionOrder.isNewer(build(offered), than: build(recorded)) else {
                status.state = .current
                return status
            }
            status.state = .available
            status.available = offered
            caskDownload(json, into: &status)
            return status
        }
        // The app's own word first. An app that states no shown version
        // (Steam: only a build, "6.1") is compared by its build — but only
        // when the build has the form of what is offered; "1201" says
        // nothing against "0.6.0". Homebrew's record is the floor either way.
        func dotted(_ version: String) -> Bool { version.contains(".") }
        let recorded = fact.caskVersion.map(shownPart)
        let installed: String
        if let version = fact.app.version, !version.isEmpty {
            installed = version
        } else if let build = fact.build, dotted(build) == dotted(shown) {
            installed = recorded.map { VersionOrder.isNewer($0, than: build) ? $0 : build } ?? build
        } else if let recorded {
            installed = recorded
        } else {
            status.reason = "the installed app states no version"
            return status
        }
        guard VersionOrder.isNewer(shown, than: installed) else {
            status.state = .current
            return status
        }
        status.state = .available
        status.available = shown
        caskDownload(json, into: &status)
        return status
    }
}

extension UpdateChecker {
    /// Notes the cask's download and what stands in the way of verifying it.
    fileprivate func caskDownload(_ json: [String: Any], into status: inout AppUpdateStatus) {
        if let download = (json["url"] as? String).flatMap({ URL(string: $0) }) {
            status.download = download.absoluteString
            if !UpdateFetcher.allowed(download) { status.concerns.append(.downloadNotSecure) }
        } else {
            status.concerns.append(.noDownload)
        }
        let checksum = (json["sha256"] as? String) ?? ""
        if checksum.isEmpty || checksum == "no_check" { status.concerns.append(.noChecksum) }
    }
}

/// The table `launchkeeper updates` prints.
public enum UpdateRenderer {
    /// In plain words.
    public static func words(_ concern: UpdateConcern) -> String {
        switch concern {
        case .feedNotSecure: return "feed not over HTTPS"
        case .noKey: return "the installed app has no update key"
        case .downloadNotSecure: return "download not over HTTPS"
        case .noSignature: return "the feed's entry is not signed"
        case .noChecksum: return "the cask states no checksum"
        case .noDownload: return "no download named"
        }
    }

    /// Renders the statuses: what has an update first, then the rest.
    /// - Parameters:
    ///   - statuses: What the check found.
    ///   - all: Also list apps that are current or have no source.
    public static func render(_ statuses: [AppUpdateStatus], all: Bool) -> String {
        var lines: [String] = []
        // An app's name and version are what its bundle claims — foreign text, too.
        func name(_ status: AppUpdateStatus) -> String { UpdateChecker.clean(status.facts.app.name, limit: 80) ?? "?" }
        func installed(_ status: AppUpdateStatus) -> String {
            UpdateChecker.clean(status.facts.app.version ?? status.facts.build) ?? "?"
        }
        let updates = statuses.filter { $0.state == .available }
        for status in updates {
            lines.append("UPDATE  \(name(status))  \(installed(status)) → \(status.available ?? "?")  [\(status.source.rawValue)]")
            lines.append("        \(UpdateChecker.clean(status.facts.app.bundleIdentifier, limit: 155) ?? "?")  "
                         + (UpdateChecker.clean(status.facts.app.path, limit: 1024) ?? "?"))
            if let how = status.how { lines.append("        update with: \(how)\(status.updatesItself ? " (the app also updates itself)" : "")") }
            if status.source != .appStore {
                lines.append(status.verification == .passed
                    ? "        pre-check: passed — an update could be verified before it replaces the app"
                    : "        pre-check: NOT verifiable — " + status.concerns.map(words).joined(separator: "; "))
            }
            if let published = status.published { lines.append("        published: \(published)") }
            if let notes = status.notes { lines.append("        notes: \(notes)") }
        }
        let unknown = statuses.filter { $0.state == .unknown }
        for status in unknown {
            lines.append("?       \(name(status))  \(installed(status))  [\(status.source.rawValue)]  \(status.reason ?? "no answer")")
        }
        let pending = statuses.filter { $0.state == .notChecked }
        for status in pending {
            lines.append("-       \(name(status))  \(installed(status))  [\(status.source.rawValue)]  would ask \(UpdateChecker.clean(status.asks, limit: 253) ?? "?")")
        }
        if all {
            for status in statuses where status.state == .current {
                lines.append("ok      \(name(status))  \(installed(status))  [\(status.source.rawValue)]"
                             + (status.reason.map { "  (\($0))" } ?? ""))
            }
            for status in statuses where status.state == .noSource {
                lines.append("        \(name(status))  \(installed(status))  [no update source found]")
            }
        }
        let current = statuses.filter { $0.state == .current }.count
        let none = statuses.filter { $0.state == .noSource }.count
        var summary = "\(statuses.count) apps: \(updates.count) with an update, \(current) current, \(unknown.count) not answered, \(none) without a known source"
        if !pending.isEmpty { summary += ", \(pending.count) not asked (offline)" }
        lines.append(summary)
        return lines.joined(separator: "\n")
    }
}
