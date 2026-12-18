import Foundation

// V0.17 — the app ledger: what belongs to ONE installed app, with the
// evidence for every line.
//
// Uninstallers that search by name at the moment of deleting propose too
// much: a folder in Documents that happens to carry the app's name, a
// vendor's whole support folder, a group container a suite shares (TJ
// 2026-12-16; exploration of such a tool the same day). The ledger turns
// that around. An entry is listed only with a named rule that ties it to
// the app, the rule decides how sure the tie is, and only the sure ones are
// ever preselected. User folders are not searched at all.

/// An installed app, as its bundle describes it.
public struct AppIdentity: Codable, Equatable, Hashable, Sendable {
    /// `CFBundleIdentifier` — the key everything else is matched against.
    public var bundleIdentifier: String
    /// The name shown to the user (`CFBundleDisplayName`, `CFBundleName`, else the file name).
    public var name: String
    /// Logical absolute path of the `.app` bundle.
    public var path: String
    /// `CFBundleShortVersionString`, when the bundle states one.
    public var version: String?
    /// The signing team — filled in by `resolvingSignature`, not by `read`.
    public var teamIdentifier: String?
    /// The app groups the signature declares — filled in by `resolvingSignature`.
    public var applicationGroups: [String]

    /// Creates an identity.
    public init(bundleIdentifier: String, name: String, path: String, version: String? = nil,
                teamIdentifier: String? = nil, applicationGroups: [String] = []) {
        self.bundleIdentifier = bundleIdentifier
        self.name = name
        self.path = path
        self.version = version
        self.teamIdentifier = teamIdentifier
        self.applicationGroups = applicationGroups
    }

    /// Decodes an identity; a record written before app groups existed has none.
    public init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        bundleIdentifier = try values.decode(String.self, forKey: .bundleIdentifier)
        name = try values.decode(String.self, forKey: .name)
        path = try values.decode(String.self, forKey: .path)
        version = try values.decodeIfPresent(String.self, forKey: .version)
        teamIdentifier = try values.decodeIfPresent(String.self, forKey: .teamIdentifier)
        applicationGroups = try values.decodeIfPresent([String].self, forKey: .applicationGroups) ?? []
    }

    /// Reads an app bundle's identity from its `Info.plist`.
    /// - Parameters:
    ///   - bundlePath: Logical path of the `.app`.
    ///   - disk: Where "/" is (tests use a temporary tree).
    /// - Returns: `nil` when the bundle has no readable `Info.plist` or no bundle identifier.
    public static func read(bundlePath: String, disk: DiskView = DiskView()) -> AppIdentity? {
        let path = bundlePath.hasSuffix("/") ? String(bundlePath.dropLast()) : bundlePath
        guard let info = PropertyLists.dictionary(atPath: disk.disk(path + "/Contents/Info.plist"))
                ?? wrappedInfo(path, disk: disk),
              let id = info["CFBundleIdentifier"] as? String, !id.isEmpty else { return nil }
        let fileName = ((path as NSString).lastPathComponent as NSString).deletingPathExtension
        let name = (info["CFBundleDisplayName"] as? String).flatMap { $0.isEmpty ? nil : $0 }
            ?? (info["CFBundleName"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? fileName
        return AppIdentity(bundleIdentifier: id, name: name, path: path,
                           version: (info["CFBundleShortVersionString"] as? String).flatMap { $0.isEmpty ? nil : $0 })
    }
}

extension AppIdentity {
    /// The `Info.plist` of an iPhone or iPad app installed on the Mac: the
    /// outer `.app` is a wrapper without `Contents`, the real bundle lies
    /// in its `Wrapper` folder. Only a wrapper with exactly one real
    /// bundle inside is read, and only when there is no `Contents` at all:
    /// a Mac app with a broken `Info.plist` is not a wrapper.
    private static func wrappedInfo(_ path: String, disk: DiskView) -> [String: Any]? {
        let wrapper = path + "/Wrapper"
        guard disk.type(path + "/Contents") == nil, disk.type(wrapper) == .typeDirectory else { return nil }
        let inner = ((try? disk.fileManager.contentsOfDirectory(atPath: disk.disk(wrapper))) ?? [])
            .filter { $0.hasSuffix(".app") && disk.type(wrapper + "/" + $0) == .typeDirectory }
        guard inner.count == 1 else { return nil }
        return PropertyLists.dictionary(atPath: disk.disk(wrapper + "/" + inner[0] + "/Info.plist"))
    }
}

/// Small property-list reading shared by the ledger's rules.
enum PropertyLists {
    /// A property list file as a dictionary; `nil` for anything else.
    ///
    /// The file is opened without blocking and judged by what was opened:
    /// only a regular file under 4 MB is read (a launchd or Info plist is
    /// never that big). A pipe someone put in its place cannot hang the
    /// read, and a link cannot smuggle a bigger file past the size check.
    static func dictionary(atPath path: String) -> [String: Any]? {
        let descriptor = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC)
        guard descriptor >= 0 else { return nil }
        let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        var info = stat()
        guard fstat(descriptor, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_size < 4_000_000,
              let data = try? handle.readToEnd(),
              let list = try? PropertyListSerialization.propertyList(from: data, format: nil) else { return nil }
        return list as? [String: Any]
    }
}

/// How sure the ledger is that an entry belongs to the app.
public enum LedgerConfidence: String, Codable, Comparable, CaseIterable, Sendable {
    /// Named by the app's exact bundle identifier, or a service that runs the app's own code.
    case certain
    /// Tied to the app by its identifier as a prefix or a label — usually right, not provable.
    case likely
    /// Only the name matches. Listed so the user can look; never preselected.
    case unclear

    private var rank: Int { Self.allCases.firstIndex(of: self) ?? 0 }
    /// Orders by sureness: `unclear < likely < certain`.
    public static func < (lhs: Self, rhs: Self) -> Bool { lhs.rank > rhs.rank }
}

/// The rule that tied an entry to the app — every entry has exactly one.
public enum LedgerRule: String, Codable, Sendable {
    /// The app bundle itself.
    case application
    /// The entry's name is the bundle identifier (`Preferences/<id>.plist`, `Caches/<id>` …).
    case exactIdentifier = "exact-identifier"
    /// A container whose metadata names the bundle identifier.
    case containerMetadata = "container-metadata"
    /// A group container the app's signature declares as one of its app groups.
    case groupEntitlement = "group-entitlement"
    /// A launchd job whose program lies inside the app bundle.
    case serviceInBundle = "service-in-bundle"
    /// A launchd job that names the app in `AssociatedBundleIdentifiers`.
    case serviceAssociated = "service-associated"
    /// The entry's name starts with the bundle identifier and a dot (`<id>.helper`).
    case identifierPrefix = "identifier-prefix"
    /// A launchd job whose label is the bundle identifier or starts with it.
    case serviceLabel = "service-label"
    /// A group container that carries the bundle identifier — possibly shared with other apps.
    case groupContainer = "group-container"
    /// Only the app's name matches the entry's name.
    case nameOnly = "name-only"

    /// What the rule proves.
    public var confidence: LedgerConfidence {
        switch self {
        case .application, .exactIdentifier, .containerMetadata, .serviceInBundle, .serviceAssociated: return .certain
        case .identifierPrefix, .serviceLabel, .groupContainer, .groupEntitlement: return .likely
        case .nameOnly: return .unclear
        }
    }
}

/// One thing that belongs to an app, and why the ledger says so.
public struct LedgerEntry: Codable, Equatable, Sendable {
    /// Logical absolute path.
    public var path: String
    /// What it is: "application", "preferences", "caches", "container", "launch-agent" …
    public var kind: String
    /// The rule that tied it to the app.
    public var rule: LedgerRule
    /// The rule's finding in words ("Program lies in /Applications/X.app").
    public var detail: String
    /// `true` when the entry holds, or may hold, what the user made with
    /// the app (a container with documents, a shared group container).
    /// Such an entry is never preselected, whatever the rule proves.
    public var userData: Bool
    /// Outside the home: changing it needs administrator rights.
    public var needsRoot: Bool
    /// When the ledger first saw the entry; `nil` for a one-time comparison.
    public var firstSeen: Date?
    /// Why the tie is less sure than its rule says — another bundle with
    /// the same identifier, a symbolic link, a job that names several
    /// apps. With a caveat an entry is never certain, so never preselected.
    public var caveat: String?

    /// How sure the tie is: what the rule proves, capped at likely by a caveat.
    public var confidence: LedgerConfidence {
        caveat == nil ? rule.confidence : min(rule.confidence, .likely)
    }
    /// Whether an uninstall plan ticks the entry by itself: only what is
    /// certain and holds no user data.
    public var preselected: Bool { confidence == .certain && !userData }

    /// Creates an entry.
    public init(path: String, kind: String, rule: LedgerRule, detail: String, userData: Bool = false,
                needsRoot: Bool = false, firstSeen: Date? = nil, caveat: String? = nil) {
        self.path = path
        self.kind = kind
        self.rule = rule
        self.detail = detail
        self.userData = userData
        self.needsRoot = needsRoot
        self.firstSeen = firstSeen
        self.caveat = caveat
    }
}

/// Folders the ledger never lists and a later watch never observes: what
/// the user made is not the app's, whoever wrote the file.
public struct LedgerExclusions: Equatable, Sendable {
    /// Protected in every home, relative to it. Not configurable — the
    /// point of the list is that no setting can open it.
    public static let fixed = ["Documents", "Desktop", "Downloads", "Pictures", "Music", "Movies", "Public",
                               "Library/Mobile Documents", "Library/CloudStorage"]
    /// Protected outside the home: other volumes and other users.
    public static let fixedAbsolute = ["/Volumes", "/Users/Shared"]

    /// Logical home ("/Users/alice").
    public var home: String
    /// Further folders the user protects, absolute or relative to the home.
    public var custom: [String]

    /// Creates the exclusions for a home. Empty custom entries are dropped
    /// — an empty one would stand for the whole home.
    public init(home: String = NSHomeDirectory(), custom: [String] = []) {
        self.home = home
        self.custom = custom.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }

    /// Every protected folder as an absolute path, without trailing slash.
    public var folders: [String] {
        let relative = Self.fixed + custom.filter { !$0.hasPrefix("/") }
        let absolute = Self.fixedAbsolute + custom.filter { $0.hasPrefix("/") }
        return (relative.map { home + "/" + $0 } + absolute).filter { !Self.parts($0).isEmpty }
    }

    /// Whether a path is a protected folder or lies inside one. Also `true`
    /// for the home itself, anything directly in it that is not `Library`
    /// or `Applications`, other users' homes, a relative path and any path
    /// with "..".
    ///
    /// Compared by path components — "/Users/a/Documents2" is not inside
    /// "/Users/a/Documents" — and without regard to case (the standard
    /// volume does not tell `documents` from `Documents`; on a
    /// case-sensitive one this protects a little too much, never too
    /// little). Empty and "." components and the `/System/Volumes/Data`
    /// alias of the same folders are seen through. The check is lexical: a
    /// caller that holds a symbolic link checks the link's target as well.
    public func protects(_ path: String) -> Bool {
        guard path.hasPrefix("/") else { return true }
        let parts = Self.parts(path)
        if parts.contains("..") { return true }
        let homeParts = Self.parts(home)
        if parts == homeParts { return true }
        if folders.contains(where: { parts.starts(with: Self.parts($0)) }) { return true }
        if parts.starts(with: homeParts) {
            let first = parts[homeParts.count]
            return first != "library" && first != "applications"
        }
        // Another user's home.
        return parts.first == "users" && parts.count >= 2
    }

    /// Lowercased components without "", "." and the data-volume alias.
    private static func parts(_ path: String) -> [String] {
        var parts = path.split(separator: "/").map { $0.lowercased() }.filter { $0 != "." }
        if parts.starts(with: ["system", "volumes", "data"]) { parts.removeFirst(3) }
        return parts
    }
}

/// Works out an app's ledger from what is on disk right now.
///
/// Read-only, and it only looks where apps keep their own things: the
/// library folders by name, the launchd folders by content. It never walks
/// a tree and never opens a user folder.
public struct AppAttribution {
    /// Where "/" is.
    public var disk: DiskView
    /// Logical home.
    public var home: String
    /// What is never listed.
    public var exclusions: LedgerExclusions
    /// The other installed apps. Two things depend on them: an entry named
    /// by a LONGER identifier of another app is that app's, not a "prefix"
    /// hit of this one (`com.vendor.app.pro` next to `com.vendor.app`);
    /// and when another bundle carries the SAME identifier, nothing the
    /// identifier finds is certain any more.
    public var others: [AppIdentity]
    /// Whether to look INTO containers (their metadata, their Documents
    /// folder). macOS guards other apps' containers: without Full Disk
    /// Access a look inside can raise the system's "access data from other
    /// apps" dialog. With `false` — the default — only the containers'
    /// names are read, the metadata rule finds nothing, and every
    /// container counts as holding user data: unknown stays on the safe side.
    public var inspectContainers: Bool

    /// Creates the attribution.
    public init(disk: DiskView = DiskView(), home: String = NSHomeDirectory(),
                exclusions: LedgerExclusions? = nil, others: [AppIdentity] = [],
                inspectContainers: Bool = false) {
        self.disk = disk
        self.home = home
        self.exclusions = exclusions ?? LedgerExclusions(home: home)
        self.others = others
        self.inspectContainers = inspectContainers
    }

    /// Folders searched by name, on top of `AppLeftoverLocations.all`.
    static let prefixOnly: [LeftoverLocation] = [
        .init(directory: "Library/Preferences/ByHost", suffix: ".plist", kind: "preferences"),
        .init(directory: "/Library/PrivilegedHelperTools", suffix: "", kind: "privileged-helper"),
    ]
    /// Folders in which a name-only hit is listed (as unclear).
    static let nameFolders = ["Library/Application Support", "Library/Caches", "Library/Logs"]
    /// Where launchd jobs live, with the entry kind.
    static let serviceFolders: [(directory: String, kind: String)] = [
        ("Library/LaunchAgents", "launch-agent"), ("/Library/LaunchAgents", "launch-agent"),
        ("/Library/LaunchDaemons", "launch-daemon"),
    ]
    /// Rules that rest on the bundle identifier — as good as the identifier is.
    static let identifierRules: Set<LedgerRule> = [.exactIdentifier, .identifierPrefix, .containerMetadata,
                                                   .serviceAssociated, .serviceLabel, .groupContainer]

    /// What a bundle identifier is good for.
    enum IdentifierStrength {
        /// Reverse-DNS with three parts or more: all rules.
        case full
        /// Two parts ("team.Immersed"): exact matches only, and never certain.
        case weak
        /// One word, or not an identifier at all ("Google"): it is a name, no rule uses it.
        case none
    }

    /// Grades an identifier. A vendor's folder name must never be taken
    /// for one app's identifier.
    static func strength(of id: String) -> IdentifierStrength {
        if AppLeftoverLocations.isBundleIdentifier(id) { return .full }
        return AppLeftoverLocations.isBundleIdentifier("x." + id) ? .weak : .none
    }

    /// The app's ledger: the bundle first, then by confidence and path.
    /// - Parameter app: The installed app.
    /// - Returns: Every entry a rule ties to the app; nothing from a protected folder.
    public func entries(for app: AppIdentity) -> [LedgerEntry] {
        let id = app.bundleIdentifier
        let strength = Self.strength(of: id)
        // Another bundle with the same identifier: whose files are they?
        let twins = others.filter {
            $0.bundleIdentifier.caseInsensitiveCompare(id) == .orderedSame && $0.path != app.path
        }
        var found: [String: LedgerEntry] = [:]
        func add(_ candidate: LedgerEntry) {
            var entry = candidate
            if Self.identifierRules.contains(entry.rule) {
                if let twin = twins.first {
                    entry.caveat = Self.join(entry.caveat, "\(twin.path) carries the same bundle identifier")
                } else if strength == .weak {
                    entry.caveat = Self.join(entry.caveat, "a two-part identifier is not provably one app's")
                }
            }
            guard let vetted = vet(entry) else { return }
            // The stronger finding wins when two rules reach the same path.
            if let known = found[vetted.path], known.confidence >= vetted.confidence { return }
            found[vetted.path] = vetted
        }
        add(LedgerEntry(path: app.path, kind: "application", rule: .application, detail: "the app bundle",
                        needsRoot: !app.path.hasPrefix(home + "/")))

        if strength != .none {
            for location in AppLeftoverLocations.all + Self.prefixOnly {
                let directory = absolute(location.directory)
                for name in names(in: directory) {
                    guard name.hasSuffix(location.suffix) else { continue }
                    let stem = String(name.dropLast(location.suffix.count))
                    let path = directory + "/" + name
                    if stem.caseInsensitiveCompare(id) == .orderedSame {
                        add(LedgerEntry(path: path, kind: location.kind, rule: .exactIdentifier,
                                        detail: "named by the bundle identifier \(id)",
                                        userData: location.kind == "container" && holdsDocuments(path),
                                        needsRoot: location.isSystem))
                    } else if strength == .full, stem.lowercased().hasPrefix(id.lowercased() + "."),
                              !ownedByAnother(stem, than: id) {
                        add(LedgerEntry(path: path, kind: location.kind, rule: .identifierPrefix,
                                        detail: "name starts with the bundle identifier \(id)",
                                        userData: location.kind == "container" && holdsDocuments(path),
                                        needsRoot: location.isSystem))
                    }
                }
            }
            containersByMetadata(id).forEach(add)
        }
        // Declared before named: of two equally sure rules the first one
        // stays, and the signature is the better evidence.
        declaredGroups(app).forEach(add)
        if strength == .full { groupContainers(id).forEach(add) }
        services(app, strength: strength).forEach(add)
        nameOnly(app, taken: Set(found.keys)).forEach(add)

        return found.values.sorted {
            if ($0.rule == .application) != ($1.rule == .application) { return $0.rule == .application }
            if $0.confidence != $1.confidence { return $0.confidence > $1.confidence }
            return $0.path < $1.path
        }
    }

    // MARK: Vetting

    /// Looks at what a rule found — without following it — and decides
    /// whether and how it is listed.
    ///
    /// - A protected path is dropped. The app bundle is the one exception:
    ///   it is what was asked about, so it is shown, marked as user data
    ///   and therefore never preselected.
    /// - A symbolic link is listed as a link, never as certain; one that
    ///   points into protected territory is dropped.
    /// - Anything that is neither file, folder nor link is dropped.
    private func vet(_ candidate: LedgerEntry) -> LedgerEntry? {
        var entry = candidate
        let isBundle = entry.rule == .application
        if exclusions.protects(entry.path) {
            guard isBundle else { return nil }
            entry.userData = true
            entry.detail += " — in a folder the ledger never touches"
        }
        switch disk.type(entry.path) {
        case .typeDirectory?, .typeRegular?:
            return entry
        case .typeSymbolicLink?:
            let target = linkTarget(entry.path)
            if let target, exclusions.protects(target), !isBundle { return nil }
            entry.caveat = Self.join(entry.caveat, "a symbolic link to \(target ?? "an unreadable target") — "
                                     + "only the link is listed, not what it points at")
            return entry
        default:
            return isBundle ? entry : nil
        }
    }

    /// Where a symbolic link points, as an absolute logical path; `nil`
    /// when the entry is no link. Read, not followed.
    private func linkTarget(_ path: String) -> String? {
        guard let raw = try? disk.fileManager.destinationOfSymbolicLink(atPath: disk.disk(path)) else { return nil }
        let joined = raw.hasPrefix("/") ? raw : (path as NSString).deletingLastPathComponent + "/" + raw
        return Self.lexical(joined)
    }

    /// Removes "", "." and ".." from an absolute path by its text alone.
    static func lexical(_ path: String) -> String {
        var parts: [Substring] = []
        for part in path.split(separator: "/") where part != "." {
            if part == ".." { _ = parts.popLast() } else { parts.append(part) }
        }
        return "/" + parts.joined(separator: "/")
    }

    private static func join(_ first: String?, _ second: String) -> String {
        first.map { $0 + "; " + second } ?? second
    }

    // MARK: Rules

    /// Containers named by a UUID (or anything else) whose metadata names the app.
    private func containersByMetadata(_ id: String) -> [LedgerEntry] {
        guard inspectContainers else { return [] }
        let directory = absolute("Library/Containers")
        return names(in: directory).compactMap { name -> LedgerEntry? in
            guard name.caseInsensitiveCompare(id) != .orderedSame else { return nil }
            let path = directory + "/" + name
            // A real folder only: a link's metadata would be someone else's.
            guard disk.type(path) == .typeDirectory else { return nil }
            let metadata = PropertyLists.dictionary(
                atPath: disk.disk(path + "/.com.apple.containermanagerd.metadata.plist"))
            guard let owner = metadata?["MCMMetadataIdentifier"] as? String,
                  owner.caseInsensitiveCompare(id) == .orderedSame else { return nil }
            return LedgerEntry(path: path, kind: "container", rule: .containerMetadata,
                               detail: "the container's metadata names \(id)", userData: holdsDocuments(path))
        }
    }

    /// Group containers the app's signature declares (`<TEAM>.name`,
    /// `group.name`). Declared is not owned: every app of the developer may
    /// declare the same group — likely and user data, never preselected.
    private func declaredGroups(_ app: AppIdentity) -> [LedgerEntry] {
        guard !app.applicationGroups.isEmpty else { return [] }
        let directory = absolute("Library/Group Containers")
        let declared = Set(app.applicationGroups.map { $0.lowercased() })
        return names(in: directory).filter { declared.contains($0.lowercased()) }.map { name in
            LedgerEntry(path: directory + "/" + name, kind: "group-container", rule: .groupEntitlement,
                        detail: "the app's signature declares the app group \(name) — other apps may share it",
                        userData: true)
        }
    }

    /// Group containers that carry the identifier. A group is made to be
    /// shared — it is listed as likely and as user data, never preselected.
    private func groupContainers(_ id: String) -> [LedgerEntry] {
        let directory = absolute("Library/Group Containers")
        let needle = id.lowercased()
        return names(in: directory).compactMap { name -> LedgerEntry? in
            let lower = name.lowercased()
            guard lower == "group." + needle || lower.hasSuffix("." + needle) else { return nil }
            return LedgerEntry(path: directory + "/" + name, kind: "group-container", rule: .groupContainer,
                               detail: "an app group named after \(id) — other apps may share it", userData: true)
        }
    }

    /// launchd jobs: by the program they run, by the apps they name, by their label.
    private func services(_ app: AppIdentity, strength: IdentifierStrength) -> [LedgerEntry] {
        let id = app.bundleIdentifier
        var result: [LedgerEntry] = []
        for folder in Self.serviceFolders {
            let directory = absolute(folder.directory)
            let system = folder.directory.hasPrefix("/")
            for name in names(in: directory) where name.hasSuffix(".plist") {
                let path = directory + "/" + name
                guard disk.type(path) == .typeRegular,
                      let job = PropertyLists.dictionary(atPath: disk.disk(path)) else { continue }
                let program = (job["Program"] as? String) ?? (job["ProgramArguments"] as? [String])?.first ?? ""
                let associated = ((job["AssociatedBundleIdentifiers"] as? [String])
                    ?? (job["AssociatedBundleIdentifiers"] as? String).map { [$0] } ?? []).filter { !$0.isEmpty }
                let label = (job["Label"] as? String) ?? (name as NSString).deletingPathExtension
                var entry: LedgerEntry
                // "Inside" by the text launchd will use: a path with "." or
                // ".." in it can start inside the bundle and end elsewhere.
                let straight = !program.split(separator: "/").contains { $0 == ".." || $0 == "." }
                if straight, program.hasPrefix(app.path + "/") {
                    entry = LedgerEntry(path: path, kind: folder.kind, rule: .serviceInBundle,
                                        detail: "runs \(program), inside the app")
                } else if strength != .none,
                          associated.contains(where: { $0.caseInsensitiveCompare(id) == .orderedSame }) {
                    entry = LedgerEntry(path: path, kind: folder.kind, rule: .serviceAssociated,
                                        detail: "names \(id) in AssociatedBundleIdentifiers")
                    // The key says which apps to show the job under — a
                    // vendor's shared updater names all of them.
                    let alsoNamed = associated.filter { $0.caseInsensitiveCompare(id) != .orderedSame }
                    if !alsoNamed.isEmpty {
                        entry.caveat = "also names " + alsoNamed.sorted().joined(separator: ", ")
                    }
                } else if strength != .none, label.caseInsensitiveCompare(id) == .orderedSame
                            || (strength == .full && label.lowercased().hasPrefix(id.lowercased() + ".")
                                && !ownedByAnother(label, than: id)) {
                    entry = LedgerEntry(path: path, kind: folder.kind, rule: .serviceLabel,
                                        detail: "label \(label) carries the bundle identifier")
                } else {
                    continue
                }
                entry.needsRoot = system
                result.append(entry)
            }
        }
        return result
    }

    /// Folders that carry only the app's name. Equality, never "contains",
    /// and no name under four characters: "Go" or "X" would match half a library.
    private func nameOnly(_ app: AppIdentity, taken: Set<String>) -> [LedgerEntry] {
        let name = app.name.trimmingCharacters(in: .whitespaces)
        guard name.count >= 4 else { return [] }
        return Self.nameFolders.flatMap { folder -> [LedgerEntry] in
            let directory = absolute(folder)
            return names(in: directory).compactMap { entry -> LedgerEntry? in
                let path = directory + "/" + entry
                guard entry.caseInsensitiveCompare(name) == .orderedSame, !taken.contains(path) else { return nil }
                return LedgerEntry(path: path, kind: (folder as NSString).lastPathComponent.lowercased()
                                       .replacingOccurrences(of: " ", with: "-"),
                                   rule: .nameOnly, detail: "carries the app's name “\(name)” — nothing else ties it to the app")
            }
        }
    }

    // MARK: Helpers

    private func absolute(_ directory: String) -> String {
        directory.hasPrefix("/") ? directory : home + "/" + directory
    }

    /// The visible names in a directory; empty when it cannot be listed
    /// (missing, or macOS withholds it without Full Disk Access).
    private func names(in directory: String) -> [String] {
        ((try? disk.fileManager.contentsOfDirectory(atPath: disk.disk(directory))) ?? [])
            .filter { !$0.hasPrefix(".") }.sorted()
    }

    /// Whether another installed app is the better owner of `name`: its
    /// identifier is LONGER than this app's (it starts with this one and a
    /// dot) and the name is that identifier or starts with it. A shorter
    /// identifier of another app never takes an entry away.
    private func ownedByAnother(_ name: String, than id: String) -> Bool {
        let name = name.lowercased(), own = id.lowercased()
        return others.contains { other in
            let other = other.bundleIdentifier.lowercased()
            return other.hasPrefix(own + ".") && (name == other || name.hasPrefix(other + "."))
        }
    }

    /// Whether a container holds, or may hold, what the user made: anything
    /// in `Data/Documents`, hidden files included. Everything that is not
    /// plainly "a real folder that is empty or absent" counts as yes — a
    /// container that is a link, a `Data` or `Documents` that is a link, a
    /// folder macOS will not list, and every container while containers
    /// are not looked into.
    private func holdsDocuments(_ container: String) -> Bool {
        guard inspectContainers, disk.type(container) == .typeDirectory,
              disk.type(container + "/Data") == .typeDirectory else { return true }
        let documents = container + "/Data/Documents"
        do {
            let names = try disk.fileManager.contentsOfDirectory(atPath: disk.disk(documents))
            guard disk.type(documents) == .typeDirectory else { return true }
            return names.contains { $0 != ".DS_Store" && $0 != ".localized" }
        } catch let error as NSError {
            // Absent is empty; anything else (no permission) is unknown.
            let underlying = (error.userInfo[NSUnderlyingErrorKey] as? NSError)?.code
            let absent = error.code == NSFileReadNoSuchFileError || underlying == Int(ENOENT)
            return !(absent && disk.type(documents) == nil)
        }
    }
}

/// The apps installed in the application folders.
public enum InstalledApps {
    /// Folders looked through, one level and their direct subfolders.
    public static func folders(home: String) -> [String] { ["/Applications", home + "/Applications"] }

    /// Every app bundle with a bundle identifier, by name.
    ///
    /// A bundle that is a symbolic link is read only when its target lies
    /// outside the protected folders (Safari and Homebrew apps are links;
    /// a link into Documents or onto another volume is not followed).
    /// iPhone and iPad apps are listed by the identity of the bundle in
    /// their wrapper.
    /// - Parameters:
    ///   - disk: Where "/" is.
    ///   - home: Logical home.
    /// - Returns: The apps; a bundle found twice is listed once per path.
    public static func list(disk: DiskView = DiskView(), home: String = NSHomeDirectory()) -> [AppIdentity] {
        var apps: [AppIdentity] = []
        let exclusions = LedgerExclusions(home: home)
        func look(_ directory: String, deeper: Bool) {
            let names = ((try? disk.fileManager.contentsOfDirectory(atPath: disk.disk(directory))) ?? []).sorted()
            for name in names where !name.hasPrefix(".") {
                let path = directory + "/" + name
                let type = disk.type(path)
                if name.hasSuffix(".app") {
                    if type == .typeSymbolicLink {
                        guard let raw = try? disk.fileManager.destinationOfSymbolicLink(atPath: disk.disk(path))
                        else { continue }
                        let target = AppAttribution.lexical(raw.hasPrefix("/") ? raw : directory + "/" + raw)
                        guard !exclusions.protects(target) else { continue }
                    } else if type != .typeDirectory {
                        continue
                    }
                    if let app = AppIdentity.read(bundlePath: path, disk: disk) { apps.append(app) }
                } else if deeper, type == .typeDirectory {
                    look(path, deeper: false)
                }
            }
        }
        folders(home: home).forEach { look($0, deeper: true) }
        return apps.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    /// Finds an installed app by bundle identifier, path or exact name.
    /// - Parameters:
    ///   - query: What the user typed; a path is expected absolute.
    ///   - apps: The installed apps.
    /// - Returns: Every match of the first kind that matches at all.
    public static func find(_ query: String, in apps: [AppIdentity]) -> [AppIdentity] {
        let byID = apps.filter { $0.bundleIdentifier.caseInsensitiveCompare(query) == .orderedSame }
        if !byID.isEmpty { return byID }
        if query.hasPrefix("/") {
            let clean = AppAttribution.lexical(query)
            let byPath = apps.filter { $0.path.caseInsensitiveCompare(clean) == .orderedSame }
            if !byPath.isEmpty { return byPath }
        }
        return apps.filter { $0.name.caseInsensitiveCompare(query) == .orderedSame }
    }
}
