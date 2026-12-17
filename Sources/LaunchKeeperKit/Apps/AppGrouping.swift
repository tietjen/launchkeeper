import Foundation

// V0.17 — the inventory by app. Every background item is put under the
// installed app it belongs to, WITH the rule that put it there — the same
// principle as the ledger: a tie that cannot be named is not made. What no
// rule reaches stays in a group of its own instead of being guessed at.

/// The rule that put an inventory item under an app.
///
/// The ties are for SHOWING the inventory by app. Some rest on what a
/// bundle says about itself (its identifier, its unverified signing team) —
/// good enough to sort a list, never by themselves a ground to change or
/// remove anything.
public enum AppTieRule: String, Codable, Sendable {
    /// The item's program or file lies inside the app bundle.
    case programInBundle = "program-in-bundle"
    /// The system's background-item record names the app bundle.
    case registeredByApp = "registered-by-app"
    /// The system's record names the app only by NAME; the bundle path is the usual place for that name.
    case registeredByName = "registered-by-name"
    /// The app hosts the item (system extension) or is its authorized client (privileged helper).
    case hostApp = "host-app"
    /// The item carries the app's exact bundle identifier.
    case exactIdentifier = "exact-identifier"
    /// The item's identifier or label starts with the app's identifier and a dot.
    case identifierPrefix = "identifier-prefix"
    /// The item is signed by a team that has exactly one installed app.
    case onlyAppOfTeam = "only-app-of-team"

    /// How sure the tie is.
    public var confidence: LedgerConfidence {
        switch self {
        case .programInBundle, .registeredByApp, .hostApp, .exactIdentifier: .certain
        case .registeredByName, .identifierPrefix, .onlyAppOfTeam: .likely
        }
    }
}

/// One inventory item inside a group.
public struct AppGroupMember: Codable, Equatable, Sendable {
    /// The item's `key`.
    public var key: String
    /// The rule that tied it to the group's app; `nil` in the groups without an installed app.
    public var rule: AppTieRule?
    /// How sure the tie is; `nil` without a rule.
    public var confidence: LedgerConfidence?
    /// The evidence in one line.
    public var detail: String

    /// Creates a member; the confidence follows from the rule.
    public init(key: String, rule: AppTieRule? = nil, detail: String = "") {
        self.key = key
        self.rule = rule
        self.confidence = rule?.confidence
        self.detail = detail
    }
}

/// The inventory items of one app.
public struct AppGroup: Codable, Equatable, Identifiable, Sendable {
    /// What the group stands for.
    public enum Kind: String, Codable, Sendable {
        /// An app in /Applications or ~/Applications.
        case installed
        /// A bundle the items point at that is not among the installed apps
        /// — somewhere else on disk, or gone.
        case otherBundle = "other-bundle"
        /// Nothing ties the items to an app.
        case none
    }

    /// Stable within one grouping: the bundle path, or `none`.
    public var id: String
    /// What the group stands for.
    public var kind: Kind
    /// The installed app (`kind == .installed`).
    public var app: AppIdentity?
    /// The name to show; empty for `none`.
    public var name: String
    /// The bundle the group stands for, when there is one.
    public var bundlePath: String?
    /// Whether that bundle exists; `nil` when no item knows.
    public var present: Bool?
    /// The items, in the order they were given.
    public var members: [AppGroupMember]

    /// Creates a group.
    public init(id: String, kind: Kind, app: AppIdentity? = nil, name: String, bundlePath: String? = nil,
                present: Bool? = nil, members: [AppGroupMember] = []) {
        self.id = id
        self.kind = kind
        self.app = app
        self.name = name
        self.bundlePath = bundlePath
        self.present = present
        self.members = members
    }
}

/// Puts inventory items under apps.
public enum AppGrouping {
    /// The id of the group no rule reaches.
    public static let noneID = "none"

    /// Groups items by app.
    /// - Parameters:
    ///   - items: The inventory (already filtered the way it will be shown).
    ///   - apps: The installed apps; the team rule needs their
    ///     `teamIdentifier` and stays silent without it.
    ///   - exists: Whether a bundle path exists (tests replace it).
    ///   - realPath: A path with its symbolic links resolved (tests replace
    ///     it) — an app that is a link in the application folders is also
    ///     known by where it really lies.
    /// - Returns: Installed apps by name, then other bundles by name, then
    ///   the rest; every item is in exactly one group, in its given order.
    public static func group(_ items: [BackgroundItem], apps: [AppIdentity],
                             exists: (String) -> Bool = { FileManager.default.fileExists(atPath: $0) },
                             realPath: (String) -> String = { URL(fileURLWithPath: $0).resolvingSymlinksInPath().path })
        -> [AppGroup] {
        var groups: [String: AppGroup] = [:]
        let byPath = pathMap(apps, realPath: realPath)
        let teams = Dictionary(grouping: apps.filter { $0.teamIdentifier != nil }, by: { $0.teamIdentifier! })

        for item in items {
            switch tie(item, apps: apps, byPath: byPath, teams: teams) {
            case let .app(app, rule, detail):
                groups[app.path, default: AppGroup(id: app.path, kind: .installed, app: app, name: app.name,
                                                   bundlePath: app.path, present: true)]
                    .members.append(AppGroupMember(key: item.key, rule: rule, detail: detail))
            case let .bundle(bundle):
                // Named after the bundle the group stands for — an item's
                // own "parent application" may be a helper nested inside it.
                let name = ((bundle as NSString).lastPathComponent as NSString).deletingPathExtension
                groups[bundle, default: AppGroup(id: bundle, kind: .otherBundle, name: name, bundlePath: bundle,
                                                 present: exists(bundle))]
                    .members.append(AppGroupMember(key: item.key, detail: "points at \(bundle)"))
            case .none:
                groups[noneID, default: AppGroup(id: noneID, kind: .none, name: "")]
                    .members.append(AppGroupMember(key: item.key))
            }
        }
        func order(_ kind: AppGroup.Kind) -> Int { kind == .installed ? 0 : kind == .otherBundle ? 1 : 2 }
        return groups.values.sorted {
            if $0.kind != $1.kind { return order($0.kind) < order($1.kind) }
            let byName = $0.name.localizedStandardCompare($1.name)
            return byName == .orderedSame ? $0.id < $1.id : byName == .orderedAscending
        }
    }

    // MARK: Rules

    /// Every path an installed app answers to: its own, and its real one
    /// when it is a link. An app's own path is never given to another app:
    /// a link in ~/Applications that points at /Applications/Writer.app —
    /// anyone can make one — must not take Writer's items (review
    /// 2026-12-16). A real path two links share is nobody's.
    static func pathMap(_ apps: [AppIdentity], realPath: (String) -> String) -> [String: AppIdentity] {
        var byPath: [String: AppIdentity] = [:]
        for app in apps { byPath[app.path] = app }
        var real: [String: [AppIdentity]] = [:]
        for app in apps {
            let resolved = realPath(app.path)
            if resolved != app.path { real[resolved, default: []].append(app) }
        }
        for (path, owners) in real where owners.count == 1 && byPath[path] == nil { byPath[path] = owners[0] }
        return byPath
    }

    /// Where an item ended up.
    private enum Tie {
        case app(AppIdentity, AppTieRule, String)
        case bundle(String)
        case none
    }

    /// The outermost `.app` on an absolute path (`…/X.app/Contents/…/Helper.app` → `…/X.app`).
    static func outermostApp(_ path: String?) -> String? {
        guard let path, path.hasPrefix("/") else { return nil }
        var prefix = ""
        for component in path.split(separator: "/") {
            prefix += "/" + component
            if component.hasSuffix(".app") { return prefix }
        }
        return nil
    }

    private static func tie(_ item: BackgroundItem, apps: [AppIdentity], byPath: [String: AppIdentity],
                            teams: [String: [AppIdentity]]) -> Tie {
        // 1. Where the item's program or file LIES — a fact about the item.
        let located = [item.executable, item.path, item.metadata["app-bundle"]].compactMap(outermostApp)
        for bundle in located {
            if let app = byPath[bundle] { return .app(app, .programInBundle, "lies inside \(app.path)") }
        }
        // It lies in a bundle that is not an installed app. That decides
        // against the identifier of an installed app — a copy elsewhere
        // with the same identifier is a different bundle — but a vendor's
        // helper next to its app (`…/Application Support/<Vendor>/Agent.app`)
        // is still, likely, that app's: by a longer identifier or the team.
        if let elsewhere = located.first {
            // A copy — the item carries an installed app's own identifier —
            // stays with its own bundle, whoever signed it. And the team
            // speaks only for a bundle in an Application Support folder,
            // where vendors keep helpers: a build in DerivedData, an app
            // in the Trash or a second product of the vendor in Downloads
            // is not the one installed app's (review 2026-12-16).
            let own = item.bundleIdentifier?.lowercased() ?? ""
            let isCopy = !own.isEmpty && apps.contains { $0.bundleIdentifier.lowercased() == own }
            let vendorPlace = elsewhere.contains("/Library/Application Support/")
            if !isCopy, let (app, rule, detail) = looseTie(item, apps: apps, teams: teams, exactCounts: false,
                                                           team: vendorPlace) {
                return .app(app, rule, detail + "; lies in \(elsewhere)")
            }
            return .bundle(elsewhere)
        }

        // 2. What other sources say about an app bundle.
        let guessed = item.metadata["btm-bundle-path-source"] == "guessed"
        let named: [(String?, AppTieRule)] = [
            (item.metadata["btm-bundle-path"], guessed ? .registeredByName : .registeredByApp),
            (item.metadata["sysext-host-app"], .hostApp), (item.metadata["helper-client-app"], .hostApp),
        ]
        let pointers = named.compactMap { path, rule in outermostApp(path).map { ($0, rule) } }
        for (bundle, rule) in pointers {
            guard let app = byPath[bundle] else { continue }
            switch rule {
            case .registeredByApp: return .app(app, rule, "registered as a background item by \(app.path)")
            case .registeredByName: return .app(app, rule, "registered by an app called “\(app.name)” — path assumed")
            default: return .app(app, rule, "hosted or authorized by \(app.path)")
            }
        }

        // 3. Identifiers. One that two installed bundles carry ties nothing.
        if let own = item.bundleIdentifier?.lowercased(), !own.isEmpty {
            let same = apps.filter { $0.bundleIdentifier.lowercased() == own }
            if same.count == 1 {
                return .app(same[0], .exactIdentifier, "carries the bundle identifier \(same[0].bundleIdentifier)")
            }
        }
        if let (app, rule, detail) = looseTie(item, apps: apps, teams: teams, exactCounts: true) {
            return .app(app, rule, detail)
        }
        if let bundle = pointers.first?.0 { return .bundle(bundle) }
        return .none
    }

    /// The "likely" ties: identifier prefix, then the signing team.
    /// - Parameter exactCounts: Whether a name that IS an app's identifier
    ///   counts as a prefix tie. Not for an item that lies in another
    ///   bundle — there, the same identifier means a copy, not a helper.
    /// - Parameter team: Whether the signing team may tie the item.
    private static func looseTie(_ item: BackgroundItem, apps: [AppIdentity], teams: [String: [AppIdentity]],
                                 exactCounts: Bool, team allowTeam: Bool = true) -> (AppIdentity, AppTieRule, String)? {
        // The longest identifier wins: `com.vendor.app.agent` is the agent
        // app's, not `com.vendor.app`'s, when both are installed. A label
        // that IS the identifier counts as a prefix tie at best — a label
        // is a name anyone can choose. Two bundles with the winning
        // identifier tie nothing.
        let names = [item.bundleIdentifier, item.label].compactMap { $0?.lowercased() }.filter { !$0.isEmpty }
        let prefixed = apps.filter { app in
            let id = app.bundleIdentifier.lowercased()
            return AppLeftoverLocations.isBundleIdentifier(id)
                && names.contains { (exactCounts && $0 == id) || $0.hasPrefix(id + ".") }
        }
        if let longest = prefixed.map(\.bundleIdentifier.count).max() {
            let best = prefixed.filter { $0.bundleIdentifier.count == longest }
            if best.count == 1 {
                return (best[0], .identifierPrefix, "identifier or label starts with \(best[0].bundleIdentifier)")
            }
            return nil
        }
        if allowTeam, let team = item.teamIdentifier, let sameTeam = teams[team], sameTeam.count == 1 {
            return (sameTeam[0], .onlyAppOfTeam, "signed by team \(team), whose only installed app this is")
        }
        return nil
    }
}

/// Text view of the grouped inventory.
public enum AppGroupRenderer {
    /// One block per group: a heading, then one line per item with the rule.
    /// - Parameters:
    ///   - groups: The groups.
    ///   - items: The items the groups were made from.
    /// - Returns: The text, without a trailing newline.
    public static func render(_ groups: [AppGroup], items: [BackgroundItem]) -> String {
        // Keys are unique in a scan; should two items share one, each
        // member still shows its own item, in order.
        var byKey = Dictionary(grouping: items, by: \.key)
        var lines: [String] = []
        // Two apps may share name AND identifier — then only the path tells them apart.
        let headings = Dictionary(grouping: groups.filter { $0.kind == .installed },
                                  by: { $0.name + "\n" + ($0.app?.bundleIdentifier ?? "") })
        for group in groups {
            switch group.kind {
            case .installed:
                let id = group.app?.bundleIdentifier ?? ""
                let twin = (headings[group.name + "\n" + id]?.count ?? 0) > 1
                lines.append("\(group.name)  \(id)\(twin ? "  " + group.id : "")  (\(group.members.count))")
            case .otherBundle:
                let state = group.present == false ? "not on disk" : "not in the application folders"
                lines.append("\(group.name)  \(group.bundlePath ?? "") — \(state)  (\(group.members.count))")
            case .none:
                lines.append("No app  (\(group.members.count))")
            }
            for member in group.members {
                guard let item = byKey[member.key]?.first else { continue }
                if (byKey[member.key]?.count ?? 0) > 1 { byKey[member.key]?.removeFirst() }
                let rule = member.rule.map { "  [\($0.rawValue)]" } ?? ""
                lines.append("  \(item.id)  \(TableRenderer.truncate(item.displayName, 44))  \(item.type.rawValue)\(rule)")
            }
            lines.append("")
        }
        if lines.last == "" { lines.removeLast() }
        return lines.joined(separator: "\n")
    }
}
