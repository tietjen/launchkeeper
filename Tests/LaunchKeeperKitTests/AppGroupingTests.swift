import XCTest
@testable import LaunchKeeperKit

// V0.17: the inventory by app. Pure — items and apps are made up, nothing
// is read from disk. One test per rule, and the ones that say what is NOT
// a tie.

final class AppGroupingTests: XCTestCase {
    private let writer = AppIdentity(bundleIdentifier: "com.vendor.Writer", name: "Writer",
                                     path: "/Applications/Writer.app", teamIdentifier: "TEAMWRITER")
    private let agent = AppIdentity(bundleIdentifier: "com.vendor.Writer.Agent", name: "Writer Agent",
                                    path: "/Applications/Writer Agent.app", teamIdentifier: "TEAMSHARED")
    private let reader = AppIdentity(bundleIdentifier: "org.other.Reader", name: "Reader",
                                     path: "/Applications/Reader.app", teamIdentifier: "TEAMSHARED")
    private var apps: [AppIdentity] { [writer, agent, reader] }

    private func item(_ key: String, executable: String? = nil, path: String? = nil, label: String? = nil,
                      bundleID: String? = nil, team: String? = nil, appPresent: Bool? = nil,
                      parent: String? = nil, metadata: [String: String] = [:]) -> BackgroundItem {
        BackgroundItem(key: key, displayName: key, path: path, label: label, executable: executable,
                       bundleIdentifier: bundleID, parentApplication: parent, teamIdentifier: team,
                       appPresent: appPresent, metadata: metadata)
    }

    /// Grouping without a look at the real disk.
    private func grouped(_ items: [BackgroundItem], apps: [AppIdentity],
                         exists: (String) -> Bool = { _ in false }) -> [AppGroup] {
        AppGrouping.group(items, apps: apps, exists: exists, realPath: { $0 })
    }

    private func member(_ key: String, in groups: [AppGroup]) -> (group: AppGroup, member: AppGroupMember)? {
        for group in groups { if let m = group.members.first(where: { $0.key == key }) { return (group, m) } }
        return nil
    }

    func testAProgramInsideTheBundleIsCertainAlsoFromANestedHelperApp() {
        let groups = grouped([
            item("a", executable: "/Applications/Writer.app/Contents/MacOS/daemon"),
            item("b", executable: "/Applications/Writer.app/Contents/Library/LoginItems/Helper.app/Contents/MacOS/Helper",
                 bundleID: "org.other.Reader"),
        ], apps: apps)
        XCTAssertEqual(groups.count, 1)
        XCTAssertEqual(groups[0].app, writer)
        XCTAssertEqual(groups[0].members.map(\.rule), [.programInBundle, .programInBundle],
                       "where the program lies beats what it calls itself")
        XCTAssertEqual(AppTieRule.programInBundle.confidence, .certain)
    }

    func testTheSystemsRecordAndTheHostAppTie() {
        let groups = grouped([
            item("btm", metadata: ["btm-bundle-path": "/Applications/Reader.app"]),
            item("sysext", metadata: ["sysext-host-app": "/Applications/Writer.app"]),
            item("helper", executable: "/Library/PrivilegedHelperTools/x",
                 metadata: ["helper-client-app": "/Applications/Writer.app"]),
            item("lost", metadata: ["sysext-host-app": "not found"]),
        ], apps: apps)
        XCTAssertEqual(member("btm", in: groups)?.member.rule, .registeredByApp)
        XCTAssertEqual(member("btm", in: groups)?.member.confidence, .certain)
        let guessed = grouped([item("g", metadata: ["btm-bundle-path": "/Applications/Reader.app",
                                                               "btm-bundle-path-source": "guessed"])], apps: apps)
        XCTAssertEqual(guessed.first?.members.first?.rule, .registeredByName, "a path built from a name is no record")
        XCTAssertEqual(guessed.first?.members.first?.confidence, .likely)
        XCTAssertEqual(member("btm", in: groups)?.group.app, reader)
        XCTAssertEqual(member("sysext", in: groups)?.member.rule, .hostApp)
        XCTAssertEqual(member("helper", in: groups)?.member.rule, .hostApp)
        XCTAssertEqual(member("lost", in: groups)?.group.kind, AppGroup.Kind.none, "a text that is no path ties nothing")
    }

    func testIdentifierExactThenTheLongestPrefix() {
        let groups = grouped([
            item("exact", bundleID: "COM.vendor.writer"),
            item("prefix", label: "com.vendor.Writer.updater"),
            item("agent", label: "com.vendor.Writer.Agent.sync"),
            item("label", label: "com.vendor.Writer"),
            item("near", label: "com.vendor.WriterPro.helper"),
            item("contains", label: "x.com.vendor.Writer"),
        ], apps: apps)
        XCTAssertEqual(member("exact", in: groups)?.member.rule, .exactIdentifier)
        XCTAssertEqual(member("prefix", in: groups)?.group.app, writer)
        XCTAssertEqual(member("prefix", in: groups)?.member.rule, .identifierPrefix)
        XCTAssertEqual(member("agent", in: groups)?.group.app, agent, "the longer identifier wins")
        XCTAssertEqual(member("label", in: groups)?.member.rule, .identifierPrefix, "a label is only a name")
        XCTAssertEqual(member("near", in: groups)?.group.kind, AppGroup.Kind.none, "the dot is part of the prefix")
        XCTAssertEqual(member("contains", in: groups)?.group.kind, AppGroup.Kind.none)
        XCTAssertEqual(AppTieRule.identifierPrefix.confidence, .likely)
    }

    func testWhereTheProgramLiesBeatsWhatItCallsItselfAndASharedIdentifierTiesNothing() {
        let copy = AppIdentity(bundleIdentifier: "com.vendor.writer", name: "Writer Copy",
                               path: "/Users/alice/Applications/Writer Copy.app")
        let groups = grouped([
            item("stray", executable: "/Users/alice/Downloads/Writer.app/Contents/MacOS/agent", bundleID: "com.vendor.Writer"),
            item("twin", bundleID: "com.vendor.Writer"), item("twinLabel", label: "com.vendor.Writer.sync"),
        ], apps: apps + [copy], exists: { _ in true })
        XCTAssertEqual(member("stray", in: groups)?.group.id, "/Users/alice/Downloads/Writer.app",
                       "not under the installed app of the same identifier")
        XCTAssertEqual(member("twin", in: groups)?.group.kind, AppGroup.Kind.none, "two bundles carry the identifier")
        XCTAssertEqual(member("twinLabel", in: groups)?.group.kind, AppGroup.Kind.none)
    }

    func testAVendorsHelperOutsideTheBundleIsLikelyTheAppsButACopyIsNot() {
        let groups = grouped([
            item("status", executable: "/Library/Application Support/Writer 6/Writer Status.app/Contents/MacOS/s",
                 bundleID: "com.vendor.Writer.status"),
            item("uninstaller", executable: "/Library/Application Support/Writer/Uninstaller.app/Contents/MacOS/u",
                 bundleID: "org.unrelated.name", team: "TEAMWRITER"),
            item("copy", executable: "/Users/alice/build/Writer.app/Contents/MacOS/Writer", bundleID: "com.vendor.Writer"),
            item("stranger", executable: "/opt/x/Thing.app/Contents/MacOS/t", bundleID: "org.thing"),
        ], apps: apps)
        XCTAssertEqual(member("status", in: groups)?.group.app, writer)
        XCTAssertEqual(member("status", in: groups)?.member.rule, .identifierPrefix)
        XCTAssertEqual(member("status", in: groups)?.member.detail.contains("lies in /Library/Application Support/Writer 6"), true)
        XCTAssertEqual(member("uninstaller", in: groups)?.member.rule, .onlyAppOfTeam)
        XCTAssertEqual(member("copy", in: groups)?.group.id, "/Users/alice/build/Writer.app", "same identifier, other bundle")
        XCTAssertEqual(member("stranger", in: groups)?.group.kind, .otherBundle)
    }

    func testASignedCopyOrAnotherProductElsewhereIsNotTheInstalledApps() {
        let groups = grouped([
            // Same identifier, same team, in the Trash: a copy, not a helper.
            item("trashed", executable: "/Users/alice/.Trash/Writer.app/Contents/MacOS/Writer",
                 bundleID: "com.vendor.Writer", team: "TEAMWRITER"),
            item("build", executable: "/Users/alice/Library/Developer/Xcode/DerivedData/W/Writer.app/Contents/MacOS/Writer",
                 label: "com.vendor.Writer", bundleID: "COM.VENDOR.WRITER", team: "TEAMWRITER"),
            // The vendor's second product, not installed: the team alone ties nothing there.
            item("second", executable: "/Users/alice/Downloads/Painter.app/Contents/MacOS/p",
                 bundleID: "com.vendor.Painter", team: "TEAMWRITER"),
            // A copy even inside an Application Support folder.
            item("kept", executable: "/Library/Application Support/Old/Writer.app/Contents/MacOS/Writer",
                 bundleID: "com.vendor.Writer", team: "TEAMWRITER"),
        ], apps: apps)
        XCTAssertEqual(member("trashed", in: groups)?.group.id, "/Users/alice/.Trash/Writer.app")
        XCTAssertEqual(member("build", in: groups)?.group.kind, .otherBundle)
        XCTAssertEqual(member("second", in: groups)?.group.id, "/Users/alice/Downloads/Painter.app")
        XCTAssertEqual(member("kept", in: groups)?.group.kind, .otherBundle)
        XCTAssertNil(groups.first { $0.app == writer })
    }

    func testALinkNeverTakesAnotherAppsOwnPathAndASharedRealPathIsNobodys() {
        let link = AppIdentity(bundleIdentifier: "org.fake.Link", name: "Link", path: "/Users/alice/Applications/X.app")
        let one = AppIdentity(bundleIdentifier: "org.a.One", name: "One", path: "/Applications/One.app")
        let two = AppIdentity(bundleIdentifier: "org.a.Two", name: "Two", path: "/Users/alice/Applications/Two.app")
        let real: (String) -> String = {
            switch $0 {
            case "/Users/alice/Applications/X.app": return "/Applications/Writer.app"
            case "/Applications/One.app", "/Users/alice/Applications/Two.app": return "/opt/shared/Tool.app"
            default: return $0
            }
        }
        let items = [item("w", executable: "/Applications/Writer.app/Contents/MacOS/w"),
                     item("s", executable: "/opt/shared/Tool.app/Contents/MacOS/t")]
        // In both orders: the result must not depend on who is listed first.
        for list in [[link, writer, one, two], [two, one, writer, link]] {
            let groups = AppGrouping.group(items, apps: list, exists: { _ in true }, realPath: real)
            XCTAssertEqual(member("w", in: groups)?.group.app, writer)
            XCTAssertEqual(member("s", in: groups)?.group.kind, .otherBundle)
        }
    }

    func testAnAppThatIsALinkIsKnownByItsRealPathAndTwinsShowTheirPaths() {
        let linked = AppIdentity(bundleIdentifier: "org.tools.Tool", name: "Tool", path: "/Applications/Tool.app")
        let twin = AppIdentity(bundleIdentifier: "org.tools.Tool", name: "Tool", path: "/Applications/Tool Two.app")
        var items = [item("t", executable: "/opt/homebrew/Caskroom/tool/1.0/Tool.app/Contents/MacOS/tool"),
                     item("u", executable: "/Applications/Tool Two.app/Contents/MacOS/tool"),
                     item("w", executable: "/Applications/Writer.app/Contents/MacOS/w")]
        for index in items.indices { items[index].id = "0\(index + 1)" }
        let groups = AppGrouping.group(items, apps: [linked, twin, writer], exists: { _ in true }, realPath: {
            $0 == "/Applications/Tool.app" ? "/opt/homebrew/Caskroom/tool/1.0/Tool.app" : $0
        })
        XCTAssertEqual(member("t", in: groups)?.group.app, linked)
        XCTAssertEqual(member("t", in: groups)?.member.rule, .programInBundle)
        let text = AppGroupRenderer.render(groups, items: items)
        XCTAssertTrue(text.contains("Tool  org.tools.Tool  /Applications/Tool.app  (1)"))
        XCTAssertTrue(text.contains("Tool  org.tools.Tool  /Applications/Tool Two.app  (1)"))
        XCTAssertTrue(text.contains("Writer  com.vendor.Writer  (1)"), "no path where the heading is unique")
    }

    func testATeamTiesOnlyWhenItHasExactlyOneInstalledApp() {
        let groups = grouped([
            item("one", team: "TEAMWRITER"), item("two", team: "TEAMSHARED"), item("unknown", team: "TEAMNOBODY"),
        ], apps: apps)
        XCTAssertEqual(member("one", in: groups)?.group.app, writer)
        XCTAssertEqual(member("one", in: groups)?.member.rule, .onlyAppOfTeam)
        XCTAssertEqual(member("two", in: groups)?.group.kind, AppGroup.Kind.none, "two apps share the team")
        XCTAssertEqual(member("unknown", in: groups)?.group.kind, AppGroup.Kind.none)
        // Without resolved teams the rule is silent.
        let bare = apps.map { AppIdentity(bundleIdentifier: $0.bundleIdentifier, name: $0.name, path: $0.path) }
        XCTAssertEqual(grouped([item("one", team: "TEAMWRITER")], apps: bare).first?.kind, AppGroup.Kind.none)
    }

    func testABundleThatIsNotInstalledGetsItsOwnGroupWithWhatIsKnownAboutIt() {
        let groups = grouped([
            item("gone1", executable: "/Applications/Old.app/Contents/MacOS/old", appPresent: false, parent: "Old Tool"),
            item("gone2", path: "/Applications/Old.app/Contents/Library/LaunchAgents/x.plist"),
            item("elsewhere", executable: "/Users/alice/Downloads/Try.app/Contents/MacOS/Try", appPresent: false),
        ], apps: apps, exists: { $0 == "/Users/alice/Downloads/Try.app" })
        let old = member("gone1", in: groups)?.group
        XCTAssertEqual(old?.kind, .otherBundle)
        XCTAssertEqual(old?.name, "Old", "named after the bundle the group stands for")
        XCTAssertEqual(old?.present, false)
        XCTAssertEqual(old?.members.map(\.key), ["gone1", "gone2"])
        XCTAssertNil(old?.members.first?.rule)
        XCTAssertEqual(member("elsewhere", in: groups)?.group.present, true, "asked of the bundle, not of the item")
        XCTAssertEqual(member("elsewhere", in: groups)?.group.name, "Try")
    }

    func testEveryItemIsInExactlyOneGroupAndTheOrderIsAppsOtherBundlesRest() throws {
        let items = [
            item("none"), item("r", bundleID: "org.other.Reader"),
            item("old", executable: "/Applications/Old.app/Contents/MacOS/old"),
            item("w", executable: "/Applications/Writer.app/Contents/MacOS/w"), item("none2", label: "local.job"),
        ]
        let groups = AppGrouping.group(items, apps: apps, exists: { _ in false }, realPath: { $0 })
        XCTAssertEqual(groups.map(\.id), ["/Applications/Reader.app", "/Applications/Writer.app",
                                          "/Applications/Old.app", AppGrouping.noneID])
        XCTAssertEqual(groups.flatMap { $0.members.map(\.key) }.sorted(), items.map(\.key).sorted())
        XCTAssertEqual(groups.last?.members.map(\.key), ["none", "none2"], "items keep their order")
        XCTAssertTrue(grouped([], apps: apps).isEmpty)

        let data = try JSONEncoder().encode(groups)
        XCTAssertEqual(try JSONDecoder().decode([AppGroup].self, from: data), groups)
        XCTAssertTrue(String(decoding: data, as: UTF8.self).contains("program-in-bundle"))
    }

    func testTheTextViewNamesAppRuleAndState() {
        var items = [
            item("w", executable: "/Applications/Writer.app/Contents/MacOS/w"),
            item("old", executable: "/Applications/Old.app/Contents/MacOS/old", appPresent: false), item("none"),
        ]
        for index in items.indices { items[index].id = String(format: "%02d", index + 1) }
        items.append(items[2])   // the same key twice: each line still shows its own item
        items[3].id = "04"
        let text = AppGroupRenderer.render(AppGrouping.group(items, apps: apps, exists: { _ in false }, realPath: { $0 }), items: items)
        XCTAssertTrue(text.contains("  03  none") && text.contains("  04  none"))
        XCTAssertTrue(text.contains("Writer  com.vendor.Writer  (1)"))
        XCTAssertTrue(text.contains("[program-in-bundle]"))
        XCTAssertTrue(text.contains("/Applications/Old.app — not on disk  (1)"))
        XCTAssertTrue(text.contains("No app  (2)"))
    }

    func testOutermostApp() {
        XCTAssertEqual(AppGrouping.outermostApp("/A/X.app/Contents/Y.app/Contents/MacOS/y"), "/A/X.app")
        XCTAssertEqual(AppGrouping.outermostApp("/A/X.app"), "/A/X.app")
        XCTAssertNil(AppGrouping.outermostApp("/A/my.appdir/x"))
        XCTAssertNil(AppGrouping.outermostApp("X.app/Contents"))
        XCTAssertNil(AppGrouping.outermostApp(nil))
    }
}
