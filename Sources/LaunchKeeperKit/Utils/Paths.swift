import Foundation

/// Where launchkeeper keeps its own state. The btmctl-era locations stay
/// readable: the audit log is carried over once, backups are found in
/// either root — a rename must never orphan a user's undo history.
public enum LaunchKeeperPaths {
    public static let productName = "launchkeeper"
    public static let legacyProductName = "btmctl"

    public static func logs(home: String) -> String {
        home + "/Library/Logs/\(productName)"
    }
    public static func legacyLogs(home: String) -> String {
        home + "/Library/Logs/\(legacyProductName)"
    }
    public static func backups(home: String) -> String {
        home + "/Library/Application Support/\(productName)/backups"
    }
    public static func legacyBackups(home: String) -> String {
        home + "/Library/Application Support/\(legacyProductName)/backups"
    }
    public static func btmSnapshots(home: String) -> String {
        home + "/Library/Application Support/\(productName)/btm-snapshots"
    }
    /// V0.7: copies of config sources (crontab, loginwindow plists) taken
    /// right before launchkeeper changes them.
    public static func configSnapshots(home: String) -> String {
        home + "/Library/Application Support/\(productName)/config-snapshots"
    }
    /// V0.8: what cleanup took away, moved (not deleted), with manifests.
    public static func quarantine(home: String) -> String {
        home + "/Library/Application Support/\(productName)/quarantine"
    }
    /// V0.21: where a downloaded update is verified before it replaces an app.
    public static func updateStaging(home: String) -> String {
        home + "/Library/Application Support/\(productName)/updates"
    }
    /// V0.16: after how many days a quarantine entry is suggested for deletion.
    public static func quarantineSettings(home: String) -> String {
        home + "/Library/Application Support/\(productName)/quarantine-settings.json"
    }
    /// V0.15: what launchkeeper really did, one JSON line per run.
    public static func history(home: String) -> String {
        home + "/Library/Application Support/\(productName)/history"
    }
    /// V0.18: the kept ledger — what belonged to an app, and since when.
    public static func ledger(home: String) -> String {
        home + "/Library/Application Support/\(productName)/ledger"
    }
    /// V0.19: what the autostart watch of the app's service remembers —
    /// its reference inventory, its settings, who is watching.
    public static func watchState(home: String) -> String {
        home + "/Library/Application Support/\(productName)/watch"
    }
    /// V0.12: launchkeeper's root-owned tree for everything that needs
    /// administrator rights. Root never keeps its bookkeeping in a user's
    /// home: every directory there can be renamed or symlinked by any
    /// process of that user, between root's check and root's write
    /// (review 2026-09-27). `/Library/Application Support` is root-owned
    /// and not writable for the group, so nothing on this chain can be swapped.
    public static let systemRoot = "/Library/Application Support/\(productName)"
    /// Quarantine entries whose moves need root (system files, packages).
    public static let systemQuarantine = systemRoot + "/quarantine"
    /// Launch-dir snapshots taken by root (the privileged helper).
    public static let systemBackups = systemRoot + "/backups"
    /// Config snapshots taken by root (the privileged helper).
    public static let systemConfigSnapshots = systemRoot + "/config-snapshots"

    /// V0.6.1: whole-inventory snapshots for `diff`.
    public static func inventorySnapshots(home: String) -> String {
        home + "/Library/Application Support/\(productName)/inventory"
    }
}
