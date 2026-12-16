import Foundation
import Security

/// What an app's code signature states about who made it and which app
/// groups it may use (V0.17).
///
/// The signature is READ, not verified: nothing here says the seal holds or
/// that Apple vouches for the team (that is `SignatureVerifier`'s work, and
/// it costs a subprocess per app). A team identifier from here is good for
/// showing and for bundling entries — never as the only ground to remove
/// something.
public struct AppSignature: Equatable, Sendable {
    /// The signing team, absent for ad-hoc and unsigned code.
    public var teamIdentifier: String?
    /// The `com.apple.security.application-groups` the app declares. A group
    /// is shared by design — every app of the developer can declare it.
    public var applicationGroups: [String]

    /// Creates a signature record.
    public init(teamIdentifier: String? = nil, applicationGroups: [String] = []) {
        self.teamIdentifier = teamIdentifier
        self.applicationGroups = applicationGroups
    }

    /// Reads the signature of a bundle through the Security framework — in
    /// process, without running `codesign`, without touching the bundle.
    /// - Parameter bundlePath: Path of the `.app` ON DISK (already mapped
    ///   when another root is analysed).
    /// - Returns: `nil` for unsigned code or anything unreadable.
    public static func read(bundlePath: String) -> AppSignature? {
        var code: SecStaticCode?
        let url = URL(fileURLWithPath: bundlePath, isDirectory: true) as CFURL
        guard SecStaticCodeCreateWithPath(url, [], &code) == errSecSuccess, let code else { return nil }
        var raw: CFDictionary?
        let flags = SecCSFlags(rawValue: kSecCSSigningInformation | kSecCSRequirementInformation)
        guard SecCodeCopySigningInformation(code, flags, &raw) == errSecSuccess,
              let info = raw as? [String: Any] else { return nil }
        let team = (info[kSecCodeInfoTeamIdentifier as String] as? String).flatMap { $0.isEmpty ? nil : $0 }
        let entitlements = info[kSecCodeInfoEntitlementsDict as String] as? [String: Any]
        let groups = (entitlements?["com.apple.security.application-groups"] as? [String]) ?? []
        // No identifier at all means there is no signature to speak of.
        guard info[kSecCodeInfoIdentifier as String] != nil else { return nil }
        return AppSignature(teamIdentifier: team, applicationGroups: groups.filter { !$0.isEmpty }.sorted())
    }
}

extension AppIdentity {
    /// The identity with team and app groups filled in from the signature.
    /// - Parameters:
    ///   - disk: Where "/" is.
    ///   - reader: Reads a signature from a path on disk (tests replace it).
    /// - Returns: The identity; unchanged when the bundle carries no signature.
    public func resolvingSignature(disk: DiskView = DiskView(),
                                   reader: (String) -> AppSignature? = AppSignature.read) -> AppIdentity {
        guard let signature = reader(disk.disk(path)) else { return self }
        var copy = self
        copy.teamIdentifier = signature.teamIdentifier ?? teamIdentifier
        copy.applicationGroups = signature.applicationGroups
        return copy
    }
}
