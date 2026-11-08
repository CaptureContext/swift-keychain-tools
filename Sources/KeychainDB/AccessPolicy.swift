import Foundation

// MARK: - AccessMode

/// How a keychain-wide access policy is enforced.
public enum AccessMode: String, Sendable, Hashable, Codable {
	/// Enforce the policy in the direct reader only.
	case extended
	/// Project trusted applications into Apple's per-item native ACLs.
	case native
	/// Enforce in the direct reader and project into native ACLs.
	case hybrid

	public var enforcesDirect: Bool {
		self == .extended || self == .hybrid
	}

	public var projectsNative: Bool {
		self == .native || self == .hybrid
	}
}

// MARK: - AccessDefault

/// Default result when a direct reader requests an item's secret.
public enum AccessDefault: String, Sendable, Hashable, Codable {
	case allow
	case prompt
	case deny
}

// MARK: - AccessDecision

/// Decision returned to a direct reader.
public enum AccessDecision: Sendable, Hashable {
	case allow
	case prompt
	case deny
}

// MARK: - AccessPolicy

/// Keychain-wide access policy separate from Apple's per-item ACL blobs.
public struct AccessPolicy: Sendable, Hashable {
	public var mode: AccessMode
	public var defaultAction: AccessDefault
	public var trustedApplications: [TrustedApplication]

	public init(
		mode: AccessMode = .extended,
		defaultAction: AccessDefault = .prompt,
		trustedApplications: [TrustedApplication] = []
	) {
		self.mode = mode
		self.defaultAction = defaultAction
		self.trustedApplications = trustedApplications
	}

	public var directDecision: AccessDecision {
		guard mode.enforcesDirect else { return .allow }
		switch defaultAction {
		case .allow: return .allow
		case .prompt: return .prompt
		case .deny: return .deny
		}
	}

	public var nativeApplicationAccess: ApplicationAccess {
		if !trustedApplications.isEmpty {
			return .trustedApplications(trustedApplications)
		}
		switch defaultAction {
		case .allow: return .allowAny
		case .prompt, .deny: return .prompt
		}
	}
}
