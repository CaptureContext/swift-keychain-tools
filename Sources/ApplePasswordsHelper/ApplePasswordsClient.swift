import Dependencies
import Foundation

// MARK: - ApplePasswordsClient

/// `swift-dependencies` client wrapping `ApplePasswordsHelper` operations for testable dependency injection.
public struct ApplePasswordsClient: Sendable {
	public var discoverHelper: @Sendable () throws -> URL
	public var hasParentLaunchConstraint: @Sendable (URL) -> Bool?
	public var probeHelper: @Sendable (URL) throws -> Void
	public var capabilities: @Sendable (PasswordsPaths, Duration) throws -> CapabilitiesReply
	public var loginNames: @Sendable (PasswordsPaths, String, Duration) throws -> [PasswordRecord]
	public var password: @Sendable (PasswordsPaths, String, String?, Duration) throws -> [PasswordRecord]
	public var listOneTimeCodes: @Sendable (PasswordsPaths, String, Duration) throws -> [OTPRecord]
	public var oneTimeCode: @Sendable (PasswordsPaths, String, Duration) throws -> [OTPRecord]
	public var saveAccount: @Sendable (PasswordsPaths, String, String, String, Duration) throws -> Void

	public init(
		discoverHelper: @escaping @Sendable () throws -> URL,
		hasParentLaunchConstraint: @escaping @Sendable (URL) -> Bool?,
		probeHelper: @escaping @Sendable (URL) throws -> Void,
		capabilities: @escaping @Sendable (PasswordsPaths, Duration) throws -> CapabilitiesReply,
		loginNames: @escaping @Sendable (PasswordsPaths, String, Duration) throws -> [PasswordRecord],
		password: @escaping @Sendable (PasswordsPaths, String, String?, Duration) throws -> [PasswordRecord],
		listOneTimeCodes: @escaping @Sendable (PasswordsPaths, String, Duration) throws -> [OTPRecord],
		oneTimeCode: @escaping @Sendable (PasswordsPaths, String, Duration) throws -> [OTPRecord],
		saveAccount: @escaping @Sendable (PasswordsPaths, String, String, String, Duration) throws -> Void
	) {
		self.discoverHelper = discoverHelper
		self.hasParentLaunchConstraint = hasParentLaunchConstraint
		self.probeHelper = probeHelper
		self.capabilities = capabilities
		self.loginNames = loginNames
		self.password = password
		self.listOneTimeCodes = listOneTimeCodes
		self.oneTimeCode = oneTimeCode
		self.saveAccount = saveAccount
	}
}

// MARK: - DependencyKey

extension ApplePasswordsClient: DependencyKey {
	public static var liveValue: Self {
		Self(
			discoverHelper: {
				try HelperDiscovery.discoverHelper()
			},
			hasParentLaunchConstraint: { helperURL in
				HelperDiscovery.hasParentLaunchConstraint(at: helperURL)
			},
			probeHelper: { helperURL in
				try HelperDiscovery.probeHelper(at: helperURL)
			},
			capabilities: { paths, timeout in
				let client: PasswordsClient = try .open(paths: paths, timeout: timeout)
				return try client.capabilities()
			},
			loginNames: { paths, url, timeout in
				let client: PasswordsClient = try .open(paths: paths, timeout: timeout)
				let payload: DecryptedPayload = try client.loginNames(for: url)
				try payload.ensureSuccess()
				return payload.passwords
			},
			password: { paths, url, loginName, timeout in
				let client: PasswordsClient = try .open(paths: paths, timeout: timeout)
				let payload: DecryptedPayload = try client.password(for: url, loginName: loginName)
				try payload.ensureSuccess()
				return payload.passwords
			},
			listOneTimeCodes: { paths, url, timeout in
				let client: PasswordsClient = try .open(paths: paths, timeout: timeout)
				let payload: DecryptedPayload = try client.listOneTimeCodes(for: url)
				try payload.ensureSuccess()
				return payload.oneTimeCodes
			},
			oneTimeCode: { paths, url, timeout in
				let client: PasswordsClient = try .open(paths: paths, timeout: timeout)
				let payload: DecryptedPayload = try client.oneTimeCode(for: url)
				try payload.ensureSuccess()
				return payload.oneTimeCodes
			},
			saveAccount: { paths, url, loginName, password, timeout in
				let client: PasswordsClient = try .open(paths: paths, timeout: timeout)
				_ = try client.saveAccount(url: url, loginName: loginName, password: password)
			}
		)
	}

	public static var testValue: Self {
		Self(
			discoverHelper: unimplemented("\(Self.self).discoverHelper"),
			hasParentLaunchConstraint: unimplemented("\(Self.self).hasParentLaunchConstraint", placeholder: nil),
			probeHelper: unimplemented("\(Self.self).probeHelper"),
			capabilities: unimplemented("\(Self.self).capabilities"),
			loginNames: unimplemented("\(Self.self).loginNames"),
			password: unimplemented("\(Self.self).password"),
			listOneTimeCodes: unimplemented("\(Self.self).listOneTimeCodes"),
			oneTimeCode: unimplemented("\(Self.self).oneTimeCode"),
			saveAccount: unimplemented("\(Self.self).saveAccount")
		)
	}
}

// MARK: - DependencyValues

extension DependencyValues {
	public var applePasswords: ApplePasswordsClient {
		get { self[ApplePasswordsClient.self] }
		set { self[ApplePasswordsClient.self] = newValue }
	}
}
