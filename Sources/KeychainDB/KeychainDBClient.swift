import Dependencies
import Foundation

// MARK: - KeychainDBClient

/// `swift-dependencies` client wrapping `KeychainDB` file operations for testable dependency injection.
public struct KeychainDBClient: Sendable {
	public var open: @Sendable (URL) throws -> KeychainFile
	public var create: @Sendable (Data, CreateOptions) throws -> KeychainFile
	public var save: @Sendable (KeychainFile, URL) throws -> Void
	public var resolveKeychain: @Sendable (String, [URL]) throws -> URL
	public var extractRequirement: @Sendable (URL) throws -> TrustedApplication
	public var decodeIdentity: @Sendable (Data, String?) throws -> PKCS12Identity

	public init(
		open: @escaping @Sendable (URL) throws -> KeychainFile,
		create: @escaping @Sendable (Data, CreateOptions) throws -> KeychainFile,
		save: @escaping @Sendable (KeychainFile, URL) throws -> Void,
		resolveKeychain: @escaping @Sendable (String, [URL]) throws -> URL,
		extractRequirement: @escaping @Sendable (URL) throws -> TrustedApplication,
		decodeIdentity: @escaping @Sendable (Data, String?) throws -> PKCS12Identity
	) {
		self.open = open
		self.create = create
		self.save = save
		self.resolveKeychain = resolveKeychain
		self.extractRequirement = extractRequirement
		self.decodeIdentity = decodeIdentity
	}
}

// MARK: - DependencyKey

extension KeychainDBClient: DependencyKey {
	public static var liveValue: Self {
		Self(
			open: { url in
				try KeychainFile.open(at: url)
			},
			create: { password, options in
				try KeychainFile.create(password: password, options: options)
			},
			save: { file, url in
				try file.save(to: url)
			},
			resolveKeychain: { name, searchPaths in
				let locator: KeychainLocator = try .init(searchPaths: searchPaths)
				return locator.resolve(name)
			},
			extractRequirement: { appURL in
				try CodeRequirement.forApplication(at: appURL)
			},
			decodeIdentity: { data, password in
				try PKCS12.decodeIdentity(data, password: password)
			}
		)
	}

	public static var testValue: Self {
		Self(
			open: unimplemented("\(Self.self).open"),
			create: unimplemented("\(Self.self).create"),
			save: unimplemented("\(Self.self).save"),
			resolveKeychain: unimplemented("\(Self.self).resolveKeychain"),
			extractRequirement: unimplemented("\(Self.self).extractRequirement"),
			decodeIdentity: unimplemented("\(Self.self).decodeIdentity")
		)
	}
}

// MARK: - DependencyValues

extension DependencyValues {
	public var keychainDB: KeychainDBClient {
		get { self[KeychainDBClient.self] }
		set { self[KeychainDBClient.self] = newValue }
	}
}
