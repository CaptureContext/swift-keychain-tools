import Foundation

// MARK: - KeychainLocator

/// Path to the macOS System keychain.
public let systemKeychainPath: String = "/Library/Keychains/System.keychain"

/// Resolves bare keychain names against ordered search directories.
public struct KeychainLocator: Sendable, Equatable {
	public let searchPaths: [URL]

	public init(searchPaths: [URL]) throws {
		guard !searchPaths.isEmpty else {
			throw KeychainError.other("a keychain locator requires at least one search path")
		}
		self.searchPaths = searchPaths
	}

	/// Resolve an explicit path or bare keychain name (e.g. `"login"`, `"system"`, `"machina"`).
	public func resolve(_ input: String) -> URL {
		if input.hasPrefix("/") || input.contains("/") {
			return URL(fileURLWithPath: input)
		}
		if input.caseInsensitiveCompare("system") == .orderedSame {
			return URL(fileURLWithPath: systemKeychainPath)
		}

		let candidates: [String]
		if input.hasSuffix(".keychain") || input.hasSuffix(".keychain-db") {
			candidates = [input]
		} else {
			candidates = [
				"\(input).keychain-db",
				"\(input).keychain",
				input,
			]
		}

		for directory in searchPaths {
			for candidate in candidates {
				let candidateURL: URL = directory.appendingPathComponent(candidate)
				if FileManager.default.fileExists(atPath: candidateURL.path) {
					return candidateURL
				}
			}
		}
		return searchPaths[0].appendingPathComponent(candidates[0])
	}
}
