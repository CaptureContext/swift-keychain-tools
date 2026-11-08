import Foundation

// MARK: - KeychainError

/// Errors for keychain parsing, cryptography, querying, and mutation.
public enum KeychainError: Error, Sendable, Equatable, LocalizedError, CustomStringConvertible {
	case notAKeychain
	case truncated(offset: Int, length: Int)
	case format(String)
	case missingTable(String)
	case wrongPassword
	case locked
	case missingItemKey(label: String)
	case crypto(String)
	case noSuchItem
	case duplicateItem
	case io(context: String, reason: String)
	case other(String)

	/// Exit code matching `kc` and `/usr/bin/security` conventions.
	public var exitCode: UInt8 {
		switch self {
		case .noSuchItem: 44
		case .wrongPassword, .locked: 45
		case .duplicateItem: 46
		default: 1
		}
	}

	public var errorDescription: String? { description }

	public var description: String {
		switch self {
		case .notAKeychain:
			return #"not a keychain database: the file does not start with "kych""#
		case let .truncated(offset, length):
			return "keychain is truncated: wanted \(length) bytes at offset \(offset)"
		case let .format(message):
			return "malformed keychain: \(message)"
		case let .missingTable(name):
			return "keychain has no \(name) table"
		case .wrongPassword:
			return "incorrect password, or this keychain was not encrypted with one"
		case .locked:
			return "the keychain is locked; unlock it with a password first"
		case let .missingItemKey(label):
			return "no key in this keychain can decrypt that item (label \(label))"
		case let .crypto(message):
			return message
		case .noSuchItem:
			return "no item matched"
		case .duplicateItem:
			return "an item with those attributes already exists"
		case let .io(context, reason):
			return "\(context): \(reason)"
		case let .other(message):
			return message
		}
	}
}
