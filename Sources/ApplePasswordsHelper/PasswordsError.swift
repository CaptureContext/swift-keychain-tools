import Foundation

// MARK: - HelperStatus

/// Status codes reported by `PasswordManagerBrowserExtensionHelper` inside a decrypted payload's `STATUS` field.
public enum HelperStatus: Sendable, Hashable, CustomStringConvertible {
	case success
	case genericError
	case invalidParam
	case noResults
	case failedToDelete
	case failedToUpdate
	case invalidMessageFormat
	case duplicateItem
	case unknownAction
	case invalidSession
	/// Raised locally for malformed handshake responses rather than sent by the helper.
	case serverError
	/// A numeric status code this version does not recognize, preserved verbatim.
	case unknown(Int64)

	public init(code: Int64) {
		switch code {
		case 0: self = .success
		case 1: self = .genericError
		case 2: self = .invalidParam
		case 3: self = .noResults
		case 4: self = .failedToDelete
		case 5: self = .failedToUpdate
		case 6: self = .invalidMessageFormat
		case 7: self = .duplicateItem
		case 8: self = .unknownAction
		case 9: self = .invalidSession
		case 100: self = .serverError
		default: self = .unknown(code)
		}
	}

	public var code: Int64 {
		switch self {
		case .success: 0
		case .genericError: 1
		case .invalidParam: 2
		case .noResults: 3
		case .failedToDelete: 4
		case .failedToUpdate: 5
		case .invalidMessageFormat: 6
		case .duplicateItem: 7
		case .unknownAction: 8
		case .invalidSession: 9
		case .serverError: 100
		case let .unknown(value): value
		}
	}

	public var isSuccess: Bool { self == .success }

	public var description: String {
		switch self {
		case .success:
			return "operation successful"
		case .genericError:
			return "the helper reported a generic error"
		case .invalidParam:
			return "invalid parameter"
		case .noResults:
			return "no matching items"
		case .failedToDelete:
			return "failed to delete the item"
		case .failedToUpdate:
			return "failed to update the item"
		case .invalidMessageFormat:
			return "invalid message format"
		case .duplicateItem:
			return "an item for that site and user already exists"
		case .unknownAction:
			return "unknown action"
		case .invalidSession:
			return "session rejected; re-authenticate"
		case .serverError:
			return "unexpected response from the Passwords helper"
		case let .unknown(code):
			return "unrecognized status code \(code)"
		}
	}
}

// MARK: - PasswordsError

/// Errors returned by `ApplePasswordsHelper` operations.
public enum PasswordsError: Error, Sendable, Equatable, LocalizedError, CustomStringConvertible {
	/// The helper answered, but reported a non-success status.
	case status(HelperStatus)

	/// The helper's answer did not parse as the protocol requires.
	case `protocol`(String)

	case noSession
	case incorrectPin
	case serviceUnavailable(path: String, reason: String)
	case serviceAlreadyRunning(path: String)
	case timeout(Duration)
	case helperMissing
	case helperExited

	/// macOS killed the helper at launch because of its parent launch constraint.
	case helperBlockedByLaunchConstraint

	/// The helper exited during startup for some other reason.
	case helperDiedAtStartup(String)

	case socketPathTooLong(path: String, length: Int, limit: Int)
	case crypto(String)
	case io(context: String, reason: String)
	case other(String)

	public var status: HelperStatus {
		switch self {
		case let .status(status):
			return status
		case .noSession, .incorrectPin:
			return .invalidSession
		case .protocol:
			return .serverError
		default:
			return .genericError
		}
	}

	public var exitCode: UInt8 {
		let value: Int64 = status.code
		if value >= 1, value <= 125 {
			return UInt8(value)
		}
		return 1
	}

	public var errorDescription: String? { description }

	public var description: String {
		switch self {
		case let .status(status):
			return status.description

		case let .protocol(message):
			return "unexpected response from the Passwords helper: \(message)"

		case .noSession:
			return "no authenticated session; complete a handshake first"

		case .incorrectPin:
			return "incorrect PIN"

		case let .serviceUnavailable(path, reason):
			return "the service is not accepting connections at \(path): \(reason)"

		case let .serviceAlreadyRunning(path):
			return "a passwords relay service is already listening on \(path)"

		case let .timeout(duration):
			return "timed out after \(duration) waiting for the Passwords helper"

		case .helperMissing:
			return "the Passwords helper is not installed on this system; it ships with macOS 14 and later"

		case .helperExited:
			return "the Passwords helper exited"

		case .helperBlockedByLaunchConstraint:
			return """
			macOS killed the Passwords helper immediately (SIGKILL at launch).
			The helper's code signature carries a parent launch constraint: only a signed browser \
			from Apple's allowlist, or an app holding the \
			com.apple.developer.web-browser.public-key-credential entitlement, may be its parent process.
			"""

		case let .helperDiedAtStartup(detail):
			return "the Passwords helper exited during startup (\(detail))"

		case let .socketPathTooLong(path, length, limit):
			return "the socket path is \(length) bytes, but a Unix socket path may be at most \(limit): \(path)"

		case let .crypto(message):
			return message

		case let .io(context, reason):
			return "\(context): \(reason)"

		case let .other(message):
			return message
		}
	}
}
