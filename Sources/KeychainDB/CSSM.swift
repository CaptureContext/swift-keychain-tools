import Foundation

// MARK: - CSSMGuid

/// `CSSM_GUID`, stored big-endian in a keychain.
public struct CSSMGuid: Sendable, Hashable, CustomStringConvertible {
	public static let byteLength: Int = 16

	/// Apple CSP GUID used to wrap every keychain item key.
	public static let appleCSP: Self = .init(
		data1: 0x8719_1ca2,
		data2: 0x0fc9,
		data3: 0x11d4,
		data4: [0x84, 0x9a, 0x00, 0x05, 0x02, 0xb5, 0x21, 0x22]
	)

	public let data1: UInt32
	public let data2: UInt16
	public let data3: UInt16
	public let data4: [UInt8]

	public init(
		data1: UInt32,
		data2: UInt16,
		data3: UInt16,
		data4: [UInt8]
	) {
		self.data1 = data1
		self.data2 = data2
		self.data3 = data3
		self.data4 = data4
	}

	public var description: String {
		let tail: String = data4.map { String(format: "%02x", $0) }.joined()
		return String(format: "%08x-%04x-%04x-%@", data1, data2, data3, tail)
	}

	public static func parse(_ data: Data) throws -> Self {
		let bytes: [UInt8] = Array(data)
		guard bytes.count >= byteLength else {
			throw KeychainError.crypto("GUID is truncated")
		}
		return Self(
			data1: readBE32(bytes, at: 0),
			data2: (UInt16(bytes[4]) << 8) | UInt16(bytes[5]),
			data3: (UInt16(bytes[6]) << 8) | UInt16(bytes[7]),
			data4: Array(bytes[8..<16])
		)
	}

	public func write(to output: inout Data) {
		appendBE32(data1, to: &output)
		appendBE16(data2, to: &output)
		appendBE16(data3, to: &output)
		output.append(contentsOf: data4.prefix(8))
		if data4.count < 8 {
			output.append(contentsOf: repeatElement(0, count: 8 - data4.count))
		}
	}
}

// MARK: - CSSMDate

/// `CSSM_DATE`: eight ASCII digits (`YYYYMMDD`) or eight zero bytes when unset.
public struct CSSMDate: Sendable, Hashable {
	public static let byteLength: Int = 8
	public static let unset: Self = .init(bytes: Array(repeating: 0, count: 8))

	public let bytes: [UInt8]

	public init(bytes: [UInt8]) {
		self.bytes = bytes
	}

	public var isUnset: Bool {
		bytes.count == Self.byteLength && bytes.allSatisfy { $0 == 0 }
	}
}

// MARK: - KeyClass

/// `CSSM_KEYCLASS`.
public enum KeyClass: Sendable, Hashable {
	case `public`
	case `private`
	case session
	case secretPart
	case other(UInt32)

	public init(rawValue: UInt32) {
		switch rawValue {
		case 0: self = .public
		case 1: self = .private
		case 2: self = .session
		case 3: self = .secretPart
		default: self = .other(rawValue)
		}
	}

	public var rawValue: UInt32 {
		switch self {
		case .public: 0
		case .private: 1
		case .session: 2
		case .secretPart: 3
		case let .other(value): value
		}
	}
}

// MARK: - KeyBlobType

/// `CSSM_KEYBLOB_TYPE`.
public enum KeyBlobType: Sendable, Hashable {
	case raw
	case reference
	case wrapped
	case other(UInt32)

	public init(rawValue: UInt32) {
		switch rawValue {
		case 0: self = .raw
		case 1: self = .reference
		case 2: self = .wrapped
		default: self = .other(rawValue)
		}
	}

	public var rawValue: UInt32 {
		switch self {
		case .raw: 0
		case .reference: 1
		case .wrapped: 2
		case let .other(value): value
		}
	}
}

// MARK: - CSSM constants

public enum CSSMAlgorithm {
	public static let none: UInt32 = 0
	public static let tripleDES3Key: UInt32 = 0x11
	public static let rsa: UInt32 = 42
}

public enum CSSMEncryptMode {
	public static let none: UInt32 = 0
	public static let cbcPadIV8: UInt32 = 6
}

public enum CSSMKeyAttr {
	public static let permanent: UInt32 = 0x0000_0001
	public static let `private`: UInt32 = 0x0000_0002
	public static let modifiable: UInt32 = 0x0000_0004
	public static let sensitive: UInt32 = 0x0000_0008
	public static let extractable: UInt32 = 0x0000_0010
	public static let alwaysSensitive: UInt32 = 0x0000_0020
	public static let neverExtractable: UInt32 = 0x0000_0040
}

public enum CSSMKeyUsage {
	public static let encrypt: UInt32 = 0x0000_0001
	public static let decrypt: UInt32 = 0x0000_0002
	public static let any: UInt32 = 0x8000_0000
}

public enum CSSMKeyFormat {
	public static let none: UInt32 = 0
	public static let appleCustom: UInt32 = 0x64
}

// MARK: - KeyHeader

/// `CSSM_KEYHEADER`: the 76-byte header of every stored key.
public struct KeyHeader: Sendable, Hashable {
	public static let byteLength: Int = 76

	public var headerVersion: UInt32
	public var cspID: CSSMGuid
	public var blobType: KeyBlobType
	public var format: UInt32
	public var algorithmID: UInt32
	public var keyClass: KeyClass
	public var logicalKeySizeInBits: UInt32
	public var keyAttr: UInt32
	public var keyUsage: UInt32
	public var startDate: CSSMDate
	public var endDate: CSSMDate
	public var wrapAlgorithmID: UInt32
	public var wrapMode: UInt32
	public var reserved: UInt32

	public init(
		headerVersion: UInt32,
		cspID: CSSMGuid,
		blobType: KeyBlobType,
		format: UInt32,
		algorithmID: UInt32,
		keyClass: KeyClass,
		logicalKeySizeInBits: UInt32,
		keyAttr: UInt32,
		keyUsage: UInt32,
		startDate: CSSMDate,
		endDate: CSSMDate,
		wrapAlgorithmID: UInt32,
		wrapMode: UInt32,
		reserved: UInt32
	) {
		self.headerVersion = headerVersion
		self.cspID = cspID
		self.blobType = blobType
		self.format = format
		self.algorithmID = algorithmID
		self.keyClass = keyClass
		self.logicalKeySizeInBits = logicalKeySizeInBits
		self.keyAttr = keyAttr
		self.keyUsage = keyUsage
		self.startDate = startDate
		self.endDate = endDate
		self.wrapAlgorithmID = wrapAlgorithmID
		self.wrapMode = wrapMode
		self.reserved = reserved
	}

	public static func itemKey() -> Self {
		Self(
			headerVersion: 2,
			cspID: .appleCSP,
			blobType: .wrapped,
			format: CSSMKeyFormat.none,
			algorithmID: CSSMAlgorithm.tripleDES3Key,
			keyClass: .session,
			logicalKeySizeInBits: 192,
			keyAttr: CSSMKeyAttr.permanent
				| CSSMKeyAttr.sensitive
				| CSSMKeyAttr.extractable
				| CSSMKeyAttr.neverExtractable,
			keyUsage: CSSMKeyUsage.encrypt | CSSMKeyUsage.decrypt,
			startDate: .unset,
			endDate: .unset,
			wrapAlgorithmID: CSSMAlgorithm.none,
			wrapMode: CSSMEncryptMode.none,
			reserved: 0
		)
	}

	public static func privateKey(keySizeInBits: UInt32) -> Self {
		var header: Self = itemKey()
		header.algorithmID = CSSMAlgorithm.rsa
		header.keyClass = .private
		header.logicalKeySizeInBits = keySizeInBits
		header.keyAttr = CSSMKeyAttr.permanent
			| CSSMKeyAttr.sensitive
			| CSSMKeyAttr.extractable
			| CSSMKeyAttr.alwaysSensitive
		header.keyUsage = CSSMKeyUsage.any
		return header
	}

	public static func parse(_ data: Data) throws -> Self {
		let bytes: [UInt8] = Array(data)
		guard bytes.count >= byteLength else {
			throw KeychainError.crypto("key header is truncated")
		}
		return Self(
			headerVersion: readBE32(bytes, at: 0),
			cspID: try CSSMGuid.parse(Data(bytes[4..<20])),
			blobType: KeyBlobType(rawValue: readBE32(bytes, at: 20)),
			format: readBE32(bytes, at: 24),
			algorithmID: readBE32(bytes, at: 28),
			keyClass: KeyClass(rawValue: readBE32(bytes, at: 32)),
			logicalKeySizeInBits: readBE32(bytes, at: 36),
			keyAttr: readBE32(bytes, at: 40),
			keyUsage: readBE32(bytes, at: 44),
			startDate: CSSMDate(bytes: Array(bytes[48..<56])),
			endDate: CSSMDate(bytes: Array(bytes[56..<64])),
			wrapAlgorithmID: readBE32(bytes, at: 64),
			wrapMode: readBE32(bytes, at: 68),
			reserved: readBE32(bytes, at: 72)
		)
	}

	public func write(to output: inout Data) {
		appendBE32(headerVersion, to: &output)
		cspID.write(to: &output)
		appendBE32(blobType.rawValue, to: &output)
		appendBE32(format, to: &output)
		appendBE32(algorithmID, to: &output)
		appendBE32(keyClass.rawValue, to: &output)
		appendBE32(logicalKeySizeInBits, to: &output)
		appendBE32(keyAttr, to: &output)
		appendBE32(keyUsage, to: &output)
		output.append(contentsOf: startDate.bytes)
		output.append(contentsOf: endDate.bytes)
		appendBE32(wrapAlgorithmID, to: &output)
		appendBE32(wrapMode, to: &output)
		appendBE32(reserved, to: &output)
	}

	public func toData() -> Data {
		var output: Data = .init(capacity: Self.byteLength)
		write(to: &output)
		return output
	}
}

// MARK: - WrappedKeyFields

/// `KeyBlob::WrappedFields`: 16 bytes describing how the key payload was wrapped.
public struct WrappedKeyFields: Sendable, Hashable {
	public static let byteLength: Int = 16

	public var blobType: UInt32
	public var blobFormat: UInt32
	public var wrapAlgorithm: UInt32
	public var wrapMode: UInt32

	public init(
		blobType: UInt32,
		blobFormat: UInt32,
		wrapAlgorithm: UInt32,
		wrapMode: UInt32
	) {
		self.blobType = blobType
		self.blobFormat = blobFormat
		self.wrapAlgorithm = wrapAlgorithm
		self.wrapMode = wrapMode
	}

	public static func itemKey() -> Self {
		Self(
			blobType: 3,
			blobFormat: CSSMKeyFormat.appleCustom,
			wrapAlgorithm: CSSMAlgorithm.tripleDES3Key,
			wrapMode: CSSMEncryptMode.cbcPadIV8
		)
	}

	public static func parse(_ data: Data) throws -> Self {
		let bytes: [UInt8] = Array(data)
		guard bytes.count >= byteLength else {
			throw KeychainError.crypto("wrapped-key fields are truncated")
		}
		return Self(
			blobType: readBE32(bytes, at: 0),
			blobFormat: readBE32(bytes, at: 4),
			wrapAlgorithm: readBE32(bytes, at: 8),
			wrapMode: readBE32(bytes, at: 12)
		)
	}

	public func write(to output: inout Data) {
		appendBE32(blobType, to: &output)
		appendBE32(blobFormat, to: &output)
		appendBE32(wrapAlgorithm, to: &output)
		appendBE32(wrapMode, to: &output)
	}
}

// MARK: - Big-endian helpers

internal func readBE32(_ bytes: [UInt8], at offset: Int) -> UInt32 {
	(UInt32(bytes[offset]) << 24)
	| (UInt32(bytes[offset + 1]) << 16)
	| (UInt32(bytes[offset + 2]) << 8)
	| UInt32(bytes[offset + 3])
}

internal func appendBE32(_ value: UInt32, to output: inout Data) {
	var bigEndian: UInt32 = value.bigEndian
	withUnsafeBytes(of: &bigEndian) { output.append(contentsOf: $0) }
}

internal func appendBE16(_ value: UInt16, to output: inout Data) {
	var bigEndian: UInt16 = value.bigEndian
	withUnsafeBytes(of: &bigEndian) { output.append(contentsOf: $0) }
}
