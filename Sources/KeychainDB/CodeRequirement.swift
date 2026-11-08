import Foundation

// MARK: - CodeRequirement

/// Designated requirement extraction and validation for trusted-application ACL entries.
public enum CodeRequirement {
	private static let requirementMagic: [UInt8] = [0xfa, 0xde, 0x0c, 0x00]
	private static let requirementsSetMagic: UInt32 = 0xfade_0c01
	private static let superBlobMagic: UInt32 = 0xfade_0cc0
	private static let requirementsSlot: UInt32 = 0x0000_0002
	private static let designatedRequirementType: UInt32 = 3

	private static let fatMagic: UInt32 = 0xcafe_babe
	private static let fatMagic64: UInt32 = 0xcafe_babf
	private static let mhMagic64LE: UInt32 = 0xfeed_facf
	private static let mhMagicLE: UInt32 = 0xfeed_face
	private static let lcCodeSignature: UInt32 = 0x1d

	/// Build a `TrustedApplication` from an already-compiled requirement blob (`csreq -b`).
	public static func fromBlob(
		path: String,
		requirement: Data
	) throws -> TrustedApplication {
		let bytes: [UInt8] = Array(requirement)
		guard bytes.count >= 8, Array(bytes[0..<4]) == requirementMagic else {
			throw KeychainError.other("a designated requirement must begin with the 0xfade0c00 magic")
		}
		let declared: Int = Int(readBE32(bytes, at: 4))
		guard declared == bytes.count else {
			throw KeychainError.other("requirement declares \(declared) bytes but is \(bytes.count)")
		}
		return TrustedApplication(path: path, requirement: requirement)
	}

	/// Extract the designated requirement directly from a signed Mach-O or universal binary's code signature.
	public static func forApplication(at url: URL) throws -> TrustedApplication {
		let data: Data
		do {
			data = try Data(contentsOf: url)
		} catch {
			throw KeychainError.io(context: "could not read \(url.path)", reason: error.localizedDescription)
		}

		let bytes: [UInt8] = Array(data)
		let slices: [Range<Int>] = try machOSlices(in: bytes, path: url.path)
		for slice in slices {
			if let requirement = extractDesignatedRequirement(in: bytes, slice: slice) {
				return try fromBlob(path: url.path, requirement: requirement)
			}
		}
		throw KeychainError.other("\(url.path) has no designated requirement; it may be unsigned")
	}

	private static func machOSlices(in bytes: [UInt8], path: String) throws -> [Range<Int>] {
		guard bytes.count >= 8 else {
			throw KeychainError.other("\(path) is not a Mach-O image")
		}
		let magicBE: UInt32 = readBE32(bytes, at: 0)
		if magicBE == fatMagic {
			let archCount: Int = Int(readBE32(bytes, at: 4))
			var slices: [Range<Int>] = []
			for index in 0..<archCount {
				let entryOffset: Int = 8 + index * 20
				guard entryOffset + 20 <= bytes.count else { break }
				let sliceOffset: Int = Int(readBE32(bytes, at: entryOffset + 8))
				let sliceSize: Int = Int(readBE32(bytes, at: entryOffset + 12))
				guard sliceOffset + sliceSize <= bytes.count else { continue }
				slices.append(sliceOffset..<(sliceOffset + sliceSize))
			}
			return slices
		}
		if magicBE == fatMagic64 {
			let archCount: Int = Int(readBE32(bytes, at: 4))
			var slices: [Range<Int>] = []
			for index in 0..<archCount {
				let entryOffset: Int = 8 + index * 32
				guard entryOffset + 32 <= bytes.count else { break }
				let sliceOffset: Int = Int(readBE64(bytes, at: entryOffset + 8))
				let sliceSize: Int = Int(readBE64(bytes, at: entryOffset + 16))
				guard sliceOffset + sliceSize <= bytes.count else { continue }
				slices.append(sliceOffset..<(sliceOffset + sliceSize))
			}
			return slices
		}

		let magicLE: UInt32 = readLE32(bytes, at: 0)
		if magicLE == mhMagic64LE || magicLE == mhMagicLE {
			return [0..<bytes.count]
		}
		throw KeychainError.other("\(path) is not a Mach-O image")
	}

	private static func extractDesignatedRequirement(
		in bytes: [UInt8],
		slice: Range<Int>
	) -> Data? {
		let base: Int = slice.lowerBound
		guard slice.count >= 32 else { return nil }
		let magicLE: UInt32 = readLE32(bytes, at: base)
		let headerSize: Int
		if magicLE == mhMagic64LE {
			headerSize = 32
		} else if magicLE == mhMagicLE {
			headerSize = 28
		} else {
			return nil
		}

		let commandCount: Int = Int(readLE32(bytes, at: base + 16))
		var offset: Int = base + headerSize
		for _ in 0..<commandCount {
			guard offset + 8 <= slice.upperBound else { break }
			let cmd: UInt32 = readLE32(bytes, at: offset)
			let cmdSize: Int = Int(readLE32(bytes, at: offset + 4))
			guard cmdSize >= 8, offset + cmdSize <= slice.upperBound else { break }
			if cmd == lcCodeSignature, cmdSize >= 16 {
				let dataOffset: Int = Int(readLE32(bytes, at: offset + 8))
				let dataSize: Int = Int(readLE32(bytes, at: offset + 12))
				let sigStart: Int = base + dataOffset
				let sigEnd: Int = sigStart + dataSize
				guard sigEnd <= slice.upperBound else { return nil }
				return parseSuperBlob(in: bytes, range: sigStart..<sigEnd)
			}
			offset += cmdSize
		}
		return nil
	}

	private static func parseSuperBlob(in bytes: [UInt8], range: Range<Int>) -> Data? {
		let base: Int = range.lowerBound
		guard range.count >= 12, readBE32(bytes, at: base) == superBlobMagic else { return nil }
		let blobCount: Int = Int(readBE32(bytes, at: base + 8))
		for index in 0..<blobCount {
			let entryOffset: Int = base + 12 + index * 8
			guard entryOffset + 8 <= range.upperBound else { break }
			let slotType: UInt32 = readBE32(bytes, at: entryOffset)
			let slotOffset: Int = Int(readBE32(bytes, at: entryOffset + 4))
			if slotType == requirementsSlot {
				return parseRequirementsSet(in: bytes, at: base + slotOffset, limit: range.upperBound)
			}
		}
		return nil
	}

	private static func parseRequirementsSet(in bytes: [UInt8], at base: Int, limit: Int) -> Data? {
		guard base + 12 <= limit, readBE32(bytes, at: base) == requirementsSetMagic else { return nil }
		let count: Int = Int(readBE32(bytes, at: base + 8))
		for index in 0..<count {
			let entryOffset: Int = base + 12 + index * 8
			guard entryOffset + 8 <= limit else { break }
			let reqType: UInt32 = readBE32(bytes, at: entryOffset)
			let reqOffset: Int = Int(readBE32(bytes, at: entryOffset + 4))
			if reqType == designatedRequirementType {
				let start: Int = base + reqOffset
				guard start + 8 <= limit else { return nil }
				let length: Int = Int(readBE32(bytes, at: start + 4))
				guard start + length <= limit else { return nil }
				return Data(bytes[start..<(start + length)])
			}
		}
		return nil
	}

	private static func readLE32(_ bytes: [UInt8], at offset: Int) -> UInt32 {
		UInt32(bytes[offset])
		| (UInt32(bytes[offset + 1]) << 8)
		| (UInt32(bytes[offset + 2]) << 16)
		| (UInt32(bytes[offset + 3]) << 24)
	}

	private static func readBE64(_ bytes: [UInt8], at offset: Int) -> UInt64 {
		(UInt64(readBE32(bytes, at: offset)) << 32) | UInt64(readBE32(bytes, at: offset + 4))
	}
}
