import Foundation

// MARK: - BigUInt

/// Arbitrary-precision unsigned integer using base-2^32 little-endian limbs.
///
/// Implemented locally to avoid pulling an unrelated third-party big-integer dependency
/// for the 3072-bit modular exponentiation required by SRP-6a.
public struct BigUInt: Sendable, Hashable, Comparable {
	public static func == (lhs: Self, rhs: Self) -> Bool {
		lhs.limbs == rhs.limbs
	}

	public static func < (lhs: Self, rhs: Self) -> Bool {
		if lhs.limbs.count != rhs.limbs.count {
			return lhs.limbs.count < rhs.limbs.count
		}
		for index in stride(from: lhs.limbs.count - 1, through: 0, by: -1) {
			if lhs.limbs[index] != rhs.limbs[index] {
				return lhs.limbs[index] < rhs.limbs[index]
			}
		}
		return false
	}

	/// Little-endian base-2^32 limbs, always normalized with no trailing zero limbs.
	internal var limbs: [UInt32]

	public static let zero: Self = .init(limbs: [])
	public static let one: Self = .init(limbs: [1])

	internal init(limbs: [UInt32]) {
		var trimmed: [UInt32] = limbs
		while trimmed.last == 0 {
			trimmed.removeLast()
		}
		self.limbs = trimmed
	}

	public init(_ value: UInt64) {
		if value == 0 {
			self.limbs = []
		} else {
			let low: UInt32 = UInt32(truncatingIfNeeded: value)
			let high: UInt32 = UInt32(truncatingIfNeeded: value >> 32)
			self.limbs = high == 0 ? [low] : [low, high]
		}
	}

	public init(bigEndianBytes data: Data) {
		let bytes: [UInt8] = Array(data)
		var start: Int = 0
		while start < bytes.count, bytes[start] == 0 {
			start += 1
		}
		guard start < bytes.count else {
			self.init(limbs: [])
			return
		}

		let significantCount: Int = bytes.count - start
		let limbCount: Int = (significantCount + 3) / 4
		var result: [UInt32] = []
		result.reserveCapacity(limbCount)

		var end: Int = bytes.count
		while end > start {
			let chunkStart: Int = max(start, end - 4)
			var limb: UInt32 = 0
			for index in chunkStart..<end {
				limb = (limb << 8) | UInt32(bytes[index])
			}
			result.append(limb)
			end = chunkStart
		}
		self.init(limbs: result)
	}

	public init?(hexString: String) {
		let cleaned: String = hexString.hasPrefix("0x") || hexString.hasPrefix("0X")
		? String(hexString.dropFirst(2))
		: hexString
		guard !cleaned.isEmpty else { return nil }

		let padded: String = cleaned.count.isMultiple(of: 2) ? cleaned : "0" + cleaned
		var bytes: [UInt8] = []
		bytes.reserveCapacity(padded.count / 2)

		var index: String.Index = padded.startIndex
		while index < padded.endIndex {
			let next: String.Index = padded.index(index, offsetBy: 2)
			guard let byte = UInt8(padded[index..<next], radix: 16) else { return nil }
			bytes.append(byte)
			index = next
		}
		self.init(bigEndianBytes: Data(bytes))
	}

	public var isZero: Bool { limbs.isEmpty }

	public var bitWidth: Int {
		guard let top = limbs.last else { return 0 }
		return (limbs.count - 1) * 32 + (32 - top.leadingZeroBitCount)
	}

	/// Minimal-length big-endian bytes matching `apw` and `apwh`.
	///
	/// Zero encodes as an empty buffer, not `[0x00]`.
	public var bigEndianBytes: Data {
		guard !limbs.isEmpty else { return Data() }

		var bytes: [UInt8] = []
		bytes.reserveCapacity(limbs.count * 4)

		let top: UInt32 = limbs[limbs.count - 1]
		let topBytes: [UInt8] = [
			UInt8((top >> 24) & 0xff),
			UInt8((top >> 16) & 0xff),
			UInt8((top >> 8) & 0xff),
			UInt8(top & 0xff),
		]
		var started: Bool = false
		for byte in topBytes {
			if byte != 0 || started {
				bytes.append(byte)
				started = true
			}
		}

		for index in stride(from: limbs.count - 2, through: 0, by: -1) {
			let limb: UInt32 = limbs[index]
			bytes.append(UInt8((limb >> 24) & 0xff))
			bytes.append(UInt8((limb >> 16) & 0xff))
			bytes.append(UInt8((limb >> 8) & 0xff))
			bytes.append(UInt8(limb & 0xff))
		}
		return Data(bytes)
	}

	public func bit(at index: Int) -> Bool {
		let limbIndex: Int = index / 32
		guard limbIndex < limbs.count else { return false }
		let shift: Int = index % 32
		return ((limbs[limbIndex] >> shift) & 1) != 0
	}

	public static func + (lhs: Self, rhs: Self) -> Self {
		let count: Int = max(lhs.limbs.count, rhs.limbs.count)
		var result: [UInt32] = []
		result.reserveCapacity(count + 1)

		var carry: UInt64 = 0
		for index in 0..<count {
			let left: UInt64 = index < lhs.limbs.count ? UInt64(lhs.limbs[index]) : 0
			let right: UInt64 = index < rhs.limbs.count ? UInt64(rhs.limbs[index]) : 0
			let sum: UInt64 = left + right + carry
			result.append(UInt32(truncatingIfNeeded: sum))
			carry = sum >> 32
		}
		if carry > 0 {
			result.append(UInt32(truncatingIfNeeded: carry))
		}
		return Self(limbs: result)
	}

	public static func - (lhs: Self, rhs: Self) -> Self {
		precondition(lhs >= rhs, "BigUInt subtraction underflow")
		var result: [UInt32] = []
		result.reserveCapacity(lhs.limbs.count)

		var borrow: UInt64 = 0
		for index in 0..<lhs.limbs.count {
			let left: UInt64 = UInt64(lhs.limbs[index])
			let right: UInt64 = (index < rhs.limbs.count ? UInt64(rhs.limbs[index]) : 0) + borrow
			if left >= right {
				result.append(UInt32(truncatingIfNeeded: left - right))
				borrow = 0
			} else {
				result.append(UInt32(truncatingIfNeeded: (1 << 32) + left - right))
				borrow = 1
			}
		}
		return Self(limbs: result)
	}

	public static func * (lhs: Self, rhs: Self) -> Self {
		guard !lhs.isZero, !rhs.isZero else { return .zero }

		var result: [UInt32] = Array(repeating: 0, count: lhs.limbs.count + rhs.limbs.count)
		for i in 0..<lhs.limbs.count {
			let left: UInt64 = UInt64(lhs.limbs[i])
			var carry: UInt64 = 0
			for j in 0..<rhs.limbs.count {
				let product: UInt64 = left * UInt64(rhs.limbs[j]) + UInt64(result[i + j]) + carry
				result[i + j] = UInt32(truncatingIfNeeded: product)
				carry = product >> 32
			}
			result[i + rhs.limbs.count] = UInt32(truncatingIfNeeded: carry)
		}
		return Self(limbs: result)
	}

	public static func / (lhs: Self, rhs: Self) -> Self {
		lhs.quotientAndRemainder(dividingBy: rhs).quotient
	}

	public static func % (lhs: Self, rhs: Self) -> Self {
		lhs.quotientAndRemainder(dividingBy: rhs).remainder
	}

	/// Knuth Algorithm D division on base-2^32 limbs.
	public func quotientAndRemainder(dividingBy divisor: Self) -> (quotient: Self, remainder: Self) {
		precondition(!divisor.isZero, "BigUInt division by zero")

		if self < divisor {
			return (.zero, self)
		}
		if divisor.limbs.count == 1 {
			return divideBySingleLimb(divisor.limbs[0])
		}

		let n: Int = divisor.limbs.count
		let m: Int = limbs.count - n

		// Normalize so the most significant bit of divisor's top limb is 1.
		let shift: Int = divisor.limbs[n - 1].leadingZeroBitCount
		let v: [UInt32] = Self.shiftLeftLimbs(divisor.limbs, by: shift)
		var u: [UInt32] = Self.shiftLeftLimbs(limbs, by: shift)
		if u.count == limbs.count {
			u.append(0)
		}

		let base: UInt64 = 1 << 32
		let vn1: UInt64 = UInt64(v[n - 1])
		let vn2: UInt64 = UInt64(v[n - 2])
		var q: [UInt32] = Array(repeating: 0, count: m + 1)

		for j in stride(from: m, through: 0, by: -1) {
			let dividendTop: UInt64 = (UInt64(u[j + n]) << 32) | UInt64(u[j + n - 1])
			var qhat: UInt64 = dividendTop / vn1
			var rhat: UInt64 = dividendTop % vn1

			while qhat >= base || qhat * vn2 > (rhat << 32) + UInt64(u[j + n - 2]) {
				qhat -= 1
				rhat += vn1
				if rhat >= base {
					break
				}
			}

			// Multiply and subtract qhat * v from u[j ... j + n].
			var borrow: Int64 = 0
			for i in 0..<n {
				let product: UInt64 = qhat * UInt64(v[i])
				let diff: Int64 = Int64(u[j + i]) - Int64(product & 0xffff_ffff) - borrow
				u[j + i] = UInt32(truncatingIfNeeded: diff)
				borrow = Int64(product >> 32) - (diff >> 32)
			}
			let finalDiff: Int64 = Int64(u[j + n]) - borrow
			u[j + n] = UInt32(truncatingIfNeeded: finalDiff)

			if finalDiff < 0 {
				qhat -= 1
				var carry: UInt64 = 0
				for i in 0..<n {
					let sum: UInt64 = UInt64(u[j + i]) + UInt64(v[i]) + carry
					u[j + i] = UInt32(truncatingIfNeeded: sum)
					carry = sum >> 32
				}
				u[j + n] = u[j + n] &+ UInt32(truncatingIfNeeded: carry)
			}
			q[j] = UInt32(truncatingIfNeeded: qhat)
		}

		let remainderLimbs: [UInt32] = Self.shiftRightLimbs(Array(u[0..<n]), by: shift)
		return (Self(limbs: q), Self(limbs: remainderLimbs))
	}

	/// Modular exponentiation: `(self ^ exponent) mod modulus`.
	public func modPow(_ exponent: Self, modulus: Self) -> Self {
		precondition(!modulus.isZero, "BigUInt modulus cannot be zero")
		if modulus == .one {
			return .zero
		}

		var result: Self = .one
		var base: Self = self % modulus
		let totalBits: Int = exponent.bitWidth

		for bitIndex in 0..<totalBits {
			if exponent.bit(at: bitIndex) {
				result = (result * base) % modulus
			}
			base = (base * base) % modulus
		}
		return result
	}

	private func divideBySingleLimb(_ divisor: UInt32) -> (quotient: Self, remainder: Self) {
		let d: UInt64 = UInt64(divisor)
		var quotient: [UInt32] = Array(repeating: 0, count: limbs.count)
		var remainder: UInt64 = 0

		for index in stride(from: limbs.count - 1, through: 0, by: -1) {
			let current: UInt64 = (remainder << 32) | UInt64(limbs[index])
			quotient[index] = UInt32(truncatingIfNeeded: current / d)
			remainder = current % d
		}
		return (Self(limbs: quotient), Self(remainder))
	}

	private static func shiftLeftLimbs(_ source: [UInt32], by shift: Int) -> [UInt32] {
		guard shift > 0, !source.isEmpty else { return source }
		var output: [UInt32] = []
		output.reserveCapacity(source.count + 1)
		var carry: UInt32 = 0
		for limb in source {
			output.append((limb << shift) | carry)
			carry = limb >> (32 - shift)
		}
		if carry != 0 {
			output.append(carry)
		}
		return output
	}

	private static func shiftRightLimbs(_ source: [UInt32], by shift: Int) -> [UInt32] {
		guard shift > 0, !source.isEmpty else { return source }
		var output: [UInt32] = Array(repeating: 0, count: source.count)
		var carry: UInt32 = 0
		for index in stride(from: source.count - 1, through: 0, by: -1) {
			let limb: UInt32 = source[index]
			output[index] = (limb >> shift) | carry
			carry = limb << (32 - shift)
		}
		return output
	}
}
