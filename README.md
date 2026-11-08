# swift-keychain-tools

[![SwiftPM 6.2](https://img.shields.io/badge/swiftpm-6.2-ED523F.svg?style=flat)](https://swift.org/download/) ![Platforms](https://img.shields.io/badge/Platforms-macOS_15-ED523F.svg?style=flat) [![@capture_context](https://img.shields.io/badge/contact-@capture__context-1DA1F2.svg?style=flat&logo=twitter)](https://twitter.com/\_capturecontext)

Programmatic Swift library for reading, editing, and creating macOS `.keychain-db` files directly and communicating with Apple's `PasswordManagerBrowserExtensionHelper` (iCloud Keychain / Apple Passwords).

Migrated from [`bryanmatteson/keychain-tools`](https://github.com/bryanmatteson/keychain-tools) with [`swift-dependencies`](https://github.com/pointfreeco/swift-dependencies) clients and no `Security.framework` dependency.

## Table of Contents

- [Motivation](#motivation)
- [Product and Modules](#product-and-modules)
- [Usage](#usage)
  - [KeychainDB](#keychaindb)
    - [Creating, querying, and updating items](#creating-querying-and-updating-items)
    - [Identities, ACLs, and settings](#identities-acls-and-settings)
    - [Locating keychains](#locating-keychains)
  - [ApplePasswordsHelper](#applepasswordshelper)
    - [Authenticating and reading passwords](#authenticating-and-reading-passwords)
    - [Running the Unix socket relay](#running-the-unix-socket-relay)
  - [Dependencies integration](#dependencies-integration)
- [Development](#development)
- [Installation](#installation)
- [License](#license)

## Motivation

Working with macOS keychains through `Security.framework` or `/usr/bin/security` requires going through `securityd`, interactive authorization prompts, and legacy C APIs that are hard to automate, inspect, or test in isolation. Similarly, Apple's iCloud Passwords helper speaks a binary-framed native messaging protocol wrapped in 3072-bit SRP-6a and asymmetric AES-128-GCM framing.

`swift-keychain-tools` exposes both layers as pure programmatic Swift modules with value-type models, deterministic error types, zeroizing secret storage (`SecretBytes`), and testable `swift-dependencies` clients.

## Product and Modules

This package exports three library products:

- **`KeychainTools`** contains both modules below.
- **`KeychainDB`** contains only the keychain file reader and writer.
- **`ApplePasswordsHelper`** contains only the helper client, for apps that talk to Apple Passwords without linking `KeychainDB`.

The modules:

- **[KeychainDB](./Sources/KeychainDB)** (migrated from `keychain-db`)

  Reads, queries, creates, edits, re-keys, verifies, and re-seals macOS `.keychain` and `.keychain-db` files directly on disk without `securityd` or `Security.framework`. Supports PBKDF2-HMAC-SHA1, 3DES-EDE3-CBC, Apple's two-pass reversed key wrapping, version-selected BSafe legacy HMAC (`0x100`) and standard HMAC-SHA1 (`0x101`/`0x200`), schema-driven attribute parsing, sorted index rebuilding, free-list preservation, ACL parsing and rewriting, Mach-O code requirement extraction, and DER/PEM/PKCS#12 identity import/export.

- **[ApplePasswordsHelper](./Sources/ApplePasswordsHelper)** (migrated from `apwh`)

  Client and Unix-domain-socket relay for `PasswordManagerBrowserExtensionHelper`. Implements RFC 5054 `G_3072` SRP-6a with SHA-256 and RFC 2945 proofs, asymmetric AES-128-GCM framing (`ciphertext || tag || iv` outbound, `iv || ciphertext || tag` inbound), 32-bit native-endian native-messaging framing, unsolicited push filtering, helper launch-constraint diagnostics, `0600` session/pending-auth storage, and `launchd` plist generation.

## Usage

### KeychainDB

#### Creating, querying, and updating items

```swift
import Foundation
import KeychainDB

// Create a new keychain and add a generic password.
var file: KeychainFile = try .create(password: "hunter2")
try file.addPassword(
	recordType: .genericPassword,
	item: NewItem(
		label: "GitHub Token",
		account: "alice",
		service: "github.com"
	),
	secret: Data("gh-token-abc".utf8)
)

let url: URL = URL(fileURLWithPath: "./demo.keychain-db")
try file.save(to: url)

// Reopen, unlock, query, and decrypt secrets.
var reopened: KeychainFile = try .open(at: url)
try reopened.unlock(password: "hunter2")

let matches: [Item] = try reopened.select(
	query: "class:generic account:alice service:github.com"
)
let secret: SecretBytes = try reopened.secret(for: matches[0])

// Edit metadata or secret, re-key the database, and save in place.
try reopened.updateItem(
	recordType: matches[0].recordType,
	recordNumber: matches[0].number,
	changes: ItemChanges(comment: "rotated"),
	secret: Data("gh-token-xyz".utf8)
)
try reopened.changePassword(old: "hunter2", new: "correct-horse")
try reopened.saveInPlace()
```

> [!NOTE]
>
> _Use `ItemRef` (`file.itemRef(for:)` / `file.resolveRef(_:)`) when referencing an item across separate operations. References embed the keychain's commit version and fail if the file changed in between._

#### Identities, ACLs, and settings

```swift
import Foundation
import KeychainDB

// Import a PKCS#12 or combined PEM identity.
let p12Data: Data = try Data(contentsOf: URL(fileURLWithPath: "./client.p12"))
let identity: PKCS12Identity = try PKCS12.decodeIdentity(p12Data, password: "export-pass")

let trustedApp: TrustedApplication = try CodeRequirement.forApplication(
	at: URL(fileURLWithPath: "/usr/bin/security")
)
let publicKeyHash: Data = try file.addIdentity(
	NewIdentity(
		certificate: identity.certificate,
		privateKey: identity.privateKey,
		label: identity.friendlyName,
		trustedApplications: [trustedApp]
	)
)

// Inspect or update keychain lock settings and verify integrity.
let currentSettings: KeychainSettings = try file.settings()
try file.setSettings(KeychainSettings(idleTimeout: 600, lockOnSleep: false))
let report: KeychainVerification = try file.verify()
```

> [!NOTE]
>
> _`SecretBytes` redacts its `debugDescription` (`"<SecretBytes: N bytes>"`) and zeroes its backing buffer with `memset_s` on deallocation._

#### Locating keychains

```swift
import Foundation
import KeychainDB

let locator: KeychainLocator = try .init(searchPaths: [
	FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Keychains"),
])

let systemURL: URL = locator.resolve("system")      // /Library/Keychains/System.keychain
let loginURL: URL = locator.resolve("login")        // ~/Library/Keychains/login.keychain-db
```

---

### ApplePasswordsHelper

#### Authenticating and reading passwords

```swift
import ApplePasswordsHelper

let paths: PasswordsPaths = try .fromEnvironment()
var client: PasswordsClient = try .open(paths: paths)

// Begin SRP-6a handshake (macOS displays a 6-digit pairing PIN).
try client.beginAuth()
try client.completeAuth(pin: "123456")

// Query encrypted credentials and one-time codes.
let names: DecryptedPayload = try client.loginNames(for: "example.com")
let logins: [PasswordRecord] = names.passwords

let creds: DecryptedPayload = try client.password(for: "example.com", loginName: "alice")
let otp: DecryptedPayload = try client.oneTimeCode(for: "example.com")
```

#### Running the Unix socket relay

`PasswordsRelayService` owns one `PasswordManagerBrowserExtensionHelper` child process and multiplexes clients over a Unix domain socket:

```swift
import ApplePasswordsHelper

let paths: PasswordsPaths = try .fromEnvironment()
let service: PasswordsRelayService = .init(config: ServiceConfig(paths: paths))
try service.start()
```

To check helper availability or generate a `launchd` LaunchAgent plist:

```swift
import ApplePasswordsHelper

let helperURL: URL = try HelperDiscovery.discoverHelper()
try HelperDiscovery.probeHelper(at: helperURL)

let plist: String = LaunchAgent.plistContents(
	executableURL: URL(fileURLWithPath: "/usr/local/bin/my-relay"),
	paths: paths
)
```

> [!NOTE]
>
> _On macOS 15+, Apple's `PasswordManagerBrowserExtensionHelper` ships with a parent-process launch constraint that restricts which binaries may spawn it directly. `HelperDiscovery.hasParentLaunchConstraint(at:)` and `HelperDiscovery.probeHelper(at:)` detect this condition before starting the relay._

---

### Dependencies integration

Both modules ship `swift-dependencies` clients (`KeychainDBClient` and `ApplePasswordsClient`) with `liveValue` and unimplemented `testValue` defaults:

```swift
import ApplePasswordsHelper
import Dependencies
import KeychainDB

struct VaultFeature {
	@Dependency(\.keychainDB) var keychainDB
	@Dependency(\.applePasswords) var applePasswords

	func inspect(at url: URL) throws -> KeychainInfo {
		let file: KeychainFile = try keychainDB.open(url)
		return try file.info()
	}

	func accounts(for domain: String) throws -> [ApplePasswordsHelper.PasswordRecord] {
		let paths: PasswordsPaths = try .fromEnvironment()
		return try applePasswords.loginNames(paths, domain, PasswordsTransport.defaultTimeout)
	}
}
```

Override only the endpoints a test exercises using `withDependencies`:

```swift
try withDependencies {
	$0.keychainDB.open = { _ in try KeychainFile.create(password: "test") }
	$0.applePasswords.loginNames = { _, _, _ in
		[ApplePasswordsHelper.PasswordRecord(username: "alice", sites: ["example.com"])]
	}
} operation: {
	// Exercise feature logic without touching disk or sockets.
}
```

## Development

Run the test suite (unit tests, upstream `apw` SRP/AES-GCM reference vectors, Unix-socket relay tests, and `/usr/bin/security` interop tests):

```sh
swift test
```

Public Swift module interface snapshots live in [`.agents/interfaces/macos`](./.agents/interfaces/macos) and can be regenerated with:

```sh
make swiftinterface platform=macos
```

## Installation

### Basic

You can add `swift-keychain-tools` to an Xcode project as a package dependency:

1. From the **File** menu, select **Swift Packages › Add Package Dependency…**
2. Enter the package repository URL (or select the local package directory).
3. Choose the `KeychainTools` product to link both modules to your target, or `KeychainDB` or `ApplePasswordsHelper` to link only one of them.

### Recommended

If you use SwiftPM for your project structure, add `swift-keychain-tools` to your `Package.swift`:

```swift
.package(
	url: "https://github.com/capturecontext/swift-keychain-tools.git",
	.upToNextMinor(from: "0.1.0")
)
```

Or as a local package:

```swift
.package(path: "../swift-keychain-tools")
```

Do not forget about target dependencies:

```swift
.product(
	name: "KeychainTools",
	package: "swift-keychain-tools"
)
```

Or, to link only one module, use its product, `KeychainDB` or `ApplePasswordsHelper`:

```swift
.product(
	name: "ApplePasswordsHelper",
	package: "swift-keychain-tools"
)
```

## License

This library is released under the MIT license. See [LICENSE](LICENSE) for details.

Derived from [`bryanmatteson/keychain-tools`](https://github.com/bryanmatteson/keychain-tools).
