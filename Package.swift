// swift-tools-version: 6.2

import PackageDescription

let package = Package(
	name: "swift-keychain-tools",
	platforms: [
		.macOS(.v15),
	],
	products: [
		.library(
			name: "KeychainTools",
			targets: [
				"KeychainDB",
				"ApplePasswordsHelper",
			]
		),
		.library(
			name: "KeychainDB",
			targets: ["KeychainDB"]
		),
		.library(
			name: "ApplePasswordsHelper",
			targets: ["ApplePasswordsHelper"]
		),
	],
	dependencies: [
		.package(
			url: "https://github.com/pointfreeco/swift-custom-dump.git",
			.upToNextMajor(from: "1.6.1")
		),
		.package(
			url: "https://github.com/pointfreeco/swift-dependencies.git",
			.upToNextMajor(from: "1.14.1")
		),
	],
	targets: [
		.target(
			name: "KeychainDB",
			dependencies: [
				.product(
					name: "Dependencies",
					package: "swift-dependencies"
				),
			]
		),
		.target(
			name: "ApplePasswordsHelper",
			dependencies: [
				.product(
					name: "Dependencies",
					package: "swift-dependencies"
				),
			]
		),
		.testTarget(
			name: "KeychainDBTests",
			dependencies: [
				.target(
					name: "KeychainDB",
					condition: nil
				),
				.product(
					name: "CustomDump",
					package: "swift-custom-dump"
				),
				.product(
					name: "DependenciesTestSupport",
					package: "swift-dependencies"
				),
			]
		),
		.testTarget(
			name: "ApplePasswordsHelperTests",
			dependencies: [
				.target(
					name: "ApplePasswordsHelper",
					condition: nil
				),
				.product(
					name: "CustomDump",
					package: "swift-custom-dump"
				),
				.product(
					name: "DependenciesTestSupport",
					package: "swift-dependencies"
				),
			]
		),
	]
)
