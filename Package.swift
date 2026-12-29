// swift-tools-version: 6.2
// swift-tls13 — Pure Embedded Swift RFC 8446 TLS 1.3 & HTTP/1.1 Client
// Built exclusively on CryptoCore (swift-cryptography), ByteCodecs (swift-cg), SIMDKit (swift-simd), and POSIX libSystem.

import Foundation
import PackageDescription

let useLocalDeps = ProcessInfo.processInfo.environment["USE_LOCAL_DEPS"] != nil

let embeddedSettings: [SwiftSetting] = [
    .enableExperimentalFeature("Lifetimes"),
    .enableExperimentalFeature("SafeInteropWrappers"),
    .strictMemorySafety(),
    .enableUpcomingFeature("InternalImportsByDefault"),
    .enableUpcomingFeature("NonisolatedNonsendingByDefault"),
]

let package = Package(
    name: "swift-tls13",
    platforms: [.macOS(.v15), .iOS(.v18)],
    products: [
        .library(name: "TLS13", targets: ["TLS13"]),
        .executable(name: "TLS13LiveTest", targets: ["TLS13LiveTest"]),
    ],
    dependencies: useLocalDeps ? [
        .package(path: "../swift-cryptography"),
        .package(path: "../swift-cg"),
        .package(path: "../swift-simd"),
    ] : [
        .package(url: "https://github.com/414141x0/swift-cryptography.git", branch: "main"),
        .package(url: "https://github.com/414141x0/swift-cg.git", branch: "main"),
        .package(url: "https://github.com/414141x0/swift-simd.git", branch: "main"),
    ],
    targets: [
        .target(
            name: "CTLSNet",
            path: "Sources/CTLSNet",
            publicHeadersPath: "include"
        ),
        .target(
            name: "TLS13",
            dependencies: [
                "CTLSNet",
                .product(name: "CryptoCore", package: "swift-cryptography"),
                .product(name: "ByteCodecs", package: "swift-cg"),
                .product(name: "SIMDKit", package: "swift-simd"),
            ],
            swiftSettings: embeddedSettings
        ),
        .executableTarget(
            name: "TLS13LiveTest",
            dependencies: ["TLS13"],
            swiftSettings: embeddedSettings
        ),
    ]
)
