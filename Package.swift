// swift-tools-version: 6.2
// swift-tls13 — Pure Embedded Swift TLS 1.3 & QUIC TLS Stack
// Layered into:
//   - TLSTypes  (zero-dependency TLS protocol vocabulary shared by Stream TLS, DTLS, and QUIC)
//   - TLS13Core (pure sans-I/O RFC 8446 Client + Server + Hybrid PQ + QUIC TLS: zero sockets/I/O)
//   - TLS13     (POSIX TCP adapter + HTTP/1.1 client over TLS13Core, CTLSNet, ByteCodecs, SIMDKit)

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
        .library(name: "TLSTypes", targets: ["TLSTypes"]),
        .library(name: "TLS13Core", targets: ["TLS13Core"]),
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
            name: "TLSTypes",
            swiftSettings: embeddedSettings
        ),
        .target(
            name: "TLS13Core",
            dependencies: [
                "TLSTypes",
                .product(name: "CryptoCore", package: "swift-cryptography"),
                .product(name: "CryptoX509", package: "swift-cryptography"),
            ],
            swiftSettings: embeddedSettings
        ),
        .target(
            name: "TLS13",
            dependencies: [
                "TLSTypes",
                "TLS13Core",
                "CTLSNet",
                .product(name: "CryptoX509", package: "swift-cryptography"),
                .product(name: "ByteCodecs", package: "swift-cg"),
                .product(name: "SIMDKit", package: "swift-simd"),
            ],
            swiftSettings: embeddedSettings
        ),
        .executableTarget(
            name: "TLS13LiveTest",
            dependencies: ["TLSTypes", "TLS13Core", "TLS13"],
            swiftSettings: embeddedSettings
        ),
    ]
)
