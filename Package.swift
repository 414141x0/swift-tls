// swift-tools-version: 6.2
// swift-tls — Pure Embedded Swift TLS 1.3 & QUIC TLS Stack
// Layered into:
//   - TLSTypes (zero-dependency TLS protocol vocabulary shared by Stream TLS, DTLS, and QUIC)
//   - TLSCore  (pure sans-I/O RFC 8446 Client + Server + Hybrid PQ + QUIC TLS: zero sockets/I/O)
//   - TLS      (POSIX TCP adapter + HTTP/1.1 client over TLSCore, CTLSNet, ByteCodecs, SIMDKit)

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
    name: "swift-tls",
    platforms: [.macOS(.v15), .iOS(.v18)],
    products: [
        .library(name: "TLSTypes", targets: ["TLSTypes"]),
        .library(name: "TLSCore", targets: ["TLSCore"]),
        .library(name: "TLS", targets: ["TLS"]),
        .executable(name: "TLSLiveTest", targets: ["TLSLiveTest"]),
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
            name: "TLSCore",
            dependencies: [
                "TLSTypes",
                .product(name: "CryptoCore", package: "swift-cryptography"),
                .product(name: "CryptoX509", package: "swift-cryptography"),
            ],
            swiftSettings: embeddedSettings
        ),
        .target(
            name: "TLS",
            dependencies: [
                "TLSTypes",
                "TLSCore",
                "CTLSNet",
                .product(name: "ASN1", package: "swift-cryptography"),
                .product(name: "CryptoCore", package: "swift-cryptography"),
                .product(name: "CryptoX509", package: "swift-cryptography"),
                .product(name: "ByteCodecs", package: "swift-cg"),
                .product(name: "SIMDKit", package: "swift-simd"),
            ],
            swiftSettings: embeddedSettings
        ),
        .executableTarget(
            name: "TLSLiveTest",
            dependencies: [
                "TLSTypes",
                "TLSCore",
                "TLS",
                .product(name: "ByteCodecs", package: "swift-cg"),
            ],
            swiftSettings: embeddedSettings
        ),
    ]
)
