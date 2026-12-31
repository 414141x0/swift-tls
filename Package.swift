// swift-tools-version: 6.4

import PackageDescription

let embeddedSettings: [SwiftSetting] = [
    .enableExperimentalFeature("Lifetimes"),
    .enableExperimentalFeature("SafeInteropWrappers"),
    .strictMemorySafety(),
    .enableUpcomingFeature("InternalImportsByDefault"),
    .enableUpcomingFeature("NonisolatedNonsendingByDefault"),
]

let package = Package(
    name: "swift-tls",
    platforms: [.macOS("27.0"), .iOS("27.0"), .tvOS("27.0"), .visionOS("27.0")],
    products: [
        .library(name: "TLSTypes", targets: ["TLSTypes"]),
        .library(name: "TLSCore", targets: ["TLSCore"]),
        .library(name: "TLS", targets: ["TLS"]),
    ],
    dependencies: [
        .package(url: "https://github.com/414141x0/swift-cryptography.git", .upToNextMinor(from: "0.1.2")),
        .package(url: "https://github.com/414141x0/swift-cg.git", .upToNextMinor(from: "0.4.4")),
        .package(url: "https://github.com/414141x0/swift-simd.git", from: "0.6.3"),
    ],
    targets: [
        // Only a header, so there is nothing to build.
        .systemLibrary(name: "CTLSNet", path: "Sources/CTLSNet/include"),
        .target(
            name: "TLSTypes",
            swiftSettings: embeddedSettings
        ),
        .target(
            name: "TLSCore",
            dependencies: [
                "TLSTypes",
                .product(name: "NetTypes", package: "swift-cryptography"),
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
                .product(name: "NetTypes", package: "swift-cryptography"),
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
        .testTarget(
            name: "TLSTests",
            dependencies: ["TLSTypes", "TLSCore", "TLS", "CTLSNet", .product(name: "CryptoCore", package: "swift-cryptography"), .product(name: "ASN1", package: "swift-cryptography"), .product(name: "CryptoX509", package: "swift-cryptography"), .product(name: "ByteCodecs", package: "swift-cg")],
            swiftSettings: embeddedSettings
        ),
    ]
)
