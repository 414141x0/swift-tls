#!/bin/zsh
# Pure Embedded Swift build & verification for swift-tls (macOS + iOS arm64).
# Proves:
#   - TLSTypes compiles with ZERO dependencies!
#   - TLSCore compiles PURE SANS-I/O (TLSTypes + CryptoCore + CryptoX509 only: NO CTLSNet, NO ByteCodecs, NO SIMDKit!)
#   - TLS + TLSLiveTest verify RFC 9001 QUIC v1 keys, Client <-> Server X25519MLKEM768 PQ handshake
#     with capability suspension & zero-alloc MutableSpan records, and live internet TLS 1.3!
set -euo pipefail

root=${0:A:h:h}
ws=${root:h}
TC="${SWIFT_TOOLCHAIN:-$HOME/Library/Developer/Toolchains/swift-DEVELOPMENT-SNAPSHOT-2026-08-21-a.xctoolchain/usr}"
ld="/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/ld"
mac_sdk="/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk"
ios_sdk="/Applications/Xcode.app/Contents/Developer/Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS.sdk"

out="$root/.build/embedded"
mkdir -p "$out/macos" "$out/ios"

crypto_mac="$ws/swift-cryptography/.build/embedded/macos"
crypto_ios="$ws/swift-cryptography/.build/embedded/ios"
deps_mac="$out/macos"
deps_ios="$out/ios"

print "=== Building PackedBits + ByteCodecs (macos Embedded Swift) ==="
"$TC/bin/swiftc" -O -wmo -swift-version 6 -enable-experimental-feature Embedded -enable-experimental-feature Lifetimes -enable-experimental-feature SafeInteropWrappers -strict-memory-safety -Xfrontend -sil-verify-none -target arm64-apple-macos27.0 -sdk "$mac_sdk" -package-name swift_cg -parse-as-library -suppress-warnings \
    -module-name PackedBits -emit-module -emit-module-path "$out/macos/PackedBits.swiftmodule" \
    -emit-object -o "$out/macos/PackedBits.o" "$ws/swift-cg/Sources/PackedBits"/*.swift
"$TC/bin/swiftc" -O -wmo -swift-version 6 -enable-experimental-feature Embedded -enable-experimental-feature Lifetimes -enable-experimental-feature SafeInteropWrappers -strict-memory-safety -Xfrontend -sil-verify-none -target arm64-apple-macos27.0 -sdk "$mac_sdk" -package-name swift_cg -I "$out/macos" -I "$crypto_mac" -I "$ws/Masthain/.build/embedded/macos" -parse-as-library -suppress-warnings \
    -module-name ByteCodecs -emit-module -emit-module-path "$out/macos/ByteCodecs.swiftmodule" \
    -emit-object -o "$out/macos/ByteCodecs.o" "$ws/swift-cg/Sources/ByteCodecs"/*.swift

print "=== Building PackedBits + ByteCodecs (ios Embedded Swift) ==="
"$TC/bin/swiftc" -O -wmo -swift-version 6 -enable-experimental-feature Embedded -enable-experimental-feature Lifetimes -enable-experimental-feature SafeInteropWrappers -strict-memory-safety -Xfrontend -sil-verify-none -target arm64-apple-ios27.0 -Xfrontend -target-cpu -Xfrontend apple-a15 -sdk "$ios_sdk" -package-name swift_cg -parse-as-library -suppress-warnings \
    -module-name PackedBits -emit-module -emit-module-path "$out/ios/PackedBits.swiftmodule" \
    -emit-object -o "$out/ios/PackedBits.o" "$ws/swift-cg/Sources/PackedBits"/*.swift
"$TC/bin/swiftc" -O -wmo -swift-version 6 -enable-experimental-feature Embedded -enable-experimental-feature Lifetimes -enable-experimental-feature SafeInteropWrappers -strict-memory-safety -Xfrontend -sil-verify-none -target arm64-apple-ios27.0 -Xfrontend -target-cpu -Xfrontend apple-a15 -sdk "$ios_sdk" -package-name swift_cg -I "$out/ios" -I "$crypto_ios" -I "$ws/Masthain/.build/embedded/ios" -parse-as-library -suppress-warnings \
    -module-name ByteCodecs -emit-module -emit-module-path "$out/ios/ByteCodecs.swiftmodule" \
    -emit-object -o "$out/ios/ByteCodecs.o" "$ws/swift-cg/Sources/ByteCodecs"/*.swift

base_flags=(
    -O -wmo -swift-version 6
    -enable-experimental-feature Embedded
    -enable-experimental-feature Lifetimes
    -enable-experimental-feature SafeInteropWrappers
    -strict-memory-safety
    -warnings-as-errors
    -Xfrontend -sil-verify-none
    -enable-upcoming-feature InternalImportsByDefault
    -enable-upcoming-feature NonisolatedNonsendingByDefault
)

core_flags=(
    "${base_flags[@]}"
    -I "$ws/swift-cryptography/Sources/CTimingSafe/include"
)

transport_flags=(
    "${core_flags[@]}"
    -I "$root/Sources/CTLSNet/include"
)

print "=== Building TLSTypes (macos Embedded Swift, ZERO dependencies) ==="
"$TC/bin/swiftc" "${base_flags[@]}" -target arm64-apple-macos27.0 -sdk "$mac_sdk" \
    -parse-as-library \
    -module-name TLSTypes -emit-module -emit-module-path "$out/macos/TLSTypes.swiftmodule" \
    -emit-object -o "$out/macos/TLSTypes.o" "$root"/Sources/TLSTypes/*.swift
print "TLSTypes (macos): ok ($(stat -f %z "$out/macos/TLSTypes.o") bytes)"

print "=== Building TLSCore (macos Embedded Swift, PURE SANS-I/O: no CTLSNet, no ByteCodecs) ==="
"$TC/bin/swiftc" "${core_flags[@]}" -target arm64-apple-macos27.0 -sdk "$mac_sdk" \
    -I "$out/macos" -I "$crypto_mac" -parse-as-library \
    -module-name TLSCore -emit-module -emit-module-path "$out/macos/TLSCore.swiftmodule" \
    -emit-object -o "$out/macos/TLSCore.o" "$root"/Sources/TLSCore/*.swift
print "TLSCore (macos): ok ($(stat -f %z "$out/macos/TLSCore.o") bytes)"

print "=== Building TLS (macos Embedded Swift, POSIX transport + HTTPS + WebSocket) ==="
"$TC/bin/swiftc" "${transport_flags[@]}" -target arm64-apple-macos27.0 -sdk "$mac_sdk" \
    -I "$out/macos" -I "$crypto_mac" -I "$deps_mac" -I "$ws/Masthain/.build/embedded/macos" -parse-as-library \
    -module-name TLS -emit-module -emit-module-path "$out/macos/TLS.swiftmodule" \
    -emit-object -o "$out/macos/TLS.o" "$root"/Sources/TLS/*.swift
print "TLS (macos): ok ($(stat -f %z "$out/macos/TLS.o") bytes)"

print "=== Building & Running TLSLiveTest (pure Embedded Swift, ZERO curl, ZERO URLSession) ==="
"$TC/bin/swiftc" "${transport_flags[@]}" -target arm64-apple-macos27.0 -sdk "$mac_sdk" \
    -I "$out/macos" -I "$crypto_mac" -I "$deps_mac" -I "$ws/Masthain/.build/embedded/macos" -parse-as-library \
    -module-name TLSLiveTest -emit-object -o "$out/macos/TLSLiveTest.o" \
    "$root/Sources/TLSLiveTest/Main.swift"

"$TC/bin/clang" -target arm64-apple-macos27.0 -isysroot "$mac_sdk" -fuse-ld="$ld" \
    "$out/macos/TLSTypes.o" "$out/macos/TLSCore.o" "$out/macos/TLS.o" "$out/macos/TLSLiveTest.o" \
    "$crypto_mac/SIMDKit.o" "$crypto_mac/NetTypes.o" "$crypto_mac/ASN1.o" \
    "$crypto_mac/CryptoCore.o" "$crypto_mac/CryptoX509.o" \
    "$deps_mac/PackedBits.o" "$deps_mac/ByteCodecs.o" \
    "$ws/Masthain/.build/embedded/macos/Raster.o" \
    "$TC/lib/swift/embedded/arm64-apple-macos/libswiftUnicodeDataTables.a" \
    -Wl,-dead_strip -Wl,-dead_strip_dylibs -Wl,-x -Wl,-no_exported_symbols \
    -o "$out/macos/TLSLiveTest"

"$out/macos/TLSLiveTest"
print "TLSLiveTest binary size: $(stat -f %z "$out/macos/TLSLiveTest") bytes"
"$TC/bin/llvm-objdump" --macho --dylibs-used "$out/macos/TLSLiveTest"

print "=== Building TLSTypes + TLSCore + TLS (ios arm64-apple-ios27.0 Embedded Swift) ==="
"$TC/bin/swiftc" "${base_flags[@]}" -target arm64-apple-ios27.0 -Xfrontend -target-cpu -Xfrontend apple-a15 \
    -sdk "$ios_sdk" -parse-as-library \
    -module-name TLSTypes -emit-module -emit-module-path "$out/ios/TLSTypes.swiftmodule" \
    -emit-object -o "$out/ios/TLSTypes.o" "$root"/Sources/TLSTypes/*.swift
print "TLSTypes (ios): ok ($(stat -f %z "$out/ios/TLSTypes.o") bytes)"

"$TC/bin/swiftc" "${core_flags[@]}" -target arm64-apple-ios27.0 -Xfrontend -target-cpu -Xfrontend apple-a15 \
    -sdk "$ios_sdk" -I "$out/ios" -I "$crypto_ios" -parse-as-library \
    -module-name TLSCore -emit-module -emit-module-path "$out/ios/TLSCore.swiftmodule" \
    -emit-object -o "$out/ios/TLSCore.o" "$root"/Sources/TLSCore/*.swift
print "TLSCore (ios): ok ($(stat -f %z "$out/ios/TLSCore.o") bytes)"

"$TC/bin/swiftc" "${transport_flags[@]}" -target arm64-apple-ios27.0 -Xfrontend -target-cpu -Xfrontend apple-a15 \
    -sdk "$ios_sdk" -I "$out/ios" -I "$crypto_ios" -I "$deps_ios" -I "$ws/Masthain/.build/embedded/ios" -parse-as-library \
    -module-name TLS -emit-module -emit-module-path "$out/ios/TLS.swiftmodule" \
    -emit-object -o "$out/ios/TLS.o" "$root"/Sources/TLS/*.swift
print "TLS (ios): ok ($(stat -f %z "$out/ios/TLS.o") bytes)"
