#!/bin/zsh
# Pure Embedded Swift build & live internet RFC 8446 TLS 1.3 test for swift-tls13 (macOS + iOS arm64).
# Proves TLS13Core compiles with ZERO socket/CTLSNet/ByteCodecs/SIMDKit imports!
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
deps_mac="$ws/Masthain/.build/embedded/macos"
deps_ios="$ws/Masthain/.build/embedded/ios"

core_flags=(
    -O -wmo -swift-version 6
    -enable-experimental-feature Embedded
    -enable-experimental-feature Lifetimes
    -enable-experimental-feature SafeInteropWrappers
    -strict-memory-safety
    -warnings-as-errors
    -Xfrontend -sil-verify-none
    -enable-upcoming-feature InternalImportsByDefault
    -enable-upcoming-feature NonisolatedNonsendingByDefault
    -I "$ws/swift-cryptography/Sources/CTimingSafe/include"
)

transport_flags=(
    "${core_flags[@]}"
    -I "$root/Sources/CTLSNet/include"
)

print "=== Building TLS13Core (macos Embedded Swift, PURE SANS-I/O: no CTLSNet, no ByteCodecs) ==="
"$TC/bin/swiftc" "${core_flags[@]}" -target arm64-apple-macos27.0 -sdk "$mac_sdk" \
    -I "$crypto_mac" -parse-as-library \
    -module-name TLS13Core -emit-module -emit-module-path "$out/macos/TLS13Core.swiftmodule" \
    -emit-object -o "$out/macos/TLS13Core.o" "$root"/Sources/TLS13Core/*.swift
print "TLS13Core (macos): ok ($(stat -f %z "$out/macos/TLS13Core.o") bytes)"

print "=== Building TLS13 (macos Embedded Swift, POSIX transport + HTTPS) ==="
"$TC/bin/swiftc" "${transport_flags[@]}" -target arm64-apple-macos27.0 -sdk "$mac_sdk" \
    -I "$out/macos" -I "$crypto_mac" -I "$deps_mac" -parse-as-library \
    -module-name TLS13 -emit-module -emit-module-path "$out/macos/TLS13.swiftmodule" \
    -emit-object -o "$out/macos/TLS13.o" "$root"/Sources/TLS13/*.swift
print "TLS13 (macos): ok ($(stat -f %z "$out/macos/TLS13.o") bytes)"

print "=== Building & Running TLS13LiveTest (pure Embedded Swift, ZERO curl, ZERO URLSession) ==="
"$TC/bin/swiftc" "${transport_flags[@]}" -target arm64-apple-macos27.0 -sdk "$mac_sdk" \
    -I "$out/macos" -I "$crypto_mac" -I "$deps_mac" -parse-as-library \
    -module-name TLS13LiveTest -emit-object -o "$out/macos/TLS13LiveTest.o" \
    "$root/Sources/TLS13LiveTest/Main.swift"

"$TC/bin/clang" -target arm64-apple-macos27.0 -isysroot "$mac_sdk" -fuse-ld="$ld" \
    "$out/macos/TLS13Core.o" "$out/macos/TLS13.o" "$out/macos/TLS13LiveTest.o" \
    "$crypto_mac/SIMDKit.o" "$crypto_mac/CryptoCore.o" "$crypto_mac/CryptoX509.o" \
    "$deps_mac/PackedBits.o" "$deps_mac/ByteCodecs.o" \
    "$TC/lib/swift/embedded/arm64-apple-macos/libswiftUnicodeDataTables.a" \
    -Wl,-dead_strip -Wl,-dead_strip_dylibs -Wl,-x -Wl,-no_exported_symbols \
    -o "$out/macos/TLS13LiveTest"

"$out/macos/TLS13LiveTest"
print "TLS13LiveTest binary size: $(stat -f %z "$out/macos/TLS13LiveTest") bytes"
"$TC/bin/llvm-objdump" --macho --dylibs-used "$out/macos/TLS13LiveTest"

print "=== Building TLS13Core + TLS13 (ios arm64-apple-ios27.0 Embedded Swift) ==="
"$TC/bin/swiftc" "${core_flags[@]}" -target arm64-apple-ios27.0 -Xfrontend -target-cpu -Xfrontend apple-a15 \
    -sdk "$ios_sdk" -I "$crypto_ios" -parse-as-library \
    -module-name TLS13Core -emit-module -emit-module-path "$out/ios/TLS13Core.swiftmodule" \
    -emit-object -o "$out/ios/TLS13Core.o" "$root"/Sources/TLS13Core/*.swift
print "TLS13Core (ios): ok ($(stat -f %z "$out/ios/TLS13Core.o") bytes)"

"$TC/bin/swiftc" "${transport_flags[@]}" -target arm64-apple-ios27.0 -Xfrontend -target-cpu -Xfrontend apple-a15 \
    -sdk "$ios_sdk" -I "$out/ios" -I "$crypto_ios" -I "$deps_ios" -parse-as-library \
    -module-name TLS13 -emit-module -emit-module-path "$out/ios/TLS13.swiftmodule" \
    -emit-object -o "$out/ios/TLS13.o" "$root"/Sources/TLS13/*.swift
print "TLS13 (ios): ok ($(stat -f %z "$out/ios/TLS13.o") bytes)"
