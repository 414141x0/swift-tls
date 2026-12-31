#!/bin/zsh
# Compiles every module as Embedded Swift with strict memory safety and warnings as errors, checks that none of them says `unsafe`, and runs the
# test program without the standard runtime. That one talks to servers on the internet. Usage: Tools/audit.sh [path to swiftc] [ios]
set -eo pipefail
root=${0:A:h:h} swiftc=${1:-swiftc} out=$(mktemp -d) target=arm64-apple-macosx27.0 sdk=macosx
trap "rm -rf '$out'" EXIT
[[ $2 == ios ]] && target=arm64-apple-ios27.0 sdk=iphoneos
export SDKROOT=$(xcrun --sdk $sdk --show-sdk-path)
# The C part, with checks of bounds, memory that is cleared, and signed pointers.
for cpu in arm64 arm64e; do
    print '#include "tlsnet.h"' | xcrun clang -x c -target $cpu-apple-macos27.0 -std=c17 -O2 -fbounds-safety -ftrivial-auto-var-init=zero -fstack-protector-strong \
        -Wall -Wextra -Werror -Wno-unused-function -I $root/Sources/CTLSNet/include -c - -o $out/header.out
done
print "CTLSNet: ok"
flags=(-O -wmo -target $target -parse-as-library -swift-version 6 -enable-experimental-feature Embedded -enable-experimental-feature Lifetimes
       -enable-experimental-feature SafeInteropWrappers -strict-memory-safety -warnings-as-errors -I $out -package-name net -I $root/.build/checkouts/swift-cryptography/Sources/CTimingSafe/include -I $root/.build/checkouts/swift-sync/Sources/CSync/include -I $root/.build/checkouts/swift-parallel/Sources/CParallel -I $root/Sources/CTLSNet/include
       -enable-upcoming-feature InternalImportsByDefault -enable-upcoming-feature NonisolatedNonsendingByDefault)
failed=0
for m in Sync SIMDKit Parallel Raster NetTypes ASN1 CryptoCore CryptoX509 PackedBits ByteCodecs TLSTypes TLSCore TLS TLSLiveTest; do
    sources=($root/Sources/$m(N) $root/.build/checkouts/*/Sources/$m(N))
    # What swift-sync is made of, and nobody else may use. It has an audit of its own.
    special=(); [[ $m == Sync ]] && special=(-Xfrontend -target-cpu -Xfrontend apple-m1
        -enable-experimental-feature RawLayout -enable-experimental-feature StaticExclusiveOnly -enable-experimental-feature BuiltinModule -enable-experimental-feature Extern)
    if $swiftc $flags $special -module-name $m -emit-module -emit-module-path $out/$m.swiftmodule -emit-object -o $out/$m.o $sources[1]/**/*.swift 2> $out/log; then
        print "$m: ok ($(stat -f %z $out/$m.o) bytes)"
    else
        print "$m: FAILED"; grep -E "error:|warning:|Stack dump" -A3 $out/log | head -40 || tail -20 $out/log; failed=1
    fi
    # Comments may use the word.
    if [[ $m != Sync ]] && sed 's,//.*,,' $sources[1]/**/*.swift | grep -nE '(^|[^a-zA-Z])(unsafe|@safe|@unchecked)([^a-zA-Z]|$)|Unsafe[A-Z][a-zA-Z]*Pointer'; then
        print "$m: contains unsafe code"; failed=1
    fi
done
if [[ $failed == 0 && $sdk == macosx ]]; then
    xcrun clang -target $target -O2 -I $root/.build/checkouts/swift-sync/Sources/CSync/include -c $root/.build/checkouts/swift-sync/Sources/CSync/csync.c -o $out/csync.o
    libs=$(cd ${swiftc:A:h}/../lib/swift/embedded/arm64-apple-macos && pwd)
    # The part of swift-parallel that is linked never waits, but names the runtime that does.
    tables=($libs/libswiftUnicodeDataTables.a $libs/libswift_Concurrency*.a(N) $libs/libswiftEmbeddedPlatformMultiThreadedDarwin.a(N))
    xcrun clang -target $target $out/*.o $tables -Wl,-dead_strip -o $out/tests && $out/tests | tail -1 || failed=1
fi
exit $failed
