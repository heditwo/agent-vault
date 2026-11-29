#!/usr/bin/env bash
# Builds the iPhone app on Linux with xtool: the Rust core first, then the SwiftUI app.
#
#   ./build.sh            build xtool/AgentVault.app
#   ./build.sh run        build, sign, and install on the iPhone that is plugged in
set -euo pipefail
cd "$(dirname "$0")"

sdk_root="${XTOOL_SDK:-$HOME/.config/swiftpm/swift-sdks/darwin.artifactbundle}"
sdk="$sdk_root/Developer/Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS.sdk"
[[ -d "$sdk" ]] || { echo "No iOS SDK at $sdk. Run 'xtool sdk install <Xcode.xip>'." >&2; exit 1; }

# rustup's cargo has the aarch64-apple-ios target. A system cargo does not.
cargo="${CARGO:-$HOME/.cargo/bin/cargo}"
export SDKROOT="$sdk" IPHONEOS_DEPLOYMENT_TARGET=17.0
export CC_aarch64_apple_ios=clang AR_aarch64_apple_ios=llvm-ar
export CFLAGS_aarch64_apple_ios="-target arm64-apple-ios17.0 -isysroot $sdk"
# Some dependencies link a small dylib during the build. clang with lld can link for iOS.
export CARGO_TARGET_AARCH64_APPLE_IOS_LINKER=clang
export CARGO_TARGET_AARCH64_APPLE_IOS_RUSTFLAGS="-C link-arg=-target -C link-arg=arm64-apple-ios17.0 -C link-arg=-isysroot -C link-arg=$sdk -C link-arg=-fuse-ld=lld"
(cd core && "$cargo" +stable build --release --locked --target aarch64-apple-ios)

case "${1:-build}" in
  build) xtool dev build ;;
  run) xtool dev ;;
  *) echo "usage: $0 [build|run]" >&2; exit 2 ;;
esac
