#!/bin/sh
# eiliash iSH build: x86_64-unknown-linux-musl, fully static.
# Toolchain: rustup musl target + clang/llvm wrappers in ~/workspace/tools/musl/bin
# (musl.cc's own gcc binaries are 32-bit and segfault on this VM; the sysroot
# headers/libs from that tarball are what the wrappers use).
set -e
cd "$(dirname "$0")"
export PATH="$HOME/.cargo/bin:$HOME/workspace/tools/musl/bin:$PATH"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="$HOME/workspace/tools/musl/bin/x86_64-linux-musl-cc"
export CC_x86_64_unknown_linux_musl="$HOME/workspace/tools/musl/bin/x86_64-linux-musl-cc"
export CXX_x86_64_unknown_linux_musl="$HOME/workspace/tools/musl/bin/x86_64-linux-musl-c++"
export AR_x86_64_unknown_linux_musl="llvm-ar-18"
cargo build --release --target x86_64-unknown-linux-musl "$@"
