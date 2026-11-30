#!/bin/sh
# eiliash iSH build: i686-unknown-linux-musl, fully static, non-PIE (ET_EXEC).
# iSH executes 32-bit x86 binaries only; the x86_64 build (build.sh) can never
# run there (ENOEXEC, shell reads it as a script: 2026-11-30 field test).
# Toolchain: rustup musl target + clang/llvm wrappers in ~/workspace/tools/musl/bin
# (musl.cc's own gcc binaries are 32-bit and segfault on this VM; only the
# sysroot headers/libs from that tarball are used, clang does the compiling).
# relocation-model=static + -no-pie keep the output ET_EXEC instead of
# static-pie, whose loader shape iSH handles poorly.
set -e
cd "$(dirname "$0")"
export PATH="$HOME/.cargo/bin:$HOME/workspace/tools/musl/bin:$PATH"
export CARGO_TARGET_I686_UNKNOWN_LINUX_MUSL_LINKER="$HOME/workspace/tools/musl/bin/i686-linux-musl-cc"
export CC_i686_unknown_linux_musl="$HOME/workspace/tools/musl/bin/i686-linux-musl-cc"
export CXX_i686_unknown_linux_musl="$HOME/workspace/tools/musl/bin/i686-linux-musl-c++"
export AR_i686_unknown_linux_musl="llvm-ar-18"
export CARGO_TARGET_I686_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C relocation-model=static -C link-arg=-no-pie"
cargo build --release --target i686-unknown-linux-musl "$@"
