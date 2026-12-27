#!/bin/sh
# Builds the agent for both kinds of Mac as one file, which the hub hands out (hub/dist/).
# Needs both targets once: rustup target add aarch64-apple-darwin x86_64-apple-darwin
set -eu
cd "$(dirname "$0")"
PATH="$HOME/.cargo/bin:$PATH"
# The program goes to other people, so the paths of this machine stay out of it.
export RUSTFLAGS="--remap-path-prefix=$HOME=/build"
cargo build --release --quiet --target aarch64-apple-darwin --target x86_64-apple-darwin
mkdir -p ../hub/dist
out=../hub/dist/pingless-mac
lipo -create -output "$out" target/aarch64-apple-darwin/release/pingless target/x86_64-apple-darwin/release/pingless
codesign --force --sign - --identifier pingless "$out"
lipo -info "$out"
