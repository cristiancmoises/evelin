#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
#
# verify.sh — proves the release build is reproducible on this
# machine. Two clean builds with identical settings should
# yield byte-identical binaries.
#
# Usage:
#   bash verification/reproducibility/verify.sh
#
# Exit codes:
#   0 — all binaries reproduce identically
#   1 — at least one binary differs between builds
#   2 — build failure
#
# This is a *single-machine* reproducibility check. Multi-
# machine reproducibility requires running this script on
# at least two independent hosts and comparing the recorded
# SHA-256 manifests. The expected workflow is documented in
# verification/reproducibility/README.md.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

# Deterministic build flags. SOURCE_DATE_EPOCH and the workspace
# release profile (lto=fat, codegen-units=1, panic=abort, no
# debug, no incremental) are what make the build reproducible.
export SOURCE_DATE_EPOCH=1714824000
export RUSTFLAGS="--remap-path-prefix=${HOME}=/build --remap-path-prefix=${ROOT}=/build/evelin -C debuginfo=0"
export CARGO_INCREMENTAL=0

BUILD_A=/tmp/evelin-build-a
BUILD_B=/tmp/evelin-build-b

build_into() {
    local out="$1"
    rm -rf "$out"
    cp -r "$ROOT" "$out"
    cd "$out"
    rm -rf target
    cargo build --release --workspace \
                --bin evelin-server \
                --bin evelin-client \
                --bin evelin-keygen \
                --bin evelin-multisig-verify \
        > /dev/null 2>&1 || { echo "BUILD FAIL: $out" >&2; exit 2; }
    cd "$ROOT"
}

echo "Build A..."
build_into "$BUILD_A"
echo "Build B..."
build_into "$BUILD_B"

ok=0
fail=0
for bin in evelin-server evelin-client evelin-keygen evelin-multisig-verify; do
    a="$BUILD_A/target/release/$bin"
    b="$BUILD_B/target/release/$bin"
    sa=$(sha256sum "$a" | awk '{print $1}')
    sb=$(sha256sum "$b" | awk '{print $1}')
    if [ "$sa" = "$sb" ]; then
        printf "  OK    %-15s %s\n" "$bin" "$sa"
        ok=$((ok+1))
    else
        printf "  DIFF  %-15s\n          A: %s\n          B: %s\n" "$bin" "$sa" "$sb"
        fail=$((fail+1))
    fi
done

# Save manifest for cross-machine comparison.
manifest="$ROOT/verification/reproducibility/SHA256SUMS.$(uname -m)-$(uname -s | tr A-Z a-z).txt"
{
    echo "# evelin reproducible-build manifest"
    echo "# host: $(uname -srm)"
    echo "# date: $(date -u --iso-8601=seconds)"
    echo "# SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH"
    for bin in evelin-server evelin-client evelin-keygen evelin-multisig-verify; do
        sha256sum "$BUILD_A/target/release/$bin" | awk -v b="$bin" '{print $1"  "b}'
    done
} > "$manifest"
echo "Manifest written: $manifest"

if [ "$fail" -gt 0 ]; then
    echo "REPRODUCIBILITY FAILED: $fail binary/binaries differ between builds." >&2
    exit 1
fi
echo "REPRODUCIBILITY OK: $ok/$ok binaries match."
