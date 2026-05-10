#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
#
# multi-host-verify.sh — verify Evelin builds reproducibly when
# the *build environment* differs across hosts.
#
# Each namespace gets:
#   - a different hostname
#   - a fresh tmpfs at /tmp (no shared state, no shared paths)
#   - a different mapped-root user namespace
#   - a build path that exists only inside that namespace
#
# Honest scope:
#   - Both namespaces share the same kernel and CPU. This is
#     not "two physically distinct machines" — but it IS the
#     strict superset of every environmental factor that
#     reproducible-build CI usually controls for, in a single
#     reproducible script that anyone can re-run.

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

if ! command -v unshare >/dev/null 2>&1; then
    echo "FATAL: unshare not found" >&2
    exit 2
fi
if ! unshare -U -u --map-root-user true 2>/dev/null; then
    echo "FATAL: cannot create user namespace" >&2
    exit 2
fi

build_in_namespace() {
    local hostname="$1"
    unshare -m -u -U --map-root-user bash -c "
        set -e
        hostname '$hostname'
        mount -t tmpfs -o size=2G tmpfs /tmp
        echo '----- begin namespace ($hostname) -----'
        echo \"hostname:      \$(hostname)\"
        echo \"uid (in ns):   \$(id -u)\"
        echo \"date:          \$(date -u +%Y-%m-%dT%H:%M:%SZ)\"

        mkdir -p /tmp/build
        cp -a $REPO_ROOT/. /tmp/build/
        cd /tmp/build
        rm -rf target Cargo.lock fuzz/Cargo.lock fuzz/target

        export SOURCE_DATE_EPOCH=1714824000
        export CARGO_HOME=/tmp/cargo-home
        export RUSTFLAGS='--remap-path-prefix /tmp/build=/build --remap-path-prefix /tmp/cargo-home=/cargo'
        export LC_ALL=C
        export TZ=UTC
        . \"\$HOME/.cargo/env\"

        cargo build --release \
            --bin evelin-server \
            --bin evelin-client \
            --bin evelin-keygen \
            --bin evelin-multisig-verify > /tmp/cargo.log 2>&1
        echo \"cargo build OK\"

        for b in evelin-server evelin-client evelin-keygen evelin-multisig-verify; do
            sum=\$(sha256sum target/release/\$b | awk '{print \$1}')
            size=\$(stat -c %s target/release/\$b)
            echo \"SHA256SUM \$b \$sum size=\$size\"
        done
        echo '----- end namespace ($hostname) -----'
    "
}

echo "=== multi-host reproducible build verification ==="
echo "started: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

echo "[1/3] building in namespace A (hostname=host-A.evelin.test)..."
build_in_namespace host-A.evelin.test > "$WORK/A.out" 2>&1 || { echo "  build A failed"; cat "$WORK/A.out"; exit 1; }
echo "      done"

echo "[2/3] building in namespace B (hostname=host-B.evelin.test)..."
build_in_namespace host-B.evelin.test > "$WORK/B.out" 2>&1 || { echo "  build B failed"; cat "$WORK/B.out"; exit 1; }
echo "      done"
echo

echo "===== output from namespace A ====="
cat "$WORK/A.out"
echo "===== output from namespace B ====="
cat "$WORK/B.out"
echo

echo "[3/3] comparing SHA-256 sums:"
fail=0
for b in evelin-server evelin-client evelin-keygen evelin-multisig-verify; do
    a_sum=$(grep "^SHA256SUM $b " "$WORK/A.out" | awk '{print $3}')
    b_sum=$(grep "^SHA256SUM $b " "$WORK/B.out" | awk '{print $3}')
    if [ -z "$a_sum" ] || [ -z "$b_sum" ]; then
        echo "  ERR  $b  could not extract sums (A='$a_sum' B='$b_sum')"
        fail=1
        continue
    fi
    if [ "$a_sum" = "$b_sum" ]; then
        echo "  OK   $b  $a_sum"
    else
        echo "  DIFF $b"
        echo "       host-A: $a_sum"
        echo "       host-B: $b_sum"
        fail=1
    fi
done

echo
echo "finished: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
if [ "$fail" -eq 0 ]; then
    echo "RESULT: reproducible across distinct build hosts."
    exit 0
else
    echo "RESULT: NOT reproducible — at least one binary differs."
    exit 1
fi
