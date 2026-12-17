#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Run on a Guix builder with the copy-build-system inputs already present.
set -eu

archive=$(realpath -- "${1:?pass the pinned local release archive}")
recipe=$(realpath -- "$(dirname -- "$0")/../evelin.scm")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

# An empty tar is valid input to the unpacker but has different contents.
tar -czf "$work/empty.tar.gz" --files-from /dev/null
if EVELIN_RELEASE_ARCHIVE="$work/empty.tar.gz" guix build --no-offload --no-substitutes \
    --max-jobs=1 --cores=1 -f "$recipe" >"$work/rejected.log" 2>&1; then
    echo 'Guix accepted a different archive' >&2
    exit 1
fi
if ! grep -Fq 'release archive SHA-256 verification failed' "$work/rejected.log"; then
    echo 'Expected rejection at the archive verification step' >&2
    exit 1
fi

out=$(EVELIN_RELEASE_ARCHIVE="$archive" guix build --no-offload --no-substitutes --max-jobs=1 --cores=1 -f "$recipe")
test -x "$out/bin/evelin-client"
