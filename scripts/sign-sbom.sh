#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
#
# scripts/sign-sbom.sh
#
# Sign the exact SBOM bytes with an operator-supplied Ed25519 key.
# This legacy detached-signature helper is separate from Evelin's
# ML-DSA-87 multisignature policy. A signature is only trusted after
# the operator has independently established its signing public key.
#
# Usage:
#   scripts/sign-sbom.sh path/to/evelin-vX.Y.Z.sbom.cdx.json
#
# Output:
#   path/to/evelin-vX.Y.Z.sbom.cdx.json.sig — detached Ed25519 signature
#
# In CI / production, the signing key is provided via
# EVELIN_RELEASE_KEY (a path to an Ed25519 PEM file) or
# EVELIN_RELEASE_KEY_PIPE (legacy environment-variable key contents).
# Prefer a restricted key file. Dry-run mode never writes a signature.
#
# Exit codes:
#   0 — signature written, or dry-run completed without writing one
#   1 — input file missing
#   2 — signing key unavailable (and not dry-run)
#   3 — signing failed

set -euo pipefail
umask 077

if [ $# -ne 1 ]; then
  echo "usage: $0 <sbom-file>" >&2
  exit 1
fi

SBOM="$1"

if [ ! -f "$SBOM" ]; then
  echo "[sign-sbom] ERROR: input not found: $SBOM" >&2
  exit 1
fi

OUT="${SBOM}.sig"

# Compute SHA-256 of the SBOM (canonical form for the signature).
DIGEST="$(sha256sum "$SBOM" | awk '{print $1}')"

if [ "${EVELIN_DRY_RUN:-0}" = "1" ]; then
  echo "[sign-sbom] DRY-RUN: would sign $SBOM"
  echo "[sign-sbom] DRY-RUN: SHA-256: $DIGEST"
  echo "[sign-sbom] DRY-RUN: would write: $OUT"
  exit 0
fi

if [ -e "$OUT" ] || [ -L "$OUT" ]; then
  echo "[sign-sbom] ERROR: refusing to replace an existing signature" >&2
  exit 3
fi

# Production path — requires the release key.
if [ -z "${EVELIN_RELEASE_KEY:-}" ] && [ -z "${EVELIN_RELEASE_KEY_PIPE:-}" ]; then
  echo "[sign-sbom] ERROR: EVELIN_RELEASE_KEY or EVELIN_RELEASE_KEY_PIPE must be set" >&2
  echo "  for local testing, set EVELIN_DRY_RUN=1" >&2
  exit 2
fi

# Use openssl for Ed25519 signing. (We could use evelin-keygen
# but bootstrapping signs-its-own-release would be circular.)
if ! command -v openssl >/dev/null 2>&1; then
  echo "[sign-sbom] ERROR: openssl not found" >&2
  exit 2
fi

TEMP_SIG=$(mktemp "${OUT}.tmp.XXXXXX")
trap 'rm -f "$TEMP_SIG"' EXIT

if [ -n "${EVELIN_RELEASE_KEY:-}" ]; then
  if ! openssl pkeyutl -sign \
        -inkey "$EVELIN_RELEASE_KEY" \
        -rawin -in "$SBOM" \
        -out "$TEMP_SIG" 2>/dev/null; then
    echo "[sign-sbom] ERROR: signing failed" >&2
    exit 3
  fi
else
  # Pipe-the-key path (CI secrets manager).
  if ! cat | openssl pkeyutl -sign \
        -inkey /dev/stdin \
        -rawin -in "$SBOM" \
        -out "$TEMP_SIG" 2>/dev/null <<< "${EVELIN_RELEASE_KEY_PIPE}"; then
    echo "[sign-sbom] ERROR: signing failed (pipe path)" >&2
    exit 3
  fi
fi

if [ "$(wc -c < "$TEMP_SIG")" -ne 64 ]; then
  echo "[sign-sbom] ERROR: signing did not produce a 64-byte Ed25519 signature" >&2
  exit 3
fi

# The temporary and destination paths share a filesystem. link(2) refuses
# an existing destination, including a symlink, without a check/rename race.
if ! python3 - "$TEMP_SIG" "$OUT" <<'PY'
import os
import sys
try:
    with open(sys.argv[1], 'rb') as stream:
        os.fsync(stream.fileno())
    os.link(sys.argv[1], sys.argv[2])
except OSError:
    sys.exit(1)
PY
then
  echo "[sign-sbom] ERROR: could not publish signature without replacement" >&2
  exit 3
fi

echo "[sign-sbom] signed: $SBOM"
echo "[sign-sbom] sig:    $OUT"
echo "[sign-sbom] sha256: $DIGEST"
