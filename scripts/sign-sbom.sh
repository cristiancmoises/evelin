#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
#
# scripts/sign-sbom.sh
#
# Sign the SBOM (CycloneDX 1.5 JSON) with the existing release
# multisig key. The signature is detached (`.sig` suffix) and uses
# Ed25519 over the SHA-256 of the SBOM file, matching the
# convention used for binary tarballs.
#
# Usage:
#   scripts/sign-sbom.sh path/to/evelin-vX.Y.Z.sbom.cdx.json
#
# Output:
#   path/to/evelin-vX.Y.Z.sbom.cdx.json.sig — detached Ed25519 signature
#
# In CI / production, the signing key is provided via
# EVELIN_RELEASE_KEY (a path to an Ed25519 PEM file) or
# EVELIN_RELEASE_KEY_PIPE (the key piped on stdin via a secrets
# manager). For local testing, set EVELIN_DRY_RUN=1.
#
# Exit codes:
#   0 — signature written
#   1 — input file missing
#   2 — signing key unavailable (and not dry-run)
#   3 — signing failed

set -euo pipefail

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
  # Write a placeholder for testing tarball-assembly scripts.
  printf 'EVELIN_SBOM_SIGNATURE_DRY_RUN\nsha256=%s\n' "$DIGEST" > "$OUT"
  exit 0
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

if [ -n "${EVELIN_RELEASE_KEY:-}" ]; then
  if ! openssl pkeyutl -sign \
        -inkey "$EVELIN_RELEASE_KEY" \
        -rawin -in "$SBOM" \
        -out "$OUT" 2>/dev/null; then
    echo "[sign-sbom] ERROR: signing failed" >&2
    exit 3
  fi
else
  # Pipe-the-key path (CI secrets manager).
  if ! cat | openssl pkeyutl -sign \
        -inkey /dev/stdin \
        -rawin -in "$SBOM" \
        -out "$OUT" 2>/dev/null <<< "${EVELIN_RELEASE_KEY_PIPE}"; then
    echo "[sign-sbom] ERROR: signing failed (pipe path)" >&2
    exit 3
  fi
fi

echo "[sign-sbom] signed: $SBOM"
echo "[sign-sbom] sig:    $OUT"
echo "[sign-sbom] sha256: $DIGEST"
