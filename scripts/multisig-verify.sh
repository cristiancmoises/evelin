#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
#
# multisig-verify.sh — verify that a release tag has m-of-n
# signatures from active signers in supply-chain/signers.toml,
# meeting the jurisdictional-diversity requirement.
#
# Usage:
#   bash scripts/multisig-verify.sh \
#       --tag v0.2.0 \
#       --signers supply-chain/signers.toml \
#       --signatures release/signatures/v0.2.0/ \
#       --keys /path/to/trusted-public-keys/
#
# The signatures directory should contain one .sig file per
# signer who attested, named <slot>.sig (e.g. 1.sig, 2.sig).
# Each .sig file is the ML-DSA-87 signature of the complete
# release archive manifest bytes (release/SHA256SUMS).
# The signed MANIFEST must begin with the exact line:
#   # Evelin <tag> release manifest (SHA256SUMS format)
#
# This script enforces signer policy and requires the
# evelin-multisig-verify Rust binary for every cryptographic
# verification. Missing verification tooling is an error;
# signature-file presence alone never establishes authenticity.
#
# Exit codes:
#   0 — policy + crypto both pass
#   1 — policy or artifact verification failed
#   2 — a signature failed crypto verification
#   3 — usage error

set -euo pipefail

usage() {
    cat <<USAGE >&2
Usage: $0 --tag <tag> --signers <signers.toml> --signatures <dir> --keys <dir> [--artifacts-dir <dir>]

  --tag         release tag being verified (e.g. v0.2.0)
  --signers     path to signers.toml policy file
  --signatures  directory containing <slot>.sig files and a MANIFEST
  --keys        directory containing <slot>.pk files (raw ML-DSA-87)
  --artifacts-dir  verify the complete local release set against the signed MANIFEST
USAGE
    exit 3
}

TAG=""
SIGNERS=""
SIGS=""
KEYS=""
ARTIFACTS_DIR=""

while [ $# -gt 0 ]; do
    case "$1" in
        --tag)        [ $# -ge 2 ] || usage; TAG="$2"; shift 2 ;;
        --signers)    [ $# -ge 2 ] || usage; SIGNERS="$2"; shift 2 ;;
        --signatures) [ $# -ge 2 ] || usage; SIGS="$2"; shift 2 ;;
        --keys)       [ $# -ge 2 ] || usage; KEYS="$2"; shift 2 ;;
        --artifacts-dir)
            [ $# -ge 2 ] && [ -n "$2" ] || usage
            ARTIFACTS_DIR="$2"; shift 2 ;;
        --help|-h)    usage ;;
        *)            usage ;;
    esac
done

[ -z "$TAG" ] || [ -z "$SIGNERS" ] || [ -z "$SIGS" ] || [ -z "$KEYS" ] && usage
[ -f "$SIGNERS" ] || { echo "no signers file: $SIGNERS" >&2; exit 3; }
[ -d "$SIGS" ]    || { echo "no signatures dir: $SIGS"  >&2; exit 3; }
[ -d "$KEYS" ]    || { echo "no keys dir: $KEYS"        >&2; exit 3; }
[ -f "$SIGS/MANIFEST" ] || { echo "no manifest: $SIGS/MANIFEST" >&2; exit 3; }

# All signatures must cover the same bytes, including the release identity.
# Capture the untrusted bundle once, with a bounded read, in a private directory.
umask 077
verification_workspace=$(mktemp -d)
TMP="$verification_workspace/policy"
manifest_copy="$verification_workspace/MANIFEST"
trap 'rm -f "$TMP" "$manifest_copy"; rmdir "$verification_workspace"' EXIT
if ! head -c 1048577 -- "$SIGS/MANIFEST" > "$manifest_copy"; then
    echo "could not capture release manifest" >&2
    exit 3
fi
manifest_bytes=$(wc -c < "$manifest_copy")
if [ "$manifest_bytes" -gt 1048576 ]; then
    echo "POLICY FAIL: manifest exceeds 1 MiB" >&2
    exit 1
fi

manifest_header=""
IFS= read -r manifest_header < "$manifest_copy" || {
    echo "POLICY FAIL: manifest has no complete release identity line" >&2
    exit 1
}
expected_header="# Evelin $TAG release manifest (SHA256SUMS format)"
if [ "$manifest_header" != "$expected_header" ]; then
    echo "POLICY FAIL: manifest release tag does not match requested tag" >&2
    exit 1
fi

if ! command -v evelin-multisig-verify >/dev/null 2>&1; then
    echo "CRYPTO FAIL: evelin-multisig-verify is required but was not found on PATH" >&2
    exit 2
fi

# Parse policy from signers.toml using a small awk script (no
# toml parser dependency). This minimal parser expects the
# repository's signer-policy layout; use that layout when
# provisioning the trusted policy file.
M=$(awk '/^\[policy\]/{p=1;next} /^\[/{p=0} p && /^m[[:space:]]*=/{gsub(/[^0-9]/,""); print; exit}' "$SIGNERS")
N=$(awk '/^\[policy\]/{p=1;next} /^\[/{p=0} p && /^n[[:space:]]*=/{gsub(/[^0-9]/,""); print; exit}' "$SIGNERS")
JMIN=$(awk '/^\[policy\]/{p=1;next} /^\[/{p=0} p && /^min_jurisdictions[[:space:]]*=/{gsub(/[^0-9]/,""); print; exit}' "$SIGNERS")

[ -n "$M" ] && [ -n "$N" ] && [ -n "$JMIN" ] || {
    echo "could not parse policy from $SIGNERS" >&2; exit 3
}

echo "Policy: $M-of-$N, min_jurisdictions=$JMIN"
echo "Tag:    $TAG"

# Collect signer table.
awk '
    /^\[\[signers\]\]/  { slot=""; juris=""; status=""; fp=""; next }
    /^slot[[:space:]]*=/         { gsub(/[^0-9]/,""); slot=$0 }
    /^jurisdiction[[:space:]]*=/ { match($0, /"[^"]*"/); juris=substr($0,RSTART+1,RLENGTH-2) }
    /^status[[:space:]]*=/       { match($0, /"[^"]*"/); status=substr($0,RSTART+1,RLENGTH-2) }
    /^fingerprint[[:space:]]*=/  { match($0, /"[^"]*"/); fp=substr($0,RSTART+1,RLENGTH-2) }
    /^$/ {
        if (slot != "" && status == "active") {
            printf "%s\t%s\t%s\n", slot, juris, fp
        }
        slot=""; juris=""; status=""; fp=""
    }
    END {
        if (slot != "" && status == "active") {
            printf "%s\t%s\t%s\n", slot, juris, fp
        }
    }
' "$SIGNERS" > "$TMP"

ACTIVE_COUNT=$(wc -l < "$TMP")
echo "Active signers: $ACTIVE_COUNT/$N"

if [ "$ACTIVE_COUNT" -lt "$N" ]; then
    echo "WARN: signer set has $ACTIVE_COUNT/$N active slots" >&2
fi

# Walk the signatures directory.
present=0
declare -A jurisdictions
declare -A verified_slots
declare -A verified_fingerprints

for sig_file in "$SIGS"/*.sig; do
    [ -e "$sig_file" ] || continue
    slot=$(basename "$sig_file" .sig)
    if [[ ! "$slot" =~ ^[1-9][0-9]*$ ]]; then
        echo "POLICY FAIL: noncanonical signature slot: $slot" >&2
        exit 1
    fi
    if [[ -n "${verified_slots[$slot]+present}" ]]; then
        echo "POLICY FAIL: repeated signature slot: $slot" >&2
        exit 1
    fi
    line=$(awk -F'\t' -v s="$slot" '$1==s' "$TMP")
    if [ -z "$line" ]; then
        echo "  unknown or inactive slot: $slot" >&2
        continue
    fi
    if [[ "$line" == *$'\n'* ]]; then
        echo "POLICY FAIL: signer policy repeats slot: $slot" >&2
        exit 1
    fi
    juris=$(echo "$line" | awk -F'\t' '{print $2}')
    fp=$(echo "$line"    | awk -F'\t' '{print $3}')
    if [[ ! "$fp" =~ ^[0-9A-Fa-f]{64}$ ]]; then
        echo "POLICY FAIL: signer fingerprint must be exactly 64 hexadecimal characters" >&2
        exit 1
    fi
    fp=${fp,,}
    if [[ -n "${verified_fingerprints[$fp]+present}" ]]; then
        echo "POLICY FAIL: signer fingerprint appears in more than one slot" >&2
        exit 1
    fi

    # Cryptographic check delegated to the Rust binary. The
    # binary verifies the signature *and* asserts the public
    # key's fingerprint matches the one in signers.toml — so a
    # swapped public-key file alone cannot satisfy this slot.
    if ! evelin-multisig-verify \
            --pubkey "$KEYS/$slot.pk" \
            --message "$manifest_copy" \
            --signature "$sig_file" \
            --expected-fingerprint "$fp"; then
        echo "  CRYPTO FAIL: slot $slot" >&2
        exit 2
    fi

    present=$((present+1))
    jurisdictions[$juris]=1
    verified_slots[$slot]=1
    verified_fingerprints[$fp]=1
    echo "  OK slot=$slot juris=$juris"
done

echo "Signatures: $present/$M required"
if [ "$present" -lt "$M" ]; then
    echo "POLICY FAIL: only $present signatures, need $M" >&2
    exit 1
fi

JCOUNT=${#jurisdictions[@]}
echo "Jurisdictions represented: $JCOUNT/$JMIN required"
if [ "$JCOUNT" -lt "$JMIN" ]; then
    echo "POLICY FAIL: only $JCOUNT jurisdictions, need $JMIN" >&2
    exit 1
fi

if [ -n "$ARTIFACTS_DIR" ]; then
    script_dir=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
    if ! python3 -EsB "$script_dir/verify-release-assets.py" \
            --artifacts-dir "$ARTIFACTS_DIR" --reference-manifest "$manifest_copy" > /dev/null; then
        echo "release artifact verification failed" >&2
        exit 1
    fi
    echo "OK: release assets match the signed manifest for $TAG"
fi
echo "OK: $present-of-$M-of-$N signatures from $JCOUNT jurisdictions verified for $TAG"
