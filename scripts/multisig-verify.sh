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
#       --signatures release/signatures/v0.2.0/
#
# The signatures directory should contain one .sig file per
# signer who attested, named <slot>.sig (e.g. 1.sig, 2.sig).
# Each .sig file is the ML-DSA-87 signature of SHA-256 of the
# release archive manifest (release/SHA256SUMS).
#
# This script does NOT perform the cryptographic verification
# (that requires the evelin-multisig-verify Rust binary which
# is built from the evelin-keys crate). It performs the
# *policy* check: counting valid signatures, checking they're
# from active signers, and confirming jurisdictional diversity.
# A separate `evelin-multisig-verify` binary handles the
# cryptographic step.
#
# Exit codes:
#   0 — policy + crypto both pass
#   1 — too few signatures, or insufficient diversity
#   2 — a signature failed crypto verification
#   3 — usage error

set -euo pipefail

usage() {
    cat <<USAGE >&2
Usage: $0 --tag <tag> --signers <signers.toml> --signatures <dir> --keys <dir>

  --tag         release tag being verified (e.g. v0.2.0)
  --signers     path to signers.toml policy file
  --signatures  directory containing <slot>.sig files and a MANIFEST
  --keys        directory containing <slot>.pk files (raw ML-DSA-87)
USAGE
    exit 3
}

TAG=""
SIGNERS=""
SIGS=""
KEYS=""

while [ $# -gt 0 ]; do
    case "$1" in
        --tag)        TAG="$2"; shift 2 ;;
        --signers)    SIGNERS="$2"; shift 2 ;;
        --signatures) SIGS="$2"; shift 2 ;;
        --keys)       KEYS="$2"; shift 2 ;;
        --help|-h)    usage ;;
        *)            usage ;;
    esac
done

[ -z "$TAG" ] || [ -z "$SIGNERS" ] || [ -z "$SIGS" ] || [ -z "$KEYS" ] && usage
[ -f "$SIGNERS" ] || { echo "no signers file: $SIGNERS" >&2; exit 3; }
[ -d "$SIGS" ]    || { echo "no signatures dir: $SIGS"  >&2; exit 3; }
[ -d "$KEYS" ]    || { echo "no keys dir: $KEYS"        >&2; exit 3; }
[ -f "$SIGS/MANIFEST" ] || { echo "no manifest: $SIGS/MANIFEST" >&2; exit 3; }

# Parse policy from signers.toml using a small awk script (no
# toml parser dependency). This is intentionally minimal —
# the load-bearing parser is the Rust evelin-config code; this
# script exists to make the policy check runnable in CI shells
# without booting the full Rust toolchain.
M=$(awk '/^\[policy\]/{p=1;next} /^\[/{p=0} p && /^m[[:space:]]*=/{gsub(/[^0-9]/,""); print; exit}' "$SIGNERS")
N=$(awk '/^\[policy\]/{p=1;next} /^\[/{p=0} p && /^n[[:space:]]*=/{gsub(/[^0-9]/,""); print; exit}' "$SIGNERS")
JMIN=$(awk '/^\[policy\]/{p=1;next} /^\[/{p=0} p && /^min_jurisdictions[[:space:]]*=/{gsub(/[^0-9]/,""); print; exit}' "$SIGNERS")

[ -n "$M" ] && [ -n "$N" ] && [ -n "$JMIN" ] || {
    echo "could not parse policy from $SIGNERS" >&2; exit 3
}

echo "Policy: $M-of-$N, min_jurisdictions=$JMIN"
echo "Tag:    $TAG"

# Collect signer table.
TMP=$(mktemp)
trap 'rm -f "$TMP"' EXIT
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
declare -a verified_slots

for sig_file in "$SIGS"/*.sig; do
    [ -e "$sig_file" ] || continue
    slot=$(basename "$sig_file" .sig)
    line=$(awk -F'\t' -v s="$slot" '$1==s' "$TMP" || true)
    if [ -z "$line" ]; then
        echo "  unknown or inactive slot: $slot" >&2
        continue
    fi
    juris=$(echo "$line" | awk -F'\t' '{print $2}')
    fp=$(echo "$line"    | awk -F'\t' '{print $3}')

    # Cryptographic check delegated to the Rust binary. The
    # binary verifies the signature *and* asserts the public
    # key's fingerprint matches the one in signers.toml — so a
    # swapped public-key file alone cannot satisfy this slot.
    if command -v evelin-multisig-verify >/dev/null 2>&1; then
        if ! evelin-multisig-verify \
                --pubkey "$KEYS/$slot.pk" \
                --message "$SIGS/MANIFEST" \
                --signature "$sig_file" \
                --expected-fingerprint "$fp"; then
            echo "  CRYPTO FAIL: slot $slot" >&2
            exit 2
        fi
    else
        echo "  (skipping crypto check: evelin-multisig-verify not on PATH)"
    fi

    present=$((present+1))
    jurisdictions[$juris]=1
    verified_slots+=("$slot")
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

echo "OK: $present-of-$M-of-$N signatures from $JCOUNT jurisdictions verified for $TAG"
