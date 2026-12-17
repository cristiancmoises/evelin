#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
#
# multi-jurisdiction-ceremony.sh — full end-to-end exercise of
# the m-of-n release-signer policy with five real ML-DSA-87
# signers spread across five jurisdictions.
#
# What this proves
# ----------------
# Each scenario below is a separate invocation of the policy
# script + the cryptographic verifier. The pair must agree on
# accept/reject for every scenario.
#
# Scenarios:
#   1.  happy path: 3-of-5 from 3 distinct jurisdictions   → ACCEPT
#   2.  threshold-1: only 2 signatures (need 3)            → REJECT (count)
#   3.  insufficient diversity: 3 sigs from 2 jurisdictions
#       (slot 1 + slot 1's-org-mate-by-fingerprint-swap)   → REJECT (jurisdictions)
#   4.  retired signer: one of the 3 sigs is from a slot
#       marked status="retired"                            → REJECT (inactive)
#   5.  rotated signer: one slot's status is "rotated"
#       — its old signature is still on disk but the policy
#       script must not count it                           → REJECT (inactive)
#   6.  unknown slot: signature file for slot 99           → REJECT (no such slot)
#   7.  swapped public key: replace slot 4's pubkey file
#       with slot 5's pubkey — fingerprint guard fires     → REJECT (crypto/fingerprint)
#   8.  tampered signature: flip one byte in slot 2's sig  → REJECT (crypto)
#   9.  tampered manifest: modify the manifest after
#       signing                                            → REJECT (crypto)
#  10.  exact threshold met: m sigs across exactly
#       min_jurisdictions countries                        → ACCEPT
#  11.  valid old manifest requested as a different tag    → REJECT (identity)
#  12.  one signer copied into noncanonical slot 01        → REJECT (quorum)
#
# All ML-DSA-87 keys, signatures, and verification calls are
# real — the signing primitive is FIPS 204 (NIST level 5) via
# the ml-dsa crate.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="${WORK:-/tmp/evelin-ceremony-$$}"
mkdir -p "$WORK"

cd "$REPO_ROOT"

echo "=== multi-jurisdiction release ceremony ==="
echo "work dir: $WORK"
echo

# Build the binaries we need.
echo "[setup] building binaries..."
cargo build --release \
    --locked \
    --bin evelin-multisig-verify \
    --example ceremony
echo

TARGET_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/target}"
VERIFY="$TARGET_DIR/release/evelin-multisig-verify"
CEREMONY="$TARGET_DIR/release/examples/ceremony"
POLICY="$REPO_ROOT/scripts/multisig-verify.sh"

# Put the verify binary on PATH so the policy script's
# `command -v evelin-multisig-verify` check finds it.
export PATH="$TARGET_DIR/release:$PATH"

# Make a release manifest to sign.
MANIFEST="$WORK/release/MANIFEST"
mkdir -p "$WORK/release"
cat > "$MANIFEST" <<'EOF'
# Evelin v0.2.0 release manifest (SHA256SUMS format)
deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef  evelin-server
cafebabecafebabecafebabecafebabecafebabecafebabecafebabecafebabe  evelin-client
fa11edfa11edfa11edfa11edfa11edfa11edfa11edfa11edfa11edfa11edfa11  evelin-keygen
1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef  evelin-multisig-verify
EOF

# Helper: run one scenario and print a verdict line.
PASS=0
FAIL=0
run_scenario() {
    local n="$1"; shift
    local label="$1"; shift
    local expected="$1"; shift   # "ACCEPT" or "REJECT"
    local sigs_dir="$1"; shift
    local keys_dir="$1"; shift
    local signers_toml="$1"; shift
    local tag="v0.2.0"
    if [ "$#" -gt 0 ]; then tag="$1"; fi

    set +e
    "$POLICY" \
        --tag "$tag" \
        --signers "$signers_toml" \
        --signatures "$sigs_dir" \
        --keys "$keys_dir" > "$WORK/scenario-$n.out" 2>&1
    local rc=$?
    set -e

    local actual
    if [ "$rc" -eq 0 ]; then actual="ACCEPT"; else actual="REJECT"; fi

    if [ "$actual" = "$expected" ]; then
        echo "  ✓ scenario $n  $label  →  $actual (expected $expected)  [exit $rc]"
        PASS=$((PASS+1))
    else
        echo "  ✗ scenario $n  $label  →  $actual (expected $expected)  [exit $rc]"
        echo "    --- output ---"
        sed 's/^/    /' "$WORK/scenario-$n.out"
        echo "    --------------"
        FAIL=$((FAIL+1))
    fi
}

# === Scenario 1: happy path ===
echo "[scenario 1/12] happy path 3-of-5 from 3 jurisdictions..."
S1="$WORK/s1"; mkdir -p "$S1/keys" "$S1/sigs" "$S1/cfg"
cp "$MANIFEST" "$S1/sigs/MANIFEST"
"$CEREMONY" \
    --manifest "$MANIFEST" \
    --out "$S1/cfg" \
    --keydir "$S1/keys" \
    --sigdir "$S1/sigs" \
    --signers-statuses active,active,active,active,active \
    --sign-slots 1,2,3 > "$S1/ceremony.out"
run_scenario 1 "happy path 3-of-5 (US,DE,JP)" ACCEPT \
    "$S1/sigs" "$S1/keys" "$S1/cfg/signers.toml"

# === Scenario 2: threshold not met ===
echo "[scenario 2/12] only 2 signatures provided..."
S2="$WORK/s2"; mkdir -p "$S2/keys" "$S2/sigs" "$S2/cfg"
cp "$MANIFEST" "$S2/sigs/MANIFEST"
"$CEREMONY" \
    --manifest "$MANIFEST" \
    --out "$S2/cfg" \
    --keydir "$S2/keys" \
    --sigdir "$S2/sigs" \
    --signers-statuses active,active,active,active,active \
    --sign-slots 1,2 > "$S2/ceremony.out"
run_scenario 2 "below threshold (2/3 needed)" REJECT \
    "$S2/sigs" "$S2/keys" "$S2/cfg/signers.toml"

# === Scenario 3: insufficient jurisdictional diversity ===
echo "[scenario 3/12] 3 signatures but only from 1 jurisdiction..."
S3="$WORK/s3"; mkdir -p "$S3/keys" "$S3/sigs" "$S3/cfg"
cp "$MANIFEST" "$S3/sigs/MANIFEST"
# Keep slots 1,2,3 BUT rewrite the toml so they're all "US".
"$CEREMONY" \
    --manifest "$MANIFEST" \
    --out "$S3/cfg" \
    --keydir "$S3/keys" \
    --sigdir "$S3/sigs" \
    --signers-statuses active,active,active,active,active \
    --sign-slots 1,2,3 > "$S3/ceremony.out"
# Surgically rewrite all jurisdictions to US in the test toml.
sed -i 's/jurisdiction = "DE"/jurisdiction = "US"/' "$S3/cfg/signers.toml"
sed -i 's/jurisdiction = "JP"/jurisdiction = "US"/' "$S3/cfg/signers.toml"
run_scenario 3 "3 sigs but all jurisdiction=US" REJECT \
    "$S3/sigs" "$S3/keys" "$S3/cfg/signers.toml"

# === Scenario 4: retired signer ===
echo "[scenario 4/12] one signer is retired..."
S4="$WORK/s4"; mkdir -p "$S4/keys" "$S4/sigs" "$S4/cfg"
cp "$MANIFEST" "$S4/sigs/MANIFEST"
"$CEREMONY" \
    --manifest "$MANIFEST" \
    --out "$S4/cfg" \
    --keydir "$S4/keys" \
    --sigdir "$S4/sigs" \
    --signers-statuses active,retired,active,active,active \
    --sign-slots 1,2,3 > "$S4/ceremony.out"
# Slot 2 is retired — only 2 active sigs remain → fail count.
run_scenario 4 "1 active+1 retired+1 active = 2 active" REJECT \
    "$S4/sigs" "$S4/keys" "$S4/cfg/signers.toml"

# === Scenario 5: rotated signer ===
echo "[scenario 5/12] one slot is rotated (old key)..."
S5="$WORK/s5"; mkdir -p "$S5/keys" "$S5/sigs" "$S5/cfg"
cp "$MANIFEST" "$S5/sigs/MANIFEST"
"$CEREMONY" \
    --manifest "$MANIFEST" \
    --out "$S5/cfg" \
    --keydir "$S5/keys" \
    --sigdir "$S5/sigs" \
    --signers-statuses active,rotated,active,active,active \
    --sign-slots 1,2,3 > "$S5/ceremony.out"
run_scenario 5 "1 active+1 rotated+1 active = 2 active" REJECT \
    "$S5/sigs" "$S5/keys" "$S5/cfg/signers.toml"

# === Scenario 6: unknown slot ===
echo "[scenario 6/12] signature for slot 99..."
S6="$WORK/s6"; mkdir -p "$S6/keys" "$S6/sigs" "$S6/cfg"
cp "$MANIFEST" "$S6/sigs/MANIFEST"
"$CEREMONY" \
    --manifest "$MANIFEST" \
    --out "$S6/cfg" \
    --keydir "$S6/keys" \
    --sigdir "$S6/sigs" \
    --signers-statuses active,active,active,active,active \
    --sign-slots 1,2 > "$S6/ceremony.out"
# Add a stray signature file with slot 99 (just a copy of slot 1's).
cp "$S6/sigs/1.sig" "$S6/sigs/99.sig"
run_scenario 6 "stray slot 99 signature ignored, only 2/3 active" REJECT \
    "$S6/sigs" "$S6/keys" "$S6/cfg/signers.toml"

# === Scenario 7: swapped public key ===
echo "[scenario 7/12] slot 4's pubkey replaced with slot 5's..."
S7="$WORK/s7"; mkdir -p "$S7/keys" "$S7/sigs" "$S7/cfg"
cp "$MANIFEST" "$S7/sigs/MANIFEST"
"$CEREMONY" \
    --manifest "$MANIFEST" \
    --out "$S7/cfg" \
    --keydir "$S7/keys" \
    --sigdir "$S7/sigs" \
    --signers-statuses active,active,active,active,active \
    --sign-slots 1,4,3 > "$S7/ceremony.out"
# Sabotage: replace slot 4's pubkey with slot 5's pubkey. The
# fingerprint in signers.toml still pins slot 4's real fingerprint,
# so the verify binary's fingerprint guard must reject.
cp "$S7/keys/5.pk" "$S7/keys/4.pk"
run_scenario 7 "slot 4 pubkey swapped — fingerprint guard fires" REJECT \
    "$S7/sigs" "$S7/keys" "$S7/cfg/signers.toml"

# === Scenario 8: tampered signature ===
echo "[scenario 8/12] one byte flipped in slot 2's signature..."
S8="$WORK/s8"; mkdir -p "$S8/keys" "$S8/sigs" "$S8/cfg"
cp "$MANIFEST" "$S8/sigs/MANIFEST"
"$CEREMONY" \
    --manifest "$MANIFEST" \
    --out "$S8/cfg" \
    --keydir "$S8/keys" \
    --sigdir "$S8/sigs" \
    --signers-statuses active,active,active,active,active \
    --sign-slots 1,2,3 > "$S8/ceremony.out"
# Flip the first byte of slot 2's signature.
python3 -c "
import sys
with open('$S8/sigs/2.sig', 'rb') as f: data = bytearray(f.read())
data[0] ^= 0x01
with open('$S8/sigs/2.sig', 'wb') as f: f.write(bytes(data))
"
run_scenario 8 "byte-flipped sig — ML-DSA-87 verify fails" REJECT \
    "$S8/sigs" "$S8/keys" "$S8/cfg/signers.toml"

# === Scenario 9: tampered manifest after signing ===
echo "[scenario 9/12] manifest modified post-signature..."
S9="$WORK/s9"; mkdir -p "$S9/keys" "$S9/sigs" "$S9/cfg"
cp "$MANIFEST" "$S9/sigs/MANIFEST"
"$CEREMONY" \
    --manifest "$MANIFEST" \
    --out "$S9/cfg" \
    --keydir "$S9/keys" \
    --sigdir "$S9/sigs" \
    --signers-statuses active,active,active,active,active \
    --sign-slots 1,2,3 > "$S9/ceremony.out"
# Now corrupt the manifest that the verify binary will read.
echo "# adversary appended this line" >> "$S9/sigs/MANIFEST"
run_scenario 9 "manifest modified post-sign — verify fails" REJECT \
    "$S9/sigs" "$S9/keys" "$S9/cfg/signers.toml"

# === Scenario 10: exact threshold met with min_jurisdictions==m ===
echo "[scenario 10/12] exact threshold, exactly m jurisdictions..."
S10="$WORK/s10"; mkdir -p "$S10/keys" "$S10/sigs" "$S10/cfg"
cp "$MANIFEST" "$S10/sigs/MANIFEST"
"$CEREMONY" \
    --manifest "$MANIFEST" \
    --out "$S10/cfg" \
    --keydir "$S10/keys" \
    --sigdir "$S10/sigs" \
    --signers-statuses active,active,active,active,active \
    --sign-slots 1,3,5 > "$S10/ceremony.out"   # US, JP, BR — three distinct
run_scenario 10 "exact 3-of-5 from US,JP,BR" ACCEPT \
    "$S10/sigs" "$S10/keys" "$S10/cfg/signers.toml"

# === Scenario 11: signed manifest replayed for another tag ===
echo "[scenario 11/12] valid manifest requested as another release tag..."
run_scenario 11 "v0.2.0 manifest requested as v0.2.1" REJECT \
    "$S1/sigs" "$S1/keys" "$S1/cfg/signers.toml" v0.2.1

# === Scenario 12: noncanonical alias must not add a signer vote ===
echo "[scenario 12/12] slot 1 copied into alias slot 01..."
S12="$WORK/s12"; mkdir -p "$S12/keys" "$S12/sigs" "$S12/cfg"
cp "$MANIFEST" "$S12/sigs/MANIFEST"
"$CEREMONY" \
    --manifest "$MANIFEST" \
    --out "$S12/cfg" \
    --keydir "$S12/keys" \
    --sigdir "$S12/sigs" \
    --signers-statuses active,active,active,active,active \
    --sign-slots 1,2 > "$S12/ceremony.out"
cp "$S12/sigs/1.sig" "$S12/sigs/01.sig"
cp "$S12/keys/1.pk" "$S12/keys/01.pk"
run_scenario 12 "slot 01 alias cannot inflate a two-signer quorum" REJECT \
    "$S12/sigs" "$S12/keys" "$S12/cfg/signers.toml"

echo
echo "=== ceremony summary ==="
echo "PASS: $PASS"
echo "FAIL: $FAIL"
echo "ALL : $((PASS+FAIL))"

if [ "$FAIL" -eq 0 ]; then
    echo "RESULT: every multi-jurisdiction scenario behaves as policy requires."
    exit 0
else
    echo "RESULT: at least one scenario diverged from policy."
    exit 1
fi
