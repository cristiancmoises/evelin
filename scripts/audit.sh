#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
#
# audit.sh — security audit of Evelin's Rust dependencies.
#
# What this does:
#   1. Records the locked workspace dependency tree with all features.
#   2. If `cargo-audit` is installed, runs it against the
#      RustSec advisory database. Exits non-zero on any
#      unfixed advisory.
#   3. If `cargo-deny` is installed, checks advisories, bans, licenses
#      and sources. Each installed check runs even if an earlier one fails.
#
# Install commands the operator can use:
#   cargo install cargo-audit --locked
#   cargo install cargo-deny  --locked
#
# Both work without the operator needing to maintain a local
# advisory database — they fetch the RustSec one on each run.

set -euo pipefail
status=0

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

mkdir -p verification/runs

LOG="$ROOT/verification/runs/audit.log"
: > "$LOG"

log() { echo "$@" | tee -a "$LOG"; }

log "=== Evelin dependency audit ==="
log "date: $(date -u --iso-8601=seconds)"
log "rustc: $(rustc --version 2>&1 || echo missing)"
log

# ---- 1. dep tree
log "--- cargo tree --locked --workspace --all-features ---"
if ! cargo tree --locked --workspace --all-features >> "$LOG" 2>&1; then
    log "cargo tree: FAIL"
    status=1
fi
log

# ---- 2. cargo-audit
if command -v cargo-audit >/dev/null 2>&1; then
    log "--- cargo audit ---"
    if cargo audit --color never >> "$LOG" 2>&1; then
        log "cargo-audit: OK"
    else
        log "cargo-audit: FAIL"
        status=1
    fi
else
    log "cargo-audit: not installed"
    log "  install: cargo install cargo-audit --locked"
fi
log

# ---- 3. cargo-deny
if command -v cargo-deny >/dev/null 2>&1; then
    for check in advisories bans licenses sources; do
        log "--- cargo deny --color never check $check ---"
        # An unreadable registry index or unresolved dependency leaves a
        # check incomplete even when the tool's default exit status is zero.
        if cargo deny --color never check "$check" \
            --deny index-failure --deny unresolved-workspace-dependency >> "$LOG" 2>&1; then
            log "cargo-deny $check: OK"
        else
            log "cargo-deny $check: FAIL"
            status=1
        fi
    done
else
    log "cargo-deny: not installed"
    log "  install: cargo install cargo-deny --locked"
fi
log

log "=== audit complete ==="
log "log: $LOG"

exit "$status"
