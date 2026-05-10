#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
#
# operator-preflight.sh — verify mechanically-checkable items
# from docs/OPERATING.md § 2 hardening checklist.
#
# Usage:
#   bash scripts/operator-preflight.sh /etc/evelin/server.toml
#
# Exit codes:
#   0 — all mechanical checks pass
#   1 — at least one check fails
#   2 — usage error
#
# The script does NOT verify operator-attested items (network
# isolation, log shipping, time sync, backup existence). Those
# are listed in the manual as the operator's responsibility.

set -euo pipefail

CONFIG="${1:-}"
[ -n "$CONFIG" ] || { echo "usage: $0 <server.toml>" >&2; exit 2; }
[ -f "$CONFIG" ] || { echo "no such file: $CONFIG" >&2; exit 2; }

fail=0

ok()   { printf "  \033[32m✓\033[0m %-6s %s\n" "$1" "$2"; }
warn() { printf "  \033[33m!\033[0m %-6s %s\n" "$1" "$2"; }
bad()  { printf "  \033[31m✗\033[0m %-6s %s\n" "$1" "$2"; fail=$((fail+1)); }

# Extract a string field "key = \"...\"" from the config.
field() {
    awk -v k="$1" '
        $0 ~ "^[[:space:]]*"k"[[:space:]]*=" {
            match($0, /"[^"]*"/);
            if (RLENGTH > 0) print substr($0, RSTART+1, RLENGTH-2)
        }' "$CONFIG"
}

ID_KEY=$(field identity_key)
AUTH_KEYS=$(field authorized_keys)
LOG_FORMAT=$(field log_format)

echo "Checking $CONFIG"

# H-01 — identity key mode
if [ -n "$ID_KEY" ] && [ -e "$ID_KEY" ]; then
    mode=$(stat -c '%a' "$ID_KEY")
    if [ "$((8#$mode & 8#077))" -eq 0 ]; then
        ok "H-01" "identity key mode 0$mode (≤ 0o600)"
    else
        bad "H-01" "identity key mode 0$mode is too permissive; chmod 600 $ID_KEY"
    fi
else
    bad "H-01" "identity_key path missing or unreadable: $ID_KEY"
fi

# H-03 — authorized_keys non-empty
if [ -n "$AUTH_KEYS" ] && [ -e "$AUTH_KEYS" ]; then
    n=$(grep -cE '^[0-9a-fA-F]{64}' "$AUTH_KEYS" || true)
    if [ "$n" -gt 0 ]; then
        ok "H-03" "authorized_keys has $n entries"
    else
        bad "H-03" "authorized_keys has 0 entries; no client will be accepted"
    fi
else
    bad "H-03" "authorized_keys path missing or unreadable: $AUTH_KEYS"
fi

# H-05 — production log format
if [ "$LOG_FORMAT" = "json" ]; then
    ok "H-05" "log_format = json"
else
    warn "H-05" "log_format = '$LOG_FORMAT' — recommend 'json' in production"
fi

# H-07 — non-root (best-effort heuristic)
if [ "$(id -u)" -eq 0 ]; then
    warn "H-07" "preflight running as root; runtime user is set in compose/systemd unit"
else
    ok "H-07" "running as uid $(id -u) (non-root)"
fi

# H-11 — time sync (best-effort)
if command -v timedatectl >/dev/null 2>&1 \
   && timedatectl 2>/dev/null | grep -q 'NTP service: active'; then
    ok "H-11" "NTP service active"
elif pgrep -x chronyd >/dev/null 2>&1 || pgrep -x systemd-timesyncd >/dev/null 2>&1; then
    ok "H-11" "time synchronization daemon running"
else
    warn "H-11" "could not confirm time sync; verify NTP/chronyd is configured"
fi

echo
if [ "$fail" -gt 0 ]; then
    echo "PREFLIGHT FAILED: $fail check(s) failing." >&2
    exit 1
fi
echo "PREFLIGHT OK (mechanical checks)."
