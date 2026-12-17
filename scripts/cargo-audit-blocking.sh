#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
#
# scripts/cargo-audit-blocking.sh
#
# Runs `cargo audit` against the workspace `Cargo.lock` and exits
# non-zero on any *unresolved* advisory. Resolved advisories are
# enumerated below with a justification.
#
# This script is the v1.7 CI blocking gate; v1.6 ran cargo audit
# advisory-only.
#
# Usage:
#   scripts/cargo-audit-blocking.sh            # production mode
#   scripts/cargo-audit-blocking.sh --dry-run  # validate script wiring
#                                              # without invoking cargo-audit
#
# Exit codes:
#   0 — clean
#   1 — unresolved advisory found
#   2 — missing tool, failed scan, or invalid audit report
#   3 — Cargo.lock missing

set -euo pipefail

DRY_RUN=0
if [ "${1:-}" = "--dry-run" ]; then
  DRY_RUN=1
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LOCK="$ROOT/Cargo.lock"

if [ ! -f "$LOCK" ]; then
  echo "[cargo-audit-blocking] ERROR: Cargo.lock not found at $LOCK" >&2
  exit 3
fi

# ---- Known-resolved advisories ----
#
# Each line: <RUSTSEC-ID>=<reason>
# Add a line here ONLY after a written justification by the
# security team. Each ignore expires when the dependency is
# updated; the CI runs without these by default and fails noisily
# if a real exposure ever surfaces.
#
# Format: each line is a `--ignore RUSTSEC-XXXX-YYYY` flag.

IGNORES=(
  # Example (none active for v1.7.0):
  # "RUSTSEC-2024-0000"  # transitive in dev-deps only; unreachable
)

ignore_args=()
for adv in "${IGNORES[@]}"; do
  ignore_args+=( "--ignore" "$adv" )
done

if [ "$DRY_RUN" -eq 1 ]; then
  echo "[cargo-audit-blocking] DRY-RUN: would invoke 'cargo audit ${ignore_args[*]}'"
  echo "[cargo-audit-blocking] DRY-RUN: ignored advisories: ${IGNORES[*]:-<none>}"
  echo "[cargo-audit-blocking] DRY-RUN: Cargo.lock: $LOCK"
  echo "[cargo-audit-blocking] DRY-RUN: exiting 0"
  exit 0
fi

if ! command -v cargo-audit >/dev/null 2>&1; then
  if ! cargo audit --version >/dev/null 2>&1; then
    echo "[cargo-audit-blocking] ERROR: cargo-audit not installed" >&2
    echo "  install via: cargo install cargo-audit --locked" >&2
    exit 2
  fi
fi

cd "$ROOT"

echo "[cargo-audit-blocking] running cargo audit ..."

if ! command -v python3 >/dev/null 2>&1; then
  echo "[cargo-audit-blocking] ERROR — python3 is required to read the audit report" >&2
  exit 2
fi

exec python3 -I -B - "${ignore_args[@]}" <<'PYTHON'
import json
import subprocess
import sys

try:
    scan = subprocess.run(["cargo", "audit", *sys.argv[1:], "--json"], stdout=subprocess.PIPE)
    report = json.loads(scan.stdout)
    for section, key in (("database", "advisory-count"), ("lockfile", "dependency-count")):
        size = report[section][key]
        if type(size) is not int or size < 1:
            raise ValueError(f"empty or invalid {section} in workspace audit")
    vulnerabilities = report["vulnerabilities"]
    findings = vulnerabilities["list"]
    count = vulnerabilities["count"]
    if (not isinstance(findings, list) or type(count) is not int or count != len(findings)
            or vulnerabilities["found"] is not bool(findings)):
        raise ValueError("inconsistent vulnerability counts")
    for category, notices in report["warnings"].items():
        if not isinstance(notices, list):
            raise ValueError("expected a list of advisory warnings")
        for notice in notices:
            package = notice["package"]
            advisory = notice.get("advisory") or {}
            summary = dict(kind=category, package=package["name"], version=package["version"])
            if advisory.get("id"):
                summary["advisory"] = advisory["id"]
            print("[cargo-audit-blocking] WARNING", json.dumps(summary), file=sys.stderr)
except (AttributeError, KeyError, OSError, TypeError, ValueError) as error:
    print(f"[cargo-audit-blocking] ERROR — cannot read cargo audit result ({error})", file=sys.stderr)
    sys.exit(2)

if findings:
    print("[cargo-audit-blocking] FAIL — unresolved advisories", file=sys.stderr)
    print(json.dumps(findings, indent=2), file=sys.stderr)
    sys.exit(1)
if scan.returncode:
    print(f"[cargo-audit-blocking] ERROR — cargo audit exited with status {scan.returncode}", file=sys.stderr)
    sys.exit(2)
print("[cargo-audit-blocking] PASS — no unresolved advisories")
PYTHON
