#!/bin/bash
# PATHFINDER — polished demo
# Usage: ./demo.sh [contract.sol]
# Default: test_contracts/reentrancy_test.sol

set -e

# Work from the project root (works on the host and in the container)
if [ -d /app ]; then
    cd /app
else
    cd "$(dirname "$0")"
fi

CONTRACT="${1:-test_contracts/reentrancy_test.sol}"

# --- colors (tty only, honor NO_COLOR) -----------------------------------
if [ -t 1 ] && [ -z "$NO_COLOR" ]; then
    BOLD=$'\033[1m'; DIM=$'\033[2m'; RESET=$'\033[0m'
    GREEN=$'\033[0;32m'; BLUE=$'\033[0;34m'; YELLOW=$'\033[1;33m'
    RED=$'\033[0;31m'; CYAN=$'\033[0;36m'; MAGENTA=$'\033[0;35m'
else
    BOLD=; DIM=; RESET=; GREEN=; BLUE=; YELLOW=; RED=; CYAN=; MAGENTA=
fi

banner() {
    printf '%s%s%s\n' "${CYAN}${BOLD}" "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" "$RESET"
    printf '  %s%sPATHFINDER%s  %s— path-feasibility-aware reentrancy detection%s\n' "${CYAN}${BOLD}" "" "$RESET" "$DIM" "$RESET"
    printf '%s%s%s\n\n' "${CYAN}${BOLD}" "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" "$RESET"
}

label() { printf '%s%s%s\n  %s\n\n' "$DIM" "$1" "$RESET" "$2"; }
hr()    { printf '%s%s%s\n' "$DIM" "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" "$RESET"; }

banner

label "TARGET" "$CONTRACT"

# --- config panel -----------------------------------------------------------
printf '%s%s%s\n' "$DIM" "CONFIG" "$RESET"
for v in Z3 PPT_MUTEX PPT_AUTH PPT_INIT PPT_CEI PPT_INHERIT XCFG; do
    val="${!v}"
    if [ -z "$val" ]; then val=1; fi
    if [ "$val" = "1" ]; then
        dot="${GREEN}●${RESET}"; suffix="on"
    else
        dot="${RED}○${RESET}"; suffix="off"
    fi
    printf '  %s %-14s %s %-3s %s\n' "$dot" "$v=$val" "$DIM" "$suffix" "$RESET"
done
printf '\n'

# --- resolve solc for this contract -----------------------------------------
set +e
SOLC=$(CONTRACT="$CONTRACT" python3 - <<'PY'
import os
from pathfinder.tasks import _detect_pragma, _resolve_solc_path
try:
    pragma = _detect_pragma(os.environ["CONTRACT"])
    print(_resolve_solc_path(pragma) or "")
except Exception:
    print("")
PY
)
set -e

if [ -n "$SOLC" ]; then
    printf '  %ssolc%s      : %s\n\n' "$DIM" "$RESET" "$SOLC"
    ARGS=(--solc "$SOLC")
else
    printf '  %ssolc%s      : (not found — using default shim)\n' "$DIM" "$RESET"
    printf '  %s⚠ The default solc may not match this contract\x27s pragma.\n\n' "$RED" "$RESET"
    ARGS=()
fi

# --- run the detector --------------------------------------------------------
set +e
OUTPUT=$(slither "$CONTRACT" --detect pathfinder "${ARGS[@]}" 2>&1)
CODE=$?
set -e

# Detect real failure (compilation error / python crash) — not a finding exit code
# A compilation error or crashed detector can still exit 0/255, so also
# inspect the output itself.
if [ $CODE -ne 0 ] && [ $CODE -ne 1 ] && [ $CODE -ne 255 ]; then
    FAIL=1
elif printf '%s' "$OUTPUT" | grep -qE "(InvalidCompilation|Traceback \(most recent call last\)|ImportError|ModuleNotFoundError|Error: Expected|Error during compilation|^[^ ]+:[0-9]+:[0-9]+: Error:)"; then
    FAIL=1
fi

if [ "${FAIL:-0}" = "1" ]; then
    printf '%s\n✗ slither failed%s\n\n' "$RED" "$RESET"
    printf '%s\n' "$OUTPUT" | tail -25
    exit 1
fi

# --- render ------------------------------------------------------------------
env OUTPUT="$OUTPUT" CONTRACT="$CONTRACT" python3 - <<'PY'
import json, os, sys

output = os.environ.get("OUTPUT", "")
contract = os.environ.get("CONTRACT", "")

BOLD   = "\033[1m"   if sys.stdout.isatty() and not os.environ.get("NO_COLOR") else ""
DIM    = "\033[2m"   if BOLD else ""
RESET  = "\033[0m"  if BOLD else ""
GREEN  = "\033[0;32m" if BOLD else ""
RED    = "\033[0;31m" if BOLD else ""
YELLOW = "\033[1;33m" if BOLD else ""
CYAN   = "\033[0;36m" if BOLD else ""

records = []
for line in output.splitlines():
    line = line.strip()
    if line.startswith("PATHFINDER_JSON:"):
        try:
            records.append(json.loads(line[len("PATHFINDER_JSON:"):]))
        except Exception:
            pass

sat = [r for r in records if r.get("sat_finding")]
unsat = [r for r in records if not r.get("sat_finding") and not r.get("unknown_finding") and r.get("z3_result") == "UNSAT"]
unknown = [r for r in records if r.get("unknown_finding")]

print(f"{CYAN}{BOLD}FINDINGS{RESET}\n")

if not sat and not unsat and not unknown:
    print(f"  {GREEN}✓{RESET}  No reentrancy findings — no feasible paths.\n")
else:
    if sat:
        print(f"  {GREEN}{BOLD}SAT (path feasible){RESET}")
        for r in sat:
            tag = "single-contract" if r.get("config") == "single-contract" else "cross-contract"
            print(f"    {r.get('contract','?'):<24} {r.get('function','?'):<18} {tag}")
        print()
    if unsat:
        print(f"  {DIM}UNSAT (path not feasible — suppressed){RESET}")
        for r in unsat:
            print(f"    {r.get('contract','?'):<24} {r.get('function','?'):<18} path rejected by Z3")
        print()
    if unknown:
        print(f"  {YELLOW}UNKNOWN (abstained){RESET}")
        for r in unknown:
            print(f"    {r.get('contract','?'):<24} {r.get('function','?'):<18} Z3 timed out")
        print()

single = sum(1 for r in sat if r.get("config") == "single-contract")
cross  = sum(1 for r in sat if r.get("config") == "cross-contract")

sep = "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
print(f"{DIM}{sep}{RESET}\n")
print(f"  {BOLD}Summary{RESET}")
print(f"    Contract      : {contract}")
print(f"    SAT findings  : {len(sat)}  ({single} single-contract + {cross} cross-contract)")
print(f"    UNSAT         : {len(unsat)}  (path rejected — correctly suppressed)")
print(f"    UNKNOWN       : {len(unknown)}  (abstained)")
print()
print(f"{CYAN}{BOLD}Demo complete.{RESET} {DIM}Set env vars (e.g. PPT_MUTEX=0) for ablation-style runs: ./demo.sh [contract]{RESET}\n")
PY

exit 0
