#!/bin/bash
# PATHFINDER ablation demo — run a few contracts through all 8 configs.
# Requires the celery worker service (docker compose up -d worker).
# Usage: ./demo_ablation.sh [LIMIT]   # LIMIT = number of vuln contracts (default 3)
set -e
cd /app

LIMIT="${1:-3}"

echo "▶ PATHFINDER ablation demo: $LIMIT vuln contracts × 8 configs"
echo ""

python run_vuln_reentrancy.py "$LIMIT"

echo ""
echo "▶ results written to ./ablation_vuln_reentrancy_results.csv"
echo "  inspect: python generate_comparison.py   (or)   python evaluate_contract_level.py --input ablation_vuln_reentrancy_results.csv"
