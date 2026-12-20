#!/usr/bin/env python3
"""
Error analysis: identify the 19 contracts where CEI suppressor causes false negatives.
"""

import pandas as pd
import re
from pathlib import Path


def extract_addr(fname: str) -> str | None:
    m = re.search(r'0x([a-fA-F0-9]{40})', fname)
    return m.group(0).lower() if m else None


def main():
    df = pd.read_csv('per_contract_results.csv')
    
    # Get the 19 FNs from 'full' that are TP in 'full_no_cei'
    full_fn = df[(df['config_short'] == 'full') & (df['verdict'] == 'FN')]
    full_no_cei_tp = df[(df['config_short'] == 'full_no_cei') & (df['verdict'] == 'TP')]
    
    fn_addrs = set(full_fn['addr'].unique())
    tp_addrs = set(full_no_cei_tp['addr'].unique())
    
    cei_fn_addrs = fn_addrs & tp_addrs
    print(f"Contracts where CEI suppressor causes FN: {len(cei_fn_addrs)}")
    
    # Get details for these contracts
    for addr in sorted(cei_fn_addrs):
        print(f"\n{'='*80}")
        print(f"ADDRESS: {addr}")
        print(f"{'='*80}")
        
        # Show full config (FN)
        full_row = df[(df['config_short'] == 'full') & (df['addr'] == addr)].iloc[0]
        print(f"\n--- FULL config (FN) ---")
        print(f"Status: {full_row['status']}")
        print(f"Suppressor fired: {full_row['suppressor_fired']}")
        print(f"Detail: {full_row['detail'][:500] if pd.notna(full_row['detail']) else 'N/A'}...")
        
        # Show full_no_cei config (TP)
        no_cei_row = df[(df['config_short'] == 'full_no_cei') & (df['addr'] == addr)].iloc[0]
        print(f"\n--- FULL_NO_CEI config (TP) ---")
        print(f"Status: {no_cei_row['status']}")
        print(f"Suppressor fired: {no_cei_row['suppressor_fired']}")
        print(f"Detail: {no_cei_row['detail'][:500] if pd.notna(no_cei_row['detail']) else 'N/A'}...")
        
        # Show z3_only for comparison
        z3_row = df[(df['config_short'] == 'z3_only') & (df['addr'] == addr)].iloc[0]
        print(f"\n--- Z3_ONLY config ---")
        print(f"Verdict: {z3_row['verdict']}")
        print(f"Suppressor fired: {z3_row['suppressor_fired']}")
        print(f"Detail: {z3_row['detail'][:300] if pd.notna(z3_row['detail']) else 'N/A'}...")


if __name__ == '__main__':
    main()