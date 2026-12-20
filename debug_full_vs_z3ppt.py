#!/usr/bin/env python3
"""
Debug why 'full' and 'z3_ppt' give identical results.
Check if XCFG (cross-contract) findings are being counted.
"""

import pandas as pd
from pathlib import Path


def main():
    df = pd.read_csv('per_contract_results.csv')
    
    # Compare full vs z3_ppt row by row
    full = df[df['config_short'] == 'full'].set_index('addr')
    z3_ppt = df[df['config_short'] == 'z3_ppt'].set_index('addr')
    
    common = full.index.intersection(z3_ppt.index)
    full = full.loc[common]
    z3_ppt = z3_ppt.loc[common]
    
    # Check verdict differences
    diff = (full['verdict'] != z3_ppt['verdict'])
    print(f"Verdict differences: {diff.sum()} / {len(common)}")
    
    if diff.sum() > 0:
        print(full[diff][['verdict']].join(z3_ppt[diff][['verdict']], rsuffix='_z3ppt'))
    
    # Check type differences (single vs cross)
    full_type = full['type'].fillna('none')
    z3_ppt_type = z3_ppt['type'].fillna('none')
    type_diff = (full_type != z3_ppt_type)
    print(f"\nType differences: {type_diff.sum()} / {len(common)}")
    
    if type_diff.sum() > 0:
        print(full[type_diff][['type', 'detail']].join(z3_ppt[type_diff][['type', 'detail']], rsuffix='_z3ppt'))
    
    # Count cross-contract findings in each
    full_cross = (full['type'] == 'cross').sum()
    z3_ppt_cross = (z3_ppt['type'] == 'cross').sum()
    full_single = (full['type'] == 'single').sum()
    z3_ppt_single = (z3_ppt['type'] == 'single').sum()
    
    print(f"\n--- Finding type counts ---")
    print(f"full:     single={full_single}, cross={full_cross}")
    print(f"z3_ppt:   single={z3_ppt_single}, cross={z3_ppt_cross}")
    
    # Check detail for cross-contract findings
    print(f"\n--- Cross-contract findings in 'full' ---")
    cross_rows = full[full['type'] == 'cross']
    for addr, row in cross_rows.iterrows():
        print(f"  {addr}: {row['detail'][:200]}...")
    
    print(f"\n--- Cross-contract findings in 'z3_ppt' ---")
    cross_rows = z3_ppt[z3_ppt['type'] == 'cross']
    for addr, row in cross_rows.iterrows():
        print(f"  {addr}: {row['detail'][:200]}...")


if __name__ == '__main__':
    main()