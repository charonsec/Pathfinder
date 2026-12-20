#!/usr/bin/env python3
"""Debug the per-contract CSV generation."""

import pandas as pd
import re
from pathlib import Path


def extract_addr(fname: str) -> str | None:
    m = re.search(r'0x([a-fA-F0-9]{40})', fname)
    return m.group(0).lower() if m else None


vuln_csv = Path('ablation_vuln_reentrancy_results.csv')
nonvuln_csv = Path('ablation_nonvuln_reentrancy_results.csv')

vuln_df = pd.read_csv(vuln_csv)
nonvuln_df = pd.read_csv(nonvuln_csv)

print(f"Vuln rows: {len(vuln_df)}, Nonvuln rows: {len(nonvuln_df)}")
print(f"Vuln columns: {list(vuln_df.columns)}")
print(f"Nonvuln columns: {list(nonvuln_df.columns)}")

print("\n--- Vuln detail sample ---")
print(vuln_df['detail'].head(10).tolist())
print(f"Vuln detail dtype: {vuln_df['detail'].dtype}")
print(f"Vuln detail nulls: {vuln_df['detail'].isna().sum()}")
print(f"Vuln detail empty strings: {(vuln_df['detail'] == '').sum()}")

print("\n--- Nonvuln detail sample ---")
print(nonvuln_df['detail'].head(10).tolist())
print(f"Nonvuln detail dtype: {nonvuln_df['detail'].dtype}")
print(f"Nonvuln detail nulls: {nonvuln_df['detail'].isna().sum()}")
print(f"Nonvuln detail empty strings: {(nonvuln_df['detail'] == '').sum()}")

print("\n--- Vuln config counts ---")
print(vuln_df['config'].value_counts())

print("\n--- Nonvuln config counts ---")
print(nonvuln_df['config'].value_counts())

# Check unique contracts
vuln_df['addr'] = vuln_df['file'].apply(extract_addr)
nonvuln_df['addr'] = nonvuln_df['file'].apply(extract_addr)
print(f"\nUnique vuln addrs: {vuln_df['addr'].nunique()}")
print(f"Unique nonvuln addrs: {nonvuln_df['addr'].nunique()}")

# Check status values
print("\n--- Vuln status ---")
print(vuln_df['status'].value_counts())
print("\n--- Nonvuln status ---")
print(nonvuln_df['status'].value_counts())

# Check type values
print("\n--- Vuln type ---")
print(vuln_df['type'].value_counts())
print("\n--- Nonvuln type ---")
print(nonvuln_df['type'].value_counts())