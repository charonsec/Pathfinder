#!/usr/bin/env python3
"""
Find the unknown 6th suppressed FP (not AUTH).
Diff z3_only FPs vs full_no_auth FPs.
"""

import pandas as pd

df = pd.read_csv('per_contract_results.csv')

z3_fps = set(df[(df['config_short'] == 'z3_only') & (df['verdict'] == 'FP')]['addr'])
noauth_fps = set(df[(df['config_short'] == 'full_no_auth') & (df['verdict'] == 'FP')]['addr'])

# FPs suppressed by AUTH: in z3_only but NOT in full_no_auth
auth_suppressed = z3_fps - noauth_fps
print(f"FPs suppressed by AUTH (5 expected): {len(auth_suppressed)}")
for addr in sorted(auth_suppressed):
    row = df[(df['config_short'] == 'z3_only') & (df['addr'] == addr)].iloc[0]
    print(f"  {addr}: {row['detail'][:150] if pd.notna(row['detail']) else 'N/A'}...")

print()

# FPs in full_no_auth (18 total) - these are NOT suppressed by AUTH
print(f"FPs in full_no_auth (18):")
for addr in sorted(noauth_fps):
    row = df[(df['config_short'] == 'full_no_auth') & (df['addr'] == addr)].iloc[0]
    print(f"  {addr}: {row['detail'][:150] if pd.notna(row['detail']) else 'N/A'}...")

print()

# FPs in full (13 total) - these are suppressed by ALL PPTs
full_fps = set(df[(df['config_short'] == 'full') & (df['verdict'] == 'FP')]['addr'])
print(f"FPs in full (13):")
for addr in sorted(full_fps):
    row = df[(df['config_short'] == 'full') & (df['addr'] == addr)].iloc[0]
    print(f"  {addr}: {row['detail'][:150] if pd.notna(row['detail']) else 'N/A'}...")

print()

# The unknown 6th: in z3_only but NOT in full
unknown_suppressed = z3_fps - full_fps
print(f"Total suppressed by ALL PPTs (6): {len(unknown_suppressed)}")
for addr in sorted(unknown_suppressed):
    z3_row = df[(df['config_short'] == 'z3_only') & (df['addr'] == addr)].iloc[0]
    full_row = df[(df['config_short'] == 'full') & (df['addr'] == addr)].iloc[0]
    print(f"  {addr}: z3_only=FP, full=TN")
    print(f"    z3_only detail: {z3_row['detail'][:150] if pd.notna(z3_row['detail']) else 'N/A'}...")
    print(f"    full suppressor_fired: {full_row['suppressor_fired']}")