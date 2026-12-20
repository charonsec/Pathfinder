#!/usr/bin/env python3
"""
Exact McNemar test using binomtest (new SciPy API).
"""

import pandas as pd
from scipy.stats import binomtest

df = pd.read_csv('per_contract_results.csv')

def exact_mcnemar(a_only, b_only):
    """Two-sided exact binomial test for McNemar."""
    n = a_only + b_only
    if n == 0:
        return 1.0
    result = binomtest(a_only, n, 0.5, alternative='two-sided')
    return result.pvalue

# Test 1: ALL PPTs (full_no_cei vs z3_only) - 6 discordant
print("=== ALL PPTs vs Z3_ONLY ===")
a_only = 6  # z3_only has FP, full_no_cei has TN
b_only = 0  # full_no_cei has FP, z3_only has TN
p = exact_mcnemar(a_only, b_only)
print(f"  a_only={a_only}, b_only={b_only}, p={p:.4f}")

# Test 2: AUTH suppressor (full_no_auth vs full) - 5 discordant
print("\n=== AUTH suppressor (full_no_auth vs full) ===")
a_only = 5  # full_no_auth=FP, full=TN
b_only = 0  # full=FP, full_no_auth=TN
p = exact_mcnemar(a_only, b_only)
print(f"  a_only={a_only}, b_only={b_only}, p={p:.4f}")

# Test 3: MUTEX suppressor (full_no_mutex vs full) - 0 discordant
print("\n=== MUTEX suppressor (full_no_mutex vs full) ===")
a_only = 0
b_only = 0
print(f"  a_only={a_only}, b_only={b_only}, no difference")

# Test 4: INIT suppressor (full_no_init vs full) - 0 discordant
print("\n=== INIT suppressor (full_no_init vs full) ===")
a_only = 0
b_only = 0
print(f"  a_only={a_only}, b_only={b_only}, no difference")

# Test 5: CEI suppressor (full_no_cei vs full) - 0 discordant
print("\n=== CEI suppressor (full_no_cei vs full) ===")
a_only = 0
b_only = 0
print(f"  a_only={a_only}, b_only={b_only}, no difference")

# Test 6: INHERIT suppressor (full_no_inherit vs full) - 0 discordant
print("\n=== INHERIT suppressor (full_no_inherit vs full) ===")
a_only = 0
b_only = 0
print(f"  a_only={a_only}, b_only={b_only}, no difference")

# Compare full_no_auth vs z3_only (AUTH only contribution)
print("\n=== AUTH contribution (full_no_auth vs z3_only) ===")
sub_fa = df[df['config_short'] == 'full_no_auth'].set_index('addr')
sub_zo = df[df['config_short'] == 'z3_only'].set_index('addr')
common = sub_fa.index.intersection(sub_zo.index)

# Need ground truth to define correct/incorrect
# But we can just look at FP differences on negatives
neg_addrs = sub_fa[sub_fa['gt_label'] == 0].index
fa_neg = sub_fa.loc[neg_addrs]
zo_neg = sub_zo.loc[neg_addrs]

fa_fp = (fa_neg['verdict'] == 'FP').astype(int)
zo_fp = (zo_neg['verdict'] == 'FP').astype(int)

# McNemar on FP counts among negatives
a_only = ((fa_fp == 1) & (zo_fp == 0)).sum()  # full_no_auth FP, z3_only TN
b_only = ((fa_fp == 0) & (zo_fp == 1)).sum()  # full_no_auth TN, z3_only FP
print(f"  On {len(neg_addrs)} negatives: a_only={a_only}, b_only={b_only}")
p = exact_mcnemar(a_only, b_only)
print(f"  Exact McNemar p={p:.4f}")

# Summary table
print("\n=== SUMMARY ===")
print(f"{'Comparison':<40} {'a_only':>8} {'b_only':>8} {'p-value':>10} {'Interpretation'}")
print("-" * 80)
print(f"{'ALL PPTs vs Z3_ONLY':<40} {6:>8} {0:>8} {exact_mcnemar(6,0):>10.4f}  Weak evidence")
print(f"{'AUTH suppressor (5 FPs)':<40} {5:>8} {0:>8} {exact_mcnemar(5,0):>10.4f}  Not significant at 0.05")
print(f"{'MUTEX/INIT/CEI/INHERIT':<40} {0:>8} {0:>8} {'1.0000':>10}  Not exercised")