#!/usr/bin/env python3
"""
Generate per-contract CSV from ablation results.
Merges vuln + non-vuln results, adds ground truth, suppressor info, runtime.
"""

import csv
import re
import pandas as pd
from pathlib import Path


def extract_addr(fname: str) -> str | None:
    m = re.search(r'0x([a-fA-F0-9]{40})', fname)
    return m.group(0).lower() if m else None


def parse_suppressor(detail: str) -> str:
    """Extract which suppressor (if any) was mentioned in debug output."""
    if not detail or detail == '' or pd.isna(detail):
        return 'none'
    detail_lower = str(detail).lower()
    suppressors = []
    if 'mutex' in detail_lower or 'nonreentrant' in detail_lower or 'lock' in detail_lower:
        suppressors.append('mutex')
    if 'authorization' in detail_lower or 'auth' in detail_lower or 'onlyowner' in detail_lower or 'msg.sender' in detail_lower:
        suppressors.append('auth')
    if 'initialization' in detail_lower or 'initializer' in detail_lower:
        suppressors.append('init')
    if 'cei' in detail_lower or 'checks-effects' in detail_lower or 'zeroed' in detail_lower:
        suppressors.append('cei')
    if 'inherited' in detail_lower or 'modifier' in detail_lower:
        suppressors.append('inherit')
    return '|'.join(suppressors) if suppressors else 'none'


def parse_verdict(status: str, detail: str) -> str:
    """Determine verdict: TP, FP, TN, FN, ERROR, TIMEOUT, COMPILE_ERROR"""
    if status == 'timeout':
        return 'TIMEOUT'
    if status == 'compile_error':
        return 'COMPILE_ERROR'
    if status == 'task_error':
        return 'ERROR'
    if status != 'ok':
        return f'UNKNOWN_STATUS_{status}'

    # Properly handle NaN/empty detail
    has_finding = pd.notna(detail) and str(detail).strip() != ''
    return 'FINDING' if has_finding else 'NO_FINDING'


def main():
    # Paths
    vuln_csv = Path('ablation_vuln_reentrancy_results.csv')
    nonvuln_csv = Path('ablation_nonvuln_reentrancy_results.csv')
    labels_csv = Path('/mnt/data/sc-developer-study-1/Empirical Evaluation of Security Analyzers/Tools_Labels/Reentrancy_labels.csv')

    out_csv = Path('per_contract_results.csv')

    # Load labels
    labels_df = pd.read_csv(labels_csv)
    labels_df['addr'] = labels_df['contract_address'].map(extract_addr)
    label_lookup = dict(zip(labels_df['addr'], labels_df['label']))

    # Load ablation results
    vuln_df = pd.read_csv(vuln_csv)
    nonvuln_df = pd.read_csv(nonvuln_csv)
    df = pd.concat([vuln_df, nonvuln_df], ignore_index=True)

    # Extract address
    df['addr'] = df['file'].apply(extract_addr)

    # Map ground truth
    df['gt_label'] = df['addr'].map(label_lookup)
    # Some addresses might not be in labels (e.g., IntegerOU files mixed in)
    # Keep them but mark gt_label as -1
    df['gt_label'] = df['gt_label'].fillna(-1).astype(int)

    # Parse suppressor and verdict
    df['suppressor_fired'] = df['detail'].apply(parse_suppressor)
    df['raw_verdict'] = df.apply(lambda r: parse_verdict(r['status'], r['detail']), axis=1)

    # Determine final verdict with ground truth
    def final_verdict(row):
        rv = row['raw_verdict']
        gt = row['gt_label']
        if rv in ('TIMEOUT', 'COMPILE_ERROR', 'ERROR'):
            return rv
        if gt == -1:
            return f'{rv}_NO_GT'
        has_finding = rv == 'FINDING'
        if gt == 1 and has_finding:
            return 'TP'
        if gt == 1 and not has_finding:
            return 'FN'
        if gt == 0 and has_finding:
            return 'FP'
        if gt == 0 and not has_finding:
            return 'TN'
        return 'UNKNOWN'

    df['verdict'] = df.apply(final_verdict, axis=1)

    # Extract config short name
    df['config_short'] = df['config']

    # Estimate runtime: not directly stored, but we can note task status
    # If raw_stdout exists, we could parse time; for now mark as unknown
    df['runtime_ms'] = -1  # placeholder

    # Select and order columns
    out_cols = [
        'file', 'addr', 'gt_label', 'config_short', 'status',
        'verdict', 'suppressor_fired', 'type', 'detail', 'runtime_ms'
    ]

    df[out_cols].to_csv(out_csv, index=False)
    print(f'Written {len(df)} rows to {out_csv}')
    print(f'Ground truth coverage: {(df["gt_label"] != -1).sum()} / {len(df)}')
    print(f'Verdict distribution:')
    print(df['verdict'].value_counts().to_string())


if __name__ == '__main__':
    main()