#!/usr/bin/env python3
"""
Run vanilla Slither on the same 125 contracts for baseline comparison.
Outputs per-contract CSV format matching our results.
"""

import csv
import os
import subprocess
import sys
import time
from pathlib import Path

import pandas as pd
import re

from pathfinder.config import (
    get_vuln_files, get_nonvuln_files, get_labels_path, extract_addr
)


def run_slither_on_file(sol_file: str, timeout: int = 120):
    """Run vanilla slither --detect reentrancy on a single file."""
    cmd = ["slither", sol_file, "--detect", "reentrancy"]
    
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return -1, "", "timeout"


def parse_slither_findings(stdout: str, stderr: str):
    """Parse Slither reentrancy findings from output."""
    findings = []
    for line in (stdout + "\n" + stderr).splitlines():
        line = line.strip()
        if "Reentrancy" in line and ("external call" in line or "reentrancy" in line.lower()):
            findings.append({"type": "single", "detail": line})
    return findings


def main(limit_vuln: int | None = None, limit_nonvuln: int | None = None):
    vuln_files = get_vuln_files(limit_vuln)
    nonvuln_files = get_nonvuln_files(limit_nonvuln)
    
    all_files = [(f, 1) for f in vuln_files] + [(f, 0) for f in nonvuln_files]
    print(f"Running vanilla Slither on {len(all_files)} contracts...")
    
    OUT_CSV = Path("slither_baseline_results.csv")
    
    with OUT_CSV.open("w", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["file", "gt_label", "status", "type", "detail"])
        
        for i, (f, gt_label) in enumerate(all_files, 1):
            print(f"  [{i}/{len(all_files)}] {f.name}")
            
            returncode, stdout, stderr = run_slither_on_file(str(f))
            
            if returncode == -1:
                status = "timeout"
                findings = []
            elif returncode not in (0, 1, 255):
                status = "compile_error"
                findings = []
            else:
                status = "ok"
                findings = parse_slither_findings(stdout, stderr)
            
            if not findings:
                writer.writerow([str(f), gt_label, status, "", ""])
            else:
                for fd in findings:
                    writer.writerow([str(f), gt_label, status, fd["type"], fd["detail"]])
    
    print(f"\nWrote {OUT_CSV}")


if __name__ == "__main__":
    # Same limits as our ablation: 95 vuln, 30 non-vuln
    limit_vuln = int(sys.argv[1]) if len(sys.argv) > 1 else 95
    limit_nonvuln = int(sys.argv[2]) if len(sys.argv) > 2 else 30
    main(limit_vuln, limit_nonvuln)