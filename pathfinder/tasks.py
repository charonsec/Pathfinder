import fcntl
import os
import re
import json
import subprocess
import shutil
from pathlib import Path

from .celery_app import app

# Use env vars for portability, fallback to local .venv
SLITHER_BIN = os.getenv("PATHFINDER_SLITHER_BIN") or shutil.which("slither") or str(
    Path(__file__).resolve().parent.parent / ".venv" / "bin" / "slither"
)
# Check both project .venv and global solc-select locations
SOLC_ARTIFACTS = Path(
    os.getenv("PATHFINDER_SOLC_ARTIFACTS")
    or str(Path.home() / ".solc-select" / "artifacts")
)
GLOBAL_SOLC_ARTIFACTS = Path.home() / ".solc-select" / "artifacts"
SOLC_LOCK = "/tmp/solc_select.lock"


def _solc_binary(version: str) -> Path | None:
    """
    Return the executable path for a solc version.
    Handles both layouts:
      artifacts/solc-X.Y.Z            (flat, older solc-select)
      artifacts/solc-X.Y.Z/solc-X.Y.Z (nested, newer solc-select)
    Checks both project and global solc-select locations.
    """
    for artifacts in (SOLC_ARTIFACTS, GLOBAL_SOLC_ARTIFACTS):
        base = artifacts / f"solc-{version}"
        nested = base / f"solc-{version}"
        if nested.is_file():
            return nested
        if base.is_file():
            return base
    return None


def _detect_pragma(sol_file: str) -> str | None:
    try:
        with open(sol_file, "r", errors="ignore") as fh:
            head = fh.read(4000)
    except OSError:
        return None
    m = re.search(r"pragma\s+solidity\s+([^;]+);", head)
    return m.group(1).strip() if m else None


def _resolve_solc_path(pragma_expr: str | None) -> str | None:
    if not pragma_expr:
        return None

    def parse_v(v):
        return tuple(int(p) for p in v.split("."))

    def pragma_range(expr):
        """Parse a solidity pragma expression into
        (required, upper_exclusive, exact).
        required/upper may be None when the bound is unbounded.
        exact is set for a bare version pin with no range operator."""
        expr = expr.strip().lower()
        m = re.search(r"(\d+)\.(\d+)\.(\d+)", expr)
        if not m:
            return None, None, None
        v = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
        if "^" in expr:
            # Caret range: >= v, upper bound bumps the minor for 0.x,
            # the major otherwise.
            upper = (0, v[1] + 1, 0) if v[0] == 0 else (v[0] + 1, 0, 0)
            return v, upper, None
        if "~" in expr:
            return v, (v[0], v[1] + 1, 0), None
        if ">=" in expr:
            return v, None, None
        if "<=" in expr:
            return None, v, None
        if "<" in expr:
            return None, v, None
        if ">" in expr:
            return v, None, None
        # Exact version
        return v, v, v

    try:
        result = subprocess.run(
            ["solc-select", "versions"],
            capture_output=True, text=True, timeout=10
        )
        # Keep only real version tokens (the output also contains the
        # "(current, set by ...)" suffix for the active version)
        installed = [v for v in result.stdout.split()
                     if re.fullmatch(r"\d+\.\d+\.\d+", v)]
    except Exception:
        installed = []

    required, upper, exact = pragma_range(pragma_expr)

    if installed:
        def is_compatible(v):
            pv = parse_v(v)
            if exact is not None:
                return pv == exact
            if required is not None and pv < required:
                return False
            if upper is not None and pv >= upper:
                return False
            return True

        compatible = [v for v in installed if is_compatible(v)]
        if compatible:
            compatible.sort(key=parse_v)
            return str(_solc_binary(compatible[-1]))
        # Fallback: highest installed
        installed.sort(key=parse_v)
        return str(_solc_binary(installed[-1]))

    # Fallback: try regex extraction
    versions = re.findall(r"\d+\.\d+\.\d+", pragma_expr)
    if not versions:
        return None

    candidates = []
    for v in versions:
        p = _solc_binary(v)
        if p is not None:
            candidates.append((v, p))

    if not candidates:
        return None

    candidates.sort(key=lambda x: tuple(int(p) for p in x[0].split(".")))
    return str(candidates[-1][1])


def _ensure_installed(version: str) -> bool:
    if _solc_binary(version) is not None:
        return True

    with open(SOLC_LOCK, "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            if _solc_binary(version) is not None:
                return True
            r = subprocess.run(
                ["solc-select", "install", version],
                capture_output=True, text=True, timeout=180,
            )
            return r.returncode == 0 and _solc_binary(version) is not None
        except Exception:
            return False
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)


def _parse_findings(stdout: str, stderr: str):
    findings = []
    # First priority: parse structured JSON output (PATHFINDER_JSON:)
    for line in (stdout + "\n" + stderr).splitlines():
        line = line.strip()
        if line.startswith("PATHFINDER_JSON:"):
            try:
                json_str = line[len("PATHFINDER_JSON:"):]
                record = json.loads(json_str)
                # Only count SAT as positive finding
                if record.get("sat_finding"):
                    findings.append({
                        "type": record.get("config", "single-contract"),
                        "detail": record.get("detail", ""),
                        "z3_result": record.get("z3_result"),
                        "sat_finding": True,
                        "unknown_finding": False
                    })
                elif record.get("unknown_finding"):
                    findings.append({
                        "type": record.get("config", "single-contract"),
                        "detail": record.get("detail", ""),
                        "z3_result": record.get("z3_result"),
                        "sat_finding": False,
                        "unknown_finding": True
                    })
            except json.JSONDecodeError:
                pass
    # Fallback: legacy human-readable parsing (for compatibility)
    if not findings:
        for line in (stdout + "\n" + stderr).splitlines():
            line = line.strip()
            if line.startswith("Reentrancy (single-contract"):
                findings.append({"type": "single", "detail": line, "z3_result": "UNKNOWN", "sat_finding": False, "unknown_finding": False})
            elif line.startswith("Reentrancy (cross-contract"):
                findings.append({"type": "cross", "detail": line, "z3_result": "UNKNOWN", "sat_finding": False, "unknown_finding": False})
    return findings


@app.task(bind=True, max_retries=0)
def run_slither(self, sol_file: str, config_name: str, config_env: dict,
                timeout: int = 60):
    env = os.environ.copy()
    for k, v in config_env.items():
        env[k] = v
    env["Z3_TIMEOUT_MS"] = str(timeout * 1000)

    cmd = [SLITHER_BIN, sol_file, "--detect", "pathfinder"]

    pragma = _detect_pragma(sol_file)
    solc_path = _resolve_solc_path(pragma)
    if solc_path is None and pragma:
        m = re.search(r"\d+\.\d+\.\d+", pragma)
        if m and _ensure_installed(m.group(0)):
            solc_path = str(_solc_binary(m.group(0)))
    if solc_path:
        cmd += ["--solc", solc_path]

    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True,
            timeout=timeout + 30, env=env,
        )
    except subprocess.TimeoutExpired:
        return {"file": sol_file, "config": config_name,
                "status": "timeout", "findings": []}

    # Slither returns:
    #   0 = no issues found
    #   1 = issues found (but no compilation errors)
    #   255 = issues found (legacy behavior)
    # Other non-zero codes = compilation/runtime errors
    findings = _parse_findings(proc.stdout, proc.stderr)
    if proc.returncode not in (0, 1, 255):
        # Actual compilation/runtime error
        return {"file": sol_file, "config": config_name,
                "status": "compile_error",
                "error": proc.stderr[-400:], "findings": []}

    # Extract structured finding data for evaluation CSV
    sat_findings = [f for f in findings if f.get("sat_finding")]
    unknown_findings = [f for f in findings if f.get("unknown_finding")]
    
    return {"file": sol_file, "config": config_name, "status": "ok",
            "findings": findings,
            "sat_count": len(sat_findings),
            "unknown_count": len(unknown_findings),
            "raw_stdout": proc.stdout[-2000:]}