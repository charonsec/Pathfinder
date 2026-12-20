# PATHFINDER — Docker Quick Start (presentation)

Pre-built container image with PATHFINDER (slither + Z3 + celery + Redis + solc) and the
ScBench Reentrancy dataset baked in. No host toolchain required — just Docker.

## 1. Build & start

```bash
docker compose build       # first time only (~10 min)
docker compose up -d       # redis + worker + app shell (detached)
```

## 2. Demo 1 — detector on a synthetic contract (fast, always works)

```bash
# Show default config (all suppressors on)
docker compose exec pathfinder ./demo.sh

# Hide a suppressor (e.g. no mutex) — set unprefixed env vars
docker compose exec pathfinder bash -c 'PPT_MUTEX=0 ./demo.sh'

# On a real dataset contract
docker compose exec pathfinder bash -c 'ls Solidity | head'
docker compose exec pathfinder bash -c './demo.sh "Solidity/Reentrancy*1*0x01f8c4e3fa3edeb29e514cba738d87ce8c091d3f.sol"'
```

## 3. Demo 2 — ablation over the dataset (requires worker)

```bash
# worker service must be up: it is part of docker compose up -d
docker compose exec pathfinder ./demo_ablation.sh 3   # 3 contracts × 8 configs
```

Results land in `/app/ablation_vuln_reentrancy_results.csv`.

## 4. Tear down

```bash
docker compose down        # stop containers (data in container is lost)
docker compose down -v     # also wipe redis volumes
```

## Quick reference — container layout

| Path | Content |
|------|--------|
| `/app` | Project source + baked dataset |
| `/app/Solidity` | ScBench Reentrancy dataset (185 contracts) |
| `/app/test_contracts` | Synthetic test contracts (true/false positives) |
| `/app/dashboard` | Static results dashboard (HTML) |
| `/app/pathfinder` | Detector, Celery app, config |

| Env var | Effect |
|---------|--------|
| `Z3` / `PPT_MUTEX` / `PPT_AUTH` / `PPT_INIT` / `PPT_CEI` / `PPT_INHERIT` | 1=on, 0=off (unprefixed — set these, not PATHFINDER_*, in the shell) |
| `XCFG` | 1=on cross-contract analysis |
| `Z3_TIMEOUT_MS` | Z3 timeout in ms (default 5000) |

## Troubleshooting

- **`slither: command not found`** — run commands inside the `pathfinder` container (or `docker compose exec pathfinder bash`), not on the host.
- **`Labels file not found`** — the baked labels CSV is at `/app/sc-developer-study-1/Empirical Evaluation of Security Analyzers/Tools_Labels/Reentrancy_labels.csv` and is wired via the `PATHFINDER_LABELS_PATH` env var baked into the image. If you're in a shell where the env var didn't carry over, export it explicitly (same value) or pass it inline: `PATHFINDER_LABELS_PATH="/app/sc-developer-study-1/.../Reentrancy_labels.csv" python run_vuln_reentrancy.py 3`.
- **Old container stuck / weird state** — `docker compose down` then `docker compose up -d --build`.
- **Slow first build** — the build pulls slither/z3/pandas (~150 MB) plus three solc versions; do it on WiFi, not at the presentation.
