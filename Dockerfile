FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATHFINDER_REDIS_BROKER=redis://redis:6379/0 \
    PATHFINDER_REDIS_BACKEND=redis://redis:6379/1 \
    PATHFINDER_DATASET_DIR=/app/Solidity \
    PATHFINDER_LABELS_PATH="/app/sc-developer-study-1/Empirical Evaluation of Security Analyzers/Tools_Labels/Reentrancy_labels.csv"

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl procps git \
    && rm -rf /var/lib/apt/lists/*

RUN useradd -m -s /bin/bash app

WORKDIR /app

# Pinned runtime dependencies (cached layer — source changes don't re-run)
COPY setup.py .
COPY pathfinder ./pathfinder
RUN pip install --no-cache-dir \
    "slither-analyzer==0.11.6" \
    "z3-solver==5.4.1.0" \
    "celery==5.7.0" \
    "redis==8.1.0" \
    "pandas==3.1.1" \
    "solc-select==1.2.0"

# Project sources (data is baked in for offline presentation)
COPY . .
RUN pip install --no-cache-dir -e .

# Pre-install solc versions used by the demo/test contracts so the image works offline
USER app
RUN solc-select install 0.8.20 0.6.0 0.5.16
USER root
RUN chown -R app:app /app

USER app

CMD ["bash"]
