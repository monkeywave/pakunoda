FROM python:3.11-slim-bookworm AS base

# Determinism: single-thread BLAS, fixed hash seed
ENV PYTHONHASHSEED=0 \
    OPENBLAS_NUM_THREADS=1 \
    MKL_NUM_THREADS=1 \
    OMP_NUM_THREADS=1 \
    VECLIB_MAXIMUM_THREADS=1 \
    NUMEXPR_NUM_THREADS=1

# System deps (rarely changes - good cache layer)
RUN apt-get update && \
    apt-get install -y --no-install-recommends git && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Layer 2: install deps (changes on dep bump only)
COPY pyproject.toml ./
RUN pip install --no-cache-dir -e ".[reproduce]"

# Layer 3: source code + data (changes on code change)
COPY src/ src/
COPY data/ data/
COPY experiments/ experiments/
COPY docker/ docker/
COPY reproduce.sh .
RUN chmod +x reproduce.sh

ENV PATH="/app/.venv/bin:$PATH"

ENTRYPOINT ["./reproduce.sh"]
