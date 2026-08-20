#!/usr/bin/env bash
# Pakunoda Reproducibility Verification Script
#
# Verifies that the statistical pipeline produces results matching
# the golden reference (paper_tables_expected.json).
#
# Usage:
#   ./reproduce.sh           # Fast mode: uses pre-trained models (~7 min)
#   ./reproduce.sh --full    # Full mode: retrains from scratch (~10h)
#   ./reproduce.sh bench     # Bench mode: times extraction only (no CV, no
#                            # tables, no golden diff) and compares against
#                            # the committed experiments/tier1_results/pub/
#                            # timing.json baseline. Report-only: hardware
#                            # differences never fail this mode.
#
# Environment:
#   PYTHONHASHSEED=0 (set automatically)
#   OPENBLAS_NUM_THREADS=1 (set automatically)
#   PAKUNODA_DUMPS_DIR          bench mode: dumps directory
#                               (default: experiments/dumps/acquired)
#   PAKUNODA_BENCH_ITERATIONS   bench mode: timed iterations per dump
#                               (default: 2 -- a reviewer smoke run, not a
#                               publication-quality distribution)
#   PAKUNODA_BENCH_SCRATCH      bench mode: scratch dir for extraction
#                               outputs (default: /tmp/pakunoda_bench_scratch)
#   PAKUNODA_BENCH_EXE          bench mode: pakunoda executable to benchmark,
#                               honoured directly by benchmark_timing.py
#                               (default: env/bin/pakunoda if present, else
#                               plain "pakunoda" resolved from PATH)
#
# Exit: 0 on PASS, 1 on FAIL (bench mode always exits 0 on a successful run)

set -euo pipefail

# ── Determinism ─────────────────────────────────────────────────────
export PYTHONHASHSEED=0
export OPENBLAS_NUM_THREADS=1
export MKL_NUM_THREADS=1
export OMP_NUM_THREADS=1
export VECLIB_MAXIMUM_THREADS=1

# ── Paths ───────────────────────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RESULTS_DIR="${SCRIPT_DIR}/experiments/tier1_results"
GOLDEN_REF="${SCRIPT_DIR}/docker/golden/paper_tables_expected.json"
ACTUAL="/tmp/pakunoda_paper_tables_actual.json"
DIFF_REPORT="/tmp/pakunoda_golden_diff_report.json"

MODE="${1:-fast}"

echo "=== Pakunoda Reproducibility Verification ==="
echo "Timestamp: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "Python:    $(python3 --version 2>&1)"
echo "Mode:      ${MODE}"
echo "Results:   ${RESULTS_DIR}"
echo "Golden:    ${GOLDEN_REF}"
echo ""

# ── Bench mode: timing only, no CV/tables/golden-diff ──────────────────
# Runs experiments/benchmark_timing.py and compares it against the committed
# baseline via --compare-to, then exits. Does not touch the CV pipeline,
# table generation, or the golden diff at all -- those are unrelated to a
# timing claim and this mode must stay cheap enough for a reviewer to run.
if [[ "${MODE}" == "bench" ]]; then
    echo "[bench] Running timing benchmark only (no CV, no tables, no golden diff)..."

    # Dumps ship via Zenodo, not git (see docker/golden/ and the paper's data
    # availability statement), so a reviewer's checkout will not have them at
    # the default path; let PAKUNODA_DUMPS_DIR override it.
    BENCH_DUMPS_DIR="${PAKUNODA_DUMPS_DIR:-${SCRIPT_DIR}/experiments/dumps/acquired}"
    # The paper's own sweep uses --iterations 5 for a tight distribution; a
    # reviewer smoke run only needs enough repeats for a stable median
    # without an hours-long commitment, so default low and let them raise it.
    BENCH_ITERATIONS="${PAKUNODA_BENCH_ITERATIONS:-2}"
    BENCH_SCRATCH="${PAKUNODA_BENCH_SCRATCH:-/tmp/pakunoda_bench_scratch}"
    # Never write to the committed reference file: that is the paper's
    # recorded baseline, and a reviewer's run must not clobber it.
    BENCH_OUTPUT="/tmp/pakunoda_bench_timing.json"
    BENCH_BASELINE="${RESULTS_DIR}/pub/timing.json"

    echo "  Dumps:      ${BENCH_DUMPS_DIR}"
    echo "  Iterations: ${BENCH_ITERATIONS}"
    echo "  Output:     ${BENCH_OUTPUT} (scratch; the committed baseline is untouched)"

    # benchmark_timing.py resolves the executable itself (--exe, then
    # $PAKUNODA_BENCH_EXE, then env/bin/pakunoda, then PATH) and logs which
    # one it picked to stderr, so this script no longer needs to know it.
    # _load_baseline() already degrades a missing/unreadable baseline to a
    # printed notice and a skipped comparison, so passing --compare-to
    # unconditionally is safe even when no baseline is committed.
    if [[ -f "${BENCH_BASELINE}" ]]; then
        echo "  Baseline:   ${BENCH_BASELINE}"
    else
        echo "  NOTE: no committed baseline at ${BENCH_BASELINE}; skipping comparison."
    fi
    python3 "${SCRIPT_DIR}/experiments/benchmark_timing.py" \
        --dumps-dir "${BENCH_DUMPS_DIR}" \
        --iterations "${BENCH_ITERATIONS}" \
        --output "${BENCH_OUTPUT}" \
        --scratch "${BENCH_SCRATCH}" \
        --compare-to "${BENCH_BASELINE}"

    echo ""
    echo "=== REPRODUCE (bench): DONE ==="
    exit 0
fi

# ── Timeout ─────────────────────────────────────────────────────────
# Fast mode: 25 min (pre-trained models, just re-score + tables)
# Full mode: 12 h   (retrain all HMMs from scratch)
if [[ "${MODE}" == "--full" ]]; then
    TIMEOUT=43200
else
    TIMEOUT=1500
fi

# ── Step 1: Verify HMM model checksums ─────────────────────────────
echo "[1/5] Verifying model checksums..."
CHECKSUMS="${SCRIPT_DIR}/data/hmm_profiles/checksums.sha256"
if [[ -f "${CHECKSUMS}" ]]; then
    # macOS uses shasum, Linux uses sha256sum
    if command -v sha256sum &>/dev/null; then
        SHA_CMD="sha256sum"
    elif command -v shasum &>/dev/null; then
        SHA_CMD="shasum -a 256"
    else
        echo "  WARNING: No sha256sum or shasum found, skipping checksum verification."
        SHA_CMD=""
    fi

    if [[ -n "${SHA_CMD}" ]]; then
        if (cd "${SCRIPT_DIR}" && ${SHA_CMD} -c "${CHECKSUMS}" --quiet 2>/dev/null); then
            echo "  Models verified."
        else
            echo "FAIL: Model checksum mismatch"
            exit 1
        fi
    fi
else
    echo "  No checksums file found, skipping model verification."
fi

# ── Step 2: Run CV pipeline ─────────────────────────────────────────
echo ""
echo "[2/5] Running cross-validation pipeline..."

if [[ "${MODE}" == "--full" ]]; then
    # Full mode: retrain everything from scratch.
    # Delete CV checkpoints so cross_validate_hmm.py rebuilds all folds.
    echo "  Full mode: clearing CV checkpoints for clean retrain..."
    rm -rf "${RESULTS_DIR}/cv/checkpoints"
    rm -f "${RESULTS_DIR}/cv.json"

    timeout "${TIMEOUT}" python3 "${SCRIPT_DIR}/experiments/run_tier1.py" \
        --only cv \
        --output-dir "${RESULTS_DIR}" \
        || { echo "FAIL: CV pipeline failed (exit $?)"; exit 1; }
else
    # Fast mode: use pre-trained models and cached score matrix.
    # If cv.json already exists (from a prior full run or Docker build),
    # skip the expensive CV and go straight to table generation.
    if [[ -f "${RESULTS_DIR}/cv.json" ]]; then
        echo "  Fast mode: cv.json already exists, skipping CV re-run."
    else
        echo "  Fast mode: running CV with pre-trained models..."
        timeout "${TIMEOUT}" python3 "${SCRIPT_DIR}/experiments/run_tier1.py" \
            --only cv \
            --output-dir "${RESULTS_DIR}" \
            || { echo "FAIL: CV pipeline failed (exit $?)"; exit 1; }
    fi
fi

echo "  CV pipeline complete."

# ── Step 3: Generate paper tables as JSON ───────────────────────────
echo ""
echo "[3/5] Generating paper tables (including plugin coverage)..."

if [[ ! -f "${RESULTS_DIR}/cv.json" ]]; then
    echo "FAIL: ${RESULTS_DIR}/cv.json not found after CV pipeline."
    echo "  The CV step may have failed silently. Check logs above."
    exit 1
fi

# Canonical coverage run, read from pub_tables so the name lives in exactly one
# place. The top-level plugin_coverage.json beside it is a stale 2026-04-30
# artifact from an older corpus and is deliberately not a fallback.
COVERAGE_RUN="$(cd "${SCRIPT_DIR}/experiments" && python3 -c \
    'import pub_tables; print(pub_tables.CANONICAL_COVERAGE_RUN)')"
PLUGIN_COV="${SCRIPT_DIR}/experiments/plugin_coverage_results/${COVERAGE_RUN}/plugin_coverage.json"
if [[ -f "${PLUGIN_COV}" ]]; then
    echo "  Plugin coverage data found: ${PLUGIN_COV}"
else
    echo "  WARNING: Plugin coverage data not found at ${PLUGIN_COV}"
    echo "  The golden diff may report missing table_plugin_coverage keys."
fi

python3 "${SCRIPT_DIR}/experiments/pub_tables.py" \
    --results-dir "${RESULTS_DIR}" \
    --format json \
    --output "${ACTUAL}"

if [[ ! -f "${ACTUAL}" ]]; then
    echo "FAIL: pub_tables.py did not produce ${ACTUAL}"
    exit 1
fi

echo "  Paper tables written to ${ACTUAL}"

# ── Step 4: Verify actual JSON is well-formed ──────────────────────
echo ""
echo "[4/5] Validating generated JSON structure..."

TABLES_COUNT=$(python3 -c "
import json, sys
with open('${ACTUAL}') as f:
    d = json.load(f)
tables = [k for k in d.keys() if k.startswith('table_')]
print(len(tables))
for t in sorted(tables):
    print(f'  - {t}', file=sys.stderr)
" 2>&1)
echo "  Found tables in output: ${TABLES_COUNT}"

# ── Step 5: Golden diff ─────────────────────────────────────────────
echo ""
echo "[5/5] Comparing against golden reference..."

if [[ ! -f "${GOLDEN_REF}" ]]; then
    echo "WARNING: Golden reference not found at ${GOLDEN_REF}"
    echo ""
    echo "  This is expected on a first run. To create the golden reference:"
    echo "    mkdir -p $(dirname "${GOLDEN_REF}")"
    echo "    cp ${ACTUAL} ${GOLDEN_REF}"
    echo ""
    echo "  After creating the golden reference, re-run ./reproduce.sh to verify."
    echo ""
    echo "=== REPRODUCE: SKIP (no golden reference) ==="
    exit 0
fi

python3 "${SCRIPT_DIR}/docker/golden_diff.py" \
    "${GOLDEN_REF}" \
    "${ACTUAL}" \
    --report-path "${DIFF_REPORT}"

DIFF_EXIT=$?

if [[ ${DIFF_EXIT} -eq 0 ]]; then
    echo ""
    echo "=== REPRODUCE: PASS ==="
    exit 0
elif [[ ${DIFF_EXIT} -eq 2 ]]; then
    echo ""
    echo "=== REPRODUCE: ERROR (file not found) ==="
    exit 1
else
    echo ""
    echo "  Detailed report: ${DIFF_REPORT}"
    echo ""
    echo "=== REPRODUCE: FAIL ==="
    exit 1
fi
