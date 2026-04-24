#!/usr/bin/env python3
"""Leave-One-Version-Out (LOVO) cross-validation and temporal splits for Profile HMM.

Research finding: random k-fold CV leaks data because profiles cluster by kernel
version. LOVO groups by major.minor, holds out one version at a time.

Extraction (~3,236s) is cached via pickle; MSA+training (~346s/fold) runs fresh.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import math
import os
import pickle
import random
import resource
import signal
import statistics
import subprocess
import sys
import threading
import time
import traceback as _tb
from collections import defaultdict
from pathlib import Path
from types import FrameType
from typing import Any, Callable

import numpy as np

# Ensure stdout/stderr are line-buffered so log lines flush promptly even when
# the parent harness redirects to a file and doesn't get around to draining us.
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(line_buffering=True, write_through=True)  # type: ignore[union-attr]
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(line_buffering=True, write_through=True)  # type: ignore[union-attr]

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from train_hmm_models import (  # noqa: E402
    build_msas,
    extract_layouts,
    load_manifest,
    select_profiles,
    train_models,
)
from pakunoda.research.hmm.alphabet import FieldTypeClassifier, FieldTypeSymbol  # noqa: E402
from pakunoda.research.hmm.calibration import calibrate_from_memory  # noqa: E402
from pakunoda.research.hmm.model import ProfileHMMModel  # noqa: E402
from pakunoda.research.hmm.training.extractor import StructLayout, TARGET_STRUCT_TYPES  # noqa: E402
from pakunoda.research.hmm.viterbi import viterbi  # noqa: E402

try:
    from run_tier1 import BOOTSTRAP_SEED  # noqa: E402
except Exception:  # pragma: no cover - fallback if run_tier1 import fails
    BOOTSTRAP_SEED = 20260413

PADDING_SYMBOL = FieldTypeSymbol.PADDING
DISCRIMINATION_STRUCTS = ("task_struct", "cred", "module")
MAX_CORRECT_SAMPLES = 50
DEFAULT_VA_LO = 0xFFFF_8000_0000_0000
DEFAULT_VA_HI = 0xFFFF_FFFF_FFFF_FFFF
DEFAULT_ENDIAN_PREFIX = "<"
EMPIRICAL_NULL_SAMPLES = 500
CALIBRATION_READ_BYTES = 64 * 1024 * 1024

# Null-mode identifiers for the discrimination metric (Stream A2 fix).
NULL_MODE_LEGACY_INT32 = "legacy_int32"
NULL_MODE_LENGTH_MATCHED = "empirical_length_matched"
NULL_MODE_GUMBEL = "empirical_gumbel"
VALID_NULL_MODES = (
    NULL_MODE_LEGACY_INT32,
    NULL_MODE_LENGTH_MATCHED,
    NULL_MODE_GUMBEL,
)
DEFAULT_NULL_MODE = NULL_MODE_GUMBEL

# Clip for -log10(E-value) when exp() overflows (E ~ 0).
NEGLOG10E_CLIP = 300.0
# First 1 MB of memory fingerprints the dump for Gumbel cache validation.
GUMBEL_CACHE_FINGERPRINT_BYTES = 1024 * 1024

logger = logging.getLogger(__name__)

LAYOUT_CACHE_PATH = Path.home() / ".cache" / "pakunoda" / "extracted_layouts.pkl"
LAYOUT_FINGERPRINT_PATH = LAYOUT_CACHE_PATH.with_suffix(
    LAYOUT_CACHE_PATH.suffix + ".fingerprint"
)
ARM64_LAYOUT_CACHE_PATH = Path.home() / ".cache" / "pakunoda" / "extracted_layouts_arm64.pkl"
ARM64_LAYOUT_FINGERPRINT_PATH = ARM64_LAYOUT_CACHE_PATH.with_suffix(
    ARM64_LAYOUT_CACHE_PATH.suffix + ".fingerprint"
)
DEFAULT_ARM64_MANIFEST = (
    Path(__file__).resolve().parent / "profiles" / "arm64" / "manifest.json"
)
LAYOUT_EXTRACTOR_VERSION = "1"

GLOBAL_TOP_K_PROGRESS_EVERY = 500
PERMUTATION_PROGRESS_EVERY = 500


# ---------------------------------------------------------------------------
# Flushing log handler + heartbeat + crash handlers
# ---------------------------------------------------------------------------


class FlushingStreamHandler(logging.StreamHandler):  # type: ignore[type-arg]
    """StreamHandler that flushes after every emit so redirected stdout stays live."""

    def emit(self, record: logging.LogRecord) -> None:
        super().emit(record)
        try:
            self.flush()
        except Exception:  # noqa: BLE001 — flush best-effort
            pass


def _current_rss_mb() -> int:
    """Return resident-set size of this process in MB.

    macOS ``ru_maxrss`` is reported in BYTES; Linux reports KILOBYTES. We detect
    via ``sys.platform`` so both work.
    """
    rss_raw = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    if sys.platform == "darwin":
        return int(rss_raw // (1024 * 1024))
    return int(rss_raw // 1024)


class Heartbeat:
    """Daemon thread that logs pid/elapsed/rss/step every ``interval_s`` seconds."""

    def __init__(
        self,
        interval_s: float = 60.0,
        step_getter: Callable[[], str] | None = None,
    ) -> None:
        self._interval = interval_s
        self._step_getter = step_getter or (lambda: "?")
        self._start = time.monotonic()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(
            target=self._run, name="pakunoda-heartbeat", daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=self._interval + 1.0)
        self._thread = None

    def _run(self) -> None:
        while not self._stop.wait(self._interval):
            elapsed = time.monotonic() - self._start
            logger.info(
                "heartbeat pid=%d elapsed=%.0fs rss=%dMB step=%s",
                os.getpid(), elapsed, _current_rss_mb(), self._step_getter(),
            )


def _install_crash_handlers(heartbeat: Heartbeat, checkpoint_dir: Path) -> None:
    """Install SIGTERM/SIGINT/SIGHUP handlers that dump a stack + DYING marker."""

    def handler(signum: int, frame: FrameType | None) -> None:
        signame = signal.Signals(signum).name
        logger.error("Received %s; dumping main-thread traceback", signame)
        logger.error("".join(_tb.format_stack(frame)))
        try:
            checkpoint_dir.mkdir(parents=True, exist_ok=True)
            (checkpoint_dir / "DYING").write_text(
                f"{signame} at {time.strftime('%Y-%m-%dT%H:%M:%S')}\n",
                encoding="utf-8",
            )
        except OSError as exc:
            logger.error("Could not write DYING marker: %s", exc)
        heartbeat.stop()
        sys.exit(128 + signum)

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        try:
            signal.signal(sig, handler)
        except (OSError, ValueError):  # pragma: no cover — non-main-thread contexts
            pass


# ---------------------------------------------------------------------------
# Checkpoint helpers
# ---------------------------------------------------------------------------


def _atomic_write_json(path: Path, payload: Any) -> None:
    """Write JSON via ``<path>.tmp`` + ``os.replace`` for crash-safe atomicity."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, default=str)
    os.replace(tmp, path)


def _load_checkpoint(path: Path) -> Any | None:
    """Return parsed JSON from ``path``, or ``None`` if missing/corrupt."""
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        logger.warning("Checkpoint %s unreadable (%s) — will recompute", path, exc)
        return None


def _git_head_sha() -> str:
    """Best-effort ``git rev-parse HEAD`` for the run manifest."""
    try:
        out = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(Path(__file__).resolve().parent.parent),
            capture_output=True, text=True, timeout=5, check=False,
        )
        if out.returncode == 0:
            return out.stdout.strip()
    except (subprocess.SubprocessError, OSError):
        pass
    return "unknown"


def _write_run_manifest(
    checkpoint_dir: Path,
    *,
    bootstrap_seed: int,
    num_null_samples: int,
    top_k_max_layouts: int | None,
    calibration_dump_path: Path | None,
    legacy_null: bool,
) -> Path:
    """Persist a run manifest JSON at the start of main() for forensic traceability."""
    calibration_size = -1
    if calibration_dump_path is not None and Path(calibration_dump_path).exists():
        try:
            calibration_size = Path(calibration_dump_path).stat().st_size
        except OSError:
            calibration_size = -1
    manifest = {
        "pid": os.getpid(),
        "start_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "git_head": _git_head_sha(),
        "bootstrap_seed": bootstrap_seed,
        "num_null_samples": num_null_samples,
        "top_k_max_layouts": top_k_max_layouts,
        "calibration_dump_path": str(calibration_dump_path) if calibration_dump_path else None,
        "calibration_dump_size": calibration_size,
        "legacy_null": legacy_null,
    }
    path = checkpoint_dir / "run_manifest.json"
    _atomic_write_json(path, manifest)
    return path


# ---------------------------------------------------------------------------
# Pre-trained model reuse helpers
# ---------------------------------------------------------------------------


def _fold_models_already_trained(fold_output_dir: Path) -> bool:
    """Return True iff ``fold_output_dir`` has a trained JSON for every TARGET struct."""
    if not fold_output_dir.exists():
        return False
    return all(
        (fold_output_dir / f"{s}.json").exists() for s in TARGET_STRUCT_TYPES
    )


def _load_trained_fold_models(fold_output_dir: Path) -> dict[str, ProfileHMMModel]:
    """Load pre-trained ProfileHMMModel instances that are present in ``fold_output_dir``."""
    models: dict[str, ProfileHMMModel] = {}
    for struct_name in TARGET_STRUCT_TYPES:
        model_path = fold_output_dir / f"{struct_name}.json"
        if model_path.exists():
            models[struct_name] = ProfileHMMModel.load(model_path)
    return models


# ---------------------------------------------------------------------------
# Version parsing
# ---------------------------------------------------------------------------

def parse_kernel_version(version_str: str) -> tuple[int, int]:
    """Extract (major, minor) from a kernel version string.

    Examples:
        "6.14.0-37-generic" -> (6, 14)
        "5.4.123"           -> (5, 4)
        ""                  -> (0, 0)
    """
    if not version_str or not isinstance(version_str, str):
        return (0, 0)
    parts = version_str.strip().split(".")
    try:
        major = int(parts[0]) if len(parts) > 0 else 0
        minor = int(parts[1]) if len(parts) > 1 else 0
    except (ValueError, IndexError):
        return (0, 0)
    return (major, minor)


# ---------------------------------------------------------------------------
# Layout splitting
# ---------------------------------------------------------------------------

def split_by_version(
    all_layouts: dict[str, list],
    profiles: list[dict],
    held_out_version: tuple[int, int],
) -> tuple[dict[str, list], dict[str, list]]:
    """Partition layouts into train/test by major.minor version.

    Each profile's layouts are indexed positionally in all_layouts lists.
    """
    train_indices: set[int] = set()
    test_indices: set[int] = set()

    for i, profile in enumerate(profiles):
        version = profile.get("kernel_version", "")
        parsed = parse_kernel_version(version)
        if parsed == held_out_version:
            test_indices.add(i)
        else:
            train_indices.add(i)

    train_layouts: dict[str, list] = {}
    test_layouts: dict[str, list] = {}

    for struct_name, layouts in all_layouts.items():
        train_layouts[struct_name] = [
            layouts[i] for i in sorted(train_indices) if i < len(layouts)
        ]
        test_layouts[struct_name] = [
            layouts[i] for i in sorted(test_indices) if i < len(layouts)
        ]

    return train_layouts, test_layouts


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

def _layout_to_symbols(layout: StructLayout, max_length: int) -> list[FieldTypeSymbol]:
    """Extract non-padding symbols from a layout, truncated to model length."""
    symbols = [rec.symbol for rec in layout.fields if rec.symbol != PADDING_SYMBOL]
    return symbols[:max_length]


def _load_calibration_memory(
    dump_path: Path, max_bytes: int = CALIBRATION_READ_BYTES
) -> bytes:
    """Read up to max_bytes of raw bytes from a Linux memory dump for empirical-null calibration."""
    # LiME/RAW dumps can just be opened with open(..., "rb") — the LiME header is ~36 bytes and
    # does not disrupt the symbol distribution meaningfully over 64 MB. No format-specific parsing needed.
    with open(dump_path, "rb") as f:
        return f.read(max_bytes)


def _correct_scores_for_layouts(
    model: ProfileHMMModel, sampled_layouts: list[StructLayout]
) -> list[float]:
    """Viterbi bit_scores for correct (ground-truth) layouts against their own model."""
    scores: list[float] = []
    for layout in sampled_layouts:
        query = _layout_to_symbols(layout, model.length)
        if not query:
            continue
        scores.append(viterbi(query, model).bit_score)
    return scores


def _discriminate_struct_legacy_int32(
    model: ProfileHMMModel,
    sampled_layouts: list[StructLayout],
) -> dict[str, float] | None:
    """Score sampled layouts against model vs all-INT32 null query of same length."""
    null_cache: dict[int, float] = {}
    correct_scores: list[float] = []
    wrong_scores: list[float] = []
    for layout in sampled_layouts:
        query = _layout_to_symbols(layout, model.length)
        if not query:
            continue
        correct_scores.append(viterbi(query, model).bit_score)
        n = len(query)
        cached = null_cache.get(n)
        if cached is None:
            cached = viterbi([FieldTypeSymbol.INT32] * n, model).bit_score
            null_cache[n] = cached
        wrong_scores.append(cached)

    if not correct_scores or not wrong_scores:
        return None

    avg_correct = sum(correct_scores) / len(correct_scores)
    avg_wrong = sum(wrong_scores) / len(wrong_scores)
    per_sample_gaps = [c - w for c, w in zip(correct_scores, wrong_scores)]
    return {
        "avg_correct_score": avg_correct,
        "avg_wrong_score": avg_wrong,
        "gap": avg_correct - avg_wrong,
        "median_per_sample_gap": statistics.median(per_sample_gaps),
        "num_samples": len(correct_scores),
        "pass_rate": sum(1 for g in per_sample_gaps if g > 0) / len(per_sample_gaps),
        "null_source": "int32_synthetic",
    }


def _sample_empirical_null_scores(
    model: ProfileHMMModel,
    memory_data: bytes,
    va_lo: int,
    va_hi: int,
    endian_prefix: str = DEFAULT_ENDIAN_PREFIX,
    num_samples: int = EMPIRICAL_NULL_SAMPLES,
    seed: int = BOOTSTRAP_SEED,
) -> list[float]:
    """Sample random 8-byte-aligned windows from memory_data and return Viterbi bit_scores."""
    window_bytes = model.length * 2 * 8
    max_offset = len(memory_data) - window_bytes
    if max_offset < 0:
        return []

    classifier = FieldTypeClassifier(va_lo, va_hi, endian_prefix)
    rng = random.Random(seed)
    scores: list[float] = []
    for _ in range(num_samples):
        offset = rng.randrange(0, max_offset + 1) & ~7
        window = memory_data[offset : offset + window_bytes]
        query = classifier.classify_sequence(window)
        if not query:
            continue
        result = viterbi(query, model)
        if math.isfinite(result.bit_score) and result.bit_score != 0.0:
            scores.append(result.bit_score)
    return scores


def _sample_length_matched_null_scores(
    model: ProfileHMMModel,
    memory_data: bytes,
    va_lo: int,
    va_hi: int,
    endian_prefix: str,
    query_length: int,
    num_samples: int,
    seed: int,
) -> list[float]:
    """Sample null windows whose slot-length matches ``query_length`` exactly.

    Fix for Stream A2 length-bias bug: the legacy sampler used
    ``model.length * 2`` slots, which makes null bit_scores incomparable to
    correct-layout bit_scores (the DP trace is roughly twice as long).
    """
    if query_length <= 0:
        return []
    window_bytes = query_length * 8
    max_offset = len(memory_data) - window_bytes
    if max_offset < 0:
        return []

    classifier = FieldTypeClassifier(va_lo, va_hi, endian_prefix)
    rng = random.Random(seed)
    scores: list[float] = []
    for _ in range(num_samples):
        offset = rng.randrange(0, max_offset + 1) & ~7
        window = memory_data[offset : offset + window_bytes]
        query = classifier.classify_sequence(window)
        if not query:
            continue
        # Trim to exact query_length to eliminate residual slot-count drift.
        query = query[:query_length]
        if not query:
            continue
        result = viterbi(query, model)
        if math.isfinite(result.bit_score) and result.bit_score != 0.0:
            scores.append(result.bit_score)
    return scores


def _bit_score_to_neglog10e(
    bit_score: float, gumbel_lambda: float, gumbel_mu: float
) -> float:
    """Convert a Viterbi bit score to ``-log10(E-value)`` via HMMER Gumbel form.

    ``E = exp(-lambda * (bit_score - mu))``, so
    ``-log10(E) = lambda * (bit_score - mu) / ln(10)``.
    Computed in closed form (no ``exp``) to avoid overflow; clipped to
    ``+/- NEGLOG10E_CLIP`` so downstream stats stay finite.
    """
    if not math.isfinite(bit_score):
        return 0.0
    ln10 = math.log(10.0)
    value = gumbel_lambda * (bit_score - gumbel_mu) / ln10
    if value > NEGLOG10E_CLIP:
        return NEGLOG10E_CLIP
    if value < -NEGLOG10E_CLIP:
        return -NEGLOG10E_CLIP
    return value


def _compute_memory_hash(memory_data: bytes) -> str:
    """Fingerprint the first ``GUMBEL_CACHE_FINGERPRINT_BYTES`` of ``memory_data``."""
    return hashlib.sha256(
        memory_data[:GUMBEL_CACHE_FINGERPRINT_BYTES]
    ).hexdigest()


def _gumbel_cache_path(base_dir: Path, struct_name: str) -> Path:
    """Return sidecar path for a per-struct Gumbel calibration cache file."""
    return base_dir / f"{struct_name}.gumbel.json"


def _load_gumbel_cache(
    path: Path, *, seed: int, num_samples: int, memory_hash: str
) -> tuple[float, float] | None:
    """Load a cached ``(lambda, mu)`` pair iff seed/num_samples/memory_hash match."""
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        logger.warning("Gumbel cache %s unreadable (%s)", path, exc)
        return None
    if (
        data.get("seed") != seed
        or data.get("num_samples") != num_samples
        or data.get("memory_sha256") != memory_hash
    ):
        return None
    lam = data.get("lambda")
    mu = data.get("mu")
    if lam is None or mu is None:
        return None
    return float(lam), float(mu)


def _save_gumbel_cache(
    path: Path,
    *,
    lambda_: float,
    mu: float,
    seed: int,
    num_samples: int,
    memory_hash: str,
) -> None:
    """Atomically persist Gumbel calibration parameters + fingerprint."""
    payload = {
        "lambda": lambda_,
        "mu": mu,
        "seed": seed,
        "num_samples": num_samples,
        "memory_sha256": memory_hash,
    }
    _atomic_write_json(path, payload)


def _calibrate_with_cache(
    model: ProfileHMMModel,
    memory_data: bytes,
    va_lo: int,
    va_hi: int,
    endian_prefix: str,
    num_samples: int,
    seed: int,
    *,
    cache_dir: Path | None,
    memory_hash: str | None = None,
) -> ProfileHMMModel | None:
    """Return a Gumbel-calibrated model, reusing an on-disk cache when possible.

    Returns ``None`` when calibration failed to produce usable parameters.
    """
    mem_hash = memory_hash or _compute_memory_hash(memory_data)
    cache_path: Path | None = None
    if cache_dir is not None:
        cache_dir.mkdir(parents=True, exist_ok=True)
        cache_path = _gumbel_cache_path(cache_dir, model.struct_name)
        cached = _load_gumbel_cache(
            cache_path, seed=seed, num_samples=num_samples, memory_hash=mem_hash,
        )
        if cached is not None:
            lam, mu = cached
            logger.info(
                "Gumbel cache hit for %s (lambda=%.4f, mu=%.4f)",
                model.struct_name, lam, mu,
            )
            import dataclasses
            return dataclasses.replace(model, gumbel_lambda=lam, gumbel_mu=mu)

    calibrated = calibrate_from_memory(
        model, memory_data, va_lo, va_hi, endian_prefix,
        num_samples=num_samples, seed=seed,
    )
    lam = calibrated.gumbel_lambda
    mu = calibrated.gumbel_mu
    if not lam or not math.isfinite(lam) or not math.isfinite(mu):
        logger.warning(
            "Gumbel calibration failed for %s (lambda=%r, mu=%r)",
            model.struct_name, lam, mu,
        )
        return None
    if cache_path is not None:
        _save_gumbel_cache(
            cache_path,
            lambda_=lam, mu=mu,
            seed=seed, num_samples=num_samples, memory_hash=mem_hash,
        )
    return calibrated


def _discriminate_struct_length_matched(
    model: ProfileHMMModel,
    sampled_layouts: list[StructLayout],
    memory_data: bytes,
    va_lo: int,
    va_hi: int,
    endian_prefix: str = DEFAULT_ENDIAN_PREFIX,
    num_null_samples: int = EMPIRICAL_NULL_SAMPLES,
    seed: int = BOOTSTRAP_SEED,
) -> dict[str, float] | None:
    """Mitigation 1: null windows match each correct query's length exactly."""
    correct_scores: list[float] = []
    per_correct_null_means: list[float] = []
    total_null_samples = 0
    for i, layout in enumerate(sampled_layouts):
        query = _layout_to_symbols(layout, model.length)
        if not query:
            continue
        correct_scores.append(viterbi(query, model).bit_score)
        null_scores = _sample_length_matched_null_scores(
            model, memory_data, va_lo, va_hi, endian_prefix,
            query_length=len(query),
            num_samples=num_null_samples,
            seed=seed + i,
        )
        if not null_scores:
            per_correct_null_means.append(0.0)
            continue
        per_correct_null_means.append(sum(null_scores) / len(null_scores))
        total_null_samples += len(null_scores)

    if not correct_scores:
        return None

    avg_correct = sum(correct_scores) / len(correct_scores)
    avg_null = (
        sum(per_correct_null_means) / len(per_correct_null_means)
        if per_correct_null_means else 0.0
    )
    per_sample_gaps = [
        c - n for c, n in zip(correct_scores, per_correct_null_means)
    ]
    return {
        "avg_correct_score": avg_correct,
        "avg_wrong_score": avg_null,
        "gap": avg_correct - avg_null,
        "median_per_sample_gap": statistics.median(per_sample_gaps),
        "num_samples": len(correct_scores),
        "num_null_samples": total_null_samples,
        "pass_rate": (
            sum(1 for g in per_sample_gaps if g > 0) / len(per_sample_gaps)
            if per_sample_gaps else 0.0
        ),
        "null_source": NULL_MODE_LENGTH_MATCHED,
    }


def _discriminate_struct_gumbel(
    model: ProfileHMMModel,
    sampled_layouts: list[StructLayout],
    memory_data: bytes,
    va_lo: int,
    va_hi: int,
    endian_prefix: str = DEFAULT_ENDIAN_PREFIX,
    num_null_samples: int = EMPIRICAL_NULL_SAMPLES,
    seed: int = BOOTSTRAP_SEED,
    cache_dir: Path | None = None,
) -> dict[str, float] | None:
    """Mitigation 2: calibrate Gumbel on real memory, compare via -log10(E-value)."""
    calibrated = _calibrate_with_cache(
        model, memory_data, va_lo, va_hi, endian_prefix,
        num_samples=num_null_samples, seed=seed, cache_dir=cache_dir,
    )
    if calibrated is None:
        return None

    correct_scores = _correct_scores_for_layouts(model, sampled_layouts)
    if not correct_scores:
        return None

    lam = calibrated.gumbel_lambda
    mu = calibrated.gumbel_mu

    null_scores = _sample_empirical_null_scores(
        model, memory_data, va_lo, va_hi, endian_prefix,
        num_samples=num_null_samples, seed=seed,
    )

    correct_neglog10e = [_bit_score_to_neglog10e(s, lam, mu) for s in correct_scores]
    null_neglog10e = [_bit_score_to_neglog10e(s, lam, mu) for s in null_scores]

    avg_correct_raw = sum(correct_scores) / len(correct_scores)
    avg_correct_nle = sum(correct_neglog10e) / len(correct_neglog10e)
    avg_null_nle = (
        sum(null_neglog10e) / len(null_neglog10e) if null_neglog10e else 0.0
    )
    null_median_nle = (
        statistics.median(null_neglog10e) if null_neglog10e else 0.0
    )
    per_sample_gaps = [c - null_median_nle for c in correct_neglog10e]

    return {
        "avg_correct_score": avg_correct_raw,
        "avg_correct_neglog10e": avg_correct_nle,
        "avg_null_neglog10e": avg_null_nle,
        "gumbel_lambda": lam,
        "gumbel_mu": mu,
        "gap_neglog10e": avg_correct_nle - avg_null_nle,
        "median_per_sample_gap_neglog10e": statistics.median(per_sample_gaps)
        if per_sample_gaps else 0.0,
        "num_samples": len(correct_scores),
        "num_null_samples": len(null_scores),
        "pass_rate": (
            sum(1 for g in per_sample_gaps if g > 0) / len(per_sample_gaps)
            if per_sample_gaps else 0.0
        ),
        "null_source": "empirical_gumbel_evalue",
    }


def _discriminate_struct_empirical(
    model: ProfileHMMModel,
    sampled_layouts: list[StructLayout],
    memory_data: bytes,
    va_lo: int,
    va_hi: int,
    endian_prefix: str = DEFAULT_ENDIAN_PREFIX,
    num_null_samples: int = EMPIRICAL_NULL_SAMPLES,
    seed: int = BOOTSTRAP_SEED,
) -> dict[str, float] | None:
    """Score correct layouts vs real-dump random-window empirical null."""
    correct_scores = _correct_scores_for_layouts(model, sampled_layouts)
    null_scores = _sample_empirical_null_scores(
        model, memory_data, va_lo, va_hi, endian_prefix, num_null_samples, seed,
    )
    if not correct_scores or not null_scores:
        return None

    avg_correct = sum(correct_scores) / len(correct_scores)
    avg_null = sum(null_scores) / len(null_scores)
    # per-sample gap: correct_i - median(null); stable, pairing-independent.
    null_median = statistics.median(null_scores)
    per_sample_gaps = [c - null_median for c in correct_scores]
    return {
        "avg_correct_score": avg_correct,
        "avg_wrong_score": avg_null,
        "gap": avg_correct - avg_null,
        "median_per_sample_gap": statistics.median(per_sample_gaps),
        "num_samples": len(correct_scores),
        "num_null_samples": len(null_scores),
        "pass_rate": sum(1 for g in per_sample_gaps if g > 0) / len(per_sample_gaps),
        "null_source": "empirical_real_dump",
    }


def _compute_discrimination_for_struct(
    model: ProfileHMMModel,
    sampled: list[StructLayout],
    *,
    null_mode: str = DEFAULT_NULL_MODE,
    empirical_memory: bytes | None,
    va_lo: int,
    va_hi: int,
    endian_prefix: str,
    bootstrap_seed: int,
    gumbel_cache_dir: Path | None = None,
) -> dict[str, float] | None:
    """Route discrimination computation to the configured null baseline.

    ``null_mode`` selects one of:
    - ``NULL_MODE_LEGACY_INT32``    — synthetic INT32 null (ablation).
    - ``NULL_MODE_LENGTH_MATCHED``  — empirical null with length-matched windows.
    - ``NULL_MODE_GUMBEL``          — Gumbel E-value via ``calibrate_from_memory``.
    """
    if null_mode == NULL_MODE_LEGACY_INT32:
        return _discriminate_struct_legacy_int32(model, sampled)
    if empirical_memory is None:
        raise ValueError(
            "empirical_memory is required unless null_mode is 'legacy_int32' — "
            "pass --calibration-dump PATH or --null-mode legacy_int32 for ablation"
        )
    if null_mode == NULL_MODE_LENGTH_MATCHED:
        return _discriminate_struct_length_matched(
            model, sampled, empirical_memory, va_lo, va_hi, endian_prefix,
            seed=bootstrap_seed,
        )
    if null_mode == NULL_MODE_GUMBEL:
        return _discriminate_struct_gumbel(
            model, sampled, empirical_memory, va_lo, va_hi, endian_prefix,
            seed=bootstrap_seed, cache_dir=gumbel_cache_dir,
        )
    raise ValueError(
        f"unknown null_mode={null_mode!r}; "
        f"expected one of {VALID_NULL_MODES}"
    )


def _resolve_null_mode(null_mode: str | None, legacy_null: bool) -> str:
    """Back-compat shim: legacy ``legacy_null=True`` maps to ``NULL_MODE_LEGACY_INT32``.

    Explicit ``null_mode`` wins if both are supplied.
    """
    if null_mode is not None:
        if null_mode not in VALID_NULL_MODES:
            raise ValueError(
                f"invalid null_mode={null_mode!r}; "
                f"expected one of {VALID_NULL_MODES}"
            )
        return null_mode
    if legacy_null:
        return NULL_MODE_LEGACY_INT32
    return DEFAULT_NULL_MODE


def compute_fold_metrics(
    fold_name: str,
    train_layouts: dict[str, list],
    test_layouts: dict[str, list],
    models: dict,
    msas: dict,
    *,
    empirical_memory: bytes | None = None,
    va_lo: int = DEFAULT_VA_LO,
    va_hi: int = DEFAULT_VA_HI,
    endian_prefix: str = DEFAULT_ENDIAN_PREFIX,
    legacy_null: bool = False,
    null_mode: str | None = None,
    bootstrap_seed: int = BOOTSTRAP_SEED,
    gumbel_cache_dir: Path | None = None,
) -> dict:
    """Per-fold metrics: counts, model widths, and discrimination vs null baseline."""
    train_count = max((len(v) for v in train_layouts.values()), default=0)
    test_count = max((len(v) for v in test_layouts.values()), default=0)

    model_widths: dict[str, int] = {}
    for struct_name, _model in models.items():
        msa = msas.get(struct_name)
        if msa is not None and hasattr(msa, "width"):
            model_widths[struct_name] = msa.width

    effective_null_mode = _resolve_null_mode(null_mode, legacy_null)
    discrimination_scores: dict[str, dict[str, float]] = {}
    for struct_name in DISCRIMINATION_STRUCTS:
        model = models.get(struct_name)
        if model is None:
            continue
        sampled = test_layouts.get(struct_name, [])[:MAX_CORRECT_SAMPLES]
        result = _compute_discrimination_for_struct(
            model, sampled,
            null_mode=effective_null_mode,
            empirical_memory=empirical_memory,
            va_lo=va_lo, va_hi=va_hi,
            endian_prefix=endian_prefix,
            bootstrap_seed=bootstrap_seed,
            gumbel_cache_dir=gumbel_cache_dir,
        )
        if result is not None:
            discrimination_scores[struct_name] = result

    return {
        "fold": fold_name,
        "train_profiles": train_count,
        "test_profiles": test_count,
        "model_widths": model_widths,
        "discrimination": discrimination_scores,
        "num_structs_trained": len(models),
    }


# ---------------------------------------------------------------------------
# Global top-k equivalence-class rank (15-model metric)
# ---------------------------------------------------------------------------


def _score_layout_against_all_models(
    layout: StructLayout, global_models: dict[str, ProfileHMMModel]
) -> dict[str, float]:
    """Return {model_struct_name: bit_score} for every model that can score the layout."""
    scores: dict[str, float] = {}
    for model_name, model in global_models.items():
        query = _layout_to_symbols(layout, model.length)
        if not query:
            continue
        scores[model_name] = viterbi(query, model).bit_score
    return scores


def _rank_and_tie(scores: dict[str, float], ground_truth: str) -> tuple[int, int]:
    """Return (1-based rank of ground_truth, equivalence-class size at rank 1)."""
    if ground_truth not in scores:
        return (0, 0)
    sorted_items = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)
    best_score = sorted_items[0][1]
    tied_at_top = sum(1 for _, s in sorted_items if abs(s - best_score) < 1e-9)
    for rank, (name, _score) in enumerate(sorted_items, start=1):
        if name == ground_truth:
            return (rank, tied_at_top)
    return (0, tied_at_top)


def _empty_struct_stats() -> dict[str, Any]:
    return {
        "num_layouts_scored": 0,
        "rank_1_count": 0,
        "rank_1_fraction": 0.0,
        "mean_tied_class_size": 0.0,
        "rank_distribution": {},
    }


def compute_global_top_k_rank_pyimpl(
    all_layouts: dict[str, list],
    global_models: dict[str, ProfileHMMModel],
) -> dict[str, Any]:
    """Pure-Python ablation implementation of compute_global_top_k_rank.

    Preserved for byte-exact reproducibility comparison against the numpy
    implementation. Do not delete — referenced by ``--ablation-python-ranking``.
    """
    per_struct: dict[str, dict[str, Any]] = {}
    overall_scored = 0
    overall_rank1 = 0
    total_scored = 0

    for struct_name, layouts in all_layouts.items():
        stats = _empty_struct_stats()
        tied_sizes: list[int] = []
        rank_dist: dict[int, int] = {}
        for layout in layouts:
            total_scored += 1
            if total_scored % GLOBAL_TOP_K_PROGRESS_EVERY == 0:
                logger.info("global top-k: scored %d layouts", total_scored)
            scores = _score_layout_against_all_models(layout, global_models)
            if not scores or struct_name not in scores:
                continue
            rank, tied = _rank_and_tie(scores, struct_name)
            if rank == 0:
                continue
            stats["num_layouts_scored"] += 1
            if rank == 1:
                stats["rank_1_count"] += 1
            tied_sizes.append(tied)
            rank_dist[rank] = rank_dist.get(rank, 0) + 1
        n = stats["num_layouts_scored"]
        if n > 0:
            stats["rank_1_fraction"] = stats["rank_1_count"] / n
            stats["mean_tied_class_size"] = sum(tied_sizes) / len(tied_sizes)
        stats["rank_distribution"] = rank_dist
        per_struct[struct_name] = stats
        overall_scored += n
        overall_rank1 += stats["rank_1_count"]

    overall = {
        "num_layouts_scored": overall_scored,
        "rank_1_count": overall_rank1,
        "rank_1_fraction": (overall_rank1 / overall_scored) if overall_scored else 0.0,
        "num_structs_evaluated": sum(
            1 for s in per_struct.values() if s["num_layouts_scored"] > 0
        ),
    }
    return {
        "per_struct": per_struct,
        "overall": overall,
        "num_models": len(global_models),
    }


# ---------------------------------------------------------------------------
# Block bootstrap (clustered by kernel major version)
# ---------------------------------------------------------------------------


def _percentile_indices(n: int, lo: float = 0.025, hi: float = 0.975) -> tuple[int, int]:
    """Integer index pair for (2.5%, 97.5%) of a sorted n-length list."""
    # Formula (documented): lo_idx = int(lo * n); hi_idx = max(lo_idx, int(hi * n) - 1).
    lo_idx = int(lo * n)
    hi_idx = max(lo_idx, int(hi * n) - 1)
    return lo_idx, hi_idx


def block_bootstrap_ci(
    fold_gaps: list[tuple[int, float]],
    num_resamples: int = 1000,
    seed: int = BOOTSTRAP_SEED,
    confidence: float = 0.95,
) -> dict[str, float]:
    """Cluster-robust block bootstrap: resample by unique major version (with replacement)."""
    clusters: dict[int, list[float]] = defaultdict(list)
    for major, gap in fold_gaps:
        clusters[major].append(gap)
    cluster_list = list(clusters.values())
    num_clusters = len(cluster_list)
    if num_clusters == 0:
        return {
            "mean": 0.0, "ci_low": 0.0, "ci_high": 0.0,
            "num_resamples": num_resamples, "num_clusters": 0,
        }

    rng = random.Random(seed)
    means: list[float] = []
    for _ in range(num_resamples):
        resampled: list[float] = []
        for _j in range(num_clusters):
            picked = cluster_list[rng.randrange(num_clusters)]
            resampled.extend(picked)
        if resampled:
            means.append(sum(resampled) / len(resampled))

    means.sort()
    observed_mean = sum(g for _, g in fold_gaps) / len(fold_gaps)
    if not means:
        return {
            "mean": observed_mean, "ci_low": observed_mean, "ci_high": observed_mean,
            "num_resamples": num_resamples, "num_clusters": num_clusters,
        }
    alpha = (1.0 - confidence) / 2.0
    lo_idx, hi_idx = _percentile_indices(len(means), alpha, 1.0 - alpha)
    return {
        "mean": observed_mean,
        "ci_low": means[lo_idx],
        "ci_high": means[hi_idx],
        "num_resamples": num_resamples,
        "num_clusters": num_clusters,
    }


# ---------------------------------------------------------------------------
# Permutation test on profile labels (global top-k)
# ---------------------------------------------------------------------------


def _build_score_matrix_pyimpl(
    all_layouts: dict[str, list],
    global_models: dict[str, ProfileHMMModel],
) -> tuple[list[str], list[str], list[list[float]]]:
    """Pure-Python ablation variant of the score matrix builder.

    Preserved for byte-exact reproducibility checks against the numpy
    implementation. Not on the hot path; do not delete.
    """
    model_names = list(global_models.keys())
    layout_labels: list[str] = []
    matrix: list[list[float]] = []
    total_seen = 0
    for struct_name, layouts in all_layouts.items():
        for layout in layouts:
            total_seen += 1
            if total_seen % PERMUTATION_PROGRESS_EVERY == 0:
                logger.info("permutation score matrix: built %d rows", total_seen)
            row: list[float] = []
            any_scored = False
            for model_name in model_names:
                model = global_models[model_name]
                query = _layout_to_symbols(layout, model.length)
                if not query:
                    row.append(float("-inf"))
                    continue
                any_scored = True
                row.append(viterbi(query, model).bit_score)
            if not any_scored:
                continue
            layout_labels.append(struct_name)
            matrix.append(row)
    return layout_labels, model_names, matrix


def _rank1_fraction_for_labels(
    labels: list[str], model_names: list[str], matrix: list[list[float]]
) -> float:
    """Fraction of rows where max-scoring model name equals the row's label."""
    if not matrix:
        return 0.0
    hits = 0
    for row, label in zip(matrix, labels):
        if label not in model_names:
            continue
        best_idx = max(range(len(row)), key=lambda i: row[i])
        if model_names[best_idx] == label:
            hits += 1
    return hits / len(matrix)


def permutation_test_rank1_pyimpl(
    all_layouts: dict[str, list],
    global_models: dict[str, ProfileHMMModel],
    num_permutations: int = 10000,
    seed: int = BOOTSTRAP_SEED,
) -> dict[str, float]:
    """Pure-Python ablation variant of the permutation test.

    Preserved for byte-exact reproducibility checks. Not on the hot path.
    """
    labels, model_names, matrix = _build_score_matrix_pyimpl(all_layouts, global_models)
    observed = _rank1_fraction_for_labels(labels, model_names, matrix)
    if not matrix:
        return {
            "observed_rank_1_fraction": 0.0,
            "null_mean": 0.0, "null_std": 0.0,
            "p_value": 1.0, "num_permutations": num_permutations,
        }

    rng = random.Random(seed)
    perm_labels = list(labels)
    null_fractions: list[float] = []
    ge_observed = 0
    for _ in range(num_permutations):
        rng.shuffle(perm_labels)
        frac = _rank1_fraction_for_labels(perm_labels, model_names, matrix)
        null_fractions.append(frac)
        if frac >= observed:
            ge_observed += 1

    mean = sum(null_fractions) / len(null_fractions)
    var = sum((f - mean) ** 2 for f in null_fractions) / len(null_fractions)
    return {
        "observed_rank_1_fraction": observed,
        "null_mean": mean,
        "null_std": math.sqrt(var),
        "p_value": ge_observed / num_permutations,
        "num_permutations": num_permutations,
    }


# ---------------------------------------------------------------------------
# Numpy-backed score matrix + ranking + permutation test
# ---------------------------------------------------------------------------


SCORE_MATRIX_VERSION = "1"


def _model_names_hash(model_names: list[str]) -> str:
    """Stable short hash of the ordered model name list (cache validation key)."""
    joined = "|".join(model_names).encode("utf-8")
    return hashlib.sha256(joined).hexdigest()[:16]


def _load_score_matrix_cache(
    cache_path: Path,
    expected_model_names: list[str] | None,
) -> tuple[np.ndarray, np.ndarray, list[str]] | None:
    """Load a cached score matrix. Return None on miss / mismatch / IO error."""
    try:
        with np.load(cache_path, allow_pickle=False) as data:
            matrix = np.asarray(data["score_matrix"], dtype=np.float64)
            labels = np.asarray(data["layout_labels"], dtype=np.int64)
            names_arr = data["model_names"]
            cached_hash = str(data["model_names_hash"].item())
        model_names = [str(n) for n in names_arr.tolist()]
    except (OSError, KeyError, ValueError) as exc:
        logger.warning("Score matrix cache %s unreadable (%s) — rebuilding", cache_path, exc)
        return None

    if matrix.ndim != 2 or matrix.shape[0] != labels.shape[0]:
        logger.warning("Score matrix cache %s shape mismatch — rebuilding", cache_path)
        return None
    if matrix.shape[1] != len(model_names):
        logger.warning("Score matrix cache %s model-count mismatch — rebuilding", cache_path)
        return None
    if expected_model_names is not None:
        if cached_hash != _model_names_hash(expected_model_names):
            logger.warning(
                "Score matrix cache %s model_names_hash mismatch — rebuilding", cache_path,
            )
            return None
    return matrix, labels, model_names


def _save_score_matrix_cache(
    cache_path: Path,
    matrix: np.ndarray,
    labels: np.ndarray,
    model_names: list[str],
) -> None:
    """Atomically save score matrix + labels + model_names to ``cache_path``."""
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    # np.savez auto-appends .npz when the target lacks that suffix, so we
    # explicitly write to a sibling .tmp.npz then os.replace into the final path.
    tmp = cache_path.with_name(cache_path.name + ".tmp.npz")
    np.savez(
        tmp,
        score_matrix=matrix,
        layout_labels=labels,
        model_names=np.asarray(model_names, dtype="U"),
        model_names_hash=np.asarray(_model_names_hash(model_names), dtype="U"),
    )
    os.replace(tmp, cache_path)
    logger.info("Wrote score matrix cache %s (%d x %d)", cache_path, *matrix.shape)


def _build_score_matrix(
    all_layouts: dict[str, list],
    global_models: dict[str, ProfileHMMModel],
    *,
    cache_path: Path | None = None,
) -> tuple[np.ndarray, np.ndarray, list[str]]:
    """Build the layout x model bit_score matrix as a numpy ndarray.

    Returns
    -------
    score_matrix : np.ndarray, shape (N_layouts, N_models), dtype float64
        ``score_matrix[i, j]`` is the bit_score of layout ``i`` against model ``j``.
        Cells where ``_layout_to_symbols`` returns an empty query are ``np.nan``.
    layout_labels : np.ndarray, shape (N_layouts,), dtype int64
        Ground-truth model index for each layout (index into ``model_names``).
    model_names : list[str]
        Model names in iteration order of ``global_models.keys()``. Layout rows
        iterate ``all_layouts.keys()`` outer, list order inner.

    If ``cache_path`` is provided and the file exists with a matching shape +
    model_names hash, it is loaded instead of rebuilt. After a fresh build, the
    result is saved atomically to ``cache_path``.
    """
    model_names = list(global_models.keys())
    if cache_path is not None and cache_path.exists():
        cached = _load_score_matrix_cache(cache_path, expected_model_names=model_names)
        if cached is not None:
            matrix, labels, cached_names = cached
            logger.info(
                "Loaded score matrix cache %s (%d x %d)",
                cache_path, matrix.shape[0], matrix.shape[1],
            )
            return matrix, labels, cached_names

    name_to_index = {name: idx for idx, name in enumerate(model_names)}
    n_models = len(model_names)
    n_layouts = sum(len(layouts) for layouts in all_layouts.values())
    matrix = np.full((n_layouts, n_models), np.nan, dtype=np.float64)
    labels = np.full((n_layouts,), -1, dtype=np.int64)

    row = 0
    for struct_name, layouts in all_layouts.items():
        gt_index = name_to_index.get(struct_name, -1)
        for layout in layouts:
            if row % GLOBAL_TOP_K_PROGRESS_EVERY == 0:
                logger.info("building score matrix: %d / %d layouts", row, n_layouts)
            labels[row] = gt_index
            for col, model_name in enumerate(model_names):
                model = global_models[model_name]
                query = _layout_to_symbols(layout, model.length)
                if not query:
                    continue
                try:
                    matrix[row, col] = viterbi(query, model).bit_score
                except Exception as exc:  # noqa: BLE001 — per-cell failure is non-fatal
                    logger.warning("viterbi failed at row=%d col=%d: %s", row, col, exc)
            row += 1
    logger.info("built score matrix: %d layouts x %d models", n_layouts, n_models)

    if cache_path is not None:
        _save_score_matrix_cache(cache_path, matrix, labels, model_names)
    return matrix, labels, model_names


def _aggregate_top_k_stats(
    matrix: np.ndarray,
    labels: np.ndarray,
    model_names: list[str],
    all_layouts: dict[str, list],
) -> dict[str, Any]:
    """Aggregate per-row rank/tie data into the legacy compute_global_top_k_rank dict.

    Pure numpy + dict construction; no viterbi calls. Mirrors the semantics of
    ``compute_global_top_k_rank_pyimpl`` byte-exactly: rank 0 (label not in
    scores) is dropped, ties at rank 1 use ``abs(score - max) < 1e-9``.
    """
    finite_row_mask = np.isfinite(matrix).any(axis=1) & (labels >= 0)
    valid_idx = np.flatnonzero(finite_row_mask)
    matrix_valid = matrix[finite_row_mask]
    labels_valid = labels[finite_row_mask]

    nan_safe = np.where(np.isnan(matrix_valid), -np.inf, matrix_valid)
    # Tiebreaker: 1e-15 * index ensures deterministic argsort across platforms
    tiebreaker = np.arange(nan_safe.shape[1]) * 1e-15
    order = np.argsort(-(nan_safe + tiebreaker), axis=1, kind="stable")
    gt_rank = (order == labels_valid[:, None]).argmax(axis=1) + 1
    gt_score = matrix_valid[np.arange(matrix_valid.shape[0]), labels_valid]
    gt_rank = np.where(np.isfinite(gt_score), gt_rank, 0)

    row_max = np.where(
        np.isfinite(matrix_valid).any(axis=1, keepdims=True),
        np.nanmax(np.where(np.isnan(matrix_valid), -np.inf, matrix_valid),
                  axis=1, keepdims=True),
        0.0,
    )
    tied_mask = (np.abs(matrix_valid - row_max) < 1e-9) & np.isfinite(matrix_valid)
    tied_class_sizes = tied_mask.sum(axis=1)

    per_struct: dict[str, dict[str, Any]] = {}
    overall_scored = 0
    overall_rank1 = 0

    layout_struct_names = []
    for struct_name, layouts in all_layouts.items():
        layout_struct_names.extend([struct_name] * len(layouts))
    valid_struct_names = [layout_struct_names[i] for i in valid_idx.tolist()]

    for struct_name in all_layouts.keys():
        stats = _empty_struct_stats()
        tied_sizes: list[int] = []
        rank_dist: dict[int, int] = {}
        for i, name in enumerate(valid_struct_names):
            if name != struct_name:
                continue
            rank = int(gt_rank[i])
            if rank == 0:
                continue
            stats["num_layouts_scored"] += 1
            if rank == 1:
                stats["rank_1_count"] += 1
            tied_sizes.append(int(tied_class_sizes[i]))
            rank_dist[rank] = rank_dist.get(rank, 0) + 1
        n = stats["num_layouts_scored"]
        if n > 0:
            stats["rank_1_fraction"] = stats["rank_1_count"] / n
            stats["mean_tied_class_size"] = sum(tied_sizes) / len(tied_sizes)
        stats["rank_distribution"] = rank_dist
        per_struct[struct_name] = stats
        overall_scored += n
        overall_rank1 += stats["rank_1_count"]

    overall = {
        "num_layouts_scored": overall_scored,
        "rank_1_count": overall_rank1,
        "rank_1_fraction": (overall_rank1 / overall_scored) if overall_scored else 0.0,
        "num_structs_evaluated": sum(
            1 for s in per_struct.values() if s["num_layouts_scored"] > 0
        ),
    }
    return {
        "per_struct": per_struct,
        "overall": overall,
        "num_models": len(model_names),
    }


RANKING_METRIC_RAW_BITS = "raw_bits"
RANKING_METRIC_NEGLOG10_EVALUE = "neglog10_evalue"
RANKING_METRIC_LENGTH_NORMALIZED = "length_normalized"
RANKING_METRIC_LENGTH_NORMALIZED_SQRT = "length_normalized_sqrt"
VALID_RANKING_METRICS = (
    RANKING_METRIC_RAW_BITS,
    RANKING_METRIC_NEGLOG10_EVALUE,
    RANKING_METRIC_LENGTH_NORMALIZED,
    RANKING_METRIC_LENGTH_NORMALIZED_SQRT,
)

# Divisor exponent per ranking metric: score /= M ** exponent.
_LENGTH_NORM_EXPONENTS: dict[str, float] = {
    RANKING_METRIC_LENGTH_NORMALIZED: 1.0,
    RANKING_METRIC_LENGTH_NORMALIZED_SQRT: 0.5,
}


def _compute_effective_score_matrix(
    raw_matrix: np.ndarray,
    model_names: list[str],
    ranking_metric: str,
    gumbel_params: dict[str, tuple[float, float]] | None,
    model_lengths: dict[str, int] | None = None,
) -> np.ndarray:
    """Return the score matrix that downstream ranking/permutation should see.

    Single choke point used by both ``compute_global_top_k_rank`` and
    ``permutation_test_rank1`` so they always observe a byte-identical matrix
    for the same ``(raw_matrix, ranking_metric, gumbel_params, model_lengths)``
    tuple.

    - ``ranking_metric == "raw_bits"``         -> passthrough of ``raw_matrix``.
    - ``ranking_metric == "neglog10_evalue"``  -> apply the per-column Gumbel
      ``-log10(E-value)`` transform when ``gumbel_params`` is supplied;
      passthrough otherwise (caller explicitly opted into raw bits).
    - ``ranking_metric == "length_normalized"`` -> divide each column by its
      HMM's match-state count ``M`` so longer models can no longer outscore
      shorter ones purely on accumulated log-odds. Requires ``model_lengths``.
    - ``ranking_metric == "length_normalized_sqrt"`` -> divide each column by
      ``sqrt(M)`` instead of ``M`` — a milder correction motivated by the
      empirical finding that linear M-division over-corrects (smallest-M
      model dominates). Requires ``model_lengths``.
    """
    if ranking_metric == RANKING_METRIC_RAW_BITS:
        return raw_matrix
    if ranking_metric == RANKING_METRIC_NEGLOG10_EVALUE:
        if not gumbel_params:
            return raw_matrix
        return _apply_gumbel_transform_to_matrix(raw_matrix, model_names, gumbel_params)
    if ranking_metric in _LENGTH_NORM_EXPONENTS:
        if model_lengths is None:
            raise ValueError(
                f"ranking_metric={ranking_metric!r} requires model_lengths"
            )
        return _apply_length_normalization_to_matrix(
            raw_matrix, model_names, model_lengths,
            exponent=_LENGTH_NORM_EXPONENTS[ranking_metric],
        )
    raise ValueError(
        f"unknown ranking_metric={ranking_metric!r}; "
        f"expected one of {VALID_RANKING_METRICS}"
    )


def _apply_length_normalization_to_matrix(
    matrix: np.ndarray,
    model_names: list[str],
    model_lengths: dict[str, int],
    *,
    exponent: float = 1.0,
) -> np.ndarray:
    """Return a copy of ``matrix`` with per-column bit_scores divided by M**exponent.

    Columns whose model is missing from ``model_lengths`` (or has M<=0) are
    left unchanged. NaN cells remain NaN. ``exponent=1.0`` is linear
    length-normalization; ``exponent=0.5`` is the milder sqrt variant.
    """
    out = matrix.copy()
    for col, name in enumerate(model_names):
        m = model_lengths.get(name)
        if m is None or m <= 0:
            continue
        divisor = float(m) ** exponent
        col_vals = out[:, col]
        normalized = col_vals / divisor
        out[:, col] = np.where(np.isnan(col_vals), col_vals, normalized)
    return out


def _apply_gumbel_transform_to_matrix(
    matrix: np.ndarray,
    model_names: list[str],
    gumbel_params: dict[str, tuple[float, float]],
) -> np.ndarray:
    """Return a copy of ``matrix`` with per-column bit_scores converted to -log10(E).

    Columns whose model has no Gumbel parameters in ``gumbel_params`` are left
    unchanged. NaN cells remain NaN.
    """
    out = matrix.copy()
    ln10 = math.log(10.0)
    for col, name in enumerate(model_names):
        params = gumbel_params.get(name)
        if params is None:
            continue
        lam, mu = params
        if lam == 0.0:
            continue
        col_vals = out[:, col]
        transformed = lam * (col_vals - mu) / ln10
        transformed = np.clip(transformed, -NEGLOG10E_CLIP, NEGLOG10E_CLIP)
        # Preserve NaN cells through the transform.
        out[:, col] = np.where(np.isnan(col_vals), col_vals, transformed)
    return out


def _resolve_ranking_metric(
    ranking_metric: str | None,
    gumbel_params: dict[str, tuple[float, float]] | None,
) -> str:
    """Pick the effective ranking metric for top-k / permutation steps.

    Explicit ``ranking_metric`` wins. When unset, fall back to the legacy
    auto-derivation: ``neglog10_evalue`` if Gumbel params were provided,
    else ``raw_bits``.
    """
    if ranking_metric is not None:
        if ranking_metric not in VALID_RANKING_METRICS:
            raise ValueError(
                f"unknown ranking_metric={ranking_metric!r}; "
                f"expected one of {VALID_RANKING_METRICS}"
            )
        return ranking_metric
    return RANKING_METRIC_NEGLOG10_EVALUE if gumbel_params else RANKING_METRIC_RAW_BITS


def _derive_model_lengths(
    global_models: dict[str, ProfileHMMModel],
) -> dict[str, int]:
    """Return ``{model_name: M}`` for length-normalization ranking metrics."""
    return {name: m.length for name, m in global_models.items()}


def compute_global_top_k_rank(
    all_layouts: dict[str, list],
    global_models: dict[str, ProfileHMMModel],
    *,
    score_matrix_cache: Path | None = None,
    gumbel_params: dict[str, tuple[float, float]] | None = None,
    ranking_metric: str | None = None,
    model_lengths: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Numpy implementation of the 15-model global top-k ranking metric.

    Output dict shape is byte-identical to ``compute_global_top_k_rank_pyimpl``.
    Pre-builds the layout x model bit_score matrix once (optionally cached to
    disk via ``score_matrix_cache``), then computes ranks/ties via vectorized
    numpy operations.

    Ranking transform is selected by ``ranking_metric`` (or auto-derived from
    ``gumbel_params`` for backwards compatibility). Supported values:
    ``raw_bits`` (passthrough), ``neglog10_evalue`` (per-column Gumbel
    E-value, length-bias-free; needs ``gumbel_params``), and
    ``length_normalized`` / ``length_normalized_sqrt`` (divide each column
    by ``M`` or ``sqrt(M)``; needs ``model_lengths``).
    """
    matrix, labels, model_names = _build_score_matrix(
        all_layouts, global_models, cache_path=score_matrix_cache,
    )
    metric = _resolve_ranking_metric(ranking_metric, gumbel_params)
    if metric in _LENGTH_NORM_EXPONENTS and model_lengths is None:
        model_lengths = _derive_model_lengths(global_models)
    matrix = _compute_effective_score_matrix(
        matrix, model_names, metric, gumbel_params, model_lengths,
    )
    return _aggregate_top_k_stats(matrix, labels, model_names, all_layouts)


def permutation_test_rank1(
    all_layouts: dict[str, list],
    global_models: dict[str, ProfileHMMModel],
    num_permutations: int = 10000,
    seed: int = BOOTSTRAP_SEED,
    *,
    score_matrix_cache: Path | None = None,
    gumbel_params: dict[str, tuple[float, float]] | None = None,
    ranking_metric: str | None = None,
    model_lengths: dict[str, int] | None = None,
) -> dict[str, float]:
    """Vectorized permutation test on rank-1 fraction.

    Builds the score matrix once (optionally cached), pre-computes the per-row
    argmax model index, then evaluates all ``num_permutations`` shuffled label
    fractions in a single vectorized step. ~1000x faster than the Python loop.

    ``ranking_metric`` and ``model_lengths`` follow the same semantics as
    :func:`compute_global_top_k_rank` — they MUST match the values passed to
    ``compute_global_top_k_rank`` for the same run, otherwise the C1 invariant
    (``observed_rank_1_fraction`` byte-equal to ``rank_1_fraction``) breaks.
    """
    matrix, labels, model_names = _build_score_matrix(
        all_layouts, global_models, cache_path=score_matrix_cache,
    )
    metric = _resolve_ranking_metric(ranking_metric, gumbel_params)
    if metric in _LENGTH_NORM_EXPONENTS and model_lengths is None:
        model_lengths = _derive_model_lengths(global_models)
    matrix = _compute_effective_score_matrix(
        matrix, model_names, metric, gumbel_params, model_lengths,
    )
    finite_row_mask = np.isfinite(matrix).any(axis=1) & (labels >= 0)
    matrix_valid = matrix[finite_row_mask]
    labels_valid = labels[finite_row_mask]
    n_valid = matrix_valid.shape[0]

    if n_valid == 0:
        return {
            "observed_rank_1_fraction": 0.0,
            "null_mean": 0.0, "null_std": 0.0,
            "p_value": 1.0, "num_permutations": num_permutations,
        }

    nan_safe = np.where(np.isnan(matrix_valid), -np.inf, matrix_valid)
    # Tiebreaker: 1e-15 * index ensures deterministic argmax across platforms
    tiebreaker = np.arange(nan_safe.shape[1]) * 1e-15
    row_argmax = (nan_safe + tiebreaker).argmax(axis=1)
    observed = float((row_argmax == labels_valid).mean())

    logger.info("permutation test: vectorized %d permutations on N=%d", num_permutations, n_valid)
    rng = np.random.default_rng(seed)
    # Tile the label vector and shuffle each row independently — this is the
    # whole 10,000 x N permutation matrix in one allocation.
    tiled = np.broadcast_to(labels_valid, (num_permutations, n_valid)).copy()
    permuted = rng.permuted(tiled, axis=1)
    # Compare against the fixed row_argmax per layout column.
    null_fractions = (permuted == row_argmax[None, :]).mean(axis=1)
    logger.info("permutation test: done %d permutations", num_permutations)

    p_value = float((null_fractions >= observed).mean())
    return {
        "observed_rank_1_fraction": observed,
        "null_mean": float(null_fractions.mean()),
        "null_std": float(null_fractions.std(ddof=0)),
        "p_value": p_value,
        "num_permutations": num_permutations,
    }


# ---------------------------------------------------------------------------
# LOVO experiment
# ---------------------------------------------------------------------------

def _train_or_load_fold_models(
    fold_output_dir: Path,
    train_layouts: dict[str, list],
    calibrate: bool,
) -> tuple[dict[str, Any], dict[str, ProfileHMMModel], float]:
    """Train a fold's 15-struct catalog — or reuse pre-trained models on disk.

    Returns ``(msas, models, elapsed_s)``. When models are loaded from disk, the
    returned ``msas`` is still freshly built (needed for MSA width metrics).
    """
    t0 = time.monotonic()
    msas = build_msas(train_layouts)
    if _fold_models_already_trained(fold_output_dir):
        logger.info(
            "Loading pre-trained models for %s from disk (resume-from-disk)",
            fold_output_dir.name,
        )
        models = _load_trained_fold_models(fold_output_dir)
    else:
        models = train_models(
            msas, fold_output_dir, calibrate, calibration_samples=500, seed=42,
        )
    return msas, models, time.monotonic() - t0


def run_lovo(
    all_layouts: dict[str, list],
    profiles: list[dict],
    output_dir: Path,
    calibrate: bool = False,
    min_fold_size: int = 5,
    *,
    empirical_memory: bytes | None = None,
    va_lo: int = DEFAULT_VA_LO,
    va_hi: int = DEFAULT_VA_HI,
    endian_prefix: str = DEFAULT_ENDIAN_PREFIX,
    legacy_null: bool = False,
    null_mode: str | None = None,
    bootstrap_seed: int = BOOTSTRAP_SEED,
    checkpoint_dir: Path | None = None,
    force_rebuild: set[str] | None = None,
    step_setter: Callable[[str], None] | None = None,
    gumbel_cache_dir: Path | None = None,
) -> list[dict]:
    """Leave-One-Version-Out: hold out each major.minor with >= min_fold_size profiles."""
    force_rebuild = force_rebuild or set()
    version_groups: dict[tuple[int, int], list[int]] = defaultdict(list)
    for i, p in enumerate(profiles):
        ver = parse_kernel_version(p.get("kernel_version", ""))
        version_groups[ver].append(i)

    eligible = {
        v: idxs for v, idxs in version_groups.items()
        if len(idxs) >= min_fold_size and v != (0, 0)
    }
    logger.info(
        "LOVO: %d eligible versions out of %d total (min_fold_size=%d)",
        len(eligible), len(version_groups), min_fold_size,
    )

    if len(profiles) >= 100 and not eligible:
        observed = {f"{v[0]}.{v[1]}": len(idxs) for v, idxs in version_groups.items()}
        raise RuntimeError(
            f"LOVO: 0 eligible version buckets from {len(profiles)} profiles. "
            f"Observed buckets={observed}. "
            "Check that profiles[*]['kernel_version'] is populated and "
            "min_fold_size is reasonable."
        )

    results = []
    for version in sorted(eligible):
        fold_name = f"{version[0]}.{version[1]}"
        if step_setter is not None:
            step_setter(f"lovo_fold_{fold_name}")

        # Resume from checkpoint if present (unless this fold is force-rebuild).
        ckpt_path = (
            checkpoint_dir / f"lovo_{fold_name}.json" if checkpoint_dir else None
        )
        force_this = f"lovo_{fold_name}" in force_rebuild or "lovo" in force_rebuild
        if ckpt_path is not None and not force_this:
            cached = _load_checkpoint(ckpt_path)
            if cached is not None:
                logger.info("Resuming from checkpoint %s", ckpt_path)
                results.append(cached)
                continue

        logger.info(
            "=== LOVO fold: hold out %s (%d profiles) ===",
            fold_name, len(eligible[version]),
        )

        train_layouts, test_layouts = split_by_version(all_layouts, profiles, version)
        fold_output_dir = output_dir / f"lovo_{fold_name}"
        msas, models, elapsed = _train_or_load_fold_models(
            fold_output_dir, train_layouts, calibrate,
        )

        fold_gumbel_cache = (
            (gumbel_cache_dir / f"lovo_{fold_name}") if gumbel_cache_dir else None
        )
        metrics = compute_fold_metrics(
            fold_name, train_layouts, test_layouts, models, msas,
            empirical_memory=empirical_memory,
            va_lo=va_lo, va_hi=va_hi,
            endian_prefix=endian_prefix,
            legacy_null=legacy_null,
            null_mode=null_mode,
            bootstrap_seed=bootstrap_seed,
            gumbel_cache_dir=fold_gumbel_cache,
        )
        metrics["train_time_s"] = round(elapsed, 1)
        results.append(metrics)
        if ckpt_path is not None:
            _atomic_write_json(ckpt_path, metrics)
            logger.info("Wrote fold checkpoint %s", ckpt_path)
        logger.info("Fold %s done in %.1fs", fold_name, elapsed)

    return results


# ---------------------------------------------------------------------------
# Temporal split
# ---------------------------------------------------------------------------

def run_temporal_split(
    all_layouts: dict[str, list],
    profiles: list[dict],
    train_max_major: int,
    output_dir: Path,
    calibrate: bool = False,
    *,
    empirical_memory: bytes | None = None,
    va_lo: int = DEFAULT_VA_LO,
    va_hi: int = DEFAULT_VA_HI,
    endian_prefix: str = DEFAULT_ENDIAN_PREFIX,
    legacy_null: bool = False,
    null_mode: str | None = None,
    bootstrap_seed: int = BOOTSTRAP_SEED,
    checkpoint_dir: Path | None = None,
    force_rebuild: set[str] | None = None,
    step_setter: Callable[[str], None] | None = None,
    gumbel_cache_dir: Path | None = None,
) -> dict:
    """Train on profiles with major version <= threshold, test on the rest."""
    force_rebuild = force_rebuild or set()
    if step_setter is not None:
        step_setter("temporal_split")

    ckpt_path = checkpoint_dir / "temporal.json" if checkpoint_dir else None
    force_this = "temporal" in force_rebuild
    if ckpt_path is not None and not force_this:
        cached = _load_checkpoint(ckpt_path)
        if cached is not None:
            logger.info("Resuming from checkpoint %s", ckpt_path)
            return cached  # type: ignore[no-any-return]

    train_indices: set[int] = set()
    test_indices: set[int] = set()

    for i, p in enumerate(profiles):
        major, _ = parse_kernel_version(p.get("kernel_version", ""))
        if major <= train_max_major and major > 0:
            train_indices.add(i)
        elif major > train_max_major:
            test_indices.add(i)

    logger.info(
        "Temporal split: train on <= %d.x (%d profiles), test on > %d.x (%d profiles)",
        train_max_major, len(train_indices), train_max_major, len(test_indices),
    )

    if not train_indices or not test_indices:
        if len(profiles) >= 100:
            raise RuntimeError(
                f"Temporal split: empty partition from {len(profiles)} profiles "
                f"(train={len(train_indices)}, test={len(test_indices)}, "
                f"split_at_major={train_max_major}). "
                "Check that profiles[*]['kernel_version'] is populated."
            )
        logger.warning("Empty train or test set — aborting temporal split")
        return {"error": "empty_partition", "train": len(train_indices), "test": len(test_indices)}

    train_layouts: dict[str, list] = {}
    test_layouts: dict[str, list] = {}
    for struct_name, layouts in all_layouts.items():
        train_layouts[struct_name] = [layouts[i] for i in sorted(train_indices) if i < len(layouts)]
        test_layouts[struct_name] = [layouts[i] for i in sorted(test_indices) if i < len(layouts)]

    temporal_dir = output_dir / "temporal"
    msas, models, elapsed = _train_or_load_fold_models(
        temporal_dir, train_layouts, calibrate,
    )

    temporal_gumbel_cache = (
        (gumbel_cache_dir / "temporal") if gumbel_cache_dir else None
    )
    metrics = compute_fold_metrics(
        f"temporal_le{train_max_major}", train_layouts, test_layouts, models, msas,
        empirical_memory=empirical_memory,
        va_lo=va_lo, va_hi=va_hi,
        endian_prefix=endian_prefix,
        legacy_null=legacy_null,
        null_mode=null_mode,
        bootstrap_seed=bootstrap_seed,
        gumbel_cache_dir=temporal_gumbel_cache,
    )
    metrics["train_time_s"] = round(elapsed, 1)
    metrics["split_at_major"] = train_max_major
    if ckpt_path is not None:
        _atomic_write_json(ckpt_path, metrics)
        logger.info("Wrote temporal checkpoint %s", ckpt_path)
    return metrics


# ---------------------------------------------------------------------------
# Layout caching
# ---------------------------------------------------------------------------

def compute_layout_fingerprint(profiles: list[dict]) -> str:
    """SHA256 over sorted profile paths + extractor version."""
    paths = sorted(str(p.get("path", "")) for p in profiles)
    payload = (
        b"\n".join(p.encode("utf-8") for p in paths)
        + b"\n"
        + LAYOUT_EXTRACTOR_VERSION.encode("utf-8")
    )
    return hashlib.sha256(payload).hexdigest()


def _read_cache_fingerprint() -> str | None:
    """Return stripped sidecar contents, or None if missing/unreadable."""
    try:
        return LAYOUT_FINGERPRINT_PATH.read_text(encoding="utf-8").strip()
    except OSError:
        return None


def _load_cached_layouts() -> tuple[dict[str, list], list]:
    """Open the layout cache pickle. Caller must validate fingerprint first."""
    logger.info("Loading cached layouts from %s", LAYOUT_CACHE_PATH)
    with open(LAYOUT_CACHE_PATH, "rb") as f:
        cached = pickle.load(f)
    return cached["layouts"], cached["failures"]


def _write_cached_layouts(
    layouts: dict[str, list], failures: list, fingerprint: str
) -> None:
    """Persist layouts pickle plus fingerprint sidecar."""
    LAYOUT_CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(LAYOUT_CACHE_PATH, "wb") as f:
        pickle.dump({"layouts": layouts, "failures": failures}, f, protocol=5)
    logger.info("Cached layouts to %s", LAYOUT_CACHE_PATH)
    LAYOUT_FINGERPRINT_PATH.write_text(fingerprint + "\n", encoding="utf-8")
    logger.info("Wrote fingerprint sidecar to %s", LAYOUT_FINGERPRINT_PATH)


def load_or_extract_layouts(
    profiles: list[dict],
) -> tuple[dict[str, list], list]:
    """Load cached layouts if fingerprint matches, else extract fresh and cache."""
    expected = compute_layout_fingerprint(profiles)
    if LAYOUT_CACHE_PATH.exists():
        actual = _read_cache_fingerprint()
        if actual == expected:
            return _load_cached_layouts()
        if actual is None:
            logger.warning(
                "Layout cache sidecar missing at %s — re-extracting",
                LAYOUT_FINGERPRINT_PATH,
            )
        else:
            logger.warning(
                "Layout cache fingerprint mismatch (expected=%s, got=%s) — re-extracting",
                expected, actual,
            )

    logger.info("Extracting layouts (this takes ~3,200s)...")
    t0 = time.monotonic()
    layouts, failures = extract_layouts(profiles)
    elapsed = time.monotonic() - t0
    logger.info("Extraction done in %.1fs (%d failures)", elapsed, len(failures))

    _write_cached_layouts(layouts, failures, expected)
    return layouts, failures


# ---------------------------------------------------------------------------
# Cross-architecture validation
# ---------------------------------------------------------------------------


def _load_arm64_profiles(manifest_path: Path) -> list[dict]:
    """Load ARM64 profiles from the ARM64 manifest.

    The ARM64 manifest uses ``isf_path`` (absolute) rather than the
    x86_64 ``path`` + ``filename`` convention. We normalise each entry
    so that ``resolve_profile_path`` can find it: set ``filename`` to
    the basename and ``path`` to the absolute path.
    """
    manifest = load_manifest(manifest_path)
    raw_profiles = manifest.get("profiles", [])
    normalised: list[dict] = []
    for p in raw_profiles:
        entry = dict(p)
        isf = p.get("isf_path", "")
        if isf:
            entry["path"] = isf
            entry.setdefault("filename", Path(isf).name)
        normalised.append(entry)
    return normalised


def _compute_arm64_layout_fingerprint(profiles: list[dict]) -> str:
    """SHA256 over sorted ARM64 profile paths + extractor version."""
    paths = sorted(str(p.get("isf_path", p.get("path", ""))) for p in profiles)
    payload = (
        b"\n".join(p.encode("utf-8") for p in paths)
        + b"\n"
        + LAYOUT_EXTRACTOR_VERSION.encode("utf-8")
    )
    return hashlib.sha256(payload).hexdigest()


def _load_or_extract_arm64_layouts(
    profiles: list[dict],
) -> tuple[dict[str, list], list]:
    """Load cached ARM64 layouts if fingerprint matches, else extract fresh."""
    expected = _compute_arm64_layout_fingerprint(profiles)
    if ARM64_LAYOUT_CACHE_PATH.exists():
        try:
            actual = ARM64_LAYOUT_FINGERPRINT_PATH.read_text(encoding="utf-8").strip()
        except OSError:
            actual = None
        if actual == expected:
            logger.info("Loading cached ARM64 layouts from %s", ARM64_LAYOUT_CACHE_PATH)
            with open(ARM64_LAYOUT_CACHE_PATH, "rb") as f:
                cached = pickle.load(f)
            return cached["layouts"], cached["failures"]
        logger.warning("ARM64 layout cache fingerprint mismatch — re-extracting")

    logger.info("Extracting ARM64 layouts from %d profiles...", len(profiles))
    t0 = time.monotonic()
    layouts, failures = extract_layouts(profiles)
    elapsed = time.monotonic() - t0
    logger.info("ARM64 extraction done in %.1fs (%d failures)", elapsed, len(failures))

    ARM64_LAYOUT_CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(ARM64_LAYOUT_CACHE_PATH, "wb") as f:
        pickle.dump({"layouts": layouts, "failures": failures}, f, protocol=5)
    ARM64_LAYOUT_FINGERPRINT_PATH.write_text(expected + "\n", encoding="utf-8")
    return layouts, failures


def run_cross_arch_validation(
    x86_layouts: dict[str, list],
    arm64_manifest_path: Path,
    checkpoint_dir: Path,
    null_mode: str,
    bootstrap_seed: int,
    output_dir: Path,
    calibrate: bool = False,
    *,
    empirical_memory: bytes | None = None,
    va_lo: int = DEFAULT_VA_LO,
    va_hi: int = DEFAULT_VA_HI,
    endian_prefix: str = DEFAULT_ENDIAN_PREFIX,
    legacy_null: bool = False,
    force_rebuild: set[str] | None = None,
    gumbel_cache_dir: Path | None = None,
) -> dict:
    """Score ARM64 layouts against x86_64-trained HMMs.

    1. Load ARM64 profiles from manifest
    2. Extract ARM64 layouts (separate cache)
    3. Train x86_64 HMMs on ALL x86_64 layouts (reuse global_models/)
    4. Score each ARM64 layout against each HMM
    5. Compute discrimination metrics (same as LOVO)
    6. Return fold result dict
    """
    force_rebuild = force_rebuild or set()
    fold_name = "cross_arch_arm64"

    # Resume from checkpoint if present.
    ckpt_path = checkpoint_dir / f"{fold_name}.json"
    force_this = fold_name in force_rebuild or "cross_arch" in force_rebuild
    if not force_this:
        cached = _load_checkpoint(ckpt_path)
        if cached is not None:
            logger.info("Resuming cross-arch fold from checkpoint %s", ckpt_path)
            return cached

    # 1. Load ARM64 profiles and extract layouts.
    arm64_profiles = _load_arm64_profiles(arm64_manifest_path)
    logger.info("Cross-arch: loaded %d ARM64 profiles", len(arm64_profiles))
    arm64_layouts, arm64_failures = _load_or_extract_arm64_layouts(arm64_profiles)
    if arm64_failures:
        logger.warning(
            "Cross-arch: %d ARM64 profiles failed extraction", len(arm64_failures),
        )

    # 2. Train x86_64 models on the full x86_64 layout set.
    fold_output_dir = output_dir / fold_name
    msas, models, elapsed = _train_or_load_fold_models(
        fold_output_dir, x86_layouts, calibrate,
    )

    # 3. Score ARM64 layouts against x86_64 models.
    fold_gumbel_cache = (
        (gumbel_cache_dir / fold_name) if gumbel_cache_dir else None
    )
    metrics = compute_fold_metrics(
        fold_name,
        x86_layouts,       # train = all x86_64
        arm64_layouts,     # test  = all ARM64
        models,
        msas,
        empirical_memory=empirical_memory,
        va_lo=va_lo,
        va_hi=va_hi,
        endian_prefix=endian_prefix,
        legacy_null=legacy_null,
        null_mode=null_mode,
        bootstrap_seed=bootstrap_seed,
        gumbel_cache_dir=fold_gumbel_cache,
    )
    metrics["train_time_s"] = round(elapsed, 1)
    metrics["train_arch"] = "x86_64"
    metrics["test_arch"] = "arm64"
    metrics["arm64_profiles"] = len(arm64_profiles)
    metrics["arm64_failures"] = len(arm64_failures)

    _atomic_write_json(ckpt_path, metrics)
    logger.info("Wrote cross-arch checkpoint %s", ckpt_path)
    logger.info("Cross-arch fold done in %.1fs", elapsed)
    return metrics


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="LOVO cross-validation and temporal splits for Profile HMM",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=Path.home() / ".cache" / "pakunoda" / "profile_manifest.json",
        help="Path to profile manifest JSON",
    )
    parser.add_argument("--tier", default="full", help="Profile tier (default: full)")
    parser.add_argument(
        "--experiment",
        choices=["lovo", "temporal", "all", "none"],
        default="all",
        help=(
            "Which experiment to run (default: all). 'none' skips lovo + "
            "temporal entirely and only runs the global top-k + permutation "
            "steps — useful for cheap post-hoc reruns under a different "
            "--ranking-metric that reuse the cached global_score_matrix.npz."
        ),
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(__file__).resolve().parent / "tier1_results" / "cv",
        help="Directory for output models and results",
    )
    parser.add_argument(
        "--temporal-split-at",
        type=int,
        default=5,
        help="Train on major versions <= N, test on > N (default: 5)",
    )
    parser.add_argument(
        "--skip-calibration",
        action="store_true",
        help="Skip null-model calibration for faster iteration",
    )
    parser.add_argument(
        "--min-fold-size",
        type=int,
        default=5,
        help=(
            "Minimum profile count per LOVO fold (default: 5). "
            "Raise to 100+ for faster runs with tighter test-set statistics."
        ),
    )
    parser.add_argument(
        "--calibration-dump",
        type=Path,
        default=None,
        help="Path to Linux raw/LiME memory dump for empirical-null calibration.",
    )
    parser.add_argument(
        "--null-mode",
        choices=list(VALID_NULL_MODES),
        default=None,
        help=(
            "Select the null baseline for the discrimination metric. "
            f"Default: {DEFAULT_NULL_MODE}. "
            "'legacy_int32' = synthetic INT32 null (ablation); "
            "'empirical_length_matched' = real-memory null with "
            "length-matched windows (fixes the length-bias bug); "
            "'empirical_gumbel' = HMMER-style E-value via "
            "calibrate_from_memory (primary paper metric)."
        ),
    )
    parser.add_argument(
        "--legacy-null",
        action="store_true",
        help=(
            "[DEPRECATED] Alias for --null-mode legacy_int32. If --null-mode "
            "is also passed, --null-mode wins."
        ),
    )
    parser.add_argument(
        "--bootstrap-seed",
        type=int,
        default=BOOTSTRAP_SEED,
        help=f"Seed for block bootstrap and empirical null sampling (default: {BOOTSTRAP_SEED}).",
    )
    parser.add_argument(
        "--checkpoint-dir",
        type=Path,
        default=None,
        help="Directory for per-step checkpoints (default: <output_dir>/checkpoints).",
    )
    parser.add_argument(
        "--heartbeat-interval-s",
        type=float,
        default=60.0,
        help="Interval (seconds) between heartbeat log lines (default: 60).",
    )
    parser.add_argument(
        "--score-matrix-cache",
        type=Path,
        default=None,
        help=(
            "Path to .npz cache for the layout x model bit_score matrix. "
            "Default: <checkpoint-dir>/global_score_matrix.npz."
        ),
    )
    parser.add_argument(
        "--ranking-metric",
        choices=list(VALID_RANKING_METRICS),
        default=None,
        help=(
            "Override the ranking transform applied to the layout x model "
            "bit_score matrix before global top-k + permutation testing. "
            "Default: auto (neglog10_evalue if --null-mode empirical_gumbel "
            "produced Gumbel params, else raw_bits). 'length_normalized' "
            "divides each column by its HMM's match-state count M — "
            "intended for the length-bias ablation."
        ),
    )
    parser.add_argument(
        "--output-results-path",
        type=Path,
        default=None,
        help=(
            "Override the final cv_results.json output path. Default: "
            "<output-dir>/cv_results.json. Use a distinct path when "
            "rerunning under a different --ranking-metric so the original "
            "cv_results.json stays intact."
        ),
    )
    parser.add_argument(
        "--ablation-python-ranking",
        action="store_true",
        help=(
            "Use the legacy pure-Python ranking + permutation implementations "
            "(compute_global_top_k_rank_pyimpl + permutation_test_rank1_pyimpl). "
            "For reproducibility ablations only — ~1000x slower than the numpy path."
        ),
    )
    parser.add_argument(
        "--force-rebuild-checkpoint",
        action="append",
        default=[],
        metavar="STEP",
        help=(
            "Force recompute of a single step even if its checkpoint exists. "
            "Repeatable. STEP is one of: lovo, lovo_<version>, temporal, "
            "global_top_k, permutation_test, lovo_bootstrap_ci, cross_arch."
        ),
    )
    parser.add_argument(
        "--cross-arch",
        action="store_true",
        help=(
            "Enable cross-architecture validation: train on all x86_64 "
            "profiles and test on all ARM64 profiles from --manifest-arm64."
        ),
    )
    parser.add_argument(
        "--manifest-arm64",
        type=Path,
        default=DEFAULT_ARM64_MANIFEST,
        help=(
            "Path to ARM64 profile manifest JSON "
            f"(default: {DEFAULT_ARM64_MANIFEST})."
        ),
    )
    return parser


def _resolve_empirical_memory(args: argparse.Namespace) -> bytes | None:
    """Load calibration dump bytes based on CLI flags, or raise a loud error."""
    null_mode = _resolve_null_mode(
        getattr(args, "null_mode", None), getattr(args, "legacy_null", False),
    )
    if null_mode == NULL_MODE_LEGACY_INT32:
        return None
    if args.calibration_dump is None or not Path(args.calibration_dump).exists():
        raise SystemExit(
            "empirical null modes require a memory dump; pass --calibration-dump PATH "
            "or --null-mode legacy_int32 for ablation"
        )
    logger.info("Loading calibration memory from %s", args.calibration_dump)
    return _load_calibration_memory(args.calibration_dump)


def _train_global_models(all_layouts: dict[str, list], output_dir: Path) -> dict[str, ProfileHMMModel]:
    """Train a 15-struct global HMM catalog on the full layout set (no folding).

    Re-uses any ``global_models/<struct>.json`` already on disk from a prior run.
    """
    filtered = {k: v for k, v in all_layouts.items() if k in TARGET_STRUCT_TYPES and v}
    if not filtered:
        return {}
    global_dir = output_dir / "global_models"
    global_dir.mkdir(parents=True, exist_ok=True)

    models: dict[str, ProfileHMMModel] = {}
    pending: dict[str, list] = {}
    for struct_name, layouts in filtered.items():
        model_path = global_dir / f"{struct_name}.json"
        if model_path.exists():
            logger.info("Loading pre-trained global model %s (resume-from-disk)", model_path)
            models[struct_name] = ProfileHMMModel.load(model_path)
        else:
            pending[struct_name] = layouts

    if not pending:
        return models

    try:
        msas = build_msas(pending)
    except Exception as exc:  # noqa: BLE001 — training is best-effort per struct
        logger.warning("Global MSA build failed: %s", exc)
        return models
    for struct_name, msa in msas.items():
        try:
            trained = train_models(
                {struct_name: msa}, global_dir, False, calibration_samples=0, seed=42,
            )
            models.update(trained)
        except Exception as exc:  # noqa: BLE001 — per spec, skip struct on failure
            logger.warning("Global training failed for %s: %s", struct_name, exc)
    return models


def _extract_fold_gap(fold: dict, struct_name: str) -> float | None:
    """Return the fold's gap value for ``struct_name`` across all null modes.

    Legacy/length-matched discriminators write ``gap`` (raw bit-score delta);
    the Gumbel discriminator writes ``gap_neglog10e`` (E-value-scaled delta).
    Prefer the Gumbel-aware field when both are present so the bootstrap CI
    reflects the primary paper metric; fall back to ``gap`` for legacy modes.
    Returns ``None`` when neither field exists.
    """
    disc = fold.get("discrimination", {}) or {}
    entry = disc.get(struct_name)
    if not entry:
        return None
    if "gap_neglog10e" in entry:
        return float(entry["gap_neglog10e"])
    if "gap" in entry:
        return float(entry["gap"])
    logger.warning(
        "bootstrap CI: fold %s struct %s has neither 'gap' nor 'gap_neglog10e'",
        fold.get("fold", "?"), struct_name,
    )
    return None


def _collect_lovo_bootstrap_ci(
    lovo_results: list[dict],
    bootstrap_seed: int,
) -> dict[str, dict[str, float]]:
    """Run block bootstrap CI per DISCRIMINATION_STRUCTS across all LOVO folds.

    Reads gap values via ``_extract_fold_gap`` so the collector works across
    all three null modes (legacy_int32, empirical_length_matched,
    empirical_gumbel) without needing to know which is active.
    """
    out: dict[str, dict[str, float]] = {}
    for struct_name in DISCRIMINATION_STRUCTS:
        fold_gaps: list[tuple[int, float]] = []
        for fold in lovo_results:
            gap = _extract_fold_gap(fold, struct_name)
            if gap is None:
                continue
            major_str = str(fold.get("fold", "0.0")).split(".")[0]
            try:
                major = int(major_str)
            except ValueError:
                continue
            fold_gaps.append((major, gap))
        if fold_gaps:
            out[struct_name] = block_bootstrap_ci(
                fold_gaps, seed=bootstrap_seed,
            )
    return out


def _configure_logging() -> None:
    """Install FlushingStreamHandler as the sole root handler."""
    root = logging.getLogger()
    for h in list(root.handlers):
        root.removeHandler(h)
    handler = FlushingStreamHandler()
    handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    )
    root.addHandler(handler)
    root.setLevel(logging.INFO)


def _calibrate_global_models_gumbel(
    global_models: dict[str, ProfileHMMModel],
    memory_data: bytes,
    va_lo: int,
    va_hi: int,
    endian_prefix: str,
    num_samples: int,
    seed: int,
    cache_dir: Path,
) -> dict[str, tuple[float, float]]:
    """Calibrate each global model against the real dump; return ``{name: (λ, µ)}``.

    Calibration is cached per struct via the gumbel sidecar files so reruns
    skip re-scoring 500 null windows per model.
    """
    params: dict[str, tuple[float, float]] = {}
    memory_hash = _compute_memory_hash(memory_data)
    for name, model in global_models.items():
        calibrated = _calibrate_with_cache(
            model, memory_data, va_lo, va_hi, endian_prefix,
            num_samples=num_samples, seed=seed,
            cache_dir=cache_dir, memory_hash=memory_hash,
        )
        if calibrated is None:
            continue
        params[name] = (calibrated.gumbel_lambda, calibrated.gumbel_mu)
    return params


def _annotate_ranking_metric(
    data: dict[str, Any], effective_metric: str,
) -> dict[str, Any]:
    """Attach ranking_metric to a checkpoint payload unless it's the default.

    The ``raw_bits`` default is left unannotated so existing checkpoints from
    runs that pre-date the flag stay byte-identical.
    """
    if effective_metric == RANKING_METRIC_RAW_BITS:
        return data
    annotated = dict(data)
    annotated["ranking_metric"] = effective_metric
    return annotated


def _run_global_top_k_step(
    all_layouts: dict[str, list],
    global_models: dict[str, ProfileHMMModel],
    checkpoint_dir: Path,
    force_rebuild: set[str],
    *,
    score_matrix_cache: Path | None = None,
    use_python_ranking: bool = False,
    gumbel_params: dict[str, tuple[float, float]] | None = None,
    ranking_metric: str | None = None,
    model_lengths: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Compute or resume the global top-k checkpoint."""
    ckpt = checkpoint_dir / "global_top_k.json"
    if "global_top_k" not in force_rebuild:
        cached = _load_checkpoint(ckpt)
        if cached is not None:
            logger.info("Resuming from checkpoint %s", ckpt)
            return cached  # type: ignore[no-any-return]
    if use_python_ranking:
        data = compute_global_top_k_rank_pyimpl(all_layouts, global_models)
    else:
        data = compute_global_top_k_rank(
            all_layouts, global_models, score_matrix_cache=score_matrix_cache,
            gumbel_params=gumbel_params,
            ranking_metric=ranking_metric, model_lengths=model_lengths,
        )
    data = _annotate_ranking_metric(
        data, _resolve_ranking_metric(ranking_metric, gumbel_params),
    )
    _atomic_write_json(ckpt, data)
    logger.info("Wrote global_top_k checkpoint %s", ckpt)
    return data


def _run_permutation_step(
    all_layouts: dict[str, list],
    global_models: dict[str, ProfileHMMModel],
    seed: int,
    checkpoint_dir: Path,
    force_rebuild: set[str],
    *,
    score_matrix_cache: Path | None = None,
    use_python_ranking: bool = False,
    gumbel_params: dict[str, tuple[float, float]] | None = None,
    ranking_metric: str | None = None,
    model_lengths: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Compute or resume the permutation-test checkpoint.

    ``gumbel_params``, ``ranking_metric``, and ``model_lengths`` must match
    whatever was passed to ``_run_global_top_k_step`` so both steps observe
    the same effective score matrix — otherwise their rank-1 counts will
    diverge (bug C1).
    """
    ckpt = checkpoint_dir / "permutation_test.json"
    if "permutation_test" not in force_rebuild:
        cached = _load_checkpoint(ckpt)
        if cached is not None:
            logger.info("Resuming from checkpoint %s", ckpt)
            return cached  # type: ignore[no-any-return]
    if use_python_ranking:
        data = permutation_test_rank1_pyimpl(all_layouts, global_models, seed=seed)
    else:
        data = permutation_test_rank1(
            all_layouts, global_models, seed=seed,
            score_matrix_cache=score_matrix_cache,
            gumbel_params=gumbel_params,
            ranking_metric=ranking_metric, model_lengths=model_lengths,
        )
    data = _annotate_ranking_metric(
        data, _resolve_ranking_metric(ranking_metric, gumbel_params),
    )
    _atomic_write_json(ckpt, data)
    logger.info("Wrote permutation_test checkpoint %s", ckpt)
    return data


def _run_lovo_bootstrap_step(
    lovo_results: list[dict],
    seed: int,
    checkpoint_dir: Path,
    force_rebuild: set[str],
) -> dict[str, dict[str, float]]:
    """Compute or resume the LOVO bootstrap-CI checkpoint."""
    ckpt = checkpoint_dir / "lovo_bootstrap_ci.json"
    if "lovo_bootstrap_ci" not in force_rebuild:
        cached = _load_checkpoint(ckpt)
        if cached is not None:
            logger.info("Resuming from checkpoint %s", ckpt)
            return cached  # type: ignore[no-any-return]
    data = _collect_lovo_bootstrap_ci(lovo_results, seed)
    _atomic_write_json(ckpt, data)
    logger.info("Wrote lovo_bootstrap_ci checkpoint %s", ckpt)
    return data


def main() -> None:
    _configure_logging()
    args = build_parser().parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    calibrate = not args.skip_calibration

    checkpoint_dir: Path = args.checkpoint_dir or (args.output_dir / "checkpoints")
    checkpoint_dir.mkdir(parents=True, exist_ok=True)
    force_rebuild: set[str] = set(args.force_rebuild_checkpoint)
    score_matrix_cache: Path = (
        args.score_matrix_cache or (checkpoint_dir / "global_score_matrix.npz")
    )

    effective_null_mode = _resolve_null_mode(
        getattr(args, "null_mode", None), args.legacy_null,
    )
    gumbel_cache_dir: Path | None = (
        checkpoint_dir / "gumbel_cache"
        if effective_null_mode == NULL_MODE_GUMBEL
        else None
    )
    _write_run_manifest(
        checkpoint_dir,
        bootstrap_seed=args.bootstrap_seed,
        num_null_samples=EMPIRICAL_NULL_SAMPLES,
        top_k_max_layouts=None,
        calibration_dump_path=args.calibration_dump,
        legacy_null=args.legacy_null,
    )

    current_step: list[str] = ["startup"]

    def set_step(label: str) -> None:
        current_step[0] = label

    heartbeat = Heartbeat(
        interval_s=args.heartbeat_interval_s,
        step_getter=lambda: current_step[0],
    )
    heartbeat.start()
    _install_crash_handlers(heartbeat, checkpoint_dir)

    try:
        set_step("load_manifest")
        logger.info("Loading manifest from %s", args.manifest)
        manifest = load_manifest(args.manifest)
        profiles = select_profiles(manifest, args.tier)
        logger.info("Selected %d profiles (tier=%s)", len(profiles), args.tier)

        set_step("load_layouts")
        all_layouts, failures = load_or_extract_layouts(profiles)
        if failures:
            logger.warning("%d profiles failed extraction", len(failures))

        set_step("resolve_empirical_memory")
        empirical_memory = _resolve_empirical_memory(args)

        results: dict = {"tier": args.tier, "num_profiles": len(profiles)}

        cv_kwargs: dict[str, Any] = {
            "empirical_memory": empirical_memory,
            "va_lo": DEFAULT_VA_LO,
            "va_hi": DEFAULT_VA_HI,
            "endian_prefix": DEFAULT_ENDIAN_PREFIX,
            "legacy_null": args.legacy_null,
            "null_mode": effective_null_mode,
            "bootstrap_seed": args.bootstrap_seed,
            "gumbel_cache_dir": gumbel_cache_dir,
        }

        if args.experiment in ("lovo", "all"):
            lovo_results = run_lovo(
                all_layouts, profiles, args.output_dir, calibrate,
                min_fold_size=args.min_fold_size,
                checkpoint_dir=checkpoint_dir,
                force_rebuild=force_rebuild,
                step_setter=set_step,
                **cv_kwargs,
            )
            results["lovo"] = lovo_results
            set_step("lovo_bootstrap_ci")
            results["lovo_bootstrap_ci"] = _run_lovo_bootstrap_step(
                lovo_results, args.bootstrap_seed, checkpoint_dir, force_rebuild,
            )

        if args.experiment in ("temporal", "all"):
            temporal_result = run_temporal_split(
                all_layouts, profiles, args.temporal_split_at, args.output_dir, calibrate,
                checkpoint_dir=checkpoint_dir,
                force_rebuild=force_rebuild,
                step_setter=set_step,
                **cv_kwargs,
            )
            results["temporal"] = temporal_result

        if args.cross_arch:
            set_step("cross_arch_arm64")
            logger.info(
                "Running cross-architecture validation (x86_64 -> ARM64)"
            )
            cross_arch_result = run_cross_arch_validation(
                x86_layouts=all_layouts,
                arm64_manifest_path=args.manifest_arm64,
                checkpoint_dir=checkpoint_dir,
                output_dir=args.output_dir,
                calibrate=calibrate,
                force_rebuild=force_rebuild,
                **cv_kwargs,
            )
            results["cross_arch_arm64"] = cross_arch_result

        # Global 15-model top-k + permutation test (once, independent of fold).
        set_step("global_models_train_or_load")
        logger.info("Training global 15-model catalog for top-k metric")
        global_models = _train_global_models(all_layouts, args.output_dir)
        global_gumbel_params: dict[str, tuple[float, float]] | None = None
        if (
            global_models
            and effective_null_mode == NULL_MODE_GUMBEL
            and empirical_memory is not None
        ):
            set_step("global_gumbel_calibration")
            logger.info(
                "Calibrating Gumbel params for %d global models", len(global_models),
            )
            global_cache_dir = (gumbel_cache_dir or checkpoint_dir / "gumbel_cache") / "global"
            global_gumbel_params = _calibrate_global_models_gumbel(
                global_models,
                empirical_memory,
                DEFAULT_VA_LO, DEFAULT_VA_HI, DEFAULT_ENDIAN_PREFIX,
                num_samples=EMPIRICAL_NULL_SAMPLES,
                seed=args.bootstrap_seed,
                cache_dir=global_cache_dir,
            )
        if global_models:
            global_model_lengths = _derive_model_lengths(global_models)
            set_step("global_top_k")
            results["global_top_k"] = _run_global_top_k_step(
                all_layouts, global_models, checkpoint_dir, force_rebuild,
                score_matrix_cache=score_matrix_cache,
                use_python_ranking=args.ablation_python_ranking,
                gumbel_params=global_gumbel_params,
                ranking_metric=args.ranking_metric,
                model_lengths=global_model_lengths,
            )
            set_step("permutation_test")
            results["permutation_test"] = _run_permutation_step(
                all_layouts, global_models, args.bootstrap_seed,
                checkpoint_dir, force_rebuild,
                score_matrix_cache=score_matrix_cache,
                use_python_ranking=args.ablation_python_ranking,
                gumbel_params=global_gumbel_params,
                ranking_metric=args.ranking_metric,
                model_lengths=global_model_lengths,
            )
            results["ranking_metric"] = _resolve_ranking_metric(
                args.ranking_metric, global_gumbel_params,
            )
        else:
            logger.warning("Global top-k skipped: no global models trained")

        set_step("finalize_cv_results")
        out_path = args.output_results_path or (args.output_dir / "cv_results.json")
        out_path.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write_json(out_path, results)
        logger.info("Results written to %s", out_path)
    finally:
        heartbeat.stop()


if __name__ == "__main__":
    main()
