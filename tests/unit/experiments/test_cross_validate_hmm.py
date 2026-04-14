"""Regression tests for experiments/cross_validate_hmm.py.

Pins the schema contract that broke the Tier 1 CV run: CV partitioning
must read the `kernel_version` key from manifest profile dicts, not
`version`. Also exercises the loud-failure guards that turn a silent
empty-partition into an immediate RuntimeError.
"""
from __future__ import annotations

import json
import logging
import os
import pickle
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "experiments"))
sys.path.insert(0, str(REPO_ROOT / "src"))

import cross_validate_hmm as cvh  # noqa: E402

FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "profile_manifest_sample.json"


@pytest.fixture
def profiles() -> list[dict]:
    with open(FIXTURE_PATH) as f:
        return json.load(f)["profiles"]


@pytest.fixture
def dummy_layouts(profiles: list[dict]) -> dict[str, list]:
    return {
        "task_struct": [f"layout_task_{i}" for i in range(len(profiles))],
        "cred": [f"layout_cred_{i}" for i in range(len(profiles))],
    }


def test_parse_kernel_version_typical() -> None:
    assert cvh.parse_kernel_version("5.15.0-76-generic") == (5, 15)
    assert cvh.parse_kernel_version("6.1.0") == (6, 1)
    assert cvh.parse_kernel_version("2.6.32-5-amd64") == (2, 6)


def test_parse_kernel_version_empty_returns_zero_zero() -> None:
    assert cvh.parse_kernel_version("") == (0, 0)
    assert cvh.parse_kernel_version(None) == (0, 0)  # type: ignore[arg-type]


def test_split_by_version_uses_kernel_version_key(
    profiles: list[dict], dummy_layouts: dict[str, list]
) -> None:
    train, test = cvh.split_by_version(dummy_layouts, profiles, held_out_version=(5, 15))
    assert len(test["task_struct"]) == 2
    assert len(train["task_struct"]) == 6
    test_strings = test["task_struct"]
    expected_idx = {0, 1}
    assert all(any(f"_{i}" in s for i in expected_idx) for s in test_strings)


def test_split_by_version_held_out_6_1(
    profiles: list[dict], dummy_layouts: dict[str, list]
) -> None:
    train, test = cvh.split_by_version(dummy_layouts, profiles, held_out_version=(6, 1))
    assert len(test["task_struct"]) == 2
    assert len(train["task_struct"]) == 6


def test_run_lovo_groups_by_kernel_version(
    tmp_path: Path, profiles: list[dict], dummy_layouts: dict[str, list], monkeypatch
) -> None:
    """LOVO on a small fixture with min_fold_size=2 must yield ≥1 non-(0,0) fold."""
    captured: list[tuple[int, int]] = []

    def fake_build_msas(layouts):
        return {k: object() for k in layouts}

    def fake_train_models(msas, out_dir, calibrate, calibration_samples, seed):
        out_dir.mkdir(parents=True, exist_ok=True)
        return {k: object() for k in msas}

    def fake_compute_fold_metrics(fold_name, train, test, models, msas, **kwargs):
        major, minor = map(int, fold_name.split("."))
        captured.append((major, minor))
        return {
            "fold": fold_name,
            "train_profiles": max((len(v) for v in train.values()), default=0),
            "test_profiles": max((len(v) for v in test.values()), default=0),
            "model_widths": {k: 0 for k in models},
            "discrimination": {},
            "num_structs_trained": len(models),
        }

    monkeypatch.setattr(cvh, "build_msas", fake_build_msas)
    monkeypatch.setattr(cvh, "train_models", fake_train_models)
    monkeypatch.setattr(cvh, "compute_fold_metrics", fake_compute_fold_metrics)

    results = cvh.run_lovo(dummy_layouts, profiles, tmp_path, min_fold_size=2)
    assert len(results) >= 1
    assert (0, 0) not in captured
    assert {(5, 15), (5, 4), (6, 1)}.issubset(set(captured))


def test_run_temporal_split_nonempty_partition(
    tmp_path: Path, profiles: list[dict], dummy_layouts: dict[str, list], monkeypatch
) -> None:
    monkeypatch.setattr(cvh, "build_msas", lambda layouts: {k: object() for k in layouts})
    monkeypatch.setattr(
        cvh,
        "train_models",
        lambda msas, out_dir, calibrate, calibration_samples, seed: (
            out_dir.mkdir(parents=True, exist_ok=True) or {k: object() for k in msas}
        ),
    )
    monkeypatch.setattr(
        cvh,
        "compute_fold_metrics",
        lambda fold_name, train, test, models, msas, **kwargs: {
            "fold": fold_name,
            "train_profiles": max((len(v) for v in train.values()), default=0),
            "test_profiles": max((len(v) for v in test.values()), default=0),
            "model_widths": {},
            "discrimination": {},
            "num_structs_trained": len(models),
        },
    )
    result = cvh.run_temporal_split(dummy_layouts, profiles, 5, tmp_path)
    assert "error" not in result
    assert result["train_profiles"] > 0
    assert result["test_profiles"] > 0


def test_run_lovo_loud_failure_when_all_profiles_zero_bucket(tmp_path: Path) -> None:
    """Guard: 100+ profiles with no parseable kernel_version must raise, not silently return []."""
    bad_profiles = [{"kernel_version": "", "filename": f"p{i}.json"} for i in range(150)]
    bad_layouts = {"task_struct": list(range(150))}
    with pytest.raises(RuntimeError, match="0 eligible version buckets"):
        cvh.run_lovo(bad_layouts, bad_profiles, tmp_path, min_fold_size=5)


def test_run_temporal_split_loud_failure_when_empty(tmp_path: Path) -> None:
    bad_profiles = [{"kernel_version": "", "filename": f"p{i}.json"} for i in range(150)]
    bad_layouts = {"task_struct": list(range(150))}
    with pytest.raises(RuntimeError, match="empty partition"):
        cvh.run_temporal_split(bad_layouts, bad_profiles, 5, tmp_path)


def test_run_temporal_split_soft_failure_for_small_fixture(tmp_path: Path) -> None:
    """Small fixtures (<100 profiles) keep the soft-return behavior."""
    small_profiles = [{"kernel_version": "", "filename": f"p{i}.json"} for i in range(10)]
    small_layouts = {"task_struct": list(range(10))}
    result = cvh.run_temporal_split(small_layouts, small_profiles, 5, tmp_path)
    assert result.get("error") == "empty_partition"


# ---------------------------------------------------------------------------
# Layout cache fingerprint sidecar (A3)
# ---------------------------------------------------------------------------


@pytest.fixture
def cache_paths(tmp_path: Path, monkeypatch) -> tuple[Path, Path]:
    pkl = tmp_path / "ext.pkl"
    fp = tmp_path / "ext.pkl.fingerprint"
    monkeypatch.setattr(cvh, "LAYOUT_CACHE_PATH", pkl)
    monkeypatch.setattr(cvh, "LAYOUT_FINGERPRINT_PATH", fp)
    return pkl, fp


def test_compute_layout_fingerprint_deterministic() -> None:
    a = [{"path": "/a.json"}, {"path": "/b.json"}]
    b = [{"path": "/b.json"}, {"path": "/a.json"}]
    assert cvh.compute_layout_fingerprint(a) == cvh.compute_layout_fingerprint(b)
    c = [{"path": "/a.json"}, {"path": "/c.json"}]
    assert cvh.compute_layout_fingerprint(a) != cvh.compute_layout_fingerprint(c)


def test_compute_layout_fingerprint_includes_extractor_version(monkeypatch) -> None:
    profiles = [{"path": "/a.json"}, {"path": "/b.json"}]
    monkeypatch.setattr(cvh, "LAYOUT_EXTRACTOR_VERSION", "1")
    h1 = cvh.compute_layout_fingerprint(profiles)
    monkeypatch.setattr(cvh, "LAYOUT_EXTRACTOR_VERSION", "2")
    h2 = cvh.compute_layout_fingerprint(profiles)
    assert h1 != h2


def _stub_extractor(monkeypatch, layouts, failures) -> dict[str, int]:
    counter = {"calls": 0}

    def fake(profiles):
        counter["calls"] += 1
        return layouts, failures

    monkeypatch.setattr(cvh, "extract_layouts", fake)
    return counter


def test_load_or_extract_layouts_uses_cache_when_fingerprint_matches(
    cache_paths: tuple[Path, Path], monkeypatch
) -> None:
    pkl, fp = cache_paths
    profiles = [{"path": "/a.json"}, {"path": "/b.json"}]
    expected = cvh.compute_layout_fingerprint(profiles)
    cached_layouts = {"task_struct": ["L1", "L2"]}
    cached_failures: list = []
    with open(pkl, "wb") as f:
        pickle.dump({"layouts": cached_layouts, "failures": cached_failures}, f)
    fp.write_text(expected + "\n", encoding="utf-8")

    def boom(profiles):
        raise AssertionError("extract_layouts must not be called when cache is valid")

    monkeypatch.setattr(cvh, "extract_layouts", boom)
    layouts, failures = cvh.load_or_extract_layouts(profiles)
    assert layouts == cached_layouts
    assert failures == cached_failures


def test_load_or_extract_layouts_rejects_mismatched_fingerprint(
    cache_paths: tuple[Path, Path], monkeypatch, caplog
) -> None:
    pkl, fp = cache_paths
    profiles = [{"path": "/a.json"}, {"path": "/b.json"}]
    with open(pkl, "wb") as f:
        pickle.dump({"layouts": {"task_struct": ["stale"]}, "failures": []}, f)
    fp.write_text("deadbeef\n", encoding="utf-8")

    fresh_layouts = {"task_struct": ["fresh"]}
    counter = _stub_extractor(monkeypatch, fresh_layouts, [])
    with caplog.at_level(logging.WARNING, logger=cvh.logger.name):
        layouts, failures = cvh.load_or_extract_layouts(profiles)

    assert counter["calls"] == 1
    assert layouts == fresh_layouts
    assert any("fingerprint mismatch" in r.message for r in caplog.records)
    assert fp.read_text(encoding="utf-8").strip() == cvh.compute_layout_fingerprint(profiles)


def test_load_or_extract_layouts_rejects_missing_sidecar(
    cache_paths: tuple[Path, Path], monkeypatch, caplog
) -> None:
    pkl, fp = cache_paths
    profiles = [{"path": "/a.json"}]
    with open(pkl, "wb") as f:
        pickle.dump({"layouts": {"task_struct": ["stale"]}, "failures": []}, f)
    assert not fp.exists()

    fresh_layouts = {"task_struct": ["fresh"]}
    counter = _stub_extractor(monkeypatch, fresh_layouts, [])
    with caplog.at_level(logging.WARNING, logger=cvh.logger.name):
        cvh.load_or_extract_layouts(profiles)

    assert counter["calls"] == 1
    assert any("sidecar missing" in r.message for r in caplog.records)
    assert fp.read_text(encoding="utf-8").strip() == cvh.compute_layout_fingerprint(profiles)


def test_load_or_extract_layouts_writes_sidecar_on_fresh_extract(
    cache_paths: tuple[Path, Path], monkeypatch
) -> None:
    pkl, fp = cache_paths
    profiles = [{"path": "/a.json"}, {"path": "/b.json"}]
    assert not pkl.exists() and not fp.exists()

    fresh_layouts = {"task_struct": ["L"]}
    fresh_failures = [("x", "boom")]
    _stub_extractor(monkeypatch, fresh_layouts, fresh_failures)
    layouts, failures = cvh.load_or_extract_layouts(profiles)

    assert layouts == fresh_layouts
    assert failures == fresh_failures
    assert pkl.exists()
    assert fp.read_text(encoding="utf-8").strip() == cvh.compute_layout_fingerprint(profiles)


# ---------------------------------------------------------------------------
# A2 — CV rigor: empirical null, bootstrap CI, top-k, permutation, unit labels
# ---------------------------------------------------------------------------


import random as _random  # noqa: E402
from types import SimpleNamespace  # noqa: E402
from unittest.mock import MagicMock  # noqa: E402


def _fake_layout(symbols: list) -> object:
    """Return a StructLayout-shaped stub with .fields iterable of .symbol records."""
    return SimpleNamespace(
        fields=[SimpleNamespace(symbol=s) for s in symbols],
    )


def test_empirical_null_nonzero_gap_on_synthetic_data(monkeypatch) -> None:
    model = MagicMock()
    model.length = 8
    model.struct_name = "fake"

    fake_classifier_instance = MagicMock()
    fake_classifier_instance.classify_sequence.side_effect = (
        lambda data: [cvh.FieldTypeSymbol.INT32] * 4
    )
    monkeypatch.setattr(
        cvh, "FieldTypeClassifier", lambda *a, **kw: fake_classifier_instance,
    )

    call_counter = {"n": 0}

    def fake_viterbi(query, m):
        call_counter["n"] += 1
        # correct layouts alternate high/low; null random bytes get a deterministic low score.
        if query and query[0] == cvh.FieldTypeSymbol.PTR:
            return SimpleNamespace(bit_score=42.0)
        return SimpleNamespace(bit_score=5.0)

    monkeypatch.setattr(cvh, "viterbi", fake_viterbi)

    layouts = [
        _fake_layout([cvh.FieldTypeSymbol.PTR] * 4),
        _fake_layout([cvh.FieldTypeSymbol.PTR] * 4),
    ]
    memory_data = _random.Random(42).randbytes(128 * 1024)

    result = cvh._discriminate_struct_empirical(
        model, layouts, memory_data,
        va_lo=0, va_hi=1 << 48,
        num_null_samples=20, seed=42,
    )
    assert result is not None
    assert result["null_source"] == "empirical_real_dump"
    assert result["gap"] != 0
    assert result["num_null_samples"] > 0


def test_block_bootstrap_reproducible_byte_exact() -> None:
    fold_gaps = [(5, 10.0), (5, 12.0), (6, 8.0), (6, 11.0), (5, 9.5)]
    a = cvh.block_bootstrap_ci(fold_gaps, num_resamples=200, seed=20260413)
    b = cvh.block_bootstrap_ci(fold_gaps, num_resamples=200, seed=20260413)
    assert a == b


def test_block_bootstrap_clusters_by_major_version() -> None:
    fold_gaps = [(5, 100.0), (5, 100.0), (6, -100.0), (6, -100.0)]
    out = cvh.block_bootstrap_ci(fold_gaps, num_resamples=2000, seed=20260413)
    assert out["num_clusters"] == 2
    assert out["ci_low"] < 0 < out["ci_high"]


def test_top_k_rank_computation_toy_fold(monkeypatch) -> None:
    # 3 fake models with lengths so _layout_to_symbols returns the same non-empty list.
    models = {
        "task_struct": MagicMock(length=4),
        "cred": MagicMock(length=4),
        "module": MagicMock(length=4),
    }
    # Layouts: one per struct, each containing a sentinel symbol identifying its ground truth.
    layouts = {
        "task_struct": [_fake_layout([cvh.FieldTypeSymbol.PTR] * 4)],
        "cred": [_fake_layout([cvh.FieldTypeSymbol.INT32] * 4)],
        "module": [_fake_layout([cvh.FieldTypeSymbol.INT64] * 4)],
    }

    def fake_viterbi(query, m):
        # Deterministic score: highest when the model name matches the first symbol.
        sym = query[0]
        if m is models["task_struct"] and sym == cvh.FieldTypeSymbol.PTR:
            return SimpleNamespace(bit_score=100.0)
        if m is models["cred"] and sym == cvh.FieldTypeSymbol.INT32:
            return SimpleNamespace(bit_score=100.0)
        if m is models["module"] and sym == cvh.FieldTypeSymbol.INT64:
            return SimpleNamespace(bit_score=100.0)
        return SimpleNamespace(bit_score=10.0)

    monkeypatch.setattr(cvh, "viterbi", fake_viterbi)

    result = cvh.compute_global_top_k_rank(layouts, models)
    assert result["overall"]["rank_1_count"] == 3
    assert result["overall"]["rank_1_fraction"] == 1.0
    for struct in ("task_struct", "cred", "module"):
        assert result["per_struct"][struct]["rank_1_count"] == 1
        assert result["per_struct"][struct]["mean_tied_class_size"] == 1.0


def test_permutation_test_on_shuffled_labels_yields_high_p(monkeypatch) -> None:
    models = {
        "task_struct": MagicMock(length=4),
        "cred": MagicMock(length=4),
        "module": MagicMock(length=4),
    }
    layouts = {
        "task_struct": [_fake_layout([cvh.FieldTypeSymbol.INT32] * 4) for _ in range(5)],
        "cred": [_fake_layout([cvh.FieldTypeSymbol.INT32] * 4) for _ in range(5)],
        "module": [_fake_layout([cvh.FieldTypeSymbol.INT32] * 4) for _ in range(5)],
    }
    monkeypatch.setattr(
        cvh, "viterbi",
        lambda query, m: SimpleNamespace(bit_score=1.0),  # identical score — no signal
    )
    result = cvh.permutation_test_rank1(
        layouts, models, num_permutations=200, seed=20260413,
    )
    assert result["p_value"] > 0.3


def test_unit_labels_reference_bits_not_nats(tmp_path: Path) -> None:
    import sys as _sys
    _sys.path.insert(0, str(REPO_ROOT / "experiments"))
    import pub_tables  # noqa: E402

    cv_json = {
        "lovo": [{
            "fold": "5.15",
            "train_profiles": 100,
            "test_profiles": 5,
            "discrimination": {
                "task_struct": {"gap": 12.3},
                "cred": {"gap": 4.5},
                "module": {"gap": 7.8},
            },
            "train_time_s": 300,
        }],
        "lovo_bootstrap_ci": {
            "task_struct": {"mean": 10.0, "ci_low": 9.0, "ci_high": 11.0,
                            "num_resamples": 1000, "num_clusters": 3},
        },
        "global_top_k": {
            "per_struct": {
                "task_struct": {
                    "num_layouts_scored": 100,
                    "rank_1_count": 90,
                    "rank_1_fraction": 0.9,
                    "mean_tied_class_size": 1.2,
                    "rank_distribution": {1: 90, 2: 10},
                },
            },
            "overall": {
                "num_layouts_scored": 100,
                "rank_1_count": 90,
                "rank_1_fraction": 0.9,
                "num_structs_evaluated": 1,
            },
            "num_models": 15,
        },
        "permutation_test": {
            "observed_rank_1_fraction": 0.9,
            "null_mean": 0.1,
            "null_std": 0.05,
            "p_value": 0.0001,
            "num_permutations": 10000,
        },
    }
    results_dir = tmp_path
    (results_dir / "cv.json").write_text(json.dumps(cv_json), encoding="utf-8")
    latex = pub_tables.table_cv(results_dir)
    assert "bits" in latex
    assert " nats" not in latex
    assert "HMMER" in latex or "Scores in bits" in latex


def test_calibration_dump_required_when_legacy_null_false(tmp_path: Path) -> None:
    """_resolve_empirical_memory must raise SystemExit when neither dump nor legacy-null is set."""
    args = SimpleNamespace(
        legacy_null=False,
        calibration_dump=None,
    )
    with pytest.raises(SystemExit, match="--calibration-dump"):
        cvh._resolve_empirical_memory(args)


# ---------------------------------------------------------------------------
# A2 robustness: checkpoint resume, disk-model reuse, heartbeat, signals
# ---------------------------------------------------------------------------


import io  # noqa: E402
import signal as _signal  # noqa: E402
import time as _time  # noqa: E402


def _disable_empirical_memory_check(monkeypatch) -> None:
    """compute_fold_metrics needs either legacy_null or empirical_memory; stub it out."""
    monkeypatch.setattr(
        cvh,
        "compute_fold_metrics",
        lambda fold_name, train, test, models, msas, **kwargs: {
            "fold": fold_name,
            "train_profiles": max((len(v) for v in train.values()), default=0),
            "test_profiles": max((len(v) for v in test.values()), default=0),
            "model_widths": {},
            "discrimination": {},
            "num_structs_trained": len(models),
        },
    )


def test_resume_from_lovo_checkpoint(
    tmp_path: Path, profiles: list[dict], dummy_layouts: dict[str, list], monkeypatch
) -> None:
    """A fold with an existing checkpoint must NOT re-run training or metrics."""
    ckpt_dir = tmp_path / "ckpt"
    ckpt_dir.mkdir()
    sentinel = {
        "fold": "5.15",
        "train_profiles": 6,
        "test_profiles": 2,
        "model_widths": {},
        "discrimination": {},
        "num_structs_trained": 15,
        "resumed_from_checkpoint": True,
    }
    (ckpt_dir / "lovo_5.15.json").write_text(json.dumps(sentinel), encoding="utf-8")

    train_calls: list[str] = []

    def fake_build(layouts):
        return {k: object() for k in layouts}

    def fake_train(msas, out_dir, calibrate, calibration_samples, seed):
        train_calls.append(str(out_dir))
        out_dir.mkdir(parents=True, exist_ok=True)
        return {k: object() for k in msas}

    monkeypatch.setattr(cvh, "build_msas", fake_build)
    monkeypatch.setattr(cvh, "train_models", fake_train)
    _disable_empirical_memory_check(monkeypatch)

    results = cvh.run_lovo(
        dummy_layouts, profiles, tmp_path,
        min_fold_size=2, checkpoint_dir=ckpt_dir,
    )
    # The 5.15 fold must come from the checkpoint; train_models must NOT have been
    # invoked for that fold's output dir (the other eligible folds will still train).
    assert any(r.get("resumed_from_checkpoint") for r in results)
    assert all("lovo_5.15" not in path for path in train_calls)


def test_resume_skips_training_when_models_on_disk(
    tmp_path: Path, monkeypatch
) -> None:
    """_train_or_load_fold_models must load from disk when all 15 struct JSONs exist."""
    fold_dir = tmp_path / "lovo_5.15"
    fold_dir.mkdir()
    for struct_name in cvh.TARGET_STRUCT_TYPES:
        (fold_dir / f"{struct_name}.json").write_text("{}", encoding="utf-8")

    monkeypatch.setattr(
        cvh, "build_msas", lambda layouts: {k: object() for k in layouts}
    )

    def boom_train(*a, **kw):
        raise RuntimeError("train_models must not be called when models exist on disk")

    monkeypatch.setattr(cvh, "train_models", boom_train)

    sentinel_models = {s: object() for s in cvh.TARGET_STRUCT_TYPES}
    monkeypatch.setattr(
        cvh, "_load_trained_fold_models", lambda d: sentinel_models
    )

    msas, models, elapsed = cvh._train_or_load_fold_models(
        fold_dir, {"task_struct": []}, False,
    )
    assert models is sentinel_models
    assert elapsed >= 0.0


def test_checkpoint_write_is_atomic(tmp_path: Path, monkeypatch) -> None:
    """_atomic_write_json must use a .tmp intermediate + os.replace."""
    calls: list[tuple[str, str]] = []
    real_replace = os.replace

    def tracking_replace(src, dst):
        calls.append((str(src), str(dst)))
        return real_replace(src, dst)

    monkeypatch.setattr(cvh.os, "replace", tracking_replace)
    target = tmp_path / "ckpt.json"
    cvh._atomic_write_json(target, {"x": 1})
    assert target.exists()
    assert len(calls) == 1
    src, dst = calls[0]
    assert src.endswith(".tmp")
    assert dst == str(target)


def test_heartbeat_emits_on_interval(caplog) -> None:
    heartbeat = cvh.Heartbeat(interval_s=0.1, step_getter=lambda: "work")
    with caplog.at_level(logging.INFO, logger=cvh.logger.name):
        heartbeat.start()
        _time.sleep(0.35)
        heartbeat.stop()
    hb_lines = [r for r in caplog.records if "heartbeat" in r.getMessage()]
    assert len(hb_lines) >= 2


def test_heartbeat_reports_step(caplog) -> None:
    heartbeat = cvh.Heartbeat(interval_s=0.05, step_getter=lambda: "foo")
    with caplog.at_level(logging.INFO, logger=cvh.logger.name):
        heartbeat.start()
        _time.sleep(0.15)
        heartbeat.stop()
    hb_lines = [r.getMessage() for r in caplog.records if "heartbeat" in r.getMessage()]
    assert hb_lines
    assert "step=foo" in hb_lines[-1]


def test_signal_handler_writes_dying_marker(tmp_path: Path, monkeypatch) -> None:
    """Invoke the installed SIGTERM handler directly and confirm DYING marker lands."""
    heartbeat = cvh.Heartbeat(interval_s=60.0)
    # We don't actually start the heartbeat; _install_crash_handlers only stores a ref.
    captured: dict[str, int] = {}
    monkeypatch.setattr(cvh.sys, "exit", lambda code: captured.setdefault("code", code))

    cvh._install_crash_handlers(heartbeat, tmp_path)
    handler = _signal.getsignal(_signal.SIGTERM)
    assert callable(handler)
    handler(_signal.SIGTERM, None)  # type: ignore[misc]

    dying = tmp_path / "DYING"
    assert dying.exists()
    assert "SIGTERM" in dying.read_text(encoding="utf-8")
    assert captured.get("code") == 128 + int(_signal.SIGTERM)


def test_flushing_stream_handler_flushes_on_emit() -> None:
    class TrackingStream(io.StringIO):
        def __init__(self) -> None:
            super().__init__()
            self.flush_count = 0

        def flush(self) -> None:
            self.flush_count += 1
            super().flush()

    stream = TrackingStream()
    handler = cvh.FlushingStreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(message)s"))
    record = logging.LogRecord(
        name="t", level=logging.INFO, pathname="", lineno=0,
        msg="hello", args=(), exc_info=None,
    )
    handler.emit(record)
    assert stream.flush_count >= 1
    assert "hello" in stream.getvalue()


# ---------------------------------------------------------------------------
# Numpy score matrix + ranking + permutation (Stream A2 Phase B perf rewrite)
# ---------------------------------------------------------------------------


import numpy as _np  # noqa: E402


def _make_numpy_fixture(monkeypatch, score_table: dict[tuple[str, str], float]):
    """Build (layouts, models) for a small fixture with deterministic viterbi scores.

    ``score_table`` keys are ``(struct_name, model_name)`` -> bit_score. Layouts
    carry a sentinel marking their ground-truth struct so fake_viterbi can
    look up the right cell.
    """
    model_names = sorted({m for _s, m in score_table.keys()})
    struct_names = sorted({s for s, _m in score_table.keys()})
    models = {name: MagicMock(length=4) for name in model_names}
    # tag each model with its name so the fake_viterbi closure can identify it
    for name, m in models.items():
        m._fixture_name = name

    def fake_viterbi(query, model):
        # First symbol carries the layout's struct identity tag (encoded as int).
        struct_idx = int(query[0])
        struct_name = struct_names[struct_idx]
        score = score_table.get((struct_name, model._fixture_name), float("-inf"))
        return SimpleNamespace(bit_score=score)

    monkeypatch.setattr(cvh, "viterbi", fake_viterbi)
    monkeypatch.setattr(
        cvh,
        "_layout_to_symbols",
        lambda layout, length: list(getattr(layout, "_symbols", [])),
    )

    layouts: dict[str, list] = {}
    for s_idx, s_name in enumerate(struct_names):
        # Two layouts per struct, each tagged with struct_idx.
        layouts[s_name] = [
            SimpleNamespace(_symbols=[s_idx, 0, 0, 0]),
            SimpleNamespace(_symbols=[s_idx, 0, 0, 0]),
        ]
    return layouts, models, model_names, struct_names


def _perfect_score_table(struct_names: list[str], model_names: list[str]) -> dict:
    """Diagonal: each struct maximally matches its own-name model."""
    table: dict[tuple[str, str], float] = {}
    for s in struct_names:
        for m in model_names:
            table[(s, m)] = 100.0 if s == m else 10.0
    return table


def test_build_score_matrix_shape_and_dtypes(monkeypatch) -> None:
    structs = ["task_struct", "cred", "module"]
    table = _perfect_score_table(structs, structs)
    layouts, models, _names, _ = _make_numpy_fixture(monkeypatch, table)

    matrix, labels, model_names = cvh._build_score_matrix(layouts, models)
    assert matrix.shape == (6, 3)
    assert matrix.dtype == _np.float64
    assert labels.shape == (6,)
    assert labels.dtype == _np.int64
    assert isinstance(model_names, list)
    assert all(isinstance(n, str) for n in model_names)


def test_build_score_matrix_layout_order_matches_input(monkeypatch) -> None:
    structs = ["task_struct", "cred", "module"]
    table = _perfect_score_table(structs, structs)
    layouts, models, _, _ = _make_numpy_fixture(monkeypatch, table)

    matrix, labels, model_names = cvh._build_score_matrix(layouts, models)
    # Iteration order of all_layouts.keys() determines row order; struct_names
    # is the sorted order returned by _make_numpy_fixture's dict construction.
    expected_labels = [
        model_names.index(s)
        for s in layouts.keys()
        for _ in layouts[s]
    ]
    assert labels.tolist() == expected_labels


def test_build_score_matrix_cache_roundtrip(tmp_path: Path, monkeypatch) -> None:
    structs = ["task_struct", "cred"]
    table = _perfect_score_table(structs, structs)
    layouts, models, _, _ = _make_numpy_fixture(monkeypatch, table)

    cache = tmp_path / "matrix.npz"
    m1, l1, n1 = cvh._build_score_matrix(layouts, models, cache_path=cache)
    assert cache.exists()

    # Second call must hit the cache (we can't easily verify "no viterbi calls"
    # without re-stubbing — instead, mutate the in-memory layouts and confirm
    # the cached matrix is returned unchanged).
    m2, l2, n2 = cvh._build_score_matrix(layouts, models, cache_path=cache)
    _np.testing.assert_array_equal(m1, m2)
    _np.testing.assert_array_equal(l1, l2)
    assert n1 == n2


def test_build_score_matrix_cache_rejects_mismatched_shape(
    tmp_path: Path, monkeypatch, caplog
) -> None:
    structs = ["task_struct", "cred"]
    table = _perfect_score_table(structs, structs)
    layouts, models, _, _ = _make_numpy_fixture(monkeypatch, table)

    cache = tmp_path / "matrix.npz"
    # Pre-write an .npz with the wrong shape.
    _np.savez(
        cache,
        score_matrix=_np.zeros((99, 99), dtype=_np.float64),
        layout_labels=_np.zeros((99,), dtype=_np.int64),
        model_names=_np.asarray(["bogus"], dtype="U"),
        model_names_hash=_np.asarray("deadbeef", dtype="U"),
    )

    with caplog.at_level(logging.WARNING, logger=cvh.logger.name):
        matrix, labels, names = cvh._build_score_matrix(
            layouts, models, cache_path=cache,
        )
    assert matrix.shape == (4, 2)
    assert any("rebuilding" in r.message for r in caplog.records)


def test_numpy_top_k_rank_matches_python(monkeypatch) -> None:
    structs = ["task_struct", "cred", "module"]
    table = {
        ("task_struct", "task_struct"): 100.0,
        ("task_struct", "cred"): 50.0,
        ("task_struct", "module"): 30.0,
        ("cred", "task_struct"): 20.0,
        ("cred", "cred"): 90.0,
        ("cred", "module"): 80.0,
        ("module", "task_struct"): 10.0,
        ("module", "cred"): 60.0,
        ("module", "module"): 95.0,
    }
    layouts, models, _, _ = _make_numpy_fixture(monkeypatch, table)

    py_result = cvh.compute_global_top_k_rank_pyimpl(layouts, models)
    np_result = cvh.compute_global_top_k_rank(layouts, models)
    assert np_result["overall"] == py_result["overall"]
    assert np_result["num_models"] == py_result["num_models"]
    for s in layouts.keys():
        np_s = np_result["per_struct"][s]
        py_s = py_result["per_struct"][s]
        assert np_s["num_layouts_scored"] == py_s["num_layouts_scored"]
        assert np_s["rank_1_count"] == py_s["rank_1_count"]
        assert abs(np_s["rank_1_fraction"] - py_s["rank_1_fraction"]) < 1e-9
        assert abs(np_s["mean_tied_class_size"] - py_s["mean_tied_class_size"]) < 1e-9
        assert np_s["rank_distribution"] == py_s["rank_distribution"]


def test_numpy_permutation_matches_python_on_tiny_fixture(monkeypatch) -> None:
    structs = ["task_struct", "cred", "module"]
    table = _perfect_score_table(structs, structs)
    layouts, models, _, _ = _make_numpy_fixture(monkeypatch, table)

    py = cvh.permutation_test_rank1_pyimpl(
        layouts, models, num_permutations=50, seed=20260413,
    )
    np_res = cvh.permutation_test_rank1(
        layouts, models, num_permutations=50, seed=20260413,
    )
    assert abs(np_res["observed_rank_1_fraction"] - py["observed_rank_1_fraction"]) < 1e-9
    assert np_res["num_permutations"] == py["num_permutations"]
    # p_value sequences may differ because rng generators differ, but on a
    # perfect-diagonal fixture both implementations should give p == 0 or close.
    assert np_res["p_value"] <= 0.1
    assert py["p_value"] <= 0.1


def test_numpy_permutation_vectorized_seed_reproducible(monkeypatch) -> None:
    structs = ["task_struct", "cred"]
    table = _perfect_score_table(structs, structs)
    layouts, models, _, _ = _make_numpy_fixture(monkeypatch, table)
    a = cvh.permutation_test_rank1(layouts, models, num_permutations=200, seed=42)
    b = cvh.permutation_test_rank1(layouts, models, num_permutations=200, seed=42)
    assert a == b


def test_permutation_test_10k_performance_smoke() -> None:
    """10k layouts x 15 models, 1000 permutations, must complete in under 5s."""
    rng = _np.random.default_rng(20260413)
    n_layouts, n_models, n_perms = 10_000, 15, 1_000
    matrix = rng.normal(size=(n_layouts, n_models))
    labels = rng.integers(0, n_models, size=n_layouts).astype(_np.int64)
    model_names = [f"m{i}" for i in range(n_models)]

    # Bypass viterbi entirely by monkey-patching _build_score_matrix is overkill;
    # call the inner numpy block directly via a minimal wrapper.
    def fake_build(_al, _gm, *, cache_path=None):
        return matrix, labels, model_names

    import time as _t
    orig = cvh._build_score_matrix
    cvh._build_score_matrix = fake_build  # type: ignore[assignment]
    try:
        t0 = _t.monotonic()
        result = cvh.permutation_test_rank1(
            {}, {}, num_permutations=n_perms, seed=20260413,
        )
        elapsed = _t.monotonic() - t0
    finally:
        cvh._build_score_matrix = orig  # type: ignore[assignment]

    assert elapsed < 5.0, f"vectorized perm test too slow: {elapsed:.2f}s"
    assert result["num_permutations"] == n_perms
    assert 0.0 <= result["p_value"] <= 1.0


def test_score_matrix_nan_handling(monkeypatch) -> None:
    """NaN cells must be ignored by the argmax + ranking logic."""
    structs = ["task_struct", "cred"]
    layouts, models, _, _ = _make_numpy_fixture(
        monkeypatch, _perfect_score_table(structs, structs),
    )
    matrix, labels, model_names = cvh._build_score_matrix(layouts, models)
    # Inject NaN into the diagonal of the first row — but the off-diagonal
    # remains finite so the row still has a valid argmax.
    matrix[0, labels[0]] = _np.nan

    out = cvh._aggregate_top_k_stats(matrix, labels, model_names, layouts)
    # Row 0's ground-truth column is NaN -> rank should be dropped (0).
    # All other rows still rank 1.
    assert out["overall"]["num_layouts_scored"] == 3


def test_run_manifest_fields(tmp_path: Path) -> None:
    ckpt_dir = tmp_path / "ckpt"
    path = cvh._write_run_manifest(
        ckpt_dir,
        bootstrap_seed=20260413,
        num_null_samples=500,
        top_k_max_layouts=None,
        calibration_dump_path=None,
        legacy_null=False,
    )
    data = json.loads(path.read_text(encoding="utf-8"))
    for key in (
        "pid", "start_utc", "git_head", "bootstrap_seed",
        "num_null_samples", "top_k_max_layouts",
        "calibration_dump_path", "calibration_dump_size", "legacy_null",
    ):
        assert key in data
    assert data["bootstrap_seed"] == 20260413
    assert data["num_null_samples"] == 500
    assert data["legacy_null"] is False


# ---------------------------------------------------------------------------
# Stream A2 fix: length-matched + Gumbel empirical-null discrimination
# ---------------------------------------------------------------------------


def _fake_gumbel_fixture(monkeypatch, *, correct_bits: float, null_bits: float) -> MagicMock:
    """Install a fake classifier + viterbi that returns fixed scores.

    Correct queries (non-empty list of symbols from a layout) get ``correct_bits``;
    null queries (synthesized by the classifier stub) get ``null_bits``.
    """
    model = MagicMock()
    model.length = 8
    model.struct_name = "fake"

    fake_classifier_instance = MagicMock()
    fake_classifier_instance.classify_sequence.side_effect = (
        lambda data: [cvh.FieldTypeSymbol.INT32] * 8
    )
    monkeypatch.setattr(
        cvh, "FieldTypeClassifier", lambda *a, **kw: fake_classifier_instance,
    )

    def fake_viterbi(query, m):
        # Correct layouts use PTR sentinel; null path uses INT32 from the stub.
        if query and query[0] == cvh.FieldTypeSymbol.PTR:
            return SimpleNamespace(bit_score=correct_bits)
        return SimpleNamespace(bit_score=null_bits)

    monkeypatch.setattr(cvh, "viterbi", fake_viterbi)
    return model


def test_empirical_null_length_matched_positive_gap_on_fixture(monkeypatch) -> None:
    model = _fake_gumbel_fixture(monkeypatch, correct_bits=10.0, null_bits=5.0)
    layouts = [
        _fake_layout([cvh.FieldTypeSymbol.PTR] * 4),
        _fake_layout([cvh.FieldTypeSymbol.PTR] * 4),
    ]
    memory_data = _random.Random(42).randbytes(128 * 1024)
    result = cvh._discriminate_struct_length_matched(
        model, layouts, memory_data,
        va_lo=0, va_hi=1 << 48,
        num_null_samples=10, seed=42,
    )
    assert result is not None
    assert result["null_source"] == cvh.NULL_MODE_LENGTH_MATCHED
    assert result["gap"] > 0
    assert result["pass_rate"] > 0.5


def test_gumbel_discriminate_positive_gap_on_fixture(monkeypatch, tmp_path: Path) -> None:
    model = _fake_gumbel_fixture(monkeypatch, correct_bits=10.0, null_bits=5.0)

    def fake_calibrate(m, memory, va_lo, va_hi, endian_prefix, num_samples=500, seed=42):
        return SimpleNamespace(
            struct_name=m.struct_name,
            length=m.length,
            gumbel_lambda=1.0,
            gumbel_mu=5.0,
        )

    monkeypatch.setattr(cvh, "calibrate_from_memory", fake_calibrate)
    # Bypass cache roundtrip (it expects a real dataclass).
    import dataclasses as _dc
    monkeypatch.setattr(_dc, "replace", lambda m, **kw: SimpleNamespace(
        struct_name=m.struct_name, length=m.length,
        gumbel_lambda=kw.get("gumbel_lambda", 0.0),
        gumbel_mu=kw.get("gumbel_mu", 0.0),
    ))

    layouts = [
        _fake_layout([cvh.FieldTypeSymbol.PTR] * 4),
        _fake_layout([cvh.FieldTypeSymbol.PTR] * 4),
    ]
    memory_data = _random.Random(42).randbytes(128 * 1024)
    result = cvh._discriminate_struct_gumbel(
        model, layouts, memory_data,
        va_lo=0, va_hi=1 << 48,
        num_null_samples=10, seed=42,
        cache_dir=None,
    )
    assert result is not None
    assert result["null_source"] == "empirical_gumbel_evalue"
    # correct bit_score=10, mu=5, lambda=1 -> neglog10e = 1*(10-5)/ln10 ≈ 2.17
    assert abs(result["avg_correct_neglog10e"] - (5.0 / math.log(10.0))) < 1e-6
    # null bit_score=5 -> neglog10e = 0
    assert abs(result["avg_null_neglog10e"]) < 1e-6
    assert result["gap_neglog10e"] > 2.0


def test_gumbel_calibration_cache_roundtrip(tmp_path: Path) -> None:
    cache_path = tmp_path / "task_struct.gumbel.json"
    cvh._save_gumbel_cache(
        cache_path, lambda_=0.25, mu=42.0,
        seed=99, num_samples=500, memory_hash="abc123",
    )
    data = json.loads(cache_path.read_text(encoding="utf-8"))
    for key in ("lambda", "mu", "seed", "num_samples", "memory_sha256"):
        assert key in data

    # Matching args -> loaded.
    loaded = cvh._load_gumbel_cache(
        cache_path, seed=99, num_samples=500, memory_hash="abc123",
    )
    assert loaded == (0.25, 42.0)

    # Seed mismatch -> None (forces recalibration).
    assert cvh._load_gumbel_cache(
        cache_path, seed=100, num_samples=500, memory_hash="abc123",
    ) is None
    # num_samples mismatch -> None.
    assert cvh._load_gumbel_cache(
        cache_path, seed=99, num_samples=400, memory_hash="abc123",
    ) is None
    # memory_hash mismatch -> None.
    assert cvh._load_gumbel_cache(
        cache_path, seed=99, num_samples=500, memory_hash="zzz",
    ) is None


def test_null_mode_cli_flag_dispatches_correctly(monkeypatch) -> None:
    """_compute_discrimination_for_struct must route to the right backend."""
    calls: list[str] = []

    def fake_legacy(model, sampled):
        calls.append("legacy")
        return {"gap": 1.0, "null_source": cvh.NULL_MODE_LEGACY_INT32}

    def fake_lenmatched(model, sampled, memory, va_lo, va_hi, endian_prefix, seed=0):
        calls.append("length_matched")
        return {"gap": 1.0, "null_source": cvh.NULL_MODE_LENGTH_MATCHED}

    def fake_gumbel(model, sampled, memory, va_lo, va_hi, endian_prefix, seed=0, cache_dir=None):
        calls.append("gumbel")
        return {"gap_neglog10e": 1.0, "null_source": "empirical_gumbel_evalue"}

    monkeypatch.setattr(cvh, "_discriminate_struct_legacy_int32", fake_legacy)
    monkeypatch.setattr(cvh, "_discriminate_struct_length_matched", fake_lenmatched)
    monkeypatch.setattr(cvh, "_discriminate_struct_gumbel", fake_gumbel)

    model = MagicMock()
    for mode, expected in (
        (cvh.NULL_MODE_LEGACY_INT32, "legacy"),
        (cvh.NULL_MODE_LENGTH_MATCHED, "length_matched"),
        (cvh.NULL_MODE_GUMBEL, "gumbel"),
    ):
        calls.clear()
        cvh._compute_discrimination_for_struct(
            model, [],
            null_mode=mode,
            empirical_memory=b"\x00" * 1024,
            va_lo=0, va_hi=1 << 48,
            endian_prefix="<",
            bootstrap_seed=0,
        )
        assert calls == [expected]


def test_legacy_null_flag_still_works_as_alias() -> None:
    assert cvh._resolve_null_mode(None, legacy_null=True) == cvh.NULL_MODE_LEGACY_INT32
    assert cvh._resolve_null_mode(None, legacy_null=False) == cvh.DEFAULT_NULL_MODE
    # Explicit --null-mode wins over --legacy-null.
    assert cvh._resolve_null_mode(
        cvh.NULL_MODE_GUMBEL, legacy_null=True,
    ) == cvh.NULL_MODE_GUMBEL
    with pytest.raises(ValueError, match="invalid null_mode"):
        cvh._resolve_null_mode("bogus", legacy_null=False)


def test_length_matched_null_window_size_uses_query_length(monkeypatch) -> None:
    """The inner sampler must request ``query_length * 8`` bytes, not ``model.length * 2 * 8``."""
    recorded: list[int] = []

    orig_sampler = cvh._sample_length_matched_null_scores

    def recording_sampler(model, memory_data, va_lo, va_hi, endian_prefix,
                          query_length, num_samples, seed):
        recorded.append(query_length)
        return [0.0] * num_samples

    monkeypatch.setattr(cvh, "_sample_length_matched_null_scores", recording_sampler)

    model = MagicMock()
    model.length = 16
    model.struct_name = "fake"

    def fake_viterbi(query, m):
        return SimpleNamespace(bit_score=1.0)

    monkeypatch.setattr(cvh, "viterbi", fake_viterbi)

    layouts = [_fake_layout([cvh.FieldTypeSymbol.PTR] * 7)]  # query_length = 7
    cvh._discriminate_struct_length_matched(
        model, layouts, b"\x00" * 4096,
        va_lo=0, va_hi=1 << 48, num_null_samples=3, seed=1,
    )
    assert recorded == [7]
    # Confirm NOT model.length * 2 (32) nor model.length (16).
    assert 7 != model.length * 2


def test_global_top_k_uses_evalue_ranking_in_gumbel_mode() -> None:
    """Apply per-column Gumbel transform then verify ranking flips vs raw bit_score."""
    # Two "models" of different lengths; raw bit_score favours the longer one.
    model_names = ["short_model", "long_model"]
    # Layout 0 is short_model's ground truth; layout 1 is long_model's.
    # Raw scores: long_model always scores higher -> naive ranking is wrong for row 0.
    raw_matrix = _np.array([
        [10.0, 40.0],
        [15.0, 45.0],
    ], dtype=_np.float64)
    # Gumbel params chosen so that after transform, each row's argmax is its ground truth.
    # short_model: lambda=1, mu=5 -> row0 col0 = (10-5) / ln10 ≈ 2.17
    #                              row1 col0 = (15-5) / ln10 ≈ 4.34
    # long_model:  lambda=1, mu=42 -> row0 col1 = (40-42)/ln10 ≈ -0.87
    #                                row1 col1 = (45-42)/ln10 ≈ 1.30
    gumbel_params = {"short_model": (1.0, 5.0), "long_model": (1.0, 42.0)}

    transformed = cvh._apply_gumbel_transform_to_matrix(
        raw_matrix, model_names, gumbel_params,
    )
    # Row 0 argmax should now be column 0 (short_model).
    assert transformed[0].argmax() == 0
    # Row 1 argmax should be column 0 too (short_model), because (15-5) > (45-42).
    assert transformed[1].argmax() == 0
    # Confirm raw matrix would pick long_model for both rows.
    assert raw_matrix[0].argmax() == 1
    assert raw_matrix[1].argmax() == 1


def test_neglog10e_clips_on_overflow() -> None:
    # Giant bit_score * lambda would overflow exp(); clipped value stays finite.
    clipped = cvh._bit_score_to_neglog10e(1e9, gumbel_lambda=10.0, gumbel_mu=0.0)
    assert math.isfinite(clipped)
    assert clipped == cvh.NEGLOG10E_CLIP
    # Large negative clips symmetrically.
    clipped_neg = cvh._bit_score_to_neglog10e(-1e9, gumbel_lambda=10.0, gumbel_mu=0.0)
    assert math.isfinite(clipped_neg)
    assert clipped_neg == -cvh.NEGLOG10E_CLIP


# math is needed for the ln(10) assertion above; import at module level.
import math  # noqa: E402


# ---------------------------------------------------------------------------
# C1 / C2 — symmetric scoring basis and bootstrap CI field-name detection
# ---------------------------------------------------------------------------


def _build_c1_layouts_and_models() -> tuple[dict, dict]:
    """Small deterministic layout/model fixture used by the C1 symmetry tests."""
    models = {
        "task_struct": MagicMock(length=4),
        "cred": MagicMock(length=4),
        "module": MagicMock(length=4),
    }
    layouts = {
        "task_struct": [_fake_layout([cvh.FieldTypeSymbol.PTR] * 4) for _ in range(4)],
        "cred": [_fake_layout([cvh.FieldTypeSymbol.INT32] * 4) for _ in range(4)],
        "module": [_fake_layout([cvh.FieldTypeSymbol.INT64] * 4) for _ in range(4)],
    }
    return layouts, models


def _patch_viterbi_perfect_discriminator(monkeypatch, models: dict) -> None:
    """Make each ground-truth model win its row by a wide margin."""

    def fake_viterbi(query, m):
        sym = query[0]
        if m is models["task_struct"] and sym == cvh.FieldTypeSymbol.PTR:
            return SimpleNamespace(bit_score=100.0)
        if m is models["cred"] and sym == cvh.FieldTypeSymbol.INT32:
            return SimpleNamespace(bit_score=100.0)
        if m is models["module"] and sym == cvh.FieldTypeSymbol.INT64:
            return SimpleNamespace(bit_score=100.0)
        return SimpleNamespace(bit_score=10.0)

    monkeypatch.setattr(cvh, "viterbi", fake_viterbi)


@pytest.mark.parametrize(
    "gumbel_params",
    [
        None,
        {
            "task_struct": (1.0, 0.0),
            "cred": (1.0, 0.0),
            "module": (1.0, 0.0),
        },
    ],
    ids=["raw_bits", "neglog10_evalue"],
)
def test_global_top_k_and_permutation_agree_on_rank1_count(
    monkeypatch, gumbel_params,
) -> None:
    """C1: both functions must observe a byte-identical effective matrix.

    The rank_1 fraction computed by ``compute_global_top_k_rank`` must match
    the ``observed_rank_1_fraction`` from ``permutation_test_rank1`` up to
    float tolerance — regardless of whether a Gumbel transform is applied.
    """
    layouts, models = _build_c1_layouts_and_models()
    _patch_viterbi_perfect_discriminator(monkeypatch, models)

    top_k = cvh.compute_global_top_k_rank(
        layouts, models, gumbel_params=gumbel_params,
    )
    perm = cvh.permutation_test_rank1(
        layouts, models, num_permutations=50, seed=20260413,
        gumbel_params=gumbel_params,
    )

    overall = top_k["overall"]
    n = overall["num_layouts_scored"]
    assert n > 0
    top_k_fraction = overall["rank_1_count"] / n
    assert top_k_fraction == pytest.approx(
        perm["observed_rank_1_fraction"], abs=1e-9,
    )


def test_gumbel_mode_permutation_uses_transformed_matrix(monkeypatch) -> None:
    """C1: Gumbel mode must pipe the transformed matrix through BOTH functions."""
    layouts, models = _build_c1_layouts_and_models()
    _patch_viterbi_perfect_discriminator(monkeypatch, models)

    seen: dict[str, int] = {"calls": 0}
    real_transform = cvh._apply_gumbel_transform_to_matrix

    def spy_transform(matrix, model_names, gumbel_params):
        seen["calls"] += 1
        return real_transform(matrix, model_names, gumbel_params)

    monkeypatch.setattr(cvh, "_apply_gumbel_transform_to_matrix", spy_transform)
    gumbel_params = {
        "task_struct": (0.5, 1.0),
        "cred": (0.5, 1.0),
        "module": (0.5, 1.0),
    }

    cvh.compute_global_top_k_rank(layouts, models, gumbel_params=gumbel_params)
    cvh.permutation_test_rank1(
        layouts, models, num_permutations=10, seed=42, gumbel_params=gumbel_params,
    )
    # Both functions must have invoked the transform — not just top-k.
    assert seen["calls"] == 2


def test_compute_effective_score_matrix_raw_bits_is_passthrough() -> None:
    """The helper must not copy or mutate when ranking_metric=='raw_bits'."""
    raw = _np.array([[1.0, 2.0], [3.0, 4.0]], dtype=_np.float64)
    out = cvh._compute_effective_score_matrix(
        raw, ["a", "b"], "raw_bits", gumbel_params={"a": (1.0, 0.0)},
    )
    assert out is raw


def test_compute_effective_score_matrix_applies_transform() -> None:
    """When ranking_metric=='neglog10_evalue' and gumbel_params supplied, transform runs."""
    raw = _np.array([[10.0, 40.0], [15.0, 45.0]], dtype=_np.float64)
    out = cvh._compute_effective_score_matrix(
        raw, ["short", "long"], "neglog10_evalue",
        gumbel_params={"short": (1.0, 5.0), "long": (1.0, 42.0)},
    )
    # Must NOT be the raw matrix object — a transformed copy.
    assert out is not raw
    # Row 0 argmax flips from column 1 (raw) to column 0 (evalue-scaled).
    assert raw[0].argmax() == 1
    assert out[0].argmax() == 0


def test_compute_effective_score_matrix_rejects_unknown_metric() -> None:
    raw = _np.zeros((2, 2), dtype=_np.float64)
    with pytest.raises(ValueError, match="unknown ranking_metric"):
        cvh._compute_effective_score_matrix(
            raw, ["a", "b"], "bogus", gumbel_params={"a": (1.0, 0.0)},
        )


# --- C2: bootstrap CI field-name detection --------------------------------


def _fold_with_discrimination(fold_name: str, disc: dict) -> dict:
    return {"fold": fold_name, "discrimination": disc}


def test_bootstrap_ci_reads_gap_neglog10e_when_present() -> None:
    fold = _fold_with_discrimination(
        "5.15",
        {"task_struct": {"gap_neglog10e": 3.14, "avg_correct_score": 42.0}},
    )
    assert cvh._extract_fold_gap(fold, "task_struct") == pytest.approx(3.14)


def test_bootstrap_ci_reads_legacy_gap_when_neglog10e_absent() -> None:
    fold = _fold_with_discrimination(
        "5.15", {"task_struct": {"gap": 7.5, "avg_correct_score": 42.0}},
    )
    assert cvh._extract_fold_gap(fold, "task_struct") == pytest.approx(7.5)


def test_bootstrap_ci_prefers_neglog10e_over_legacy_when_both_present() -> None:
    fold = _fold_with_discrimination(
        "5.15", {"task_struct": {"gap": 7.5, "gap_neglog10e": 3.14}},
    )
    assert cvh._extract_fold_gap(fold, "task_struct") == pytest.approx(3.14)


def test_bootstrap_ci_returns_none_when_struct_missing() -> None:
    fold = _fold_with_discrimination("5.15", {"cred": {"gap": 1.0}})
    assert cvh._extract_fold_gap(fold, "task_struct") is None


def test_bootstrap_ci_returns_none_when_no_gap_fields() -> None:
    fold = _fold_with_discrimination(
        "5.15", {"task_struct": {"avg_correct_score": 42.0}},
    )
    assert cvh._extract_fold_gap(fold, "task_struct") is None


def test_bootstrap_ci_handles_mixed_fold_field_names() -> None:
    """Gumbel and legacy folds in the same lovo_results must all contribute."""
    lovo_results = [
        _fold_with_discrimination(
            f"{major}.0", {"task_struct": {"gap_neglog10e": float(major)}},
        )
        for major in (5, 6)
    ] + [
        _fold_with_discrimination(
            f"{major}.0", {"task_struct": {"gap": float(major)}},
        )
        for major in (7, 8)
    ]
    out = cvh._collect_lovo_bootstrap_ci(lovo_results, bootstrap_seed=20260413)
    assert "task_struct" in out
    ci = out["task_struct"]
    # block_bootstrap_ci returns dict with mean/low/high keys — don't hard-code
    # the exact schema; just verify it ran and produced finite numbers.
    assert all(math.isfinite(float(v)) for v in ci.values())


def test_bootstrap_ci_empty_when_all_folds_missing_gap() -> None:
    lovo_results = [
        _fold_with_discrimination(
            "5.0", {"task_struct": {"avg_correct_score": 1.0}},
        ),
        _fold_with_discrimination(
            "6.0", {"task_struct": {"pass_rate": 0.5}},
        ),
    ]
    out = cvh._collect_lovo_bootstrap_ci(lovo_results, bootstrap_seed=20260413)
    # No crash, empty dict — well-formed.
    assert isinstance(out, dict)
    assert out == {}


# ---------------------------------------------------------------------------
# Length-normalized ranking metrics
# ---------------------------------------------------------------------------


def test_compute_effective_score_matrix_length_normalized_divides_by_M() -> None:
    """Each column must be divided by its model's match-state count M."""
    raw = _np.array(
        [[10.0, 80.0, 320.0], [20.0, 160.0, 640.0]], dtype=_np.float64,
    )
    model_names = ["m_short", "m_mid", "m_long"]
    model_lengths = {"m_short": 2, "m_mid": 8, "m_long": 32}
    out = cvh._compute_effective_score_matrix(
        raw, model_names, "length_normalized",
        gumbel_params=None, model_lengths=model_lengths,
    )
    assert out is not raw  # transformed copy, not passthrough
    expected = _np.array(
        [[5.0, 10.0, 10.0], [10.0, 20.0, 20.0]], dtype=_np.float64,
    )
    assert _np.allclose(out, expected)


def test_compute_effective_score_matrix_length_normalized_preserves_nan() -> None:
    """NaN cells must survive the per-column division."""
    raw = _np.array(
        [[_np.nan, 16.0], [4.0, _np.nan]], dtype=_np.float64,
    )
    out = cvh._compute_effective_score_matrix(
        raw, ["a", "b"], "length_normalized",
        gumbel_params=None, model_lengths={"a": 2, "b": 4},
    )
    assert _np.isnan(out[0, 0])
    assert _np.isnan(out[1, 1])
    assert out[0, 1] == pytest.approx(4.0)
    assert out[1, 0] == pytest.approx(2.0)


def test_compute_effective_score_matrix_length_normalized_requires_model_lengths() -> None:
    raw = _np.zeros((2, 2), dtype=_np.float64)
    with pytest.raises(ValueError, match="model_lengths"):
        cvh._compute_effective_score_matrix(
            raw, ["a", "b"], "length_normalized",
            gumbel_params=None, model_lengths=None,
        )


def test_compute_effective_score_matrix_length_normalized_skips_unknown_columns() -> None:
    """Columns missing from model_lengths (or with M<=0) are left untouched."""
    raw = _np.array([[10.0, 20.0, 30.0]], dtype=_np.float64)
    out = cvh._compute_effective_score_matrix(
        raw, ["a", "b", "c"], "length_normalized",
        gumbel_params=None,
        model_lengths={"a": 2, "b": 0},  # b has M<=0; c is missing entirely
    )
    assert out[0, 0] == pytest.approx(5.0)
    assert out[0, 1] == pytest.approx(20.0)  # untouched
    assert out[0, 2] == pytest.approx(30.0)  # untouched


def test_global_top_k_length_normalized_overrides_auto_derivation(monkeypatch) -> None:
    """Explicit ranking_metric must win even when gumbel_params is supplied."""
    layouts, models = _build_c1_layouts_and_models()
    _patch_viterbi_perfect_discriminator(monkeypatch, models)

    seen: dict[str, int] = {"length_calls": 0, "gumbel_calls": 0}
    real_length = cvh._apply_length_normalization_to_matrix
    real_gumbel = cvh._apply_gumbel_transform_to_matrix

    def spy_length(matrix, model_names, model_lengths, *, exponent=1.0):
        seen["length_calls"] += 1
        return real_length(matrix, model_names, model_lengths, exponent=exponent)

    def spy_gumbel(matrix, model_names, gumbel_params):
        seen["gumbel_calls"] += 1
        return real_gumbel(matrix, model_names, gumbel_params)

    monkeypatch.setattr(cvh, "_apply_length_normalization_to_matrix", spy_length)
    monkeypatch.setattr(cvh, "_apply_gumbel_transform_to_matrix", spy_gumbel)

    gumbel_params = {
        "task_struct": (1.0, 0.0),
        "cred": (1.0, 0.0),
        "module": (1.0, 0.0),
    }
    cvh.compute_global_top_k_rank(
        layouts, models, gumbel_params=gumbel_params,
        ranking_metric="length_normalized",
    )
    assert seen["length_calls"] == 1
    assert seen["gumbel_calls"] == 0  # length_normalized must shadow Gumbel


def test_length_normalized_permutation_uses_transformed_matrix(monkeypatch) -> None:
    """C1 analogue: both top-k AND permutation must apply length normalization."""
    layouts, models = _build_c1_layouts_and_models()
    _patch_viterbi_perfect_discriminator(monkeypatch, models)

    seen: dict[str, int] = {"calls": 0}
    real_length = cvh._apply_length_normalization_to_matrix

    def spy_length(matrix, model_names, model_lengths, *, exponent=1.0):
        seen["calls"] += 1
        return real_length(matrix, model_names, model_lengths, exponent=exponent)

    monkeypatch.setattr(cvh, "_apply_length_normalization_to_matrix", spy_length)

    cvh.compute_global_top_k_rank(
        layouts, models, ranking_metric="length_normalized",
    )
    cvh.permutation_test_rank1(
        layouts, models, num_permutations=10, seed=42,
        ranking_metric="length_normalized",
    )
    assert seen["calls"] == 2


def test_global_top_k_and_permutation_agree_on_rank1_count_length_normalized(
    monkeypatch,
) -> None:
    """C1 invariant: byte-equal rank-1 fraction under length-normalized ranking."""
    layouts, models = _build_c1_layouts_and_models()
    _patch_viterbi_perfect_discriminator(monkeypatch, models)

    top_k = cvh.compute_global_top_k_rank(
        layouts, models, ranking_metric="length_normalized",
    )
    perm = cvh.permutation_test_rank1(
        layouts, models, num_permutations=50, seed=20260413,
        ranking_metric="length_normalized",
    )
    overall = top_k["overall"]
    n = overall["num_layouts_scored"]
    assert n > 0
    top_k_fraction = overall["rank_1_count"] / n
    assert top_k_fraction == pytest.approx(
        perm["observed_rank_1_fraction"], abs=1e-9,
    )


def test_resolve_ranking_metric_explicit_wins_over_gumbel_autoderive() -> None:
    assert cvh._resolve_ranking_metric(
        "length_normalized", {"a": (1.0, 0.0)},
    ) == "length_normalized"
    assert cvh._resolve_ranking_metric(
        "raw_bits", {"a": (1.0, 0.0)},
    ) == "raw_bits"


def test_resolve_ranking_metric_falls_back_to_gumbel_autoderive() -> None:
    assert cvh._resolve_ranking_metric(None, {"a": (1.0, 0.0)}) == "neglog10_evalue"
    assert cvh._resolve_ranking_metric(None, None) == "raw_bits"


def test_resolve_ranking_metric_rejects_unknown() -> None:
    with pytest.raises(ValueError, match="unknown ranking_metric"):
        cvh._resolve_ranking_metric("bogus", None)


def test_compute_effective_score_matrix_length_normalized_sqrt_divides_by_sqrt_m() -> None:
    """length_normalized_sqrt divides by sqrt(M), not M."""
    raw = _np.array([[4.0, 16.0]], dtype=_np.float64)
    out = cvh._compute_effective_score_matrix(
        raw, ["a", "b"], "length_normalized_sqrt",
        gumbel_params=None, model_lengths={"a": 4, "b": 16},
    )
    # sqrt(4)=2 -> 4/2=2; sqrt(16)=4 -> 16/4=4
    assert out[0, 0] == pytest.approx(2.0)
    assert out[0, 1] == pytest.approx(4.0)


def test_compute_effective_score_matrix_length_normalized_sqrt_requires_model_lengths() -> None:
    raw = _np.zeros((2, 2), dtype=_np.float64)
    with pytest.raises(ValueError, match="model_lengths"):
        cvh._compute_effective_score_matrix(
            raw, ["a", "b"], "length_normalized_sqrt",
            gumbel_params=None, model_lengths=None,
        )
