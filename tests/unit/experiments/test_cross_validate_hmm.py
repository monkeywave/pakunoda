"""Regression tests for experiments/cross_validate_hmm.py.

Pins the schema contract that broke the Tier 1 CV run: CV partitioning
must read the `kernel_version` key from manifest profile dicts, not
`version`. Also exercises the loud-failure guards that turn a silent
empty-partition into an immediate RuntimeError.
"""
from __future__ import annotations

import json
import logging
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

    def fake_compute_fold_metrics(fold_name, train, test, models, msas):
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
        lambda fold_name, train, test, models, msas: {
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
