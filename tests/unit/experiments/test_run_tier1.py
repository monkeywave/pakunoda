"""Tests for experiments/run_tier1.py reproducibility block (A4)."""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "experiments"))
sys.path.insert(0, str(REPO_ROOT / "src"))

import run_tier1  # noqa: E402


@pytest.fixture
def fake_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    cache = tmp_path / ".cache" / "pakunoda"
    cache.mkdir(parents=True)
    (cache / "profile_manifest.json").write_text('{"profiles": []}')
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    return tmp_path


def test_reproducibility_block_has_a4_fields(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("PAKUNODA_NUMPY_SEED", raising=False)
    block = run_tier1._collect_reproducibility_block(None, None)
    for key in (
        "manifest_sha256",
        "layouts_cache_fingerprint",
        "bootstrap_seed",
        "numpy_seed",
        "python_hash_seed",
    ):
        assert key in block, f"missing key: {key}"
    assert block["bootstrap_seed"] == 20260413
    assert block["numpy_seed"] == 20260413


def test_reproducibility_block_manifest_sha256_stable(fake_home: Path) -> None:
    manifest = fake_home / ".cache" / "pakunoda" / "profile_manifest.json"
    content = manifest.read_bytes()
    expected = hashlib.sha256(content).hexdigest()

    block_a = run_tier1._collect_reproducibility_block(None, None)
    block_b = run_tier1._collect_reproducibility_block(None, None)
    assert block_a["manifest_sha256"] == expected
    assert block_b["manifest_sha256"] == expected

    manifest.write_text('{"profiles": [{"kernel_version": "5.15"}]}')
    block_c = run_tier1._collect_reproducibility_block(None, None)
    assert block_c["manifest_sha256"] != expected


def test_reproducibility_block_fingerprint_present(fake_home: Path) -> None:
    sidecar = fake_home / ".cache" / "pakunoda" / "extracted_layouts.pkl.fingerprint"
    sidecar.write_text("abc123\n")
    block = run_tier1._collect_reproducibility_block(None, None)
    assert block["layouts_cache_fingerprint"] == "abc123"


def test_reproducibility_block_fingerprint_absent(fake_home: Path) -> None:
    block = run_tier1._collect_reproducibility_block(None, None)
    assert block["layouts_cache_fingerprint"] is None


def test_reproducibility_block_numpy_seed_from_env(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PAKUNODA_NUMPY_SEED", "999")
    block = run_tier1._collect_reproducibility_block(None, None)
    assert block["numpy_seed"] == 999
    assert isinstance(block["numpy_seed"], int)


def test_reproducibility_block_python_hash_seed_from_env(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PYTHONHASHSEED", "12345")
    block = run_tier1._collect_reproducibility_block(None, None)
    assert block["python_hash_seed"] == "12345"
