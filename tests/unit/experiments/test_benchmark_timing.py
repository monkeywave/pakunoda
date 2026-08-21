"""Tests for experiments/benchmark_timing.py's ``"platform"`` block.

This block is about to become the sole source for the paper's hardware
statement, so it has to actually identify the machine (``platform.processor()``
returns the useless string ``"arm"`` on Apple Silicon) instead of the four
``platform.*`` fields the report used to carry. The load-bearing property is
that it can never raise: a full timing sweep runs for 1-2 hours, and this
block is assembled only once, right at the end, when writing the report --
an uncaught exception there would discard the whole run.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import subprocess
    from pathlib import Path

    import pytest

import benchmark_timing

REQUIRED_PLATFORM_KEYS = (
    "system",
    "release",
    "machine",
    "processor",
    "cpu_brand",
    "cpu_count",
    "memory_bytes",
    "os_version",
)


def test_stage_order_includes_no_btf_live_kallsyms() -> None:
    """R57 residual: this stage's timer must actually reach the timing report.

    STAGE_ORDER is a filter -- a key not listed here never reaches the
    per-dump ``stage_medians_s`` output, no matter what the pipeline records
    into ``result.timings``.
    """
    assert "no_btf_live_kallsyms" in benchmark_timing.STAGE_ORDER


def test_describe_platform_has_all_required_keys() -> None:
    """Every existing key survives, and all four new keys are present."""
    result = benchmark_timing._describe_platform()
    for key in REQUIRED_PLATFORM_KEYS:
        assert key in result


def test_describe_platform_real_values_are_plausible() -> None:
    """On this host, the numeric fields should resolve to real, positive values.

    Deliberately does not hardcode "Apple M1 Max" or any other brand string,
    so this test also passes unmodified on the Linux reproducibility artifact.
    """
    result = benchmark_timing._describe_platform()
    assert isinstance(result["cpu_count"], int)
    assert result["cpu_count"] > 0
    assert isinstance(result["memory_bytes"], int)
    assert result["memory_bytes"] > 0


def test_describe_platform_survives_subprocess_and_file_failures(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """If sysctl and /proc are both unavailable, the function degrades, not raises.

    This is the load-bearing test: it simulates the ``sysctl`` binary being
    missing (macOS probe path) and ``/proc`` being unreadable (Linux probe
    path) simultaneously, regardless of which platform actually runs the
    test, and confirms _describe_platform still returns a complete dict of
    fallback values instead of propagating the exception.
    """

    def _boom_run(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        raise OSError("sysctl: command not found")

    def _boom_read_text(*_args: object, **_kwargs: object) -> str:
        raise OSError("/proc is not mounted")

    monkeypatch.setattr(benchmark_timing.subprocess, "run", _boom_run)
    monkeypatch.setattr(benchmark_timing.Path, "read_text", _boom_read_text)

    result = benchmark_timing._describe_platform()

    for key in REQUIRED_PLATFORM_KEYS:
        assert key in result
    # cpu_count has an os.cpu_count() fallback that does not depend on the
    # probes above, so it must still resolve to a real value even though
    # every sysctl/proc read failed.
    assert isinstance(result["cpu_count"], int)
    assert result["cpu_count"] > 0
    # Fields with no non-probe fallback degrade to None rather than raising.
    assert result["memory_bytes"] is None


def test_sysctl_returns_none_when_binary_is_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    """Unit-level check on the primitive the higher-level test above exercises."""

    def _boom_run(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        raise FileNotFoundError("no such file: sysctl")

    monkeypatch.setattr(benchmark_timing.subprocess, "run", _boom_run)
    assert benchmark_timing._sysctl("hw.model") is None


def test_proc_field_returns_none_when_file_is_unreadable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unit-level check on the /proc-reading primitive."""

    def _boom_read_text(*_args: object, **_kwargs: object) -> str:
        raise OSError("no such file")

    monkeypatch.setattr(benchmark_timing.Path, "read_text", _boom_read_text)
    assert benchmark_timing._proc_field("/proc/cpuinfo", "model name") is None


# ── _format_timing_comparison / _load_baseline (--compare-to) ──────────────
#
# These back the reproducibility artifact's `reproduce.sh bench` mode: a
# reviewer's absolute wall-clock will differ from the paper's, on purpose,
# so this table is read by a human, not asserted on by CI. The tests below
# therefore check "does it report the right things and never blow up",
# never "is dump X exactly N seconds".


def _row(dump_id: str, wall_median_s: float) -> dict[str, object]:
    """Minimal ``per_dump`` row, matching benchmark_timing's real schema."""
    return {"dump_id": dump_id, "ok": True, "wall_median_s": wall_median_s}


def test_format_timing_comparison_reports_deltas_and_ratios() -> None:
    """Two dumps present in both runs: deltas and ratios must be computed correctly."""
    baseline = {
        "platform": {"system": "Darwin", "machine": "arm64", "cpu_brand": "Apple M1"},
        "per_dump": [_row("dump_a", 2.0), _row("dump_b", 5.0)],
    }
    current = {
        "platform": {"system": "Linux", "machine": "x86_64", "cpu_brand": "Xeon"},
        "per_dump": [_row("dump_a", 1.0), _row("dump_b", 6.0)],
    }

    result = benchmark_timing._format_timing_comparison(baseline, current)

    assert "dump_a" in result
    assert "dump_b" in result
    assert "-1.000" in result   # dump_a: 1.0 - 2.0
    assert "0.50x" in result    # dump_a: 1.0 / 2.0
    assert "+1.000" in result   # dump_b: 6.0 - 5.0
    assert "1.20x" in result    # dump_b: 6.0 / 5.0


def test_format_timing_comparison_reports_dumps_present_in_only_one_run() -> None:
    """A dump missing from either side is reported, not silently dropped, and no exception."""
    baseline = {"platform": {}, "per_dump": [_row("only_in_baseline", 3.0)]}
    current = {"platform": {}, "per_dump": [_row("only_in_current", 4.0)]}

    result = benchmark_timing._format_timing_comparison(baseline, current)

    assert "only_in_baseline" in result
    assert "only in baseline" in result
    assert "only_in_current" in result
    assert "only in current run" in result


def test_format_timing_comparison_handles_malformed_or_empty_baseline() -> None:
    """An empty/malformed baseline dict degrades to a graceful table, never an exception."""
    current = {
        "platform": {"system": "Linux", "machine": "x86_64", "cpu_brand": "Xeon"},
        "per_dump": [_row("dump_a", 1.0)],
    }

    result = benchmark_timing._format_timing_comparison({}, current)

    assert "dump_a" in result
    assert "only in current run" in result
    assert "unknown" in result  # baseline platform has no fields to summarise


def test_format_timing_comparison_surfaces_both_platform_blocks() -> None:
    """Baseline and current platform identity must both appear, so a reviewer sees why
    numbers differ across hardware."""
    baseline = {"platform": {"system": "Darwin", "machine": "arm64", "cpu_brand": "Apple M1"},
                "per_dump": []}
    current = {"platform": {"system": "Linux", "machine": "x86_64", "cpu_brand": "Xeon"},
               "per_dump": []}

    result = benchmark_timing._format_timing_comparison(baseline, current)

    assert "Darwin / arm64 / Apple M1" in result
    assert "Linux / x86_64 / Xeon" in result


def test_load_baseline_returns_none_and_notice_for_missing_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    """A nonexistent --compare-to path is a notice, not an exception."""
    missing = tmp_path / "does_not_exist.json"

    result = benchmark_timing._load_baseline(missing)

    assert result is None
    assert "could not read baseline" in capsys.readouterr().err


def test_load_baseline_returns_none_and_notice_for_malformed_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    """Invalid JSON is a notice, not an exception."""
    malformed = tmp_path / "malformed.json"
    malformed.write_text("{not valid json", encoding="utf-8")

    result = benchmark_timing._load_baseline(malformed)

    assert result is None
    assert "could not read baseline" in capsys.readouterr().err


def test_load_baseline_returns_none_and_notice_for_non_object_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    """Valid JSON that is not an object (e.g. a bare list) is also a graceful notice."""
    non_object = tmp_path / "list.json"
    non_object.write_text("[1, 2, 3]", encoding="utf-8")

    result = benchmark_timing._load_baseline(non_object)

    assert result is None
    assert "is not a JSON object" in capsys.readouterr().err


# ── _resolve_exe (executable resolution precedence) ─────────────────────────
#
# The reproducibility container has no env/bin/pakunoda (.dockerignore
# excludes env/) and installs the package on PATH as plain "pakunoda", so
# this precedence chain -- explicit flag, then env var, then dev venv, then
# PATH -- has to live in Python, not in the reproduce.sh wrapper, to be the
# single source of truth for every caller.


def test_resolve_exe_prefers_explicit_argument(monkeypatch: pytest.MonkeyPatch) -> None:
    """An explicit --exe value wins over everything else."""
    monkeypatch.setenv("PAKUNODA_BENCH_EXE", "/env/wins/pakunoda")
    assert benchmark_timing._resolve_exe("/explicit/pakunoda") == "/explicit/pakunoda"


def test_resolve_exe_falls_back_to_env_var(monkeypatch: pytest.MonkeyPatch) -> None:
    """With no explicit --exe, $PAKUNODA_BENCH_EXE is used next."""
    monkeypatch.setenv("PAKUNODA_BENCH_EXE", "/env/pakunoda")
    assert benchmark_timing._resolve_exe(None) == "/env/pakunoda"


def test_resolve_exe_falls_back_to_dev_venv_when_present(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """With no explicit --exe or env var, env/bin/pakunoda next to the repo root is used
    if it exists and is executable. Repo root is derived from __file__, not cwd."""
    monkeypatch.delenv("PAKUNODA_BENCH_EXE", raising=False)
    fake_repo_root = tmp_path / "pakunoda_repo"
    fake_exe = fake_repo_root / "env" / "bin" / "pakunoda"
    fake_exe.parent.mkdir(parents=True)
    fake_exe.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_exe.chmod(0o755)
    monkeypatch.setattr(
        benchmark_timing, "__file__",
        str(fake_repo_root / "experiments" / "benchmark_timing.py"),
    )

    assert benchmark_timing._resolve_exe(None) == str(fake_exe)


def test_resolve_exe_falls_back_to_path_when_nothing_else_resolves(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """With no explicit --exe, no env var, and no dev venv binary, fall back to plain
    "pakunoda" resolved from PATH."""
    monkeypatch.delenv("PAKUNODA_BENCH_EXE", raising=False)
    fake_repo_root = tmp_path / "pakunoda_repo"
    monkeypatch.setattr(
        benchmark_timing, "__file__",
        str(fake_repo_root / "experiments" / "benchmark_timing.py"),
    )

    assert benchmark_timing._resolve_exe(None) == "pakunoda"
