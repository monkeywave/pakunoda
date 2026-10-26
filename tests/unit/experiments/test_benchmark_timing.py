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

import re
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import subprocess

    import pytest

import benchmark_timing

#: Matches ``result.timings["some_key"]`` / ``self.timings["some_key"]``, i.e.
#: any ``timings["<key>"]`` subscript, regardless of the attribute it hangs
#: off of -- and ``timing_key="some_key"``, the keyword through which the
#: post-merge tiers (``proc_net_objects``, ``timekeeping_objects``,
#: ``static_objects``) hand a helper the key it writes as
#: ``result.timings[timing_key]``, which the subscript form cannot see.
_TIMINGS_KEY_RE = re.compile(r'(?:timings\[|timing_key=)"([a-z0-9_]+)"')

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

    Partly redundant with ``test_stage_order_matches_every_pipeline_timing_key``
    below (R61): STAGE_ORDER is now an ordering key, not a gate, so this
    specific key no longer needs a dedicated test to reach the report -- but
    it is kept because it pins the original regression by name.
    """
    assert "no_btf_live_kallsyms" in benchmark_timing.STAGE_ORDER


# ── R61: STAGE_ORDER must order, never gate ─────────────────────────────────
#
# R61 found that STAGE_ORDER was being used as a *filter* at the
# stage_medians_s call site: a key the pipeline actually recorded into
# ``result.timings`` but that STAGE_ORDER did not list (``vmcoreinfo``,
# ``system_map``) was silently dropped from the report, and that omission
# reached the paper. The fix makes STAGE_ORDER purely an ordering key; the
# tests below pin that property so it cannot regress silently again.


def test_stage_order_matches_every_pipeline_timing_key() -> None:
    """Every ``result.timings["<key>"]`` key assigned under ``src/pakunoda/``
    must appear in STAGE_ORDER.

    This is the durable part of the R61 fix: if a future timer is added to
    the pipeline without touching this file, this test fails and names the
    missing key, instead of the key silently reaching the report unordered
    (harmless) or -- pre-fix -- being silently dropped (the actual bug).
    """
    repo_root = Path(__file__).resolve().parents[3]
    src_dir = repo_root / "src" / "pakunoda"
    assert src_dir.is_dir(), f"expected {src_dir} to exist"

    found_keys: set[str] = set()
    for path in src_dir.rglob("*.py"):
        found_keys.update(_TIMINGS_KEY_RE.findall(path.read_text(encoding="utf-8")))

    # A regex that silently matches nothing is worse than no test: it would
    # pass vacuously forever, including if the pattern itself ever drifted
    # out of sync with the source (e.g. after a rename to `.timing[...]`).
    assert found_keys, (
        'no `timings["..."]` assignments found under src/pakunoda/ -- '
        "the scan regex is broken, not the pipeline"
    )

    missing = found_keys - set(benchmark_timing.STAGE_ORDER)
    assert not missing, (
        f"stage(s) {sorted(missing)} are recorded into result.timings under "
        "src/pakunoda/ but missing from STAGE_ORDER in benchmark_timing.py"
    )


def test_unknown_observed_stage_still_reaches_the_report() -> None:
    """A stage key absent from STAGE_ORDER must still reach ``stage_medians_s``.

    Pins the anti-silent-drop property directly: this is exactly the failure
    mode R61 found (vmcoreinfo/system_map dropped because STAGE_ORDER was
    used as a filter), reproduced here with a synthetic key so the test does
    not depend on which real stages happen to be listed.
    """
    runs = [
        {"stages": {"btf_scan": 1.0, "totally_new_stage": 5.0}},
        {"stages": {"btf_scan": 2.0, "totally_new_stage": 7.0}},
    ]

    stage_medians = benchmark_timing._stage_medians(runs)

    assert "totally_new_stage" in stage_medians
    assert stage_medians["totally_new_stage"] == 6.0
    assert stage_medians["btf_scan"] == 1.5


def test_stage_medians_orders_known_stages_by_stage_order_then_unknowns() -> None:
    """Known stages come out in STAGE_ORDER order; unknown stages follow, sorted."""
    runs = [
        {
            "stages": {
                "total": 9.0,
                "btf_scan": 1.0,
                "zebra_stage": 3.0,
                "kallsyms": 2.0,
                "apple_stage": 4.0,
            },
        },
    ]

    stage_medians = benchmark_timing._stage_medians(runs)

    # dicts preserve insertion order in Python 3.7+, and _stage_medians must
    # insert in STAGE_ORDER order for known keys, then unknowns sorted.
    assert list(stage_medians) == [
        "btf_scan",
        "kallsyms",
        "total",
        "apple_stage",
        "zebra_stage",
    ]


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
    assert "-1.000" in result  # dump_a: 1.0 - 2.0
    assert "0.50x" in result  # dump_a: 1.0 / 2.0
    assert "+1.000" in result  # dump_b: 6.0 - 5.0
    assert "1.20x" in result  # dump_b: 6.0 / 5.0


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
    baseline = {
        "platform": {"system": "Darwin", "machine": "arm64", "cpu_brand": "Apple M1"},
        "per_dump": [],
    }
    current = {
        "platform": {"system": "Linux", "machine": "x86_64", "cpu_brand": "Xeon"},
        "per_dump": [],
    }

    result = benchmark_timing._format_timing_comparison(baseline, current)

    assert "Darwin / arm64 / Apple M1" in result
    assert "Linux / x86_64 / Xeon" in result


def test_load_baseline_returns_none_and_notice_for_missing_file(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A nonexistent --compare-to path is a notice, not an exception."""
    missing = tmp_path / "does_not_exist.json"

    result = benchmark_timing._load_baseline(missing)

    assert result is None
    assert "could not read baseline" in capsys.readouterr().err


def test_load_baseline_returns_none_and_notice_for_malformed_json(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Invalid JSON is a notice, not an exception."""
    malformed = tmp_path / "malformed.json"
    malformed.write_text("{not valid json", encoding="utf-8")

    result = benchmark_timing._load_baseline(malformed)

    assert result is None
    assert "could not read baseline" in capsys.readouterr().err


def test_load_baseline_returns_none_and_notice_for_non_object_json(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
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
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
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
        benchmark_timing,
        "__file__",
        str(fake_repo_root / "experiments" / "benchmark_timing.py"),
    )

    assert benchmark_timing._resolve_exe(None) == str(fake_exe)


def test_resolve_exe_falls_back_to_path_when_nothing_else_resolves(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """With no explicit --exe, no env var, and no dev venv binary, fall back to plain
    "pakunoda" resolved from PATH."""
    monkeypatch.delenv("PAKUNODA_BENCH_EXE", raising=False)
    fake_repo_root = tmp_path / "pakunoda_repo"
    monkeypatch.setattr(
        benchmark_timing,
        "__file__",
        str(fake_repo_root / "experiments" / "benchmark_timing.py"),
    )

    assert benchmark_timing._resolve_exe(None) == "pakunoda"


# ── _display_exe (R62: double-blind artifact must not leak an author path) ──
#
# _resolve_exe returns an absolute path in the normal dev case
# (env/bin/pakunoda next to the checkout), and that value used to be written
# verbatim into the committed timing.json and printed to stderr -- both an
# anonymity break for a double-blind submission. _display_exe sanitizes the
# value for display/recording only; it must never be used for the actual
# subprocess invocation (that stays on the untouched _resolve_exe result).


def test_display_exe_leaves_relative_paths_unchanged() -> None:
    """A relative input (e.g. bare "pakunoda" from PATH, or a relative --exe) is untouched."""
    assert benchmark_timing._display_exe("pakunoda") == "pakunoda"
    assert benchmark_timing._display_exe("./local/pakunoda") == "./local/pakunoda"


def test_display_exe_collapses_in_repo_path_to_repo_relative() -> None:
    """An absolute in-repo path (the dev default) becomes exactly env/bin/pakunoda."""
    repo_root = Path(__file__).resolve().parents[3]
    in_repo_exe = repo_root / "env" / "bin" / "pakunoda"

    assert benchmark_timing._display_exe(str(in_repo_exe)) == "env/bin/pakunoda"


def test_display_exe_collapses_in_home_path_to_tilde() -> None:
    """A path under $HOME but outside the repo has the home prefix replaced by ~/."""
    in_home_exe = Path.home() / "some_other_dir_not_the_repo" / "bin" / "pakunoda"

    assert (
        benchmark_timing._display_exe(str(in_home_exe))
        == "~/some_other_dir_not_the_repo/bin/pakunoda"
    )


def test_display_exe_leaves_system_path_unchanged() -> None:
    """A system path outside both the repo and $HOME carries no identity and is untouched."""
    assert benchmark_timing._display_exe("/usr/local/bin/pakunoda") == "/usr/local/bin/pakunoda"


def test_display_exe_pins_r62_no_home_leak_in_default_resolution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R62: the default dev-venv resolution must never leak the author's home directory name."""
    monkeypatch.delenv("PAKUNODA_BENCH_EXE", raising=False)
    displayed = benchmark_timing._display_exe(benchmark_timing._resolve_exe(None))
    assert Path.home().name not in displayed


def test_committed_timing_json_artifact_has_no_author_home_path() -> None:
    """R62: the committed benchmark artifact itself must not carry an author path.

    Analogous to the STAGE_ORDER guard tests above, but guarding a data file
    rather than a source-code invariant: whoever regenerates timing.json, the
    result must still be safe for a double-blind artifact.
    """
    repo_root = Path(__file__).resolve().parents[3]
    timing_json = repo_root / "experiments" / "tier1_results" / "pub" / "timing.json"
    assert timing_json.is_file(), f"expected {timing_json} to exist"

    text = timing_json.read_text(encoding="utf-8")
    assert "/Users/" not in text
    assert Path.home().name not in text
