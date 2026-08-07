"""Regression tests for experiments/run_plugin_coverage.py.

Pins the diagnosability defects that made the failure inventory unreadable: a
head-anchored stderr cap that discarded the exception class of 17 of 19
failures, and a single ``crash`` status that reported one address-layer bug on
one dump as eight indistinguishable plugin failures.

The stderr samples are the real ones stored in
``experiments/plugin_coverage_results/``, including their truncation, so the
classifier is pinned against what Volatility actually emits.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from run_plugin_coverage import (
    _STATUS_CELLS,
    STDERR_EXCERPT_CHARS,
    DumpResult,
    PluginRun,
    PluginStatus,
    _clear_vol3_cache,
    _status_cell,
    _vol3_cache_dirs,
    _write_stderr_sidecar,
    classify_failure,
    discover_dumps,
    emit_failure_inventory,
    evaluate_dump,
    summarise_failures,
)

from tests.conftest import isf_file

REPO_ROOT = Path(__file__).resolve().parents[3]

# --- Real stderr samples -----------------------------------------------------

#: debian-12 6.1.0-28 arm64 / sockstat. Stored untruncated (268 B).
SOCKSTAT_UNKNOWN_SYMBOL = """Volatility experienced a symbol-related issue:
symbol_table_name1!socket_file_ops: Unknown symbol: socket_file_ops

\t* An invalid symbol table
\t* A plugin requesting a bad symbol

No further results will be produced"""

#: fedora-40 6.8.5 aarch64, all eight plugins. The AArch64 substacker packs a
#: kernel VA into TTBR1_EL1.BADDR when find_aslr yields a zero shift.
FEDORA_STACKER_VALUEERROR = """ERROR    volatility3.framework.automagic.linux: Value \
18446603336391368704 is too large to fit in 47 bits (max value is 140737488355327).
Traceback (most recent call last):
  File ".../volatility3-arm64/volatility3/framework/automagic/linux.py", line 98, in stack
    layer = sub_stacker.stack(context, layer_name, table, banner, progress_callback)
  File ".../volatility3-arm64/volatility3/framework/automagic/linux.py", line 333, in stack
    arm.set_reg_bits(ttb1, arm.AArch64RegMap.TTBR1_EL1.BADDR)
ValueError: Value 18446603336391368704 is too large to fit in 47 bits"""

#: check_modules on ten dumps. Two FutureWarnings about the plugin's own rename
#: precede the real message, and the old head-anchored cap cut that message
#: mid-sentence after "read".
CHECK_MODULES_TRUNCATED = (
    ".../framework/deprecation.py:28: FutureWarning: This API "
    "(volatility3.plugins.linux.malware.check_modules.Check_modules.run) will be "
    "removed in the first release after 2026-06-07.\n  warnings.warn(\n"
    "Volatility was unable to read"
)

#: The Android snapshot, all eight plugins: no layer and no symbol table could
#: be constructed, so no plugin ever ran.
ANDROID_UNSATISFIED = (
    "Unable to validate the plugin requirements: "
    "['plugins.PsList.kernel.layer_name', 'plugins.PsList.kernel.symbol_table_name']"
)


# --- classify_failure --------------------------------------------------------


def test_unknown_symbol_is_attributed_to_the_profile() -> None:
    """The one failure class a reconstructed profile is responsible for."""
    assert classify_failure(SOCKSTAT_UNKNOWN_SYMBOL) == (
        "symbol_fail",
        "socket_file_ops",
    )


def test_stacker_failure_is_separated_from_plugin_crash() -> None:
    """Layer stacking failed before the plugin ran, so it is not a crash."""
    status, cause = classify_failure(FEDORA_STACKER_VALUEERROR)
    assert status == "stack_fail"
    assert cause == "ValueError"


def test_missing_layer_and_symbol_table_is_a_stack_failure() -> None:
    assert classify_failure(ANDROID_UNSATISFIED) == (
        "stack_fail",
        "unsatisfied requirements",
    )


def test_future_warning_is_not_reported_as_the_cause() -> None:
    """check_modules warns about its own rename on every run, pass or fail.

    Reporting ``FutureWarning`` as the cause would attribute the failure to the
    deprecation shim; the shim forwards faithfully and is not why it failed.
    """
    status, cause = classify_failure(CHECK_MODULES_TRUNCATED)
    assert status == "crash"
    assert cause == "unreadable page"


def test_bare_warning_category_is_skipped_when_scanning_for_the_class() -> None:
    """Covers the ``<Category>: <message>`` form, not the default path-prefixed one.

    The real check_modules stderr uses the default ``warnings`` format, whose
    head is a file path and is rejected as such, so this is the case that
    actually exercises the warning-category guard.
    """
    assert classify_failure("FutureWarning: renamed") == ("crash", "")
    assert classify_failure(
        "RuntimeError: boom\nDeprecationWarning: later line"
    ) == ("crash", "RuntimeError")


def test_unknown_symbol_wins_over_automagic_markers() -> None:
    """A symbol error raised inside the stacker is still a profile defect."""
    combined = FEDORA_STACKER_VALUEERROR + "\n" + SOCKSTAT_UNKNOWN_SYMBOL
    assert classify_failure(combined)[0] == "symbol_fail"


def test_unrecognised_stderr_falls_back_to_crash_without_a_cause() -> None:
    assert classify_failure("something went wrong") == ("crash", "")


def test_empty_stderr_is_a_crash_without_a_cause() -> None:
    assert classify_failure("") == ("crash", "")


# --- stderr excerpt ---------------------------------------------------------


def test_excerpt_keeps_the_tail_where_the_exception_class_lives() -> None:
    """A head-anchored cap discarded the class on 17 of 19 real failures."""
    padded = ("noise\n" * 500) + FEDORA_STACKER_VALUEERROR
    excerpt = padded[-STDERR_EXCERPT_CHARS:]
    assert "ValueError" in excerpt
    assert "ValueError" not in padded[:STDERR_EXCERPT_CHARS]


def test_sidecar_records_a_report_relative_path(tmp_path: Path) -> None:
    sink = tmp_path / "stderr" / "dump__linux.pslist.PsList.stderr.txt"
    recorded = _write_stderr_sidecar(sink, FEDORA_STACKER_VALUEERROR)
    assert recorded == "stderr/dump__linux.pslist.PsList.stderr.txt"
    assert sink.read_text(encoding="utf-8") == FEDORA_STACKER_VALUEERROR


def test_sidecar_preserves_stderr_the_excerpt_would_truncate(tmp_path: Path) -> None:
    long_stderr = "x" * (STDERR_EXCERPT_CHARS * 3)
    sink = tmp_path / "stderr" / "d__p.stderr.txt"
    _write_stderr_sidecar(sink, long_stderr)
    assert len(sink.read_text(encoding="utf-8")) == len(long_stderr)


# --- table rendering --------------------------------------------------------


def test_every_status_renders_a_cell() -> None:
    """A status with no cell silently rendered as n/a, hiding real failures."""
    unmapped = set(PluginStatus.__args__) - {"ok"} - set(_STATUS_CELLS)
    assert not unmapped


def test_stack_failure_renders_distinctly_from_a_crash() -> None:
    """Rendering a stacker bug as a crash overstates the profile's shortfall."""
    assert _status_cell(_run("stack_fail")) != _status_cell(_run("crash"))


def test_ok_cell_shows_the_row_count() -> None:
    assert _status_cell(_run("ok", row_count=102)) == "102"


# --- failure inventory ------------------------------------------------------


def _run(
    status: PluginStatus,
    *,
    plugin: str = "linux.sockstat.Sockstat",
    row_count: int = 0,
    failure_detail: str = "",
) -> PluginRun:
    return PluginRun(
        plugin=plugin,
        row_count=row_count,
        returncode=0 if status == "ok" else 1,
        stderr="",
        elapsed_s=1.0,
        status=status,
        failure_detail=failure_detail,
    )


def _result(dump_id: str, *runs: PluginRun) -> DumpResult:
    return DumpResult(
        dump_id=dump_id,
        dump_path=f"/dumps/{dump_id}.lime",
        architecture="arm64",
        kernel_version="6.1.0",
        isf_path=f"/dumps/{dump_id}.isf.json",
        plugin_runs=runs,
    )


def test_successful_runs_are_absent_from_the_inventory() -> None:
    grouped = summarise_failures([_result("d", _run("ok", row_count=5))])
    assert grouped == {}


def test_failures_are_grouped_by_class_with_their_cause() -> None:
    grouped = summarise_failures([
        _result(
            "debian-12-arm64",
            _run("symbol_fail", failure_detail="socket_file_ops"),
            _run("stack_fail", plugin="linux.pslist.PsList",
                 failure_detail="ValueError"),
        ),
    ])
    assert grouped == {
        "stack_fail": ["debian-12-arm64 | pslist | ValueError"],
        "symbol_fail": ["debian-12-arm64 | sockstat | socket_file_ops"],
    }


def test_missing_cause_is_stated_rather_than_left_blank() -> None:
    grouped = summarise_failures([_result("d", _run("crash"))])
    assert grouped["crash"] == ["d | sockstat | cause not extracted"]


def test_inventory_names_every_failing_cell() -> None:
    markdown = emit_failure_inventory([
        _result("debian-12-arm64",
                _run("symbol_fail", failure_detail="socket_file_ops")),
        _result("fedora-40-aarch64",
                _run("stack_fail", plugin="linux.pslist.PsList",
                     failure_detail="ValueError")),
    ])
    assert "socket_file_ops" in markdown
    assert "fedora-40-aarch64" in markdown
    assert "2 of 2 run(s) did not return rows" in markdown


# --- discover_dumps ----------------------------------------------------------
#
# This function selects the entire evaluation corpus and had no test coverage of
# any kind until 2026-07-31, which is how an emulator snapshot stayed in the
# corpus for three months. These run against tmp_path, so they need no dumps.


def _seed_dump(directory: Path, stem: str, *, ext: str = ".lime",
               with_isf: bool = True, arch: str = "x86_64") -> Path:
    """Write a minimal dump + sibling ISF + meta triple into *directory*.

    ``acquisition_tool`` is a real one so seeded dumps do not trip the
    discovery-time physical-acquisition warning.
    """
    dump = directory / f"{stem}{ext}"
    dump.write_bytes(b"\0" * 16)
    if with_isf:
        isf_file(directory, f"{stem}.isf.json")
    (directory / f"{stem}.meta.json").write_text(
        json.dumps({
            "architecture": arch,
            "kernel_version": "6.1.0-test",
            "acquisition_tool": "lime",
        })
    )
    return dump


def test_discover_dumps_finds_both_lime_and_raw(tmp_path: Path) -> None:
    """The glob is format-based: a container and a headerless image both count.

    The `.raw` branch exists for headerless images and must keep working -- R8's
    physical Android capture is expected to be raw.
    """
    _seed_dump(tmp_path, "container-dump")
    _seed_dump(tmp_path, "headerless-dump", ext=".raw", arch="arm64")

    found = {e.dump_id: e for e in discover_dumps(tmp_path)}

    assert set(found) == {"container-dump", "headerless-dump"}
    assert found["headerless-dump"].dump_path.suffix == ".raw"
    assert found["headerless-dump"].architecture == "arm64"


def test_discover_dumps_skips_a_dump_with_no_sibling_isf(tmp_path: Path) -> None:
    """No ISF means no comparison, so the dump must not enter the corpus."""
    _seed_dump(tmp_path, "paired-dump")
    _seed_dump(tmp_path, "unpaired-dump", with_isf=False)

    assert [e.dump_id for e in discover_dumps(tmp_path)] == ["paired-dump"]


def test_discover_dumps_strips_the_legacy_lime_stem_suffix(tmp_path: Path) -> None:
    """`name_lime.lime` pairs with `name.isf.json`, not `name_lime.isf.json`.

    Two corpus dumps use this legacy naming; the stem-stripping branch is what
    lets them find their ISF.
    """
    # Seed on the base stem, then move only the dump to the legacy `_lime` name,
    # which is exactly how the two real corpus dumps are laid out: ISF and meta
    # on the base stem, dump on the `_lime` stem.
    stem = "ubuntu-22.04-x86_5.15.0-173-generic"
    _seed_dump(tmp_path, stem).rename(tmp_path / f"{stem}_lime.lime")

    found = discover_dumps(tmp_path)

    assert len(found) == 1
    assert found[0].dump_id == "ubuntu-22.04-x86_5.15.0-173-generic"
    assert found[0].isf_path.name == "ubuntu-22.04-x86_5.15.0-173-generic.isf.json"


# --- ISF provenance ----------------------------------------------------------
#
# `coverage_staleness` decides whether a cached report still describes the ISFs on
# disk by comparing this digest. Without it the check falls back to mtime
# ordering, which a Zenodo download or a `cp` without `-p` defeats.


def test_evaluate_dump_records_the_digest_of_the_isf_it_measured(
    tmp_path: Path,
) -> None:
    """No plugins are run: the point is the provenance the row carries."""
    _seed_dump(tmp_path, "hashed-dump")
    entry = discover_dumps(tmp_path)[0]

    result = evaluate_dump(entry, [], timeout=1)

    expected = hashlib.sha256(entry.isf_path.read_bytes()).hexdigest()
    assert result.isf_sha256 == expected


def test_a_dump_result_defaults_to_no_recorded_digest() -> None:
    """Artifacts written before the field exist and must keep deserialising."""
    result = DumpResult(
        dump_id="legacy",
        dump_path="legacy.lime",
        architecture="x86_64",
        kernel_version="6.1.0-test",
        isf_path="legacy.isf.json",
        plugin_runs=(),
    )

    assert result.isf_sha256 == ""


# --- Vol3 identifier cache ---------------------------------------------------
#
# See `run_plugin_coverage._VOL3_IDENTIFIER_CACHE` for why only this cache is
# cleared. Clearing the wrong filename is invisible -- the run still completes,
# it just may resolve a banner to another arm's profile -- so these tests pin the
# behaviour rather than the name.


@pytest.fixture
def vol3_cache_dir(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> Path:
    """Redirect Vol3's cache to a staged temp dir and return it."""
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    cache_dir = tmp_path / ".cache" / "volatility3"
    cache_dir.mkdir(parents=True)
    return cache_dir


def test_cache_dir_is_the_home_cache_when_xdg_is_unset(
    vol3_cache_dir: Path,
) -> None:
    assert _vol3_cache_dirs() == [vol3_cache_dir]


def test_xdg_cache_home_adds_a_dir_without_dropping_the_arm64_forks_path(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, vol3_cache_dir: Path,
) -> None:
    """The ARM64 fork hardcodes ~/.cache, so XDG must add rather than replace."""
    xdg = tmp_path / "xdg"
    monkeypatch.setenv("XDG_CACHE_HOME", str(xdg))

    assert _vol3_cache_dirs() == sorted([xdg / "volatility3", vol3_cache_dir])


def test_duplicate_cache_roots_are_visited_once(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, vol3_cache_dir: Path,
) -> None:
    """XDG_CACHE_HOME pointing at ~/.cache must not yield the same dir twice."""
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / ".cache"))

    assert _vol3_cache_dirs() == [vol3_cache_dir]


def test_clear_removes_the_identifier_cache_and_its_sqlite_siblings(
    vol3_cache_dir: Path,
) -> None:
    """The name is `identifier.cache`, per `constants.IDENTIFIERS_FILENAME`.

    The previous implementation unlinked `identifier_cache.sqlite3`, which
    Volatility has never written, so it was a silent no-op on every run.
    """
    for name in ("identifier.cache", "identifier.cache-journal",
                 "identifier.cache-wal"):
        (vol3_cache_dir / name).write_bytes(b"x")

    _clear_vol3_cache()

    assert list(vol3_cache_dir.iterdir()) == []


def test_clear_leaves_the_content_addressed_schema_cache_alone(
    vol3_cache_dir: Path,
) -> None:
    """`valid_isf.hashcache` is keyed by ISF content hash, so it cannot go stale.

    Removing it cannot change a result and costs a schema revalidation per
    profile, so it is deliberately out of scope.
    """
    hashcache = vol3_cache_dir / "valid_isf.hashcache"
    hashcache.write_text("{}", encoding="utf-8")

    _clear_vol3_cache()

    assert hashcache.exists()


def test_clear_is_silent_when_no_cache_exists(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """A first run has no cache directory at all; that must not raise."""
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))

    _clear_vol3_cache()
