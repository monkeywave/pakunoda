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
    ARM64_VOL3_PATH,
    PATH_VOL_LABEL,
    PLUGINS,
    STDERR_EXCERPT_CHARS,
    X86_64_VOL3_PATH,
    DumpResult,
    PluginRun,
    PluginStatus,
    _clear_vol3_cache,
    _short_plugin_name,
    _status_cell,
    _vol3_cache_dirs,
    _write_stderr_sidecar,
    classify_failure,
    contract_plugins,
    coverage_counts,
    discover_dumps,
    discover_ground_truth,
    emit_failure_inventory,
    emit_latex_table,
    evaluate_dump,
    gt_agreement,
    normalise_vol3_override,
    resolve_vol3_path,
    summarise_failures,
    vol3_label,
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
    assert classify_failure("RuntimeError: boom\nDeprecationWarning: later line") == (
        "crash",
        "RuntimeError",
    )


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
    r"""Wrapped in ``\num{}``: the house style puts every table number in siunitx."""
    assert _status_cell(_run("ok", row_count=102)) == r"\num{102}"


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
    grouped = summarise_failures(
        [
            _result(
                "debian-12-arm64",
                _run("symbol_fail", failure_detail="socket_file_ops"),
                _run("stack_fail", plugin="linux.pslist.PsList", failure_detail="ValueError"),
            ),
        ]
    )
    assert grouped == {
        "stack_fail": ["debian-12-arm64 | pslist | ValueError"],
        "symbol_fail": ["debian-12-arm64 | sockstat | socket_file_ops"],
    }


def test_missing_cause_is_stated_rather_than_left_blank() -> None:
    grouped = summarise_failures([_result("d", _run("crash"))])
    assert grouped["crash"] == ["d | sockstat | cause not extracted"]


def test_inventory_names_every_failing_cell() -> None:
    markdown = emit_failure_inventory(
        [
            _result("debian-12-arm64", _run("symbol_fail", failure_detail="socket_file_ops")),
            _result(
                "fedora-40-aarch64",
                _run("stack_fail", plugin="linux.pslist.PsList", failure_detail="ValueError"),
            ),
        ]
    )
    assert "socket_file_ops" in markdown
    assert "fedora-40-aarch64" in markdown
    assert "2 of 2 run(s) did not return rows" in markdown


# --- discover_dumps ----------------------------------------------------------
#
# This function selects the entire evaluation corpus and had no test coverage of
# any kind until 2026-07-31, which is how an emulator snapshot stayed in the
# corpus for three months. These run against tmp_path, so they need no dumps.


def _seed_dump(
    directory: Path, stem: str, *, ext: str = ".lime", with_isf: bool = True, arch: str = "x86_64"
) -> Path:
    """Write a minimal dump + sibling ISF + meta triple into *directory*.

    ``acquisition_tool`` is a real one so seeded dumps do not trip the
    discovery-time physical-acquisition warning.
    """
    dump = directory / f"{stem}{ext}"
    dump.write_bytes(b"\0" * 16)
    if with_isf:
        isf_file(directory, f"{stem}.isf.json")
    (directory / f"{stem}.meta.json").write_text(
        json.dumps(
            {
                "architecture": arch,
                "kernel_version": "6.1.0-test",
                "acquisition_tool": "lime",
            }
        )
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
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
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
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    vol3_cache_dir: Path,
) -> None:
    """The ARM64 fork hardcodes ~/.cache, so XDG must add rather than replace."""
    xdg = tmp_path / "xdg"
    monkeypatch.setenv("XDG_CACHE_HOME", str(xdg))

    assert _vol3_cache_dirs() == sorted([xdg / "volatility3", vol3_cache_dir])


def test_duplicate_cache_roots_are_visited_once(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    vol3_cache_dir: Path,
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
    for name in ("identifier.cache", "identifier.cache-journal", "identifier.cache-wal"):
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
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """A first run has no cache directory at all; that must not raise."""
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))

    _clear_vol3_cache()


# --- Contract-derived plugin set --------------------------------------------
#
# The harness measured eight plugins while `vol3_contract` described thirty.
# Deriving the list means a plugin gaining a contract gains a column.


def test_plugins_come_from_the_vol3_contract() -> None:
    from pakunoda.core.vol3_contract import PLUGIN_CONTRACTS

    assert set(PLUGINS) <= set(PLUGIN_CONTRACTS)
    assert contract_plugins() == PLUGINS


def test_framework_pseudo_contracts_are_not_columns() -> None:
    """`LinuxKernelIntermedSymbols` and `LinuxStacker` are not runnable plugins."""
    assert not [p for p in PLUGINS if p.startswith("volatility3.")]
    assert all(p.startswith("linux.") for p in PLUGINS)


def test_the_historical_eight_plugins_are_still_measured() -> None:
    """Extending the set must not silently drop a column the paper already cites."""
    historical = {
        "linux.pslist.PsList",
        "linux.pstree.PsTree",
        "linux.lsmod.Lsmod",
        "linux.bash.Bash",
        "linux.sockstat.Sockstat",
        "linux.mountinfo.MountInfo",
        "linux.lsof.Lsof",
        "linux.check_modules.Check_modules",
    }
    assert historical <= set(PLUGINS)


def test_subpackaged_plugins_get_distinct_column_headers() -> None:
    """Both `linux.tracing` plugins had the same header under the old rule."""
    assert _short_plugin_name("linux.tracing.ftrace.CheckFtrace") == "tracing.ftrace"
    assert _short_plugin_name("linux.tracing.tracepoints.CheckTracepoints") == "tracing.tracepoints"
    assert len({_short_plugin_name(p) for p in PLUGINS}) == len(PLUGINS)


# --- producer_gate / plugin_absent ------------------------------------------

#: `hidden_modules` on a Pakunoda profile. Volatility's CLI wraps it as a
#: symbol-related issue even though no symbol was ever consulted.
HIDDEN_MODULES_PRODUCER_GATE = """Volatility experienced a symbol-related issue:
Invalid symbol table, please ensure the ISF table produced by dwarf2json was \
created with version 0.8.0 or later

No further results will be produced"""

#: `kmsg`'s older wording, gating on a different version.
KMSG_PRODUCER_GATE = (
    "Invalid symbol table, please ensure the ISF table produced by dwarf2json "
    "was produced using a version > 0.4.1"
)

#: argparse in the ARM64 fork, which ships no `linux.boottime`.
BOOTTIME_ABSENT = (
    "volatility: error: argument plugin: invalid choice linux.boottime.Boottime "
    "(choose from banners.Banners, linux.bash.Bash, linux.pslist.PsList)"
)


def test_producer_gate_is_not_reported_as_a_profile_defect() -> None:
    """The gate reads producer metadata, never a symbol, so it is its own class."""
    assert classify_failure(HIDDEN_MODULES_PRODUCER_GATE) == (
        "producer_gate",
        "dwarf2json >= 0.8.0",
    )


def test_producer_gate_records_the_version_each_plugin_demands() -> None:
    assert classify_failure(KMSG_PRODUCER_GATE) == (
        "producer_gate",
        "dwarf2json >= 0.4.1",
    )


def test_an_absent_plugin_is_a_property_of_the_checkout() -> None:
    """The ARM64 fork ships half the contract's plugins; that is not an ISF defect."""
    status, cause = classify_failure(BOOTTIME_ABSENT)
    assert status == "plugin_absent"
    assert "checkout" in cause


def test_absent_plugin_wins_over_every_other_marker() -> None:
    """No plugin ran, so nothing downstream can have failed."""
    combined = SOCKSTAT_UNKNOWN_SYMBOL + "\n" + BOOTTIME_ABSENT
    assert classify_failure(combined)[0] == "plugin_absent"


def test_absent_plugins_leave_the_coverage_denominator() -> None:
    """Scoring them as failures charges a fork's age to the reconstruction."""
    results = [
        _result(
            "arm64-dump",
            _run("ok", row_count=7),
            _run("plugin_absent", plugin="linux.boottime.Boottime"),
        )
    ]

    assert coverage_counts(results) == (1, 1, 1)


def test_new_classes_render_distinctly_in_the_table() -> None:
    cells = {
        _status_cell(_run(status))
        for status in ("crash", "stack_fail", "producer_gate", "plugin_absent")
    }
    assert len(cells) == 4


# --- Vol3 checkout selection -------------------------------------------------


@pytest.mark.parametrize("arch", ["arm64", "aarch64"])
def test_both_aarch64_spellings_select_the_arm64_checkout(arch: str) -> None:
    """One corpus dump is labelled `aarch64`; matching only `arm64` sent it to
    the x86_64 checkout, which has no AArch64 translation layer at all."""
    resolved = resolve_vol3_path(arch)
    if resolved is None:
        pytest.skip("no Vol3 checkout available on this machine")
    assert resolved == ARM64_VOL3_PATH


def test_an_override_replaces_the_per_architecture_default() -> None:
    override = Path("/checkouts/volatility3-working_but_old/vol.py")
    assert resolve_vol3_path("arm64", override) == override
    assert resolve_vol3_path("x86_64", override) == override


def test_the_checkout_label_names_the_directory_holding_vol_py() -> None:
    assert vol3_label(Path("/c/volatility3-working_but_old/vol.py")) == (
        "volatility3-working_but_old"
    )
    assert vol3_label(None) == PATH_VOL_LABEL
    assert vol3_label(X86_64_VOL3_PATH) != vol3_label(ARM64_VOL3_PATH)


def test_an_override_may_name_the_checkout_directory(tmp_path: Path) -> None:
    checkout = tmp_path / "volatility3-fork"
    checkout.mkdir()
    assert normalise_vol3_override(checkout) == checkout / "vol.py"


def test_an_override_may_name_vol_py_directly(tmp_path: Path) -> None:
    vol_py = tmp_path / "vol.py"
    vol_py.write_text("", encoding="utf-8")
    assert normalise_vol3_override(vol_py) == vol_py


def test_evaluate_dump_records_the_checkout_that_measured_it(
    tmp_path: Path,
) -> None:
    """A row's numbers are only reproducible alongside the checkout behind them."""
    _seed_dump(tmp_path, "attributed-dump")
    entry = discover_dumps(tmp_path)[0]
    override = tmp_path / "volatility3-fork" / "vol.py"

    result = evaluate_dump(entry, [], timeout=1, vol3_override=override)

    assert result.vol3_path == str(override)


# --- Ground-truth pairing ----------------------------------------------------
#
# "Identical to ground truth" is a far stronger claim than "did not crash", so
# the reference arm has to actually be ground truth. Both gates read the file's
# contents: two donor-path outputs carry a donor's whole `dwarf2json` producer
# block, and one `.gt.isf.json` is an aarch64 profile with an x86-looking name.

_AARCH64_SYMBOLS = {"kimage_voffset": {"address": 1}}
_X86_64_SYMBOLS = {"phys_base": {"address": 1}}


def _seed_gt_isf(
    directory: Path,
    stem: str,
    *,
    producer: dict[str, object] | None = None,
    symbols: dict[str, object] | None = None,
) -> Path:
    path = directory / f"{stem}.gt.isf.json"
    path.write_text(
        json.dumps(
            {
                "metadata": {"producer": producer or {"name": "dwarf2json"}},
                "symbols": symbols if symbols is not None else _X86_64_SYMBOLS,
            }
        ),
        encoding="utf-8",
    )
    return path


def test_a_verified_dwarf2json_profile_is_accepted(tmp_path: Path) -> None:
    _seed_dump(tmp_path, "paired")
    _seed_gt_isf(tmp_path, "paired")

    accepted = discover_ground_truth(tmp_path, discover_dumps(tmp_path))

    assert [e.dump_id for e in accepted] == ["paired"]
    assert accepted[0].isf_path.name == "paired.gt.isf.json"


def test_a_donor_path_output_is_not_ground_truth(tmp_path: Path) -> None:
    """`producer.name == "dwarf2json"` is inherited, so it cannot be the test."""
    _seed_dump(tmp_path, "donor-output")
    _seed_gt_isf(
        tmp_path,
        "donor-output",
        producer={"name": "dwarf2json", "donor_profile": "ubuntu-18.04"},
    )

    assert discover_ground_truth(tmp_path, discover_dumps(tmp_path)) == []


def test_an_architecture_mismatch_is_refused(tmp_path: Path) -> None:
    """One `.gt.isf.json` is aarch64 despite an x86-looking filename."""
    _seed_dump(tmp_path, "mislabelled", arch="x86_64")
    _seed_gt_isf(tmp_path, "mislabelled", symbols=_AARCH64_SYMBOLS)

    assert discover_ground_truth(tmp_path, discover_dumps(tmp_path)) == []


def test_the_two_aarch64_spellings_are_not_a_mismatch(tmp_path: Path) -> None:
    """The meta says `arm64`, the profile's symbols say `aarch64`; same machine."""
    _seed_dump(tmp_path, "arm-dump", arch="arm64")
    _seed_gt_isf(tmp_path, "arm-dump", symbols=_AARCH64_SYMBOLS)

    assert len(discover_ground_truth(tmp_path, discover_dumps(tmp_path))) == 1


def test_a_dump_with_no_ground_truth_is_simply_absent(tmp_path: Path) -> None:
    _seed_dump(tmp_path, "unpaired")

    assert discover_ground_truth(tmp_path, discover_dumps(tmp_path)) == []


# --- Ground-truth column -----------------------------------------------------


class _Cell:
    def __init__(self, verdict: str) -> None:
        self.verdict = verdict


class _Comparison:
    def __init__(self, dump_id: str, verdicts: list[str]) -> None:
        self.dump_id = dump_id
        self.cells = tuple(_Cell(v) for v in verdicts)


def test_agreement_counts_cells_where_both_arms_reached_the_same_verdict() -> None:
    """A cell dwarf2json also fails is a Vol3 limitation, not an ISF defect."""
    comparisons = [
        _Comparison("arm64-dump", ["both_ok", "both_fail", "pak_only", "gt_only"]),
    ]

    assert gt_agreement(comparisons) == {"arm64-dump": (2, 4)}


def test_the_table_gains_a_ground_truth_column_only_when_one_was_measured() -> None:
    results = [_result("d", _run("ok", row_count=42))]
    plugins = ["linux.sockstat.Sockstat"]

    without = emit_latex_table(results, plugins)
    with_gt = emit_latex_table(results, plugins, {"d": (31, 31)})

    assert r"\textbf{vs GT}" not in without
    assert r"\textbf{vs GT}" in with_gt
    assert r"\num{31}/\num{31}" in with_gt


def test_a_dump_without_ground_truth_reads_n_a_not_zero() -> None:
    """A missing reference is not a disagreement and must not score as one."""
    table = emit_latex_table(
        [_result("paired", _run("ok", row_count=1)), _result("unpaired", _run("ok", row_count=1))],
        ["linux.sockstat.Sockstat"],
        {"paired": (8, 8)},
    )

    assert r"unpaired & \num{1} & \textit{n/a}" in table


def test_the_table_uses_booktabs_without_vertical_rules() -> None:
    table = emit_latex_table([_result("d", _run("ok", row_count=1))], ["linux.sockstat.Sockstat"])

    assert r"\toprule" in table and r"\bottomrule" in table
    assert r"\label{tab:plugin-coverage}" in table
    assert "|" not in table.split(r"\begin{tabular}")[1].split("}")[0]


def test_absent_plugins_leave_the_per_plugin_summary_denominator() -> None:
    """A plugin no checkout ships reads 0/0, never 0/N."""
    table = emit_latex_table(
        [_result("d", _run("plugin_absent", plugin="linux.boottime.Boottime"))],
        ["linux.boottime.Boottime"],
    )

    assert r"\num{0}/\num{0}" in table


def test_a_custom_ground_truth_suffix_is_honoured(tmp_path: Path) -> None:
    """`--gt-isf-suffix` selects the file; the content gates still decide.

    The provenance helper enforces its own `.gt.isf.json` filename unless told
    the caller chose the file explicitly, which silently rejected every
    candidate under any other suffix and blamed it on provenance.
    """
    _seed_dump(tmp_path, "custom-suffix")
    (tmp_path / "custom-suffix.vendor.isf.json").write_text(
        json.dumps(
            {
                "metadata": {"producer": {"name": "dwarf2json"}},
                "symbols": _X86_64_SYMBOLS,
            }
        ),
        encoding="utf-8",
    )

    accepted = discover_ground_truth(
        tmp_path,
        discover_dumps(tmp_path),
        isf_suffix=".vendor.isf.json",
    )

    assert [e.isf_path.name for e in accepted] == ["custom-suffix.vendor.isf.json"]


def test_a_custom_suffix_does_not_waive_the_provenance_gate(tmp_path: Path) -> None:
    """Naming a file says where it is, not what produced it."""
    _seed_dump(tmp_path, "custom-donor")
    (tmp_path / "custom-donor.vendor.isf.json").write_text(
        json.dumps(
            {
                "metadata": {
                    "producer": {"name": "dwarf2json", "profile_mode": "donor"},
                },
                "symbols": _X86_64_SYMBOLS,
            }
        ),
        encoding="utf-8",
    )

    assert (
        discover_ground_truth(
            tmp_path,
            discover_dumps(tmp_path),
            isf_suffix=".vendor.isf.json",
        )
        == []
    )


def test_a_two_component_plugin_path_keeps_its_short_name() -> None:
    """`banners.Banners` shortens to `banners`, not to the whole dotted path."""
    assert _short_plugin_name("banners.Banners") == "banners"
