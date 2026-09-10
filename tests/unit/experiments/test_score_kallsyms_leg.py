"""Tests for experiments/score_kallsyms_leg.py.

This scorer exists because a mismeasurement invented a defect that was never
there: the roadmap item describing the i386 kallsyms leg as decoding 87 % of its
addresses wrong was a hand-run raw-equality count against a *sibling build* of
the kernel, which is an oracle no translation relates to the image at all.  The
script is that measurement done properly -- frame-aware, and gated on whether
the oracle may be scored against in the first place.  An untested scorer is how
the next phantom gets in, and until now this module had no tests and sat outside
all three CI gates: coverage (``source = ["pakunoda"]`` is a package name, so
``experiments/`` never enters the data file), ruff and mypy (both scoped to
``src/`` and ``tests/``).

What is pinned below is the composition, not the parts: the real
`system_map.load_system_map` reads a miniature ``System.map`` written into
``tmp_path``, and the real `oracle_frame` helpers do the alignment and the
verdict, so a change in either that would move a published corpus figure fails
here rather than in a hand count.

`scan_kallsyms` is *not* tested: it drives `KallsymsScanner` over a real image,
so a test of it would pin the content of a multi-gigabyte dump this suite does
not carry -- ``tests/unit/scanners/test_kallsyms_scanner.py`` covers the scanner itself.
`run_witness` and `main` are covered only through a fake `MemoryDump` and a
faked scan respectively, which is enough for the arithmetic and the gating they
add and deliberately not a claim about either against a real image.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from oracle_frame import FUNCTION_ENTRY_PATTERNS
from score_kallsyms_leg import (
    TEXT_LETTERS,
    WITNESS_SAMPLE,
    _print_report,
    _require_arch,
    _sample,
    _witness_translation,
    disagreeing_text_symbols,
    main,
    parse_args,
    run_witness,
    score,
)
from system_map import SystemMap, load_system_map

#: A miniature link-time ``System.map``: seven text symbols, two data ones and
#: the absolute per-CPU constant whose address neither producer slides.
LINK_MAP_TEXT = """\
c0100000 T _stext
c0100100 T sched_init
c0100200 t local_helper
c0200000 D init_task
c0200100 b some_bss
c0300000 R rodata_thing
c0300100 T do_exit
c0300200 T do_fork
00001000 A per_cpu_gdt
"""

#: The Debian 4.19.0-12-686 slide, and the one measured in the module docstring.
SLIDE = 0x4000000

#: An architecture the registry publishes a default linear-map base for, and one
#: it genuinely does not -- checked against `list_archs`, not assumed.
ARCH_WITH_BASE = "x86_32"
ARCH_WITHOUT_BASE = "arm32"
X86_32_LINEAR_MAP_BASE = 0xC0000000


def _write_map(tmp_path: Path, text: str, name: str = "System.map-test") -> SystemMap:
    """Parse *text* as a ``System.map`` through the real loader."""
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return load_system_map(path)


@pytest.fixture()
def link_map(tmp_path: Path) -> SystemMap:
    return _write_map(tmp_path, LINK_MAP_TEXT)


def _one_address_each(gt: SystemMap) -> dict[str, int]:
    """The map's canonical address per name, which is a perfect raw pairing."""
    return {name: addresses[0] for name, addresses in gt.addresses_by_name.items()}


def _slid(gt: SystemMap, slide: int, *, skip: tuple[str, ...] = ()) -> dict[str, int]:
    """The same kernel read out of a boot slid by *slide*, except for *skip*."""
    return {
        name: address + (0 if name in skip else slide)
        for name, address in _one_address_each(gt).items()
    }


def _sibling_build(gt: SystemMap) -> dict[str, int]:
    """A pairing no single translation relates: a leading run agrees, then drift.

    The victoria shape in miniature -- two names still at delta 0 and every
    later one displaced by its own amount, because functions grew and shrank
    between the two builds.
    """
    drifted: dict[str, int] = {}
    for index, (name, address) in enumerate(sorted(_one_address_each(gt).items())):
        drifted[name] = address + (0 if index < 2 else 0x10 * index)
    return drifted


# ---------------------------------------------------------------------------
# The architecture gate
# ---------------------------------------------------------------------------


def test_a_known_architecture_resolves_to_its_definition() -> None:
    assert _require_arch(ARCH_WITH_BASE).name == ARCH_WITH_BASE


def test_an_unknown_architecture_fails_loudly_rather_than_substituting_one() -> None:
    """``argparse`` already restricts the flag, so a miss here is a registry bug."""
    with pytest.raises(SystemExit, match="unknown architecture"):
        _require_arch("no_such_arch")


def test_an_override_translation_is_used_verbatim() -> None:
    assert _witness_translation(ARCH_WITHOUT_BASE, 0x1234) == 0x1234


def test_a_zero_override_is_honoured_rather_than_read_as_absent() -> None:
    """``0`` is a legitimate constant and must not fall through to the default."""
    assert _witness_translation(ARCH_WITH_BASE, 0) == 0


def test_the_registry_default_supplies_the_translation_when_no_override_is_given() -> None:
    assert _witness_translation(ARCH_WITH_BASE, None) == X86_32_LINEAR_MAP_BASE


def test_an_architecture_without_a_default_base_refuses_rather_than_guessing() -> None:
    """An unmapped constant destroys the sample; a wrong one only shifts it."""
    assert _require_arch(ARCH_WITHOUT_BASE).default_linear_map_base() is None
    with pytest.raises(SystemExit, match="publishes no default linear-map base"):
        _witness_translation(ARCH_WITHOUT_BASE, None)


# ---------------------------------------------------------------------------
# Scoring one pairing
# ---------------------------------------------------------------------------

#: Every key `score` returns.  Pinned as a set because `main` splices the dict
#: straight into its report and `_print_report` reads all of them by name.
SCORE_KEYS = frozenset(
    {
        "pakunoda_symbols",
        "ground_truth_names",
        "shared",
        "raw_exact",
        "raw_agreement",
        "exact_in_frame",
        "agreement_in_frame",
        "frame",
        "oracle",
    }
)


def test_score_returns_exactly_the_documented_keys(link_map: SystemMap) -> None:
    assert frozenset(score(_one_address_each(link_map), link_map)) == SCORE_KEYS


def test_a_slid_pairing_scores_zero_raw_and_total_in_frame(link_map: SystemMap) -> None:
    """The CentOS 7 / Debian 4.19 finding: raw equality measures only the slide."""
    scored = score(_slid(link_map, SLIDE), link_map)
    assert scored["shared"] == 9
    assert scored["ground_truth_names"] == 9
    assert scored["raw_exact"] == 0
    assert scored["raw_agreement"] == 0.0
    assert scored["exact_in_frame"] == 9
    assert scored["agreement_in_frame"] == 1.0
    assert scored["frame"]["delta"] == SLIDE
    assert scored["oracle"]["usable"] is True
    assert scored["oracle"]["reason"] is None


def test_the_section_relative_class_stays_apart_from_the_slide(link_map: SystemMap) -> None:
    """CentOS 7's per-CPU symbols: at delta 0 while the image sits at +0x26e00000."""
    scored = score(_slid(link_map, SLIDE, skip=("per_cpu_gdt",)), link_map)
    assert scored["raw_exact"] == 1  # the one symbol that did not move
    assert scored["exact_in_frame"] == 8
    assert scored["agreement_in_frame"] == round(8 / 9, 4)
    assert scored["frame"]["zero_names"] == 1
    assert scored["frame"]["translation_cover"] == 1.0
    assert scored["oracle"]["usable"] is True


def test_an_exactly_right_raw_pairing_scores_one_both_ways(link_map: SystemMap) -> None:
    """A reconstruction already in the link frame must not be charged a slide."""
    scored = score(_one_address_each(link_map), link_map)
    assert scored["shared"] == scored["raw_exact"] == 9
    assert scored["raw_agreement"] == 1.0
    assert scored["exact_in_frame"] == 9
    assert scored["agreement_in_frame"] == 1.0
    assert scored["frame"]["delta"] == 0
    assert scored["oracle"]["usable"] is True


def test_a_sibling_build_pairing_is_refused_rather_than_scored(link_map: SystemMap) -> None:
    """The i386 phantom: both figures are reported, neither may be quoted."""
    scored = score(_sibling_build(link_map), link_map)
    assert scored["shared"] == 9
    assert scored["raw_exact"] == 2
    assert scored["raw_agreement"] == round(2 / 9, 4)
    assert scored["exact_in_frame"] == 2
    assert scored["agreement_in_frame"] == round(2 / 9, 4)
    assert scored["frame"]["classes"] == 8
    assert scored["oracle"]["usable"] is False
    assert "no single translation" in scored["oracle"]["reason"]


def test_both_figures_are_reported_whatever_the_verdict(link_map: SystemMap) -> None:
    """The pair is the finding; the verdict governs only what may be quoted."""
    refused = score(_sibling_build(link_map), link_map)
    usable = score(_slid(link_map, SLIDE), link_map)
    for scored in (refused, usable):
        assert isinstance(scored["raw_agreement"], float)
        assert isinstance(scored["agreement_in_frame"], float)


def test_names_only_the_reconstruction_carries_are_not_shared(link_map: SystemMap) -> None:
    pak = _one_address_each(link_map) | {"module_only_symbol": 0xF0000000}
    scored = score(pak, link_map)
    assert scored["pakunoda_symbols"] == 10
    assert scored["shared"] == 9


def test_an_empty_reconstruction_scores_zero_and_keeps_the_oracle_usable(
    link_map: SystemMap,
) -> None:
    """A run that emitted nothing earned its zero; that is not the oracle's fault."""
    scored = score({}, link_map)
    assert (scored["shared"], scored["raw_exact"], scored["raw_agreement"]) == (0, 0, 0.0)
    assert scored["oracle"]["usable"] is True


def test_a_repeated_name_counts_as_correct_at_any_of_its_addresses(tmp_path: Path) -> None:
    """The linker emitted it three times, so three answers are right."""
    gt = _write_map(tmp_path, "c0100010 t local_helper\nc0200000 t local_helper\n")
    assert score({"local_helper": 0xC0200000}, gt)["raw_exact"] == 1


# ---------------------------------------------------------------------------
# Selecting the symbols the content witness reads
# ---------------------------------------------------------------------------

#: A map whose hazards are the three filters `disagreeing_text_symbols` applies:
#: a repeated name, a data symbol, and a name the reconstruction gets right.
WITNESS_MAP_TEXT = """\
c0100000 T aa_first
c0100100 T do_exit
c0100200 t local_helper
c0200000 t local_helper
c0200100 T agreeing_fn
c0300000 D init_task
c0300100 T do_fork
c0400000 T zz_last
"""


@pytest.fixture()
def witness_map(tmp_path: Path) -> SystemMap:
    return _write_map(tmp_path, WITNESS_MAP_TEXT, name="System.map-witness")


def test_text_letters_are_the_documented_set() -> None:
    """Weak text (``W``/``w``) counts: it is still a function with a prologue."""
    assert sorted(TEXT_LETTERS) == ["T", "W", "t", "w"]


def test_only_disagreeing_single_addressed_text_symbols_are_selected(
    witness_map: SystemMap,
) -> None:
    """All three filters at once, and the stable order the sample depends on."""
    pak = {
        "zz_last": 0xD0400000,  # T, disagrees            -> selected
        "do_exit": 0xD0100100,  # T, disagrees            -> selected
        "aa_first": 0xD0100000,  # w, disagrees           -> selected
        "do_fork": 0xD0300100,  # W, disagrees            -> selected
        "init_task": 0xD0300000,  # D: not a text letter  -> filtered
        "local_helper": 0xD0100200,  # two map addresses  -> filtered
        "agreeing_fn": 0xC0200100,  # agrees              -> filtered
        "module_only": 0xF0000000,  # absent from the map -> filtered
    }
    types = {
        "zz_last": "T",
        "do_exit": "T",
        "aa_first": "w",
        "do_fork": "W",
        "init_task": "D",
        "local_helper": "t",
        "agreeing_fn": "T",
        "module_only": "T",
    }
    selected = disagreeing_text_symbols(pak, types, witness_map)
    assert selected == ["aa_first", "do_exit", "do_fork", "zz_last"]
    # Sorted, not insertion-ordered: the sample below spreads over this list and
    # would otherwise depend on dict order.
    assert selected != list(pak)[:4]


def test_a_symbol_with_no_recorded_type_is_not_selected(witness_map: SystemMap) -> None:
    """A missing letter reads as "not text", never as text by default."""
    assert disagreeing_text_symbols({"do_exit": 0xD0100100}, {}, witness_map) == []


def test_nothing_is_selected_when_the_two_sides_agree(witness_map: SystemMap) -> None:
    pak = _one_address_each(witness_map)
    types = dict.fromkeys(pak, "T")
    assert disagreeing_text_symbols(pak, types, witness_map) == []


# ---------------------------------------------------------------------------
# Spreading the sample
# ---------------------------------------------------------------------------


def test_a_short_list_passes_through_untouched() -> None:
    names = ["a", "b", "c"]
    assert _sample(names, 5) == names


def test_a_list_exactly_the_sample_size_passes_through() -> None:
    names = [f"n{i}" for i in range(5)]
    assert _sample(names, 5) == names


def test_a_long_list_is_spread_evenly_and_is_not_the_leading_run() -> None:
    """The leading run is the region a sibling build still agrees with.

    Sampling only there would measure that agreement instead of the drift the
    witness exists to read, which is the same class of error as the raw count
    this whole script replaces.
    """
    names = [f"n{i:03d}" for i in range(100)]
    sampled = _sample(names, 10)
    assert len(sampled) == 10
    assert sampled == [f"n{i:03d}" for i in range(0, 100, 10)]
    assert sampled != names[:10]
    assert sampled[-1] == "n090"


def test_an_uneven_step_still_spans_the_list() -> None:
    names = [f"n{i}" for i in range(10)]
    assert _sample(names, 3) == ["n0", "n3", "n6"]


def test_the_sample_never_exceeds_the_size_it_was_asked_for() -> None:
    names = [f"n{i:04d}" for i in range(WITNESS_SAMPLE * 3)]
    assert len(_sample(names, WITNESS_SAMPLE)) == WITNESS_SAMPLE


# ---------------------------------------------------------------------------
# The command line
# ---------------------------------------------------------------------------

REQUIRED_ARGV = ["--dump", "/dumps/image.raw", "--arch", ARCH_WITH_BASE, "--system-map", "/m/S.map"]


def test_the_three_mandatory_flags_are_mandatory() -> None:
    """``--arch`` above all: defaulting it scores a 32-bit image as a 64-bit one."""
    for dropped in ("--dump", "--arch", "--system-map"):
        index = REQUIRED_ARGV.index(dropped)
        argv = REQUIRED_ARGV[:index] + REQUIRED_ARGV[index + 2 :]
        with pytest.raises(SystemExit):
            parse_args(argv)


def test_paths_arrive_as_paths_and_the_arch_as_its_name() -> None:
    args = parse_args(REQUIRED_ARGV)
    assert args.dump == Path("/dumps/image.raw")
    assert args.system_map == Path("/m/S.map")
    assert args.arch == ARCH_WITH_BASE


def test_the_optional_flags_default_to_the_documented_values() -> None:
    args = parse_args(REQUIRED_ARGV)
    assert args.witness is False
    assert args.patterns == "x86"
    assert args.json is None
    assert args.virt_to_phys is None


def test_witness_is_a_flag_and_json_is_a_path() -> None:
    args = parse_args([*REQUIRED_ARGV, "--witness", "--json", "out/report.json"])
    assert args.witness is True
    assert args.json == Path("out/report.json")


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("0xc0000000", 0xC0000000),
        ("3221225472", 3221225472),
        ("0", 0),
        ("0o10", 8),
    ],
)
def test_virt_to_phys_reads_its_own_base_prefix(text: str, expected: int) -> None:
    """``int(v, 0)``: a linear-map base is quoted in hex everywhere else."""
    assert parse_args([*REQUIRED_ARGV, "--virt-to-phys", text]).virt_to_phys == expected


def test_a_non_numeric_translation_is_rejected() -> None:
    with pytest.raises(SystemExit):
        parse_args([*REQUIRED_ARGV, "--virt-to-phys", "not-a-number"])


def test_an_architecture_outside_the_registry_is_rejected_at_the_flag() -> None:
    argv = ["--dump", "/d", "--arch", "vax780", "--system-map", "/m"]
    with pytest.raises(SystemExit):
        parse_args(argv)


def test_a_pattern_family_outside_the_table_is_rejected() -> None:
    with pytest.raises(SystemExit):
        parse_args([*REQUIRED_ARGV, "--patterns", "sparc"])


def test_every_published_pattern_family_is_accepted() -> None:
    for family in FUNCTION_ENTRY_PATTERNS:
        assert parse_args([*REQUIRED_ARGV, "--patterns", family]).patterns == family


# ---------------------------------------------------------------------------
# The printed report
# ---------------------------------------------------------------------------


def _report(scored: dict[str, Any], **extra: Any) -> dict[str, Any]:
    """A report in the shape `main` assembles, around a real `score` result."""
    return {
        "dump": "<dump>/image.raw",
        "arch": ARCH_WITH_BASE,
        "system_map": "<map>/System.map",
        "scan": {"confidence": 0.6, "decoded_entries": 1234, "base_strategy": "relative"},
        **scored,
        **extra,
    }


def test_the_report_prints_the_raw_and_in_frame_figures_side_by_side(
    link_map: SystemMap, capsys: pytest.CaptureFixture[str]
) -> None:
    """Raw beside in-frame is the reading; either alone is the mismeasurement."""
    _print_report(_report(score(_slid(link_map, SLIDE), link_map)))
    out = capsys.readouterr().out
    assert "raw agreement     0.0000%  (0)" in out
    assert "in-frame          100.0000%  (9)" in out
    assert "shared names      9 of 9" in out
    assert "frame delta       +0x4000000" in out
    assert "kallsyms          9 symbols, confidence 0.6, 1234 decoded entries" in out


def test_a_usable_pairing_prints_no_reason_line(
    link_map: SystemMap, capsys: pytest.CaptureFixture[str]
) -> None:
    _print_report(_report(score(_slid(link_map, SLIDE), link_map)))
    out = capsys.readouterr().out
    assert "oracle verdict    USABLE" in out
    assert "REFUSED" not in out
    assert "no single translation" not in out


def test_a_refused_pairing_prints_the_verdict_and_the_reason(
    link_map: SystemMap, capsys: pytest.CaptureFixture[str]
) -> None:
    """The refusal has to say why, or it reads as a tool failure."""
    _print_report(_report(score(_sibling_build(link_map), link_map)))
    out = capsys.readouterr().out
    assert "oracle verdict    REFUSED" in out
    assert "no single translation" in out
    assert "USABLE" not in out


def test_the_section_relative_line_appears_when_a_slide_and_a_zero_class_coexist(
    link_map: SystemMap, capsys: pytest.CaptureFixture[str]
) -> None:
    """Quoting the modal class alone undercounts by the per-CPU population."""
    _print_report(_report(score(_slid(link_map, SLIDE, skip=("per_cpu_gdt",)), link_map)))
    out = capsys.readouterr().out
    assert "+ section-rel   1 at delta 0 -> 100.0000% of the overlap accounted for" in out


def test_no_section_relative_line_when_the_slide_moved_everything(
    link_map: SystemMap, capsys: pytest.CaptureFixture[str]
) -> None:
    scored = score(_slid(link_map, SLIDE), link_map)
    assert scored["frame"]["zero_names"] == 0
    _print_report(_report(scored))
    assert "section-rel" not in capsys.readouterr().out


def test_no_section_relative_line_when_the_pairing_is_unslid(
    link_map: SystemMap, capsys: pytest.CaptureFixture[str]
) -> None:
    """Both classes are one here, and printing the second would double-count it."""
    scored = score(_one_address_each(link_map), link_map)
    assert (scored["frame"]["delta"], scored["frame"]["zero_names"]) == (0, 9)
    _print_report(_report(scored))
    assert "section-rel" not in capsys.readouterr().out


def test_the_content_witness_block_is_printed_only_when_one_was_run(
    link_map: SystemMap, capsys: pytest.CaptureFixture[str]
) -> None:
    scored = score(_sibling_build(link_map), link_map)
    _print_report(_report(scored))
    assert "content witness" not in capsys.readouterr().out

    _print_report(
        _report(
            scored,
            content_witness={
                "virt_to_phys": X86_32_LINEAR_MAP_BASE,
                "sampled": 400,
                "reconstruction_hits": 335,
                "oracle_hits": 55,
                "read_failures": 0,
                "reconstruction_rate": 0.8375,
                "oracle_rate": 0.1375,
                "favours": "reconstruction",
            },
        )
    )
    out = capsys.readouterr().out
    assert (
        "content witness   reconstruction 83.75% vs oracle 13.75% over 400 symbols "
        "-> favours the reconstruction" in out
    )


# ---------------------------------------------------------------------------
# Reading the image at both claimed addresses
# ---------------------------------------------------------------------------

PROLOGUE = b"\x55\x89\xe5"  # push %ebp; mov %esp,%ebp
NOT_A_PROLOGUE = b"\x00\x00\x00"


class _FakeDump:
    """A `MemoryDump` stand-in over a sparse physical map, recording its reads."""

    def __init__(self, contents: dict[int, bytes], reads: list[int]) -> None:
        self._contents = contents
        self._reads = reads

    def __enter__(self) -> _FakeDump:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None

    def read(self, phys_offset: int, size: int) -> bytes:
        self._reads.append(phys_offset)
        if phys_offset not in self._contents:
            raise OSError(f"unmapped {phys_offset:#x}")
        return self._contents[phys_offset][:size]


@pytest.fixture()
def fake_dump(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Install `_FakeDump` in place of `MemoryDump` and return the read log.

    The reconstruction's addresses read a prologue and the oracle's read zeros,
    which is the victoria margin in miniature.
    """
    reads: list[int] = []
    contents = {
        0x200000: PROLOGUE,
        0x200100: PROLOGUE,
        0x100000: NOT_A_PROLOGUE,
        0x100100: NOT_A_PROLOGUE,
    }
    monkeypatch.setattr(
        "score_kallsyms_leg.MemoryDump",
        lambda path: _FakeDump(contents, reads),  # noqa: ARG005 -- path is unused here
    )
    return reads


#: Two text symbols the two sides place a megabyte apart.
DISAGREEING_MAP_TEXT = "c0100000 T alpha\nc0100100 T beta\n"
PAK_DISAGREEING = {"alpha": 0xC0200000, "beta": 0xC0200100}
PAK_TYPES = {"alpha": "T", "beta": "T"}


def test_the_witness_favours_the_side_the_image_agrees_with(
    tmp_path: Path, fake_dump: list[int]
) -> None:
    """The inverse of the roadmap item: the leg was right and the oracle wrong."""
    gt = _write_map(tmp_path, DISAGREEING_MAP_TEXT, name="System.map-disagree")
    witness = run_witness(
        tmp_path / "image.raw",
        PAK_DISAGREEING,
        PAK_TYPES,
        gt,
        X86_32_LINEAR_MAP_BASE,
        FUNCTION_ENTRY_PATTERNS["x86"],
    )
    assert witness.sampled == 2
    assert (witness.reconstruction_hits, witness.oracle_hits) == (2, 0)
    assert witness.read_failures == 0
    assert witness.favours == "reconstruction"


def test_the_witness_subtracts_the_translation_from_both_sides(
    tmp_path: Path, fake_dump: list[int]
) -> None:
    """Both hypotheses go through one translation, which is why it cancels out."""
    gt = _write_map(tmp_path, DISAGREEING_MAP_TEXT, name="System.map-disagree")
    run_witness(
        tmp_path / "image.raw",
        PAK_DISAGREEING,
        PAK_TYPES,
        gt,
        X86_32_LINEAR_MAP_BASE,
        FUNCTION_ENTRY_PATTERNS["x86"],
    )
    assert fake_dump == [0x200000, 0x100000, 0x200100, 0x100100]


def test_the_witness_reads_nothing_when_the_two_sides_agree(
    tmp_path: Path, fake_dump: list[int]
) -> None:
    gt = _write_map(tmp_path, DISAGREEING_MAP_TEXT, name="System.map-disagree")
    witness = run_witness(
        tmp_path / "image.raw",
        _one_address_each(gt),
        PAK_TYPES,
        gt,
        X86_32_LINEAR_MAP_BASE,
        FUNCTION_ENTRY_PATTERNS["x86"],
    )
    assert (witness.sampled, witness.favours) == (0, "unattributed")
    assert fake_dump == []


# ---------------------------------------------------------------------------
# Driving the script
# ---------------------------------------------------------------------------


def test_main_reports_a_missing_table_rather_than_scoring_an_empty_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """No table found is a failure of the run, not a zero for the leg."""
    monkeypatch.setattr("score_kallsyms_leg.scan_kallsyms", lambda *_args: {})
    map_path = tmp_path / "System.map-test"
    map_path.write_text(LINK_MAP_TEXT, encoding="utf-8")
    argv = ["--dump", str(tmp_path / "image.raw"), "--arch", ARCH_WITH_BASE]
    assert main([*argv, "--system-map", str(map_path)]) == 1
    assert "no kallsyms table found" in capsys.readouterr().out


def _fake_scan(symbols: dict[str, int], types: dict[str, str]) -> Any:
    """A `scan_kallsyms` stand-in returning one already-selected table."""

    def scan(*_args: Any) -> dict[str, Any]:
        return {
            "confidence": 0.6,
            "evidence": ["fake"],
            "symbols": symbols,
            "symbol_types": types,
            "decoded_entries": len(symbols),
            "relative_base": 0,
            "base_strategy": "relative",
            "base_frame": "link",
        }

    return scan


def test_main_writes_a_report_and_omits_the_symbol_tables_from_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A 90,000-name table has no business in an artifact that records a score."""
    import json

    gt = _write_map(tmp_path, LINK_MAP_TEXT)
    monkeypatch.setattr(
        "score_kallsyms_leg.scan_kallsyms",
        _fake_scan(_slid(gt, SLIDE), dict.fromkeys(gt.addresses_by_name, "T")),
    )
    out_path = tmp_path / "report.json"
    assert (
        main(
            [
                "--dump",
                str(tmp_path / "image.raw"),
                "--arch",
                ARCH_WITH_BASE,
                "--system-map",
                gt.path,
                "--json",
                str(out_path),
            ]
        )
        == 0
    )
    capsys.readouterr()
    written = json.loads(out_path.read_text(encoding="utf-8"))
    assert "symbols" not in written["scan"]
    assert "symbol_types" not in written["scan"]
    assert written["agreement_in_frame"] == 1.0
    assert written["oracle"]["usable"] is True
    assert "content_witness" not in written


def test_main_runs_the_witness_only_on_a_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The gate declines to score; the witness says who to blame.  Not both."""
    gt = _write_map(tmp_path, LINK_MAP_TEXT)
    calls: list[int] = []

    def spy_witness(*args: Any) -> Any:
        calls.append(args[4])
        from oracle_frame import ContentWitness

        return ContentWitness(sampled=1, reconstruction_hits=1, oracle_hits=0, read_failures=0)

    monkeypatch.setattr("score_kallsyms_leg.run_witness", spy_witness)
    argv = [
        "--dump",
        str(tmp_path / "image.raw"),
        "--arch",
        ARCH_WITH_BASE,
        "--system-map",
        gt.path,
    ]

    monkeypatch.setattr(
        "score_kallsyms_leg.scan_kallsyms",
        _fake_scan(_slid(gt, SLIDE), dict.fromkeys(gt.addresses_by_name, "T")),
    )
    assert main([*argv, "--witness"]) == 0
    assert calls == []

    monkeypatch.setattr(
        "score_kallsyms_leg.scan_kallsyms",
        _fake_scan(_sibling_build(gt), dict.fromkeys(gt.addresses_by_name, "T")),
    )
    assert main([*argv, "--witness"]) == 0
    assert calls == [X86_32_LINEAR_MAP_BASE]
    assert "content witness" in capsys.readouterr().out
