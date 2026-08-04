"""Regression tests for experiments/measure_r6_targets.py.

Pins the two counting rules that were each got wrong once in a handoff, because
in both cases the wrong rule produced a plausible number that nobody could
falsify without a command.

``file_operations`` must be counted by instance. Descending the ``subtype`` chain
through a pointer inflates the count by the pointers-to-``file_operations``
(``new_fops``, ``proxy_fops``, ``real_fops``) and reported 378 where the design
argument needs 375.

Text recall must be reported under all three rules, and the distinction between
the two address rules is the sharper trap. Grouping by address and forgiving a
name found at the *wrong* address reaches 100 % on the reference dump; requiring
the address to match reaches 99.96 %. The 18-group gap is not aliasing but
out-of-lined static helpers whose names occur at several addresses, so the 100 %
figure is reachable only by forgiving a wrong address -- and the address is the
entire deliverable of a Volatility profile. The tests below pin that the exact
rule rejects a wrong address while still crediting a genuine alias group, because
that is the line between the two.

Also pinned: the ``module_kset`` caveat must vanish on its own once the symbol
joins ``VOL3_REQUIRED_SYMBOLS``. A caveat that has to be deleted by hand is the
next stale figure.

Synthetic ISF dicts throughout -- the real corpus files are 35 MB and ship via
Zenodo rather than git, so a unit test must not need them.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "experiments"))
sys.path.insert(0, str(REPO_ROOT / "src"))

from measure_r6_targets import (  # noqa: E402
    CAVEAT_SYMBOL,
    MAX_WRONG_ADDRESS_GROUPS,
    MissingInputError,
    caveat_for_omitted_symbol,
    count_struct_instances,
    derive_target_split,
    format_report,
    git_commit,
    group_text_symbols_by_address,
    instance_struct_name,
    isf_paths,
    load_isf_symbols,
    main,
    measure,
    measure_text_recall,
    measurement_to_dict,
    pointed_struct_name,
    recall_figures,
    text_bounds,
)

from pakunoda.core.constants import VOL3_REQUIRED_SYMBOLS  # noqa: E402

STRUCT_FOPS: dict[str, Any] = {"kind": "struct", "name": "file_operations"}
PTR_FOPS: dict[str, Any] = {"kind": "pointer", "subtype": STRUCT_FOPS}


def _sym(address: int = 0, type_: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build a minimal ISF symbol entry."""
    entry: dict[str, Any] = {"address": address}
    if type_ is not None:
        entry["type"] = type_
    return entry


def _write_isf(path: Path, symbols: dict[str, Any]) -> Path:
    path.write_text(json.dumps({"symbols": symbols}), encoding="utf-8")
    return path


# --- input loading ----------------------------------------------------------


def test_isf_paths_appends_both_suffixes_to_the_stem() -> None:
    pak, gt = isf_paths(Path("dumps/debian-12_6.1.0-28-arm64"))

    assert pak.name == "debian-12_6.1.0-28-arm64.isf.json"
    assert gt.name == "debian-12_6.1.0-28-arm64.gt.isf.json"


def test_a_missing_isf_is_named_rather_than_raising_filenotfound(tmp_path: Path) -> None:
    """The corpus is not in git, so absence is an operating condition."""
    with pytest.raises(MissingInputError, match="ISF not found"):
        load_isf_symbols(tmp_path / "nope.isf.json")


def test_malformed_json_is_reported_with_the_path(tmp_path: Path) -> None:
    bad = tmp_path / "bad.isf.json"
    bad.write_text("{not json", encoding="utf-8")

    with pytest.raises(MissingInputError, match="unreadable"):
        load_isf_symbols(bad)


def test_an_isf_without_a_symbols_object_is_rejected(tmp_path: Path) -> None:
    empty = tmp_path / "empty.isf.json"
    empty.write_text(json.dumps({"metadata": {}}), encoding="utf-8")

    with pytest.raises(MissingInputError, match="no 'symbols' object"):
        load_isf_symbols(empty)


def test_a_well_formed_isf_yields_its_symbol_table(tmp_path: Path) -> None:
    path = _write_isf(tmp_path / "ok.isf.json", {"init_task": _sym(0x10)})

    assert load_isf_symbols(path) == {"init_task": {"address": 0x10}}


# --- the target split -------------------------------------------------------


def test_a_required_symbol_absent_from_gt_is_not_a_target() -> None:
    """It was never in this kernel image, so no recovery work could find it."""
    required = ("init_task", "idt_table")
    split = derive_target_split({}, {"init_task": _sym(0x20)}, required)

    assert split.missing_from_pakunoda == ("idt_table", "init_task")
    assert split.absent_from_gt == ("idt_table",)
    assert [t.name for t in split.targets] == ["init_task"]


def test_a_target_carries_its_ground_truth_address() -> None:
    """The address is what makes a target actionable rather than a name on a list."""
    split = derive_target_split({}, {"prb": _sym(0xFFFF800009838380)}, ("prb",))

    assert split.targets[0].gt_address == 0xFFFF800009838380


def test_a_recovered_symbol_is_neither_missing_nor_a_target() -> None:
    split = derive_target_split(
        {"init_task": _sym(0x10)}, {"init_task": _sym(0x10)}, ("init_task",),
    )

    assert split.missing_from_pakunoda == ()
    assert split.derived_target_count == 0


def test_the_split_records_how_many_symbols_it_ranged_over() -> None:
    """Without the denominator, "18 targets" cannot be checked against anything."""
    split = derive_target_split({}, {}, ("a", "b", "c"))

    assert split.required_total == 3


# --- the module_kset caveat -------------------------------------------------


def test_the_caveat_states_the_corrected_count_while_the_symbol_is_omitted() -> None:
    caveat = caveat_for_omitted_symbol(("init_task",), 18)

    assert "module_kset" in caveat
    assert "19" in caveat


def test_the_caveat_retires_itself_once_the_constant_includes_the_symbol() -> None:
    """The whole point: no hand-deletion step that someone will forget."""
    assert caveat_for_omitted_symbol(("init_task", "module_kset"), 18) == ""


def test_the_split_attaches_the_caveat_derived_from_its_own_constant() -> None:
    split = derive_target_split({}, {"prb": _sym(0x1)}, ("prb",))

    assert split.caveat.startswith("module_kset is NOT")
    assert "The real target count is 2, not 1" in split.caveat


# --- file_operations instances vs pointers ----------------------------------


def test_a_direct_struct_symbol_is_an_instance() -> None:
    assert instance_struct_name(_sym(type_=STRUCT_FOPS)) == "file_operations"


def test_an_array_of_structs_still_counts_as_an_instance() -> None:
    """Descending subtype is required; an fops array is several real tables."""
    array = {"kind": "array", "subtype": STRUCT_FOPS}

    assert instance_struct_name(_sym(type_=array)) == "file_operations"


def test_a_pointer_to_a_struct_is_not_an_instance() -> None:
    """The 378-vs-375 bug in one assertion."""
    assert instance_struct_name(_sym(type_=PTR_FOPS)) is None
    assert pointed_struct_name(_sym(type_=PTR_FOPS)) == "file_operations"


def test_a_struct_instance_is_not_reported_as_a_pointer() -> None:
    assert pointed_struct_name(_sym(type_=STRUCT_FOPS)) is None


def test_a_symbol_with_no_type_matches_nothing() -> None:
    assert instance_struct_name(_sym()) is None
    assert pointed_struct_name(_sym()) is None


def test_pointers_are_tallied_separately_from_instances() -> None:
    """Both figures are published so the rule behind a number is visible."""
    symbols = {
        "ext4_file_operations": _sym(type_=STRUCT_FOPS),
        "proc_file_operations": _sym(type_=STRUCT_FOPS),
        "new_fops": _sym(type_=PTR_FOPS),
        "unrelated": _sym(type_={"kind": "struct", "name": "task_struct"}),
    }

    count = count_struct_instances(symbols)

    assert (count.instances, count.pointers) == (2, 1)


# --- text recall ------------------------------------------------------------


def test_text_bounds_are_taken_from_ground_truth() -> None:
    bounds = text_bounds({"_stext": _sym(0x1000), "_etext": _sym(0x2000)})

    assert bounds == (0x1000, 0x2000)


def test_missing_text_boundaries_are_reported_not_raised_as_keyerror() -> None:
    with pytest.raises(MissingInputError, match="_etext"):
        text_bounds({"_stext": _sym(0x1000)})


def test_a_symbol_on_etext_is_outside_the_half_open_range() -> None:
    """The inclusive variant inflated the denominator in an earlier figure."""
    gt = {"_stext": _sym(0x1000), "_etext": _sym(0x2000), "on_etext": _sym(0x2000)}

    groups = group_text_symbols_by_address(gt, 0x1000, 0x2000)

    assert 0x2000 not in groups
    assert 0x1000 in groups


def test_aliases_sharing_an_address_form_one_group() -> None:
    gt = {"memchr": _sym(0x1100), "__efistub_memchr": _sym(0x1100)}

    groups = group_text_symbols_by_address(gt, 0x1000, 0x2000)

    assert groups == {0x1100: ["memchr", "__efistub_memchr"]}


def test_a_missed_alias_of_a_recovered_address_costs_only_the_by_name_figure() -> None:
    """The reference dump's 11-symbol name-level gap, in miniature.

    A genuine alias group must credit *both* address rules: the address was
    recovered, just under the sibling name, and Volatility resolves addresses.
    """
    gt = {
        "_stext": _sym(0x1000),
        "_etext": _sym(0x2000),
        "memchr": _sym(0x1100),
        "__efistub_memchr": _sym(0x1100),
    }
    pak = {"_stext": _sym(0x1000), "memchr": _sym(0x1100)}

    recall = measure_text_recall(pak, gt)

    assert (recall.raw_recovered, recall.raw_total) == (2, 3)
    assert (recall.dedup_recovered, recall.dedup_total) == (2, 2)
    assert recall.exact_recovered == 2
    assert (recall.dedup_rate, recall.exact_rate) == (1.0, 1.0)
    assert recall.missed_names == ("__efistub_memchr",)
    assert recall.wrong_address_total == 0


def test_a_correct_address_counts_under_every_rule() -> None:
    gt = {"_stext": _sym(0x1000), "_etext": _sym(0x2000), "find_next_bit": _sym(0x1100)}
    pak = {"_stext": _sym(0x1000), "find_next_bit": _sym(0x1100)}

    recall = measure_text_recall(pak, gt)

    assert (recall.raw_recovered, recall.raw_total) == (2, 2)
    assert (recall.dedup_recovered, recall.exact_recovered) == (2, 2)
    assert recall.wrong_address_total == 0


def test_a_name_at_the_wrong_address_is_credited_by_two_rules_but_not_the_exact_one(
) -> None:
    """The 18-group gap in one assertion: the file-static duplicate-name case.

    ``find_next_bit`` exists at several addresses in a real kernel, so having the
    name proves nothing about which instance was recovered.
    """
    gt = {
        "_stext": _sym(0x1000),
        "_etext": _sym(0x2000),
        "find_next_bit": _sym(0x1100),
    }
    pak = {"_stext": _sym(0x1000), "find_next_bit": _sym(0x1900)}

    recall = measure_text_recall(pak, gt)

    assert recall.raw_recovered == 2           # by_name forgives it
    assert recall.dedup_recovered == 2         # any-name forgives it too
    assert recall.exact_recovered == 1         # exact does not
    assert recall.missed_names == ()


def test_a_wrong_address_group_records_where_pakunoda_put_the_symbol() -> None:
    """R4/R4b wants the population as data, so the observed address is recorded."""
    gt = {
        "_stext": _sym(0x1000),
        "_etext": _sym(0x2000),
        "bitmap_zero": _sym(0x1100),
        "bitmap_zero_alias": _sym(0x1100),
    }
    pak = {"_stext": _sym(0x1000), "bitmap_zero": _sym(0x1900)}

    group = measure_text_recall(pak, gt).wrong_address_groups[0]

    assert group.gt_address == 0x1100
    assert group.names == ("bitmap_zero",)      # only names Pakunoda actually has
    assert group.pakunoda_addresses == (0x1900,)


def test_the_wrong_address_list_is_capped_but_the_total_is_not() -> None:
    """A truncated list must not read as a smaller population."""
    gt: dict[str, Any] = {"_stext": _sym(0x1000), "_etext": _sym(0x9000)}
    pak: dict[str, Any] = {}
    for i in range(MAX_WRONG_ADDRESS_GROUPS + 7):
        gt[f"helper_{i}"] = _sym(0x2000 + i * 0x10)
        pak[f"helper_{i}"] = _sym(0x8000 + i * 0x10)

    recall = measure_text_recall(pak, gt)

    assert recall.wrong_address_total == MAX_WRONG_ADDRESS_GROUPS + 7
    assert len(recall.wrong_address_groups) == MAX_WRONG_ADDRESS_GROUPS


def test_an_address_recovered_under_no_name_is_missing_from_every_figure() -> None:
    """Dedup must not launder a genuine miss into a pass."""
    gt = {"_stext": _sym(0x1000), "_etext": _sym(0x2000), "lost": _sym(0x1100)}
    pak = {"_stext": _sym(0x1000)}

    recall = measure_text_recall(pak, gt)

    assert (recall.dedup_recovered, recall.dedup_total) == (1, 2)
    assert recall.exact_recovered == 1
    assert recall.missed_names == ("lost",)
    assert recall.wrong_address_total == 0  # absent, not misplaced


def test_recall_rates_are_zero_rather_than_undefined_on_an_empty_range() -> None:
    gt = {"_stext": _sym(0x2000), "_etext": _sym(0x1000)}

    recall = measure_text_recall({}, gt)

    assert (recall.raw_rate, recall.dedup_rate, recall.exact_rate) == (0.0, 0.0, 0.0)


# --- the rules travel with the figures --------------------------------------


def test_every_figure_carries_a_rule_naming_its_definition() -> None:
    """A percentage with no rule attached is what started this."""
    gt = {"_stext": _sym(0x1000), "_etext": _sym(0x2000)}
    figures = recall_figures(measure_text_recall({}, gt))

    assert [f.key for f in figures] == [
        "by_name", "by_address_any_name", "by_address_exact",
    ]
    assert all(f.rule for f in figures)


def test_only_the_any_name_figure_is_marked_unquotable() -> None:
    gt = {"_stext": _sym(0x1000), "_etext": _sym(0x2000)}
    figures = {f.key: f for f in recall_figures(measure_text_recall({}, gt))}

    assert figures["by_address_any_name"].quotable is False
    assert "DIFFERENT address" in figures["by_address_any_name"].caveat
    assert figures["by_name"].quotable is True
    assert figures["by_address_exact"].quotable is True
    assert figures["by_address_exact"].caveat == ""


# --- provenance -------------------------------------------------------------


def test_git_commit_returns_a_short_hash_in_this_repo() -> None:
    commit = git_commit(REPO_ROOT)

    assert commit != "unknown"
    assert 7 <= len(commit) <= 12


def test_git_commit_degrades_to_unknown_outside_a_repo(tmp_path: Path) -> None:
    """A missing git is a fact to record, not a reason to refuse the measurement."""
    assert git_commit(tmp_path / "not-a-repo") == "unknown"


# --- end to end over synthetic ISFs -----------------------------------------


def _stage_corpus(tmp_path: Path) -> Path:
    """Stage a synthetic corpus exercising every figure and both recall hazards.

    ``__efistub_memchr`` is a legitimate alias miss; ``find_next_bit`` is present
    under the right name at the wrong address. The two must score differently.
    """
    stem = tmp_path / "synthetic-dump"
    gt = {
        "_stext": _sym(0x1000),
        "_etext": _sym(0x2000),
        "prb": _sym(0x3000),
        "idt_table": _sym(0x4000),
        "memchr": _sym(0x1100),
        "__efistub_memchr": _sym(0x1100),
        "ext4_fops": _sym(0x1200, STRUCT_FOPS),
        "new_fops": _sym(0x1300, PTR_FOPS),
        "find_next_bit": _sym(0x1400),
    }
    pak = {k: v for k, v in gt.items() if k not in ("prb", "__efistub_memchr")}
    pak["find_next_bit"] = _sym(0x1900)
    _write_isf(stem.with_name(stem.name + ".gt.isf.json"), gt)
    _write_isf(stem.with_name(stem.name + ".isf.json"), pak)
    return stem


def test_measure_reports_every_figure_for_one_stem(tmp_path: Path) -> None:
    measurement = measure(_stage_corpus(tmp_path), commit="deadbee")

    assert [t.name for t in measurement.split.targets] == ["prb"]
    assert (measurement.fops.instances, measurement.fops.pointers) == (1, 1)
    text = measurement.text
    assert (text.raw_recovered, text.raw_total) == (5, 6)
    assert (text.dedup_recovered, text.dedup_total) == (5, 5)
    assert text.exact_recovered == 4
    assert text.wrong_address_total == 1


def test_measure_refuses_a_stem_with_no_ground_truth(tmp_path: Path) -> None:
    stem = tmp_path / "lonely"
    _write_isf(stem.with_name(stem.name + ".isf.json"), {})

    with pytest.raises(MissingInputError, match="gt.isf.json"):
        measure(stem)


def test_the_json_artifact_carries_provenance_and_derived_rates(tmp_path: Path) -> None:
    """A figure without its commit is not quotable, so both must survive the dump."""
    payload = measurement_to_dict(measure(_stage_corpus(tmp_path), commit="deadbee"))

    assert payload["commit"] == "deadbee"
    assert payload["measured_at"]
    assert payload["split"]["derived_target_count"] == 1
    assert payload["text"]["dedup_rate"] == 1.0
    assert json.dumps(payload)  # must survive the JSON round trip


def test_the_json_names_all_three_rules_unambiguously(tmp_path: Path) -> None:
    """A key alone must identify the rule; the rule string states the definition."""
    figures = measurement_to_dict(
        measure(_stage_corpus(tmp_path), commit="deadbee")
    )["text"]["figures"]

    assert set(figures) == {"by_name", "by_address_any_name", "by_address_exact"}
    assert all(f["rule"] for f in figures.values())
    assert figures["by_address_exact"]["recovered"] == 4
    assert figures["by_address_any_name"]["quotable"] is False
    assert "AT that same address" in figures["by_address_exact"]["rule"]


def test_the_json_records_the_wrong_address_population(tmp_path: Path) -> None:
    text = measurement_to_dict(
        measure(_stage_corpus(tmp_path), commit="deadbee")
    )["text"]

    assert text["wrong_address_total"] == 1
    assert text["wrong_address_groups"][0]["names"] == ("find_next_bit",)
    assert text["wrong_address_groups"][0]["pakunoda_addresses"] == (0x1900,)
    assert text["wrong_address_groups_capped_at"] == MAX_WRONG_ADDRESS_GROUPS
    assert json.loads(json.dumps(text))["wrong_address_groups"][0]["names"] == [
        "find_next_bit",
    ]


def test_the_report_leads_with_commit_and_shows_all_three_recall_figures(
    tmp_path: Path,
) -> None:
    report = format_report(measure(_stage_corpus(tmp_path), commit="deadbee"))

    assert "commit:   deadbee" in report.split("3.")[0]
    for key in ("by_name", "by_address_any_name", "by_address_exact"):
        assert key in report
    assert "prb" in report
    # Asserted against the live constant in both directions rather than pinned to
    # one snapshot. `module_kset` joined VOL3_REQUIRED_SYMBOLS on 2026-08-03, at
    # which point the caveat correctly retired itself -- and a test that demanded
    # the caveat unconditionally then failed for the one reason it must not: the
    # code doing exactly what it was designed to do. The self-erasure itself is
    # pinned directly on `caveat_for_omitted_symbol` above.
    caveat_shown = f"CAVEAT: {CAVEAT_SYMBOL} is NOT" in report
    assert caveat_shown is (CAVEAT_SYMBOL not in VOL3_REQUIRED_SYMBOLS)


def test_the_report_disqualifies_the_any_name_figure_and_names_the_reason(
    tmp_path: Path,
) -> None:
    """Marked in the output itself, because that is where a figure gets copied from."""
    report = format_report(measure(_stage_corpus(tmp_path), commit="deadbee"))

    assert "NOT QUOTABLE ALONE" in report
    assert "DIFFERENT address" in report
    assert "by_address_exact is the defensible figure" in report


def test_the_report_lists_the_wrong_address_groups(tmp_path: Path) -> None:
    report = format_report(measure(_stage_corpus(tmp_path), commit="deadbee"))

    assert "wrong-address groups (1)" in report
    assert "find_next_bit -> pak at 0x1900" in report


def test_main_writes_the_artifact_and_exits_zero(tmp_path: Path) -> None:
    stem = _stage_corpus(tmp_path)
    output = tmp_path / "nested" / "r6.json"

    code = main(["--dump-stem", str(stem), "--output", str(output)])

    assert code == 0
    assert json.loads(output.read_text(encoding="utf-8"))["split"]["targets"]


def test_main_exits_non_zero_with_a_message_and_no_traceback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    code = main([
        "--dump-stem", str(tmp_path / "absent"),
        "--output", str(tmp_path / "r6.json"),
    ])

    assert code == 1
    assert "Error: ISF not found" in capsys.readouterr().err
