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
entire deliverable of a Volatility profile.

The duplicate-name population that makes up that gap comes from
``isf_agreement.compare_symbols``, which removes the modal load-base delta first.
Every fixture below therefore anchors the modal delta at zero with symbols that
agree, because a synthetic table of two disagreeing symbols has no majority delta
and would make the modal choice depend on set iteration order.

Also pinned: the omitted-symbol caveat generalises over a list of
plugin-required symbols and retires each sentence on its own once the symbol
joins ``VOL3_REQUIRED_SYMBOLS``. A caveat that has to be deleted by hand is the
next stale figure, and one written for a single hardcoded name can only ever
catch the omission somebody already knew about.

Synthetic ISF dicts throughout -- the real corpus files are 35 MB and ship via
Zenodo rather than git, so a unit test must not need them.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from measure_r6_targets import (
    MAX_DUPLICATE_NAME_GROUPS,
    MissingInputError,
    caveat_for_omitted_symbols,
    count_struct_instances,
    derive_target_split,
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

from pakunoda.core.constants import (
    PLUGIN_REQUIRED_SYMBOLS,
    VOL3_REQUIRED_SYMBOLS,
)
from tests.conftest import isf_file

STRUCT_FOPS: dict[str, Any] = {"kind": "struct", "name": "file_operations"}
PTR_FOPS: dict[str, Any] = {"kind": "pointer", "subtype": STRUCT_FOPS}


def _sym(address: int = 0, type_: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build a minimal ISF symbol entry."""
    entry: dict[str, Any] = {"address": address}
    if type_ is not None:
        entry["type"] = type_
    return entry


def _write_isf(path: Path, symbols: dict[str, Any]) -> Path:
    """Write a minimal ISF carrying *symbols* to the exact path given."""
    return isf_file(path.parent, path.name, symbols=symbols)


def _anchor(
    gt: dict[str, Any],
    pak: dict[str, Any],
    count: int,
    base: int = 0x4000,
) -> None:
    """Add ``count`` symbols that agree, pinning the modal load-base delta at 0.

    ``compare_symbols`` calls the *most common* per-symbol delta the load base and
    subtracts it. Without a clear majority the choice falls to dict iteration
    order over a set of interned strings, so a fixture that means "no relocation"
    has to say so with agreeing symbols rather than by hoping.
    """
    for i in range(count):
        address = base + i * 0x10
        gt[f"anchor_{i}"] = _sym(address)
        pak[f"anchor_{i}"] = _sym(address)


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

    with pytest.raises(MissingInputError, match="no 'symbols'"):
        load_isf_symbols(empty)


def test_a_json_document_that_is_not_an_object_is_rejected(tmp_path: Path) -> None:
    """A bare list parses cleanly, so the type has to be checked separately."""
    listy = tmp_path / "list.isf.json"
    listy.write_text(json.dumps(["symbols"]), encoding="utf-8")

    with pytest.raises(MissingInputError, match="not a JSON object"):
        load_isf_symbols(listy)


def test_a_symbols_section_that_is_not_an_object_names_the_file(tmp_path: Path) -> None:
    """A non-empty list passes an emptiness gate and fails five frames later.

    ``derive_target_split`` then raises ``TypeError: list indices must be
    integers`` with the filename nowhere in the message, which is the one thing
    that makes a corpus-wide failure actionable.
    """
    listy = tmp_path / "listy.isf.json"
    listy.write_text(json.dumps({"symbols": ["init_task"]}), encoding="utf-8")

    with pytest.raises(MissingInputError, match=r"'symbols' is a list.*listy\.isf\.json"):
        load_isf_symbols(listy)


def test_a_well_formed_isf_yields_its_symbol_table(tmp_path: Path) -> None:
    path = _write_isf(tmp_path / "ok.isf.json", {"init_task": _sym(0x10)})

    assert load_isf_symbols(path) == {"init_task": {"address": 0x10}}


def test_a_namespaced_isf_still_yields_its_symbol_table(tmp_path: Path) -> None:
    """The shared section loader sees a nesting the previous local one did not."""
    path = tmp_path / "nested.isf.json"
    path.write_text(
        json.dumps({"linux": {"symbols": {"init_task": _sym(0x10)}}}),
        encoding="utf-8",
    )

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
        {"init_task": _sym(0x10)},
        {"init_task": _sym(0x10)},
        ("init_task",),
    )

    assert split.missing_from_pakunoda == ()
    assert split.derived_target_count == 0


def test_the_split_records_how_many_symbols_it_ranged_over() -> None:
    """Without the denominator, "18 targets" cannot be checked against anything."""
    split = derive_target_split({}, {}, ("a", "b", "c"))

    assert split.required_total == 3


# --- the omitted-symbol caveat ----------------------------------------------


def _missing_everywhere(known: dict[str, str]) -> dict[str, Any]:
    """Ground truth containing every known symbol, none of them reconstructed.

    The state in which an omitted symbol really would have been an extra target,
    so a caveat about the corrected total is entitled to count it.
    """
    return {name: _sym(0x1000 + i * 8) for i, name in enumerate(known)}


def test_one_caveat_is_raised_per_omitted_symbol_not_one_per_run() -> None:
    """The generalisation: the bug class is a list, not the one name we noticed."""
    known = {"module_kset": "linux.check_modules", "socket_file_ops": "linux.sockstat"}
    caveats = caveat_for_omitted_symbols(
        ("init_task",),
        18,
        {},
        _missing_everywhere(known),
        known,
    )

    assert len(caveats) == 2
    assert any("module_kset" in c and "linux.check_modules" in c for c in caveats)
    assert any("socket_file_ops" in c and "linux.sockstat" in c for c in caveats)


def test_every_caveat_states_the_same_corrected_total() -> None:
    """Two omissions understate the count by two, and both sentences must agree."""
    known = {"module_kset": "linux.check_modules", "prb": "linux.dmesg"}
    caveats = caveat_for_omitted_symbols(
        (),
        18,
        {},
        _missing_everywhere(known),
        known,
    )

    assert all("The real target count is 20, not 18" in c for c in caveats)


def test_an_omitted_symbol_absent_from_ground_truth_does_not_raise_the_total() -> None:
    """It was never in this kernel image, so it is not recoverable work.

    ``derive_target_split`` discards such a symbol; a caveat that counted it anyway
    would claim "21, not 20" when the honest answer is 20 -- overstating the
    reconstruction's remaining work in the paper's own evidence.
    """
    known = {"idt_table": "linux.check_idt"}

    caveats = caveat_for_omitted_symbols((), 20, {}, {}, known)

    assert len(caveats) == 1
    assert "The real target count is 20, not 20" in caveats[0]
    assert "0 of the 1 omitted symbol(s)" in caveats[0]


def test_an_omitted_symbol_pakunoda_already_has_does_not_raise_the_total() -> None:
    """A symbol the reconstruction emits is not missing, so it is not a target."""
    known = {"socket_file_ops": "linux.sockstat"}
    present = {"socket_file_ops": _sym(0x2000)}

    caveats = caveat_for_omitted_symbols((), 20, present, present, known)

    assert "The real target count is 20, not 20" in caveats[0]


def test_only_the_qualifying_omissions_raise_the_total() -> None:
    """Both preconditions, checked per symbol rather than assumed for the list."""
    known = {
        "module_kset": "linux.check_modules",  # a real extra target
        "idt_table": "linux.check_idt",  # not in this kernel
        "socket_file_ops": "linux.sockstat",  # already reconstructed
    }
    pak = {"socket_file_ops": _sym(0x2000)}
    gt = {"module_kset": _sym(0x1000), "socket_file_ops": _sym(0x2000)}

    caveats = caveat_for_omitted_symbols((), 20, pak, gt, known)

    assert len(caveats) == 3
    assert all("The real target count is 21, not 20" in c for c in caveats)
    assert all("1 of the 3 omitted symbol(s)" in c for c in caveats)


def test_a_caveat_retires_itself_once_the_constant_includes_its_symbol() -> None:
    """The whole point: no hand-deletion step that someone will forget."""
    known = {"module_kset": "linux.check_modules", "prb": "linux.dmesg"}
    gt = _missing_everywhere(known)

    remaining = caveat_for_omitted_symbols(("module_kset",), 18, {}, gt, known)

    assert len(remaining) == 1
    assert "prb" in remaining[0]
    assert (
        caveat_for_omitted_symbols(
            ("module_kset", "prb"),
            18,
            {},
            gt,
            known,
        )
        == ()
    )


def test_the_split_attaches_the_caveats_derived_from_its_own_constant() -> None:
    split = derive_target_split({}, {"prb": _sym(0x1)}, ("prb",))

    assert len(split.caveats) == len(PLUGIN_REQUIRED_SYMBOLS)
    assert all("is NOT a member of VOL3_REQUIRED_SYMBOLS" in c for c in split.caveats)


def test_the_two_symbol_constants_are_still_in_subset_order() -> None:
    """The guard over the live constants is dormant, and this says so directly.

    Every plugin-required symbol is a member of ``VOL3_REQUIRED_SYMBOLS``, so
    ``caveat_for_omitted_symbols`` cannot currently emit anything. Asserting the
    subset relation states that as a fact about the constants; deriving the same
    claim by recomputing the guard's own omission list and comparing it to the
    guard's output would pass for either arrangement of the two sets and so would
    say nothing at all.

    ``module_kset`` joined ``VOL3_REQUIRED_SYMBOLS`` on 2026-08-03, which is what
    closed the last gap. Should the plugin list ever grow first, this fails and
    the guard wakes up.
    """
    assert set(PLUGIN_REQUIRED_SYMBOLS) <= set(VOL3_REQUIRED_SYMBOLS)
    assert caveat_for_omitted_symbols(VOL3_REQUIRED_SYMBOLS, 19, {}, {}) == ()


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
    assert recall.duplicate_name_total == 0


def test_a_correct_address_counts_under_every_rule() -> None:
    gt = {"_stext": _sym(0x1000), "_etext": _sym(0x2000), "find_next_bit": _sym(0x1100)}
    pak = {"_stext": _sym(0x1000), "find_next_bit": _sym(0x1100)}

    recall = measure_text_recall(pak, gt)

    assert (recall.raw_recovered, recall.raw_total) == (2, 2)
    assert (recall.dedup_recovered, recall.exact_recovered) == (2, 2)
    assert recall.duplicate_name_total == 0


def test_a_name_at_the_wrong_address_is_credited_by_two_rules_but_not_the_exact_one() -> None:
    """The 18-group gap in one assertion: the file-static duplicate-name case.

    ``find_next_bit`` exists at several addresses in a real kernel, so having the
    name proves nothing about which instance was recovered.
    """
    gt: dict[str, Any] = {"_stext": _sym(0x1000), "_etext": _sym(0x2000)}
    pak: dict[str, Any] = {"_stext": _sym(0x1000)}
    _anchor(gt, pak, 3, 0x1200)
    gt["find_next_bit"] = _sym(0x1100)
    pak["find_next_bit"] = _sym(0x1900)

    recall = measure_text_recall(pak, gt)

    assert recall.raw_recovered == 5  # by_name forgives it
    assert recall.dedup_recovered == 5  # any-name forgives it too
    assert recall.exact_recovered == 4  # exact does not
    assert recall.missed_names == ()


def test_a_duplicate_name_group_records_where_pakunoda_put_the_symbol() -> None:
    """R4/R4b wants the population as data, so the observed address is recorded."""
    gt: dict[str, Any] = {"_stext": _sym(0x1000), "_etext": _sym(0x2000)}
    pak: dict[str, Any] = {"_stext": _sym(0x1000)}
    _anchor(gt, pak, 3, 0x1200)
    gt["bitmap_zero"] = _sym(0x1100)
    pak["bitmap_zero"] = _sym(0x1900)

    group = measure_text_recall(pak, gt).duplicate_name_groups[0]

    assert group.name == "bitmap_zero"
    assert (group.gt_address, group.pakunoda_address) == (0x1100, 0x1900)
    assert group.delta == 0x800
    assert group.is_higher


def test_a_relocated_profile_is_one_load_base_not_a_population_of_misses() -> None:
    """The latent bug the shared comparison removes.

    Shifting every symbol by a constant describes the same kernel at a different
    load address. The value object this replaced compared raw addresses and would
    have reported one wrong-address group per symbol.
    """
    gt: dict[str, Any] = {"_stext": _sym(0x1000), "_etext": _sym(0x2000)}
    pak: dict[str, Any] = {"_stext": _sym(0x1400)}
    for i in range(8):
        gt[f"helper_{i}"] = _sym(0x1100 + i * 0x10)
        pak[f"helper_{i}"] = _sym(0x1500 + i * 0x10)

    recall = measure_text_recall(pak, gt)

    assert recall.duplicate_name_total == 0
    assert recall.exact_recovered == 0  # the exact rule still sees the shift


def test_a_uniform_shift_is_recorded_as_the_load_base_delta() -> None:
    """The relocation must be visible beside the figures it explains.

    ``exact_rate = 0.0`` next to ``duplicate_name_total = 0`` reads as two
    unrelated oddities: the recall rules compare absolute addresses while the
    residual removes the modal delta first. Recording the delta is what makes the
    pair legible, and this fixture is the failed-de-shift case the evidence exists
    to catch.
    """
    gt: dict[str, Any] = {"_stext": _sym(0x1000), "_etext": _sym(0x2000)}
    pak: dict[str, Any] = {"_stext": _sym(0x1000 + 0x400)}
    for i in range(8):
        gt[f"helper_{i}"] = _sym(0x1100 + i * 0x10)
        pak[f"helper_{i}"] = _sym(0x1100 + 0x400 + i * 0x10)

    recall = measure_text_recall(pak, gt)

    assert recall.load_base_delta == 0x400
    assert recall.is_relocated
    assert (recall.exact_rate, recall.duplicate_name_total) == (0.0, 0)


def test_a_profile_on_the_same_base_records_a_zero_delta() -> None:
    """The negative control, so the field cannot pass by always being nonzero."""
    gt: dict[str, Any] = {"_stext": _sym(0x1000), "_etext": _sym(0x2000)}
    pak: dict[str, Any] = {"_stext": _sym(0x1000)}
    _anchor(gt, pak, 4, 0x1200)

    recall = measure_text_recall(pak, gt)

    assert recall.load_base_delta == 0
    assert not recall.is_relocated


def test_a_relocation_disqualifies_every_recall_figure_from_being_quoted() -> None:
    """Under a failed de-shift no rule stands alone, so none is marked quotable."""
    gt: dict[str, Any] = {"_stext": _sym(0x1000), "_etext": _sym(0x2000)}
    pak: dict[str, Any] = {"_stext": _sym(0x1400)}
    for i in range(8):
        gt[f"helper_{i}"] = _sym(0x1100 + i * 0x10)
        pak[f"helper_{i}"] = _sym(0x1500 + i * 0x10)

    figures = recall_figures(measure_text_recall(pak, gt))

    assert all(f.quotable is False for f in figures)
    assert all("do not share a load base" in f.caveat for f in figures)
    assert (
        "DIFFERENT address" in {f.key: f for f in figures}["by_address_any_name"].caveat
    )  # the original caveat is kept, not overwritten


def test_the_direction_of_every_group_is_reported_not_just_the_count() -> None:
    """One systematic rule puts every duplicate on the same side of ground truth.

    The reference dump's 18-of-18 finding: evidence of a single
    last-duplicate-wins resolution rather than 18 independent ambiguities.
    """
    gt: dict[str, Any] = {"_stext": _sym(0x1000), "_etext": _sym(0x3000)}
    pak: dict[str, Any] = {"_stext": _sym(0x1000)}
    _anchor(gt, pak, 6, 0x1200)
    for i in range(4):
        gt[f"dup_{i}"] = _sym(0x1100 + i)
        pak[f"dup_{i}"] = _sym(0x2000 + i * 0x40)  # distinct deltas, all positive

    recall = measure_text_recall(pak, gt)

    assert recall.duplicate_name_total == 4
    assert recall.duplicate_names_higher == 4


def test_a_group_below_ground_truth_is_not_counted_as_higher() -> None:
    gt: dict[str, Any] = {"_stext": _sym(0x1000), "_etext": _sym(0x3000)}
    pak: dict[str, Any] = {"_stext": _sym(0x1000)}
    _anchor(gt, pak, 4, 0x1200)
    gt["above"] = _sym(0x1100)
    pak["above"] = _sym(0x1900)
    gt["below"] = _sym(0x2900)
    pak["below"] = _sym(0x2100)

    recall = measure_text_recall(pak, gt)

    assert recall.duplicate_name_total == 2
    assert recall.duplicate_names_higher == 1


def test_the_duplicate_name_list_is_capped_but_the_total_is_not() -> None:
    """A truncated list must not read as a smaller population."""
    over_cap = MAX_DUPLICATE_NAME_GROUPS + 7
    gt: dict[str, Any] = {"_stext": _sym(0x1000), "_etext": _sym(0x9000)}
    pak: dict[str, Any] = {"_stext": _sym(0x1000)}
    _anchor(gt, pak, over_cap + 1, 0x4000)
    for i in range(over_cap):
        gt[f"helper_{i}"] = _sym(0x2000 + i * 0x10)
        pak[f"helper_{i}"] = _sym(0x8000 + i * 0x20)  # a distinct delta each

    recall = measure_text_recall(pak, gt)

    assert recall.duplicate_name_total == over_cap
    assert len(recall.duplicate_name_groups) == MAX_DUPLICATE_NAME_GROUPS


def test_an_address_recovered_under_no_name_is_missing_from_every_figure() -> None:
    """Dedup must not launder a genuine miss into a pass."""
    gt = {"_stext": _sym(0x1000), "_etext": _sym(0x2000), "lost": _sym(0x1100)}
    pak = {"_stext": _sym(0x1000)}

    recall = measure_text_recall(pak, gt)

    assert (recall.dedup_recovered, recall.dedup_total) == (1, 2)
    assert recall.exact_recovered == 1
    assert recall.missed_names == ("lost",)
    assert recall.duplicate_name_total == 0  # absent, not misplaced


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
        "by_name",
        "by_address_any_name",
        "by_address_exact",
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


# --- end to end over synthetic ISFs -----------------------------------------


def _stage_corpus(tmp_path: Path) -> Path:
    """Stage a synthetic corpus exercising every figure and both recall hazards.

    ``__efistub_memchr`` is a legitimate alias miss; ``find_next_bit`` is present
    under the right name at the wrong address. The two must score differently.
    The symbols that do agree also anchor the modal load-base delta at zero.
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
    assert text.duplicate_name_total == 1
    assert text.duplicate_names_higher == 1


def test_measure_refuses_a_stem_with_no_ground_truth(tmp_path: Path) -> None:
    stem = tmp_path / "lonely"
    _write_isf(stem.with_name(stem.name + ".isf.json"), {"init_task": _sym(0x10)})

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
    figures = measurement_to_dict(measure(_stage_corpus(tmp_path), commit="deadbee"))["text"][
        "figures"
    ]

    assert set(figures) == {"by_name", "by_address_any_name", "by_address_exact"}
    assert all(f["rule"] for f in figures.values())
    assert figures["by_address_exact"]["recovered"] == 4
    assert figures["by_address_any_name"]["quotable"] is False
    assert "AT that same address" in figures["by_address_exact"]["rule"]


def test_the_json_records_the_duplicate_name_population(tmp_path: Path) -> None:
    text = measurement_to_dict(measure(_stage_corpus(tmp_path), commit="deadbee"))["text"]

    assert text["duplicate_name_total"] == 1
    assert text["duplicate_names_higher"] == 1
    assert text["duplicate_name_groups"][0]["name"] == "find_next_bit"
    assert text["duplicate_name_groups"][0]["pakunoda_address"] == 0x1900
    assert text["duplicate_name_groups"][0]["direction"] == "higher"
    assert text["duplicate_name_groups_capped_at"] == MAX_DUPLICATE_NAME_GROUPS
    assert json.loads(json.dumps(text))["duplicate_name_groups"][0]["delta"] == 0x500


def test_the_json_records_the_load_base_the_recall_was_measured_on(
    tmp_path: Path,
) -> None:
    """The delta and its explanation ship with the figures, not in a handoff note."""
    text = measurement_to_dict(measure(_stage_corpus(tmp_path), commit="deadbee"))["text"]

    assert text["load_base_delta"] == 0
    assert text["load_base_delta_hex"] == "0x0"
    assert "ABSOLUTE addresses" in text["load_base_note"]
    assert "load_base_warning" not in text  # only when there is one


def test_the_json_warns_in_place_when_the_profiles_disagree_on_the_base(
    tmp_path: Path,
) -> None:
    """A relocated profile must not be able to publish a bare 0 % recall."""
    stem = tmp_path / "shifted"
    gt = {"_stext": _sym(0x1000), "_etext": _sym(0x2000)} | {
        f"helper_{i}": _sym(0x1100 + i * 0x10) for i in range(8)
    }
    pak = {name: _sym(entry["address"] + 0x1000000) for name, entry in gt.items()}
    _write_isf(stem.with_name(stem.name + ".gt.isf.json"), gt)
    _write_isf(stem.with_name(stem.name + ".isf.json"), pak)

    text = measurement_to_dict(measure(stem, commit="deadbee"))["text"]

    assert text["load_base_delta_hex"] == "0x1000000"
    assert "do not share a load base" in text["load_base_warning"]
    assert text["figures"]["by_address_exact"]["rate"] == 0.0
    assert text["figures"]["by_address_exact"]["quotable"] is False


def test_the_console_summary_states_the_load_base_delta(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The one number that reinterprets every recall figure printed beside it."""
    main(
        [
            "--dump-stem",
            str(_stage_corpus(tmp_path)),
            "--output",
            str(tmp_path / "r6.json"),
        ]
    )

    assert "load-base delta: 0x0" in capsys.readouterr().out


def test_main_writes_the_artifact_and_exits_zero(tmp_path: Path) -> None:
    stem = _stage_corpus(tmp_path)
    output = tmp_path / "nested" / "r6.json"

    code = main(["--dump-stem", str(stem), "--output", str(output)])

    assert code == 0
    assert json.loads(output.read_text(encoding="utf-8"))["split"]["targets"]


def test_main_exits_non_zero_with_a_message_and_no_traceback(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = main(
        [
            "--dump-stem",
            str(tmp_path / "absent"),
            "--output",
            str(tmp_path / "r6.json"),
        ]
    )

    assert code == 1
    assert "Error: ISF not found" in capsys.readouterr().err
