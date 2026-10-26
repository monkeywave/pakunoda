"""Regression tests for experiments/isf_agreement.py.

Pins the two metric defects that let an unusable profile pass review: offset
agreement ranging only over shared field names, so omitted fields were never
scored, and raw equality of absolute symbol addresses, which reported 0 %
agreement for a correct profile loaded at a different base.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest
from _shared import tex_escape
from isf_agreement import (
    CRITICAL_STRUCT_CRITERION,
    FORENSICALLY_TRAVERSED_STRUCTS,
    METRIC_NOTES,
    _banner_release,
    _build_matches_banner,
    _metric_legend,
    _pct,
    _percpu_window,
    _selected_build,
    _symbol_deltas,
    _wrap_note,
    compare_isfs,
    compare_symbols,
    comparisons_to_dict,
    emit_latex_table,
)

from tests.conftest import isf

REPO_ROOT = Path(__file__).resolve().parents[3]


def _struct(fields: dict[str, int], size: int = 256) -> dict[str, Any]:
    """Struct definition whose members sit at the given offsets."""
    return {
        "kind": "struct",
        "size": size,
        "fields": {
            name: {"offset": offset, "type": {"kind": "base", "name": "long int"}}
            for name, offset in fields.items()
        },
    }


def _isf(
    user_types: dict[str, Any],
    symbols: dict[str, int] | None = None,
    *,
    banner: str | None = None,
    build: str | None = None,
) -> dict[str, Any]:
    """An ISF for comparison: bare addresses, an optional banner and build stamp."""
    profile = isf(
        user_types=user_types,
        symbols={name: {"address": addr} for name, addr in (symbols or {}).items()},
    )
    if banner is not None:
        profile["symbols"].setdefault("linux_banner", {"address": 0})
        profile["symbols"]["linux_banner"]["constant_data"] = base64.b64encode(
            banner.encode()
        ).decode()
    if build is not None:
        profile["metadata"]["linux"] = {"symbols": [{"name": build, "kind": "dwarf"}]}
    return profile


def _write_pair(tmp_path: Path, pak: dict[str, Any], gt: dict[str, Any]) -> tuple[Path, Path]:
    """Stage a Pakunoda/ground-truth pair under the names the comparison expects."""
    pak_path = tmp_path / "dump.isf.json"
    gt_path = tmp_path / "dump.gt.isf.json"
    pak_path.write_text(json.dumps(pak))
    gt_path.write_text(json.dumps(gt))
    return pak_path, gt_path


class TestStrictRecall:
    """Strict recall must see what offset agreement cannot."""

    def test_omitted_fields_are_scored_against_the_profile(self, tmp_path: Path) -> None:
        """The B1 defect: 2 of 3 shared names agreeing scored 93.9 %."""
        pak = _isf({"task_struct": _struct({"a": 0, "b": 8, "c": 999})})
        gt = _isf(
            {
                "task_struct": _struct(
                    {f"f{i}": i * 8 for i in range(100)} | {"a": 0, "b": 8, "c": 16}
                )
            }
        )
        result = compare_isfs(*_write_pair(tmp_path, pak, gt))

        # Offset agreement sees only the three shared names.
        assert result.offset_total == 3
        assert result.offset_agreement == pytest.approx(2 / 3, abs=1e-3)
        # Strict recall sees all 103 ground-truth fields.
        assert result.total_gt_fields == 103
        assert result.strict_recall < 0.05

    def test_missing_struct_still_counts_its_fields(self, tmp_path: Path) -> None:
        """A struct absent from the profile must not shrink the denominator."""
        pak = _isf({"task_struct": _struct({"a": 0})})
        gt = _isf(
            {
                "task_struct": _struct({"a": 0}),
                "mm_struct": _struct({"x": 0, "y": 8, "z": 16}),
            }
        )
        result = compare_isfs(*_write_pair(tmp_path, pak, gt))

        assert result.total_gt_fields == 4
        assert result.offset_matches == 1
        assert result.total_gt_only_fields == 3

    def test_perfect_profile_scores_one_on_both_metrics(self, tmp_path: Path) -> None:
        types = {"task_struct": _struct({"a": 0, "b": 8})}
        result = compare_isfs(*_write_pair(tmp_path, _isf(types), _isf(types)))

        assert result.offset_agreement == 1.0
        assert result.strict_recall == 1.0
        assert result.critical_strict_recall == 1.0
        assert result.total_gt_only_fields == 0

    def test_critical_recall_ignores_driver_local_types(self, tmp_path: Path) -> None:
        """Residual mismatches in peripheral types must not mask a good profile."""
        pak = _isf(
            {
                "task_struct": _struct({"a": 0, "b": 8}),
                "cpg_core_clk": _struct({"q": 99}),
            }
        )
        gt = _isf(
            {
                "task_struct": _struct({"a": 0, "b": 8}),
                "cpg_core_clk": _struct({"q": 0}),
            }
        )
        result = compare_isfs(*_write_pair(tmp_path, pak, gt))

        assert result.strict_recall < 1.0
        assert result.critical_strict_recall == 1.0

    def test_anonymous_members_are_flattened_before_comparison(self, tmp_path: Path) -> None:
        """A nested profile must be compared as Volatility resolves it."""
        pak = _isf(
            {
                "task_struct": {
                    "kind": "struct",
                    "size": 256,
                    "fields": {
                        "_anon": {
                            "offset": 64,
                            "anonymous": True,
                            "type": {"kind": "struct", "name": "inner"},
                        },
                    },
                },
                "inner": _struct({"comm": 8, "pid": 16}, 192),
            }
        )
        gt = _isf({"task_struct": _struct({"comm": 72, "pid": 80})})
        result = compare_isfs(*_write_pair(tmp_path, pak, gt))

        # 64 + 8 = 72 and 64 + 16 = 80: both agree once flattened.
        assert result.critical_strict_recall == 1.0

    def test_process_enumeration_structs_are_traversed(self) -> None:
        """Pin the membership rule, not the count.

        A bare length assertion fails the first time someone legitimately adds
        a struct, and would not notice contents being swapped.
        """
        for name in ("task_struct", "mm_struct", "cred", "files_struct"):
            assert name in FORENSICALLY_TRAVERSED_STRUCTS

    def test_structural_primitives_are_excluded(self) -> None:
        """list_head/rb_node would dilute the recall denominator."""
        for name in ("list_head", "rb_node"):
            assert name not in FORENSICALLY_TRAVERSED_STRUCTS


class TestSymbolNormalisation:
    """A constant virtual-address base must not read as total disagreement."""

    def test_uniform_base_offset_is_removed(self) -> None:
        delta = -0x1_0000
        gt = {f"sym{i}": 0xFFFF_8000_0800_0000 + i * 0x10 for i in range(100)}
        pak = {name: addr + delta for name, addr in gt.items()}
        result = compare_symbols(
            {n: {"address": a} for n, a in pak.items()},
            {n: {"address": a} for n, a in gt.items()},
        )

        assert result.address_matches == 0
        assert result.modal_delta == delta
        assert result.normalised_matches == 100

    def test_correct_profile_has_zero_delta_and_equal_counts(self) -> None:
        gt = {f"sym{i}": 0xFFFF_FFFF_8100_0000 + i * 8 for i in range(50)}
        result = compare_symbols(
            {n: {"address": a} for n, a in gt.items()},
            {n: {"address": a} for n, a in gt.items()},
        )

        assert result.modal_delta == 0
        assert result.address_matches == result.normalised_matches == 50

    def test_genuine_disagreement_survives_normalisation(self) -> None:
        """Scattered deltas have no mode to remove, so agreement stays low."""
        gt = {f"sym{i}": 0x1000 + i * 8 for i in range(20)}
        pak = {name: addr + i * 977 for i, (name, addr) in enumerate(gt.items())}
        result = compare_symbols(
            {n: {"address": a} for n, a in pak.items()},
            {n: {"address": a} for n, a in gt.items()},
        )

        assert result.normalised_matches <= 2

    def test_recall_uses_the_ground_truth_total(self) -> None:
        """Symbols the profile lacks must dilute the score, not vanish."""
        gt = {f"sym{i}": i * 8 for i in range(100)}
        pak = {f"sym{i}": i * 8 for i in range(25)}
        result = compare_symbols(
            {n: {"address": a} for n, a in pak.items()},
            {n: {"address": a} for n, a in gt.items()},
        )

        assert result.shared == 25
        assert result.gt_total == 100
        assert result.normalised_matches == 25

    def test_empty_tables_do_not_raise(self) -> None:
        result = compare_symbols({}, {})
        assert result.shared == 0
        assert result.modal_delta == 0


def _symbols(addresses: dict[str, int]) -> dict[str, Any]:
    """Symbol table in ISF shape."""
    return {name: {"address": addr} for name, addr in addresses.items()}


class TestResidualAttribution:
    """Every disagreeing symbol must be attributed to a named cause."""

    def test_residual_is_fully_partitioned(self) -> None:
        """shared == matches + per-CPU + duplicates, with nothing left over."""
        gt = {f"sym{i}": 0xFFFF_FFFF_8100_0000 + i * 8 for i in range(40)}
        pak = dict(gt)
        pak["sym3"] = 0xFFFF_FFFF_8200_0000  # a name resolved elsewhere
        result = compare_symbols(_symbols(pak), _symbols(gt))

        assert result.shared == (
            result.normalised_matches + result.percpu_mismatches + result.duplicate_names
        )

    def test_a_name_resolved_to_another_instance_is_counted(self) -> None:
        gt = {f"sym{i}": 0xFFFF_FFFF_8100_0000 + i * 8 for i in range(40)}
        pak = dict(gt) | {"sym3": 0xFFFF_FFFF_8200_0000}
        result = compare_symbols(_symbols(pak), _symbols(gt))

        assert result.duplicate_names == 1
        assert result.percpu_mismatches == 0

    def test_a_correct_profile_has_no_duplicates(self) -> None:
        gt = {f"sym{i}": 0xFFFF_FFFF_8100_0000 + i * 8 for i in range(40)}
        result = compare_symbols(_symbols(gt), _symbols(gt))

        assert result.duplicate_names == 0
        assert result.percpu_mismatches == 0

    def test_percpu_symbols_are_not_charged_as_duplicates(self) -> None:
        """Section-relative per-CPU addresses are a separate, known defect."""
        gt = {f"sym{i}": 0xFFFF_FFFF_8100_0000 + i * 8 for i in range(40)}
        gt |= {"__per_cpu_start": 0x0, "__per_cpu_end": 0x3_6000}
        gt |= {f"pc{i}": 0x1000 + i * 8 for i in range(5)}
        pak = dict(gt) | {f"pc{i}": 0xFFFF_FFFF_9000_0000 + i * 8 for i in range(5)}
        result = compare_symbols(_symbols(pak), _symbols(gt))

        assert result.percpu_mismatches == 5
        assert result.duplicate_names == 0

    def test_the_percpu_end_boundary_counts_as_percpu(self) -> None:
        """__per_cpu_end is itself emitted section-relative, so include it."""
        gt = _symbols({"__per_cpu_start": 0x0, "__per_cpu_end": 0x3_6000}) | _symbols(
            {f"sym{i}": 0xFFFF_FFFF_8100_0000 + i * 8 for i in range(10)}
        )
        pak = dict(gt)
        pak["__per_cpu_end"] = {"address": 0xFFFF_FFFF_9000_0000}
        result = compare_symbols(pak, gt)

        assert (result.percpu_mismatches, result.duplicate_names) == (1, 0)

    def test_without_percpu_bounds_everything_is_a_duplicate(self) -> None:
        """No window means no evidence, so the residual is not explained away."""
        gt = {f"sym{i}": 0xFFFF_FFFF_8100_0000 + i * 8 for i in range(10)}
        pak = dict(gt) | {"sym2": 0x1234}
        result = compare_symbols(_symbols(pak), _symbols(gt))

        assert result.duplicate_names == 1

    def test_window_needs_both_bounds_as_integers(self) -> None:
        assert _percpu_window({}) is None
        assert _percpu_window({"__per_cpu_start": {"address": 0}}) is None
        assert (
            _percpu_window({"__per_cpu_start": {"address": 0}, "__per_cpu_end": {"address": "x"}})
            is None
        )
        assert _percpu_window(
            {"__per_cpu_start": {"address": 0}, "__per_cpu_end": {"address": 0x100}}
        ) == (0, 0x100)

    def test_inverted_bounds_are_rejected(self) -> None:
        assert (
            _percpu_window({"__per_cpu_start": {"address": 0x100}, "__per_cpu_end": {"address": 0}})
            is None
        )


class TestAddresslessSymbols:
    """One malformed symbol must not abandon the other 40 000.

    A ground-truth symbol with no ``address`` key used to be admitted by
    ``_symbol_deltas`` -- its ``-1`` sentinel passed the integer filter -- land in
    the residual, and then abort the whole corpus comparison from
    ``_duplicate_name_groups`` with ``KeyError: 'address'``.
    """

    def test_an_addressless_ground_truth_symbol_is_skipped_not_fatal(self) -> None:
        gt = _symbols({f"sym{i}": 0xFFFF_FFFF_8100_0000 + i * 8 for i in range(10)})
        gt["broken"] = {"constant_data": "no address here"}
        pak = dict(gt) | {"broken": {"address": 0xFFFF_FFFF_8200_0000}}

        result = compare_symbols(pak, gt)

        assert result.shared == 10
        assert result.duplicate_names == 0
        assert [g.name for g in result.duplicate_name_groups] == []

    def test_an_addressless_pakunoda_symbol_is_skipped_too(self) -> None:
        """A one-sided address yields no comparison, so it yields no verdict."""
        gt = _symbols({f"sym{i}": 0xFFFF_FFFF_8100_0000 + i * 8 for i in range(10)})
        pak = dict(gt) | {"sym4": {"type": {"kind": "base", "name": "long int"}}}

        result = compare_symbols(pak, gt)

        assert result.shared == 9
        assert result.duplicate_names == 0

    def test_the_partition_still_holds_with_a_malformed_symbol(self) -> None:
        gt = _symbols({f"sym{i}": 0xFFFF_FFFF_8100_0000 + i * 8 for i in range(20)})
        gt["broken"] = {}
        pak = dict(gt) | {"sym7": {"address": 0xFFFF_FFFF_8300_0000}}

        result = compare_symbols(pak, gt)

        assert result.shared == (
            result.normalised_matches + result.percpu_mismatches + result.duplicate_names
        )
        assert len(result.duplicate_name_groups) == result.duplicate_names == 1


class TestDuplicateNameGroups:
    """The duplicate-name residual is reported as data, not only as a count.

    The population replaces measure_r6_targets' own value object, which compared
    raw addresses and would therefore have reported a whole-image relocation as
    thousands of independent misses.
    """

    def test_the_group_count_equals_the_duplicate_count(self) -> None:
        gt = {f"sym{i}": 0xFFFF_FFFF_8100_0000 + i * 8 for i in range(40)}
        pak = dict(gt) | {"sym3": 0xFFFF_FFFF_8200_0000}
        result = compare_symbols(_symbols(pak), _symbols(gt))

        assert len(result.duplicate_name_groups) == result.duplicate_names == 1
        assert result.duplicate_name_groups[0].name == "sym3"

    def test_a_correct_profile_has_no_groups(self) -> None:
        gt = {f"sym{i}": 0xFFFF_FFFF_8100_0000 + i * 8 for i in range(40)}

        assert compare_symbols(_symbols(gt), _symbols(gt)).duplicate_name_groups == ()

    def test_addresses_are_reported_after_modal_normalisation(self) -> None:
        """A relocated image must not turn one duplicate into forty misses."""
        base_delta = -0x1_0000
        gt = {f"sym{i}": 0xFFFF_FFFF_8100_0000 + i * 8 for i in range(40)}
        pak = {name: addr + base_delta for name, addr in gt.items()}
        pak["sym3"] += 0x100
        result = compare_symbols(_symbols(pak), _symbols(gt))

        assert result.modal_delta == base_delta
        assert result.duplicate_names == 1
        group = result.duplicate_name_groups[0]
        assert group.gt_address == gt["sym3"]
        assert group.pakunoda_address == gt["sym3"] + 0x100
        assert group.pakunoda_address == pak["sym3"] - base_delta
        assert group.delta == 0x100

    def test_a_symbol_placed_above_ground_truth_reads_higher(self) -> None:
        gt = {f"sym{i}": 0xFFFF_FFFF_8100_0000 + i * 8 for i in range(20)}
        pak = dict(gt) | {"sym3": gt["sym3"] + 0x40}
        group = compare_symbols(_symbols(pak), _symbols(gt)).duplicate_name_groups[0]

        assert group.direction == "higher"
        assert group.is_higher is True
        assert group.delta == 0x40

    def test_a_symbol_placed_below_ground_truth_reads_lower(self) -> None:
        gt = {f"sym{i}": 0xFFFF_FFFF_8100_0000 + i * 8 for i in range(20)}
        pak = dict(gt) | {"sym3": gt["sym3"] - 0x40}
        group = compare_symbols(_symbols(pak), _symbols(gt)).duplicate_name_groups[0]

        assert group.direction == "lower"
        assert group.is_higher is False
        assert group.delta == -0x40

    def test_a_systematic_bias_is_re_derivable_from_the_groups(self) -> None:
        """The debian-12 arm64 evidence: 18 of 18 wrong addresses sit higher.

        A last-duplicate-wins rule biases every duplicate one way; eighteen
        independent ambiguities would scatter. The consumer must be able to
        recover that count from the groups alone.
        """
        gt = {f"sym{i}": 0xFFFF_FFFF_8100_0000 + i * 0x80 for i in range(100)}
        pak = dict(gt)
        biased = [f"sym{i}" for i in range(18)]
        for name in biased:
            pak[name] = gt[name] + 0x2000
        result = compare_symbols(_symbols(pak), _symbols(gt))
        groups = result.duplicate_name_groups

        assert result.duplicate_names == 18
        assert sum(1 for g in groups if g.is_higher) == 18
        assert sum(1 for g in groups if g.direction == "lower") == 0

    def test_percpu_artefacts_are_not_reported_as_duplicate_groups(self) -> None:
        gt = {f"sym{i}": 0xFFFF_FFFF_8100_0000 + i * 8 for i in range(40)}
        gt |= {"__per_cpu_start": 0x0, "__per_cpu_end": 0x3_6000}
        gt |= {f"pc{i}": 0x1000 + i * 8 for i in range(5)}
        pak = dict(gt) | {f"pc{i}": 0xFFFF_FFFF_9000_0000 + i * 8 for i in range(5)}
        result = compare_symbols(_symbols(pak), _symbols(gt))

        assert result.percpu_mismatches == 5
        assert result.duplicate_name_groups == ()

    def test_groups_are_sorted_by_ground_truth_address(self) -> None:
        """A quotable population needs a stable order across runs."""
        gt = {f"sym{i}": 0xFFFF_FFFF_8100_0000 + i * 8 for i in range(30)}
        pak = dict(gt)
        for name in ("sym20", "sym1", "sym11"):
            pak[name] = gt[name] + 0x60
        groups = compare_symbols(_symbols(pak), _symbols(gt)).duplicate_name_groups

        assert [g.name for g in groups] == ["sym1", "sym11", "sym20"]
        assert [g.gt_address for g in groups] == sorted(g.gt_address for g in groups)


class TestRecallIsSeparateFromAgreement:
    """A low recall is a kernel-config fact and must not read as a failure."""

    def test_recall_and_agreement_are_independent_columns(self, tmp_path: Path) -> None:
        """Every recovered symbol correct, yet only a quarter recovered."""
        gt = _isf({}, {f"sym{i}": 0x1000 + i * 8 for i in range(100)})
        pak = _isf({}, {f"sym{i}": 0x1000 + i * 8 for i in range(25)})
        result = compare_isfs(*_write_pair(tmp_path, pak, gt))

        assert result.symbol_agreement_normalised == 1.0
        assert result.symbol_recall == 0.25

    def test_table_reports_recall_and_duplicates_as_columns(self, tmp_path: Path) -> None:
        gt = _isf({}, {f"sym{i}": 0x1000 + i * 8 for i in range(100)})
        pak = _isf({}, {f"sym{i}": 0x1000 + i * 8 for i in range(25)})
        table = emit_latex_table([compare_isfs(*_write_pair(tmp_path, pak, gt))])

        assert r"\textbf{Sym Recall}" in table
        assert r"\textbf{Dup.}" in table
        assert "CONFIG\\_KALLSYMS\\_ALL" in table

    def test_caption_states_the_critical_struct_criterion(self, tmp_path: Path) -> None:
        """A reader of the table must not have to read the source for it.

        Asserts on the constant itself, not on a paraphrase of it. Pinning a
        restatement is what lets the caption and the criterion drift apart --
        the exact failure `CRITICAL_STRUCT_CRITERION` was introduced to
        prevent.
        """
        pak = gt = _isf({"task_struct": _struct({"comm": 0})})
        table = emit_latex_table([compare_isfs(*_write_pair(tmp_path, pak, gt))])

        assert f"{len(FORENSICALLY_TRAVERSED_STRUCTS)} structs" in table
        assert tex_escape(CRITICAL_STRUCT_CRITERION) in table
        assert tex_escape(METRIC_NOTES["symbol_recall"]) in table


class TestReportMetadata:
    """The JSON report carries its own glossary."""

    def test_criterion_and_struct_set_are_serialised(self, tmp_path: Path) -> None:
        pak = gt = _isf({"task_struct": _struct({"comm": 0})})
        report = comparisons_to_dict([compare_isfs(*_write_pair(tmp_path, pak, gt))])

        assert report["critical_struct_criterion"] == CRITICAL_STRUCT_CRITERION
        assert report["critical_structs"] == list(FORENSICALLY_TRAVERSED_STRUCTS)
        assert "symbol_recall" in report["metric_notes"]

    def test_existing_keys_are_preserved(self, tmp_path: Path) -> None:
        """Consumers read these; new keys may only be added alongside."""
        pak = gt = _isf({"task_struct": _struct({"comm": 0})}, {"init_task": 0x1000})
        report = comparisons_to_dict([compare_isfs(*_write_pair(tmp_path, pak, gt))])

        assert {"timestamp", "num_comparisons", "comparisons"} <= set(report)
        assert report["comparisons"][0]["symbol_recall"] == 1.0
        assert report["comparisons"][0]["duplicate_symbol_names"] == 0

    def test_legend_warns_against_reading_recall_as_quality(self) -> None:
        legend = _metric_legend()

        assert "symbol_recall" in legend
        assert "CONFIG_KALLSYMS_ALL" in legend

    def test_every_note_names_its_metric_or_criterion(self) -> None:
        for key, note in METRIC_NOTES.items():
            assert note.strip(), key

    def test_a_wrapped_note_stays_within_terminal_width(self) -> None:
        lines = _wrap_note("symbol_recall").splitlines()

        assert lines[0].strip() == "symbol_recall:"
        assert all(len(line) <= 80 for line in lines)


class TestSymbolDeltas:
    """Address differences, keyed by name so the residual can be attributed."""

    def test_deltas_are_pakunoda_minus_ground_truth(self) -> None:
        deltas = _symbol_deltas(
            _symbols({"a": 0x2000, "b": 0x1000}), _symbols({"a": 0x1000, "b": 0x1000})
        )

        assert deltas == {"a": 0x1000, "b": 0}

    def test_unshared_and_non_integer_addresses_are_skipped(self) -> None:
        deltas = _symbol_deltas(
            {"a": {"address": 0x10}, "b": {"address": None}, "c": {"address": 0x10}},
            {"a": {"address": 0x10}, "b": {"address": 0x10}},
        )

        assert deltas == {"a": 0}

    def test_a_missing_address_key_is_skipped_on_either_side(self) -> None:
        """The sentinel this replaced turned an absent key into the address -1."""
        deltas = _symbol_deltas(
            {"a": {"address": 0x10}, "b": {}, "c": {"address": 0x20}},
            {"a": {"address": 0x10}, "b": {"address": 0x10}, "c": {}},
        )

        assert deltas == {"a": 0}


class TestProvenanceCheck:
    """One comparison that distinguishes reconstruction from borrowing."""

    def test_detects_a_profile_for_another_build(self) -> None:
        gt = _isf({}, banner="Linux version 4.15.0-212-generic (buildd@host)")
        assert _build_matches_banner("vmlinux-4.15.0-1-amd64", gt) is False

    def test_accepts_the_matching_build(self) -> None:
        gt = _isf({}, banner="Linux version 4.15.0-212-generic (buildd@host)")
        assert _build_matches_banner("vmlinux-4.15.0-212-generic", gt) is True

    def test_tolerates_arch_suffix_conventions(self) -> None:
        gt = _isf({}, banner="Linux version 3.10.0-1160.el7.x86_64 (mockbuild@h)")
        assert _build_matches_banner("vmlinux-3.10.0-1160.el7", gt) is True

    def test_versionless_build_name_is_undecidable(self) -> None:
        """A bare 'vmlinux' says nothing; undecidable is not mismatched."""
        gt = _isf({}, banner="Linux version 3.10.0-1160.el7.x86_64 (mockbuild@h)")
        assert _build_matches_banner("vmlinux", gt) is None

    def test_undecidable_without_a_banner(self) -> None:
        assert _build_matches_banner("vmlinux-5.4.0-42-generic", _isf({})) is None

    def test_reads_the_build_from_profile_metadata(self) -> None:
        assert _selected_build(_isf({}, build="vmlinux-6.1.0-21-amd64")) == (
            "vmlinux-6.1.0-21-amd64"
        )

    def test_missing_metadata_yields_none(self) -> None:
        assert _selected_build(_isf({})) is None

    def test_extracts_the_release_from_a_banner(self) -> None:
        gt = _isf({}, banner="Linux version 6.1.0-21-amd64 (deb@l) #1 SMP")
        assert _banner_release(gt) == "6.1.0-21-amd64"

    def test_malformed_constant_data_yields_none(self) -> None:
        isf = _isf({})
        isf["symbols"]["linux_banner"] = {"address": 0, "constant_data": "!!!not b64"}
        assert _banner_release(isf) is None


class TestFormatting:
    def test_percentages_keep_two_decimals(self) -> None:
        """At one decimal, 99.96 % printed as 100.0 % — a claim not supported."""
        assert _pct(0.9996) == "99.96\\%"
        assert _pct(1.0) == "100.00\\%"

    def test_table_reports_strict_recall_and_gt_only(self, tmp_path: Path) -> None:
        pak = _isf({"task_struct": _struct({"a": 0})})
        gt = _isf({"task_struct": _struct({"a": 0, "b": 8})})
        table = emit_latex_table([compare_isfs(*_write_pair(tmp_path, pak, gt))])

        assert r"\textbf{Strict}" in table
        assert r"\textbf{Critical}" in table
        assert r"\textbf{GT-only}" in table
        assert r"\toprule" in table and r"\bottomrule" in table
        assert "|" not in table  # booktabs: no vertical rules
