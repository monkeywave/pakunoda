"""Wiring of R242's name-free recoveries into the synthesis and the pipeline.

The recoveries themselves are tested against bytes under `tests/unit/recovery/`.
Here only the gates around them are: the sets (`mod_tree` demanded, the static
objects optional, the sys_call_table marker in no set), BTF config
applicability, step order, gap-only publication, the end-of-table rule, verify
blinding and the post-merge tier. Every recovery is stubbed at the name
`data_symbols` imports, so each expectation is a literal.

Built on the image of `test_data_symbols_static_recoveries` (x86_64, KASLR
shift 0x0100_0000, image base 0xFFFF_FFFF_8000_0000).
"""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest

import pakunoda.pipeline_stages.post_merge_tiers as post_merge_tiers
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.constants import SYMBOL_RELEASE_RANGES
from pakunoda.init_task import InitTaskResult
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
from pakunoda.pipeline import SYNTHESIZED_SYMBOLS_KEY, PipelineResult
from pakunoda.pipeline_stages import synthesis_stage
from pakunoda.pipeline_stages.keys import STATIC_OBJECTS_KEY, STATIC_OBJECTS_PROVENANCE
from pakunoda.pipeline_stages.synthesis import (
    _completion_blinded_names,
    _symbols_absent_entirely,
    _synthesizable_here,
)
from pakunoda.recovery.ftrace_mod_maps import FTRACE_MOD_MAPS_NO_BODY_WARNING
from pakunoda.recovery.ftrace_ops import FTRACE_ABSENT_BY_CONFIG_WARNING
from pakunoda.recovery.sys_call_table_end import PAKUNODA_SYS_CALL_TABLE_END, VDSO_MAPPING
from pakunoda.symbol_synthesis import (
    config_gate,
    mod_tree,
    modules,
    mount_hash,
    static_objects,
    table_end,
)
from pakunoda.symbol_synthesis.config_gate import (
    config_inapplicable_symbols,
    static_objects_missing,
)
from pakunoda.symbol_synthesis.entry import synthesize_data_symbols
from pakunoda.symbol_synthesis.families import FAMILIES, merged_witnesses
from pakunoda.symbol_synthesis.frames import _KaslrFrame
from pakunoda.symbol_synthesis.mod_tree import MOD_TREE_NOT_APPLICABLE_WARNING, ModTreeStep
from pakunoda.symbol_synthesis.readers import _VaReader
from pakunoda.symbol_synthesis.static_objects import (
    STATIC_OBJECT_PROVENANCE_KEY,
    StaticObjectOutcome,
    StaticObjectRecovery,
    _StaticObjectInputs,
    resolve_static_objects,
)
from pakunoda.symbol_synthesis.symbol_sets import (
    COMPLETION_TARGETS,
    MOD_TREE,
    OPTIONAL_SYNTHESIZABLE_SYMBOLS,
    SCHED_CLASS_SYMBOLS,
    STATIC_OBJECT_OPTIONAL,
    STATIC_OBJECT_TIER_SYMBOLS,
    SYNTHESIZABLE_SYMBOLS,
)
from pakunoda.symbol_synthesis.table_end import (
    SYS_CALL_TABLE_END_MARKER_NOTE,
    _end_is_marked,
    _recover_sys_call_table_end_step,
    _TableEndInputs,
)
from tests.unit import test_data_symbols_static_recoveries as base

_ARCH = X86_64Arch()
_SHIFT = base._SHIFT
_FTRACE = frozenset({"ftrace_ops_list", "ftrace_list_end"})
_BASE_CLASSES = frozenset(f"{label}_sched_class" for label in ("stop", "dl", "rt", "fair", "idle"))
#: Every config-witnessed name, demanded or optional, derived from `families` so a
#: new witnessed family needs no edit here.
_WITNESSED = frozenset(merged_witnesses())
#: The struct witnesses (``member is None``); the one member witness is
#: ``task_struct.scx``, which `_witness_btf` builds through its *scx* flag.
_WITNESS_STRUCTS = tuple(sorted({s for s, m in merged_witnesses().values() if m is None}))
#: Every static object except the config-witnessed ones: what base BTF admits.
_UNWITNESSED = STATIC_OBJECT_TIER_SYMBOLS - _WITNESSED


def _struct(type_id: int, name: str, members: list[BTFMember]) -> BTFType:
    return BTFType(id=type_id, kind=BTFKind.STRUCT, name=name, size=64, members=members)


def _witness_btf(*structs: str, scx: bool = False) -> BTFTypeTable:
    """A table defining each of *structs* (one member each), and task_struct.scx."""
    types = [
        BTFType(id=0, kind=BTFKind.VOID, name=""),
        BTFType(id=1, kind=BTFKind.INT, name="int", size=4, bits=32),
    ]
    types += [_struct(2 + i, name, [BTFMember("x", 1, 0)]) for i, name in enumerate(structs)]
    task_members = [BTFMember("pid", 1, 0)] + ([BTFMember("scx", 1, 64)] if scx else [])
    types.append(_struct(2 + len(structs), "task_struct", task_members))
    return BTFTypeTable(types)


def _synthesize(
    symbols: dict[str, int] | None,
    *,
    metadata: dict[str, Any] | None = None,
) -> tuple[dict[str, int], dict[str, str]]:
    refusals: dict[str, str] = {}
    found = synthesize_data_symbols(
        base._dump(),
        base._ARCH,
        base._anchor(),
        _SHIFT,
        base._btf(),
        refusal_sink=refusals,
        symbols=symbols,
        metadata_sink=metadata,
    )
    return found, refusals


# --- the sets ----------------------------------------------------------------------


class TestTheSets:
    def test_mod_tree_is_demanded(self) -> None:
        assert MOD_TREE in SYNTHESIZABLE_SYMBOLS
        assert MOD_TREE not in OPTIONAL_SYNTHESIZABLE_SYMBOLS

    def test_the_static_objects_are_the_named_family(self) -> None:
        """The set is exactly the ``static_objects`` families, R242's names among them."""
        family_names = frozenset().union(
            *(row.names for row in FAMILIES if row.optional_set == "static_objects")
        )
        assert family_names == STATIC_OBJECT_OPTIONAL
        r242_names = {"prog_idr", "keyboard_notifier_list", "tty_drivers", "ftrace_mod_maps"}
        assert r242_names | {VDSO_MAPPING} | _FTRACE | SCHED_CLASS_SYMBOLS <= STATIC_OBJECT_OPTIONAL
        assert _BASE_CLASSES | {"ext_sched_class"} == SCHED_CLASS_SYMBOLS

    def test_the_family_is_optional_and_never_demanded(self) -> None:
        assert STATIC_OBJECT_OPTIONAL <= OPTIONAL_SYNTHESIZABLE_SYMBOLS
        assert STATIC_OBJECT_OPTIONAL.isdisjoint(SYNTHESIZABLE_SYMBOLS)
        assert STATIC_OBJECT_OPTIONAL <= COMPLETION_TARGETS

    def test_the_marker_is_in_no_set(self) -> None:
        """A complete dump never has it, so it must not count as missing anywhere."""
        for names in (
            SYNTHESIZABLE_SYMBOLS,
            OPTIONAL_SYNTHESIZABLE_SYMBOLS,
            COMPLETION_TARGETS,
            STATIC_OBJECT_TIER_SYMBOLS,
        ):
            assert PAKUNODA_SYS_CALL_TABLE_END not in names

    def test_the_tier_never_seeks_vdso_mapping(self) -> None:
        assert VDSO_MAPPING not in STATIC_OBJECT_TIER_SYMBOLS

    def test_mod_tree_is_not_release_ranged(self) -> None:
        """`SYMBOL_RELEASE_RANGES` holds required names only; BTF gates mod_tree.

        Every BTF-bearing kernel postdates 4.15, so the BTF witness subsumes
        the contract's ``since=4.15``.
        """
        assert MOD_TREE not in SYMBOL_RELEASE_RANGES


# --- applicability ------------------------------------------------------------------


class TestConfigApplicability:
    def test_no_btf_excuses_nothing(self) -> None:
        assert config_inapplicable_symbols(None) == frozenset()

    def test_a_bare_table_excuses_every_witnessed_name(self) -> None:
        assert config_inapplicable_symbols(_witness_btf()) == _WITNESSED
        assert {MOD_TREE, "prog_idr", "ext_sched_class"} | _FTRACE <= _WITNESSED

    def test_each_witness_admits_its_names(self) -> None:
        member_witnesses = {w for w in merged_witnesses().values() if w[1] is not None}
        assert member_witnesses == {("task_struct", "scx")}, "extend _witness_btf for a new one"
        btf = _witness_btf(*_WITNESS_STRUCTS, scx=True)
        assert config_inapplicable_symbols(btf) == frozenset()

    def test_ftrace_ops_admits_both_ftrace_names(self) -> None:
        assert _FTRACE.isdisjoint(config_inapplicable_symbols(_witness_btf("ftrace_ops")))

    def test_ftrace_mod_maps_needs_its_element_struct(self) -> None:
        """No `ftrace_mod_map` in BTF (FUNCTION_TRACER=n): silently not applicable."""
        assert "ftrace_mod_maps" in config_inapplicable_symbols(_witness_btf("ftrace_ops"))
        assert "ftrace_mod_maps" not in config_inapplicable_symbols(_witness_btf("ftrace_mod_map"))

    def test_the_ext_class_needs_task_struct_scx(self) -> None:
        assert "ext_sched_class" in config_inapplicable_symbols(_witness_btf())
        assert "ext_sched_class" not in config_inapplicable_symbols(_witness_btf(scx=True))


class TestStaticObjectsMissing:
    def test_none_means_every_applicable_name(self) -> None:
        assert static_objects_missing(_witness_btf(), None) == _UNWITNESSED

    def test_a_table_holding_every_applicable_name_needs_nothing(self) -> None:
        """The 6.1 ALL=y shape: no ftrace_ops in BTF, every class named."""
        present = set(_UNWITNESSED) | {"init_task"}
        assert static_objects_missing(_witness_btf(), present) == frozenset()

    def test_only_absent_names_are_missing(self) -> None:
        btf = _witness_btf("ftrace_ops")
        missing = static_objects_missing(btf, set(_BASE_CLASSES))
        assert missing == _FTRACE


class TestDemandGate:
    def test_mod_tree_is_demanded_where_btf_has_its_root(self) -> None:
        here = _synthesizable_here(_ARCH, btf_table=_witness_btf("mod_tree_root"))
        assert MOD_TREE in here

    def test_mod_tree_is_not_demanded_without_its_root(self) -> None:
        assert MOD_TREE not in _synthesizable_here(_ARCH, btf_table=_witness_btf())

    def test_no_btf_keeps_the_old_answer_plus_mod_tree(self) -> None:
        assert MOD_TREE in _synthesizable_here(_ARCH)

    def test_a_build_without_its_root_never_holds_the_gate(self) -> None:
        absent = _symbols_absent_entirely({}, arch=_ARCH, btf_table=_witness_btf())
        assert MOD_TREE not in absent

    def test_optional_names_never_hold_the_gate(self) -> None:
        absent = _symbols_absent_entirely({}, arch=_ARCH)
        assert absent.isdisjoint(STATIC_OBJECT_OPTIONAL)


class TestVerifyModeBlinding:
    def test_every_new_name_present_is_blinded(self) -> None:
        table = dict.fromkeys(STATIC_OBJECT_OPTIONAL | {MOD_TREE, "jiffies"}, 1)
        hidden = _completion_blinded_names(table, _ARCH)
        assert STATIC_OBJECT_OPTIONAL | {MOD_TREE} <= hidden
        assert "jiffies" not in hidden


# --- the synthesis steps ---------------------------------------------------------------


@pytest.fixture
def calls(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Order of the modules, mod_tree, module_kset, mount-hash and static-object work."""
    order: list[str] = []

    def record(name: str, result: Any) -> MagicMock:
        def called(*_args: Any, **_kwargs: Any) -> Any:
            order.append(name)
            return result

        return MagicMock(side_effect=called)

    monkeypatch.setattr(modules, "_recover_modules", record("modules", (None, "no")))
    monkeypatch.setattr(mod_tree, "recover_mod_tree", record("mod_tree", (None, "no")))
    monkeypatch.setattr(modules, "recover_module_kset", record("module_kset", (None, "no")))
    monkeypatch.setattr(mount_hash, "_recover_mount_hash_step", record("mount_hash", None))
    monkeypatch.setattr(
        static_objects,
        "resolve_static_objects",
        record("static", StaticObjectOutcome({}, {}, {})),
    )
    monkeypatch.setattr(config_gate, "config_inapplicable_symbols", lambda _btf: frozenset())
    return order


class TestStepOrder:
    def test_mod_tree_runs_between_modules_and_module_kset(self, calls: list[str]) -> None:
        """Base BTF has no `module.list`, so the modules step refuses inline."""
        _, refusals = _synthesize({"_etext": 1})
        assert "modules" in refusals
        assert calls[:2] == ["mod_tree", "module_kset"]

    def test_a_refused_modules_head_seeds_nothing(self, calls: list[str]) -> None:
        _synthesize({"_etext": 1})
        assert mod_tree.recover_mod_tree.call_args.kwargs["modules"] is None  # type: ignore[attr-defined]

    def test_the_static_objects_run_after_the_existing_steps(self, calls: list[str]) -> None:
        _synthesize({"_etext": 1})
        assert calls[-1] == "static"
        assert calls.index("static") > calls.index("mount_hash")


class TestModTreeGate:
    def test_not_sought_when_the_table_names_it(self, calls: list[str]) -> None:
        _, refusals = _synthesize({MOD_TREE: 0xFFFF_FFFF_8200_0000})
        assert "mod_tree" not in calls
        assert MOD_TREE not in refusals

    def test_a_named_mod_tree_is_excused_not_refused(self, calls: list[str]) -> None:
        out = MagicMock()
        step = ModTreeStep(*(MagicMock(),) * 7, frozenset({MOD_TREE}), "head")
        step.run(out)
        out.reporter.excuse.assert_called_once_with(MOD_TREE)
        out.reporter.refuse.assert_not_called()

    # R242 2026-10-09: `mod_tree` is demanded, so an inapplicable one is
    # refused aloud (TestRefusalTotality), never skipped in silence.
    def test_not_sought_but_explicitly_refused_without_its_btf_root(
        self,
        calls: list[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(
            config_gate, "config_inapplicable_symbols", lambda _btf: frozenset({MOD_TREE})
        )
        _, refusals = _synthesize({})
        assert "mod_tree" not in calls
        assert refusals[MOD_TREE] == MOD_TREE_NOT_APPLICABLE_WARNING

    def test_nothing_recorded_when_inapplicable_and_named(
        self,
        calls: list[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(
            config_gate, "config_inapplicable_symbols", lambda _btf: frozenset({MOD_TREE})
        )
        _, refusals = _synthesize({MOD_TREE: 0xFFFF_FFFF_8200_0000})
        assert "mod_tree" not in calls
        assert MOD_TREE not in refusals

    def test_a_refusal_is_filed_when_sought(self, calls: list[str]) -> None:
        _, refusals = _synthesize({})
        assert "mod_tree" in calls
        assert refusals[MOD_TREE] == "no"

    def test_a_publication_is_de_shifted_and_its_route_recorded(
        self,
        calls: list[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(
            mod_tree, "recover_mod_tree", MagicMock(return_value=(0xFFFF_FFFF_8320_7980, ""))
        )
        metadata: dict[str, Any] = {}
        found, _ = _synthesize({}, metadata=metadata)
        assert found[MOD_TREE] == 0xFFFF_FFFF_8320_7980 - _SHIFT
        assert metadata[STATIC_OBJECT_PROVENANCE_KEY][MOD_TREE] == "recovery.mod_tree"


class TestStaticObjectsAreGapOnly:
    def test_nothing_runs_when_the_table_names_every_applicable_object(
        self,
        calls: list[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(
            config_gate,
            "config_inapplicable_symbols",
            lambda _btf: frozenset(STATIC_OBJECT_TIER_SYMBOLS - _BASE_CLASSES),
        )
        metadata: dict[str, Any] = {}
        _synthesize(dict.fromkeys(_BASE_CLASSES | {MOD_TREE}, 1), metadata=metadata)
        assert "static" not in calls
        assert STATIC_OBJECT_PROVENANCE_KEY not in metadata

    def test_only_missing_names_are_asked_for(self, calls: list[str]) -> None:
        resolve = static_objects.resolve_static_objects
        _synthesize(dict.fromkeys(_BASE_CLASSES, 1))
        wanted = resolve.call_args.args[1]  # type: ignore[attr-defined]
        assert wanted == STATIC_OBJECT_TIER_SYMBOLS - _BASE_CLASSES


class TestFtraceAbsentByConfigIsSilent:
    def test_a_build_without_ftrace_ops_records_nothing(self) -> None:
        """Base BTF has no `struct ftrace_ops`: the 6.1 FUNCTION_TRACER=n shape."""
        metadata: dict[str, Any] = {}
        found, refusals = _synthesize({"_etext": 1}, metadata=metadata)
        assert _FTRACE.isdisjoint(refusals)
        assert _FTRACE.isdisjoint(found)
        assert not any(FTRACE_ABSENT_BY_CONFIG_WARNING in r for r in refusals.values())

    def test_with_ftrace_ops_a_refusal_is_filed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(config_gate, "config_inapplicable_symbols", lambda _btf: frozenset())
        monkeypatch.setattr(
            static_objects,
            "recover_ftrace_pair",
            MagicMock(return_value=({}, dict.fromkeys(_FTRACE, "withheld"))),
        )
        _, refusals = _synthesize({"_etext": 1})
        assert {refusals[name] for name in _FTRACE} == {"withheld"}


# --- resolve_static_objects ------------------------------------------------------------


def _inputs(bodies: Any = None) -> _StaticObjectInputs:
    return _StaticObjectInputs(
        btf_table=MagicMock(),
        reader=MagicMock(arch=_ARCH),
        bodies=bodies,
        is_text=lambda _va: True,
        data_window=None,
        init_task_va=0xFFFF_FFFF_8200_0000,
    )


class TestResolveStaticObjects:
    def test_a_family_with_no_wanted_name_never_runs(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        sched = MagicMock(return_value=({}, {}))
        monkeypatch.setattr(static_objects, "recover_sched_classes", sched)
        resolve_static_objects(_inputs(), {"prog_idr"})
        assert sched.call_count == 0

    def test_only_wanted_names_are_kept_from_a_family(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(
            static_objects,
            "recover_sched_classes",
            MagicMock(
                return_value=(
                    {"fair_sched_class": 0x10, "rt_sched_class": 0x20},
                    {"dl_sched_class": "no"},
                )
            ),
        )
        outcome = resolve_static_objects(_inputs(), {"rt_sched_class", "dl_sched_class"})
        assert outcome.found == {"rt_sched_class": 0x20}
        assert outcome.refusals == {"dl_sched_class": "no"}
        assert outcome.routes == {"rt_sched_class": "recovery.sched_classes"}

    def test_without_bodies_the_code_only_routes_refuse(self) -> None:
        outcome = resolve_static_objects(_inputs(), {"keyboard_notifier_list", "tty_drivers"})
        assert outcome.found == {}
        assert set(outcome.refusals) == {"keyboard_notifier_list", "tty_drivers"}


class TestFtraceModMapsRoute:
    def test_without_bodies_it_refuses_with_the_no_body_reason(self) -> None:
        outcome = resolve_static_objects(_inputs(), {"ftrace_mod_maps"})
        assert outcome.found == {}
        assert outcome.refusals == {"ftrace_mod_maps": FTRACE_MOD_MAPS_NO_BODY_WARNING}

    def test_a_recovered_head_is_published_with_its_route(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        recover = MagicMock(return_value=(0xFFFF_FFFF_833F_9CA0, ""))
        monkeypatch.setattr(static_objects, "recover_ftrace_mod_maps", recover)
        outcome = resolve_static_objects(_inputs(bodies=MagicMock()), {"ftrace_mod_maps"})
        assert outcome.found == {"ftrace_mod_maps": 0xFFFF_FFFF_833F_9CA0}
        assert outcome.routes == {"ftrace_mod_maps": "recovery.ftrace_mod_maps"}

    def test_a_refusal_is_passed_through(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            static_objects, "recover_ftrace_mod_maps", MagicMock(return_value=(None, "withheld"))
        )
        outcome = resolve_static_objects(_inputs(bodies=MagicMock()), {"ftrace_mod_maps"})
        assert outcome.refusals == {"ftrace_mod_maps": "withheld"}

    def test_it_never_runs_when_not_wanted(self, monkeypatch: pytest.MonkeyPatch) -> None:
        recover = MagicMock(return_value=(None, "no"))
        monkeypatch.setattr(static_objects, "recover_ftrace_mod_maps", recover)
        resolve_static_objects(_inputs(bodies=MagicMock()), {"prog_idr"})
        assert recover.call_count == 0


# --- the end of sys_call_table ----------------------------------------------------------

_TABLE_LINK = 0xFFFF_FFFF_8240_02C0 - _SHIFT
_NR = 462


def _end_step(
    monkeypatch: pytest.MonkeyPatch,
    symbols: dict[str, int] | None,
    synthesized: dict[str, int],
    end: tuple[str, int] | None = (PAKUNODA_SYS_CALL_TABLE_END, 0xFFFF_FFFF_8240_1130),
) -> tuple[MagicMock, dict[str, Any]]:
    monkeypatch.setattr(table_end, "measure_table_length", MagicMock(return_value=_NR))
    recover = MagicMock(return_value=(end, "" if end else "refused: no NR"))
    monkeypatch.setattr(table_end, "recover_sys_call_table_end", recover)
    metadata: dict[str, Any] = {}
    _recover_sys_call_table_end_step(
        _inputs(),
        _TableEndInputs(MagicMock(), lambda: None, _KaslrFrame(_ARCH, _SHIFT)),
        symbols,
        synthesized,
        metadata,
    )
    return recover, metadata


_TEXT = {"_stext": 0xFFFF_FFFF_8100_0000, "_etext": 0xFFFF_FFFF_8200_0000}


class TestSysCallTableEnd:
    def test_a_kallsyms_named_table_is_never_touched(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        synthesized = {"sys_call_table": _TABLE_LINK}
        recover, metadata = _end_step(
            monkeypatch, {**_TEXT, "sys_call_table": _TABLE_LINK}, synthesized
        )
        assert recover.call_count == 0
        assert metadata == {}
        assert synthesized == {"sys_call_table": _TABLE_LINK}

    def test_no_table_no_work(self, monkeypatch: pytest.MonkeyPatch) -> None:
        recover, _ = _end_step(monkeypatch, dict(_TEXT), {})
        assert recover.call_count == 0

    def test_an_end_already_marked_by_a_symbol_is_left_alone(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        marked = {**_TEXT, "vdso_mapping": _TABLE_LINK + (_NR + 2) * 8}
        recover, metadata = _end_step(monkeypatch, marked, {"sys_call_table": _TABLE_LINK})
        assert recover.call_count == 0
        assert metadata == {}

    def test_an_unmarked_end_publishes_the_marker_with_its_note(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        synthesized = {"sys_call_table": _TABLE_LINK}
        recover, metadata = _end_step(monkeypatch, dict(_TEXT), synthesized)
        assert recover.call_args.kwargs["nr_content"] == _NR
        assert synthesized[PAKUNODA_SYS_CALL_TABLE_END] == 0xFFFF_FFFF_8240_1130 - _SHIFT
        record = metadata[STATIC_OBJECT_PROVENANCE_KEY][PAKUNODA_SYS_CALL_TABLE_END]
        assert record["note"] == SYS_CALL_TABLE_END_MARKER_NOTE
        assert record["entries"] == _NR

    def test_vdso_mapping_carries_no_marker_note(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _, metadata = _end_step(
            monkeypatch,
            dict(_TEXT),
            {"sys_call_table": _TABLE_LINK},
            end=(VDSO_MAPPING, 0xFFFF_FFFF_8240_1140),
        )
        assert "note" not in metadata[STATIC_OBJECT_PROVENANCE_KEY][VDSO_MAPPING]

    def test_a_refusal_is_recorded_but_never_filed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        synthesized = {"sys_call_table": _TABLE_LINK}
        _, metadata = _end_step(monkeypatch, dict(_TEXT), synthesized, end=None)
        assert set(synthesized) == {"sys_call_table"}
        assert metadata[STATIC_OBJECT_PROVENANCE_KEY][PAKUNODA_SYS_CALL_TABLE_END] == {
            "refused": "refused: no NR"
        }

    @pytest.mark.parametrize(
        ("offset", "marked"),
        [
            (0, False),
            (8, True),
            ((_NR + 4) * 8, False),
            ((_NR + 4) * 8 + 1, False),
        ],
    )
    def test_the_marked_window_is_half_open_below(self, offset: int, marked: bool) -> None:
        assert _end_is_marked(_TABLE_LINK, _NR, 8, [_TABLE_LINK + offset]) is marked


# --- the post-merge tier ----------------------------------------------------------------

_ANCHOR = InitTaskResult(
    va=0xFFFF_FFFF_8200_0000, phys=0x200_0000, va_to_pa_delta=0xFFFF_FFFF_8000_0000
)


def _tier(
    monkeypatch: pytest.MonkeyPatch,
    table: dict[str, int],
    *,
    synthesized: bool = False,
    btf: Any = None,
) -> tuple[MagicMock, PipelineResult, dict[str, int]]:
    recover = MagicMock(
        return_value=StaticObjectRecovery(
            symbols={"prog_idr": 0xFFFF_FFFF_8240_E620},
            refusals={"tty_drivers": "no"},
            routes={"prog_idr": "recovery.prog_idr"},
        )
    )
    monkeypatch.setattr(post_merge_tiers, "recover_static_objects", recover)
    monkeypatch.setattr(synthesis_stage, "post_merge_context", MagicMock())
    result = PipelineResult()
    if synthesized:
        result.metadata[SYNTHESIZED_SYMBOLS_KEY] = {}
    symbols = dict(table)
    inputs = synthesis_stage._post_merge_tier_inputs(
        result,
        MagicMock(),
        _ARCH,
        symbols,
        _witness_btf("bpf_prog_aux", "tty_driver") if btf is None else btf,
        0,
        _ANCHOR,
    )
    post_merge_tiers.run_post_merge_tier(post_merge_tiers.STATIC_OBJECTS_TIER, inputs)
    return recover, result, symbols


class TestPostMergeTier:
    def test_runs_and_adopts_when_synthesis_did_not(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        recover, result, symbols = _tier(monkeypatch, dict.fromkeys(_BASE_CLASSES, 1))
        assert recover.call_args.kwargs["wanted"] == {"prog_idr", "tty_drivers"}
        assert symbols["prog_idr"] == 0xFFFF_FFFF_8240_E620
        record = result.metadata[STATIC_OBJECTS_KEY]
        assert record["provenance"] == STATIC_OBJECTS_PROVENANCE
        assert record["symbols"] == ["prog_idr"]
        assert record["refusals"] == {"tty_drivers": "no"}
        assert record["routes"] == {"prog_idr": "recovery.prog_idr"}

    def test_skipped_when_nothing_applicable_is_missing(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        table = dict.fromkeys(_BASE_CLASSES | {"prog_idr", "tty_drivers"}, 1)
        recover, result, _ = _tier(monkeypatch, table)
        assert recover.call_count == 0
        assert STATIC_OBJECTS_KEY not in result.metadata

    def test_skipped_when_the_synthesis_ran(self, monkeypatch: pytest.MonkeyPatch) -> None:
        recover, result, _ = _tier(monkeypatch, {}, synthesized=True)
        assert recover.call_count == 0
        assert STATIC_OBJECTS_KEY not in result.metadata

    def test_skipped_without_real_btf(self, monkeypatch: pytest.MonkeyPatch) -> None:
        recover, _, _ = _tier(monkeypatch, {}, btf=MagicMock())
        assert recover.call_count == 0

    def test_the_tiers_share_one_post_merge_context(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        build = MagicMock()
        monkeypatch.setattr(synthesis_stage, "post_merge_context", build)
        monkeypatch.setattr(synthesis_stage, "BTFTypeTable", MagicMock)
        result = PipelineResult()
        args = (MagicMock(), _ARCH, {}, MagicMock(), 0, _ANCHOR)
        first = synthesis_stage._post_merge_context(result, *args)
        again = synthesis_stage._post_merge_context(result, *args)
        assert first is again is build.return_value
        assert build.call_count == 1
        assert build.call_args.args[2] is _ANCHOR

    def test_no_context_without_real_btf(self, monkeypatch: pytest.MonkeyPatch) -> None:
        build = MagicMock()
        monkeypatch.setattr(synthesis_stage, "post_merge_context", build)
        result = PipelineResult()
        assert (
            synthesis_stage._post_merge_context(result, MagicMock(), _ARCH, {}, None, 0, _ANCHOR)
            is None
        )
        assert build.call_count == 0


# --- `_VaReader.word` ---------------------------------------------------------------------


class TestVaReaderWord:
    def _reader(self, data: bytes) -> _VaReader:
        from tests.unit.test_pipeline_pointer_following import _StubDump

        return _VaReader(
            _StubDump(data=data),
            _ARCH,
            lambda va: va - 0x1000,
            lambda _p: None,  # type: ignore[arg-type]
        )

    def test_reads_an_unsigned_word_in_arch_byte_order(self) -> None:
        reader = self._reader(bytes(8) + (0x8000_0000_0000_0001).to_bytes(8, "little"))
        assert reader.word(0x1008) == 0x8000_0000_0000_0001

    def test_any_value_including_zero_and_non_kernel(self) -> None:
        reader = self._reader(bytes(8) + (0x1234).to_bytes(8, "little"))
        assert reader.word(0x1000) == 0
        assert reader.word(0x1008) == 0x1234

    def test_none_when_the_word_is_short(self) -> None:
        assert self._reader(bytes(12)).word(0x1008) is None
