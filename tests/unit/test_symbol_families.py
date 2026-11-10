"""`families.FAMILIES` and `synthesis.STEP_SPECS` are one consistent registration.

The derived sets themselves are pinned by `test_catalog_snapshot`; this pins
the invariants that make a single row sufficient.
"""

from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path
from typing import get_args

import pytest

from pakunoda.core.constants import SYMBOL_RELEASE_RANGES
from pakunoda.core.vol3_contract import SYMBOL_REQUIREMENTS
from pakunoda.pipeline_stages.post_merge_tiers import POST_MERGE_TIERS
from pakunoda.symbol_synthesis import synthesis
from pakunoda.symbol_synthesis.families import (
    FAMILIES,
    OptionalSet,
    SymbolFamily,
    family,
    merged_witnesses,
    names_where,
)
from pakunoda.symbol_synthesis.namespaces import NAMESPACE_STEPS
from pakunoda.symbol_synthesis.static_objects import (
    _STATIC_OBJECT_ROUTES,
    STATIC_OBJECT_ROUTE_FAMILIES,
    StaticObjectsStep,
)
from pakunoda.symbol_synthesis.symbol_sets import STATIC_OBJECT_TIER_SYMBOLS
from pakunoda.symbol_synthesis.synthesis import STEP_SPECS, Phase, StepSpec
from pakunoda.symbol_synthesis.table_end import TableEndStep

DOCS_TOOLS = Path(__file__).resolve().parents[2] / "docs" / "_tools"
if str(DOCS_TOOLS) not in sys.path:
    sys.path.insert(0, str(DOCS_TOOLS))

import inventory  # noqa: E402  (docs/_tools is not a package; same import as tests/docs)

_KEYS = [row.key for row in FAMILIES]


class TestFamilies:
    def test_keys_are_unique(self) -> None:
        assert len(set(_KEYS)) == len(_KEYS)

    def test_each_name_has_exactly_one_owner_family(self) -> None:
        owners = Counter(name for row in FAMILIES for name in row.names)
        assert {name for name, count in owners.items() if count > 1} == set()

    @pytest.mark.parametrize("row", FAMILIES, ids=_KEYS)
    def test_no_family_is_empty(self, row: SymbolFamily) -> None:
        assert family(row.key).names == row.names != frozenset()

    @pytest.mark.parametrize("row", FAMILIES, ids=_KEYS)
    def test_a_family_is_demanded_exactly_when_it_names_no_tier_set(
        self, row: SymbolFamily
    ) -> None:
        assert row.demanded == (row.optional_set is None)

    @pytest.mark.parametrize("row", FAMILIES, ids=_KEYS)
    def test_witnesses_and_tier_excludes_name_the_familys_own_symbols(
        self, row: SymbolFamily
    ) -> None:
        assert set(row.witnesses) <= row.names
        assert row.tier_excludes <= row.names

    def test_merged_witnesses_cover_every_family_witness(self) -> None:
        assert len(merged_witnesses()) == sum(len(row.witnesses) for row in FAMILIES)

    def test_demand_partitions_the_completion_targets(self) -> None:
        demanded, optional = names_where(demanded=True), names_where(demanded=False)
        assert demanded.isdisjoint(optional)
        assert demanded | optional == names_where()

    @pytest.mark.parametrize("row", FAMILIES, ids=_KEYS)
    def test_docs_slug_is_the_page_the_inventory_expects(self, row: SymbolFamily) -> None:
        pages = inventory.expected_symbol_pages()
        if row.docs_slug is None:
            assert all(pages[name] == {name} for name in row.names)
        else:
            assert row.names <= pages[row.docs_slug]

    def test_unknown_family_key_raises(self) -> None:
        with pytest.raises(KeyError):
            family("no_such_family")


#: Family names with no `SYMBOL_REQUIREMENTS` row on purpose. Any other name
#: without one is typed from BTF or emitted as ``void`` in the ISF, so a new
#: family must add its contract row rather than extend this allowlist.
_NAMES_WITHOUT_CONTRACT_ROW: dict[str, str] = {
    **dict.fromkeys(
        sorted(family("sched_classes").names),
        "linux.psscan reads every *_sched_class by address only, enumerating the "
        "names from the symbol table at run time; their type is never read",
    ),
    "timekeeper_data": "Volatility reads it only through the tk_core alias the "
    "emitter proves and types as tk_data (ISFGenerator._prove_tk_core_alias)",
    "vdso_mapping": "no Volatility plugin reads it; it is published by address only "
    "so the sys_call_table that precedes it is sized correctly",
}

#: ``static_objects`` names the post-merge tier seeks without a BTF config
#: witness on purpose: objects every kernel builds, so absent means unnamed,
#: never "not built". Without a witness `config_gate.static_objects_missing`
#: counts a name missing on every BTF kernel lacking it and the tier always runs.
_STATIC_OBJECTS_WITHOUT_WITNESS: dict[str, str] = dict.fromkeys(
    sorted(family("sched_classes").names - {"ext_sched_class"}),
    "the five base scheduling classes are built into every kernel; only "
    "ext_sched_class is config-dependent and is witnessed by task_struct.scx",
)


class TestGuards:
    """Registration gaps a new family would otherwise slip through silently."""

    @pytest.mark.parametrize("name", sorted(names_where()))
    def test_every_family_name_has_a_contract_row(self, name: str) -> None:
        if name in _NAMES_WITHOUT_CONTRACT_ROW:
            assert name not in SYMBOL_REQUIREMENTS, f"{name} gained a row; drop its allowlist entry"
            return
        assert name in SYMBOL_REQUIREMENTS, (
            f"{name!r} has no core.vol3_contract.SYMBOL_REQUIREMENTS row, so the ISF "
            "types it from BTF or as void; add a _sym(...) row to _REQUIREMENTS"
        )

    def test_the_contract_allowlist_names_only_family_names(self) -> None:
        assert set(_NAMES_WITHOUT_CONTRACT_ROW) <= names_where()

    @pytest.mark.parametrize("name", sorted(STATIC_OBJECT_TIER_SYMBOLS))
    def test_every_sought_static_object_has_a_btf_witness(self, name: str) -> None:
        if name in _STATIC_OBJECTS_WITHOUT_WITNESS:
            assert name not in merged_witnesses(), f"{name} gained a witness; drop its entry"
            return
        assert name in merged_witnesses(), (
            f"static object {name!r} declares no BTF witness, so static_objects_missing "
            "counts it missing on every BTF kernel built without it; add "
            "witnesses=_witnessed(...) to its SymbolFamily row"
        )

    def test_the_witness_allowlist_names_only_sought_static_objects(self) -> None:
        assert set(_STATIC_OBJECTS_WITHOUT_WITNESS) <= STATIC_OBJECT_TIER_SYMBOLS


class TestReleaseWindows:
    """The two release systems stay separate, but must not contradict each other."""

    @pytest.mark.parametrize("name", sorted(set(SYMBOL_RELEASE_RANGES) & set(SYMBOL_REQUIREMENTS)))
    def test_windows_agree_where_both_tables_scope_a_name(self, name: str) -> None:
        window = SYMBOL_REQUIREMENTS[name].kernel_range
        assert (window.introduced, window.removed) == SYMBOL_RELEASE_RANGES[name]


class TestOptionalSetTiers:
    @pytest.mark.parametrize("optional_set", get_args(OptionalSet))
    def test_each_optional_set_has_exactly_one_post_merge_tier(
        self, optional_set: OptionalSet
    ) -> None:
        assert [t.optional_set for t in POST_MERGE_TIERS].count(optional_set) == 1


class TestStaticObjectRoutes:
    def test_routes_are_the_static_object_families_the_tier_seeks(self) -> None:
        seekable = {
            row.key
            for row in FAMILIES
            if row.optional_set == "static_objects" and row.names - row.tier_excludes
        }
        assert set(STATIC_OBJECT_ROUTE_FAMILIES) == seekable
        assert len(STATIC_OBJECT_ROUTE_FAMILIES) == len(seekable)

    def test_the_step_publishes_the_route_families_in_route_order(self) -> None:
        (spec,) = [s for s in STEP_SPECS if s.step is StaticObjectsStep]
        assert spec.families == tuple(key for key, _, _ in _STATIC_OBJECT_ROUTES)


class TestStepSpecs:
    def test_every_family_is_published_by_a_step(self) -> None:
        assert {key for spec in STEP_SPECS for key in spec.families} == set(_KEYS)

    def test_the_table_end_step_is_the_fixed_tail(self) -> None:
        """It must see every address the synthesis published, so nothing runs after it."""
        assert STEP_SPECS[-1].step is TableEndStep
        assert synthesis._LATE_STEPS[-1] is TableEndStep

    def test_phases_appear_in_run_order(self) -> None:
        order = list(Phase)
        ranks = [order.index(spec.phase) for spec in STEP_SPECS]
        assert ranks == sorted(ranks)

    @pytest.mark.parametrize(
        "spec",
        [s for s in STEP_SPECS if s.phase in {Phase.NAMESPACE, Phase.READER, Phase.LATE}],
        ids=lambda s: s.name,
    )
    def test_gap_fill_phases_hold_only_step_classes(self, spec: StepSpec) -> None:
        assert not isinstance(spec.step, str)

    def test_the_namespace_rows_are_the_namespace_family_tuple(self) -> None:
        assert synthesis._NAMESPACE_STEPS == NAMESPACE_STEPS

    def test_a_named_spec_reports_its_string(self) -> None:
        assert StepSpec("x", Phase.IMAGE, ()).name == "x"
