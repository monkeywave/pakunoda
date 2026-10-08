"""Tests for core/vol3_contract.py — the Volatility 3 profile contract.

Three properties this file is here to hold:

* the scope machinery picks the right spelling for a given kernel and
  architecture, and picks *something* when it knows neither,
* every descriptor in the table is well formed against the grammar
  `core.isf_descriptors` walks, so nothing in it can produce a reference the
  emitter's guard cannot even parse,
* the plugin contracts and the symbol table agree -- no contract names a
  symbol the table has never heard of.

Corpus agreement is a separate question with a separate test:
``tests/unit/experiments/test_derive_symbol_types.py`` checks the descriptors
against the checked-in dwarf2json evidence.
"""

from __future__ import annotations

from typing import Any

import pytest

from pakunoda.core.constants import VOL3_REQUIRED_SYMBOLS, group_is_answered
from pakunoda.core.isf_descriptors import descriptor_targets
from pakunoda.core.vol3_contract import (
    ANY_ARCH,
    ANY_BUILD,
    ANY_RELEASE,
    ARCH_AARCH64,
    ARCH_X86_64,
    CPU_COUNT_SENTINEL,
    DEFAULT_VOL_BUILD,
    NET_SYMBOLS_TYPE_CLASS_GATE,
    SUPPORTED_VOL_BUILDS,
    PLUGIN_CONTRACTS,
    SYMBOL_REQUIREMENTS,
    VOL_ARM64_FORK,
    VOL_LEGACY_CHECKOUT,
    VOL_PIP,
    VOL_STOCK_DEVELOP,
    KernelRange,
    MemberRequirement,
    NamedDescriptor,
    ShapeDescriptor,
    SymbolRequirement,
    VolatilityRange,
    build_dependent_type_class_names,
    mandatory_type_class_names,
    applicable_descriptors,
    contract_symbol_names,
    derive_symbol_type_map,
    expected_absence,
    member,
    named,
    plugin_root_type_names,
    raising_type_class_names,
    resolve_symbol_type,
    shape,
    user_type,
)

#: Every ``kind`` the ISF descriptor grammar defines. Restated rather than
#: imported because `isf_descriptors` exposes only the naming kinds as a
#: mapping -- the wrappers and the terminal are implicit there.
VALID_KINDS = frozenset(
    {"base", "struct", "union", "enum", "pointer", "array", "bitfield", "function"}
)


def assert_well_formed(descriptor: Any, *, path: str) -> None:
    """Every node of *descriptor* is a shape the ISF grammar recognises."""
    assert isinstance(descriptor, dict), f"{path}: not a mapping"
    kind = descriptor.get("kind")
    assert kind in VALID_KINDS, f"{path}: unknown kind {kind!r}"

    if kind in ("base", "struct", "union", "enum"):
        assert isinstance(descriptor.get("name"), str), f"{path}: {kind} needs a name"
        return
    if kind == "function":
        return
    if kind == "array":
        assert isinstance(descriptor.get("count"), int), f"{path}: array needs a count"
    child_key = "type" if kind == "bitfield" else "subtype"
    assert child_key in descriptor, f"{path}: {kind} needs a {child_key}"
    assert_well_formed(descriptor[child_key], path=f"{path}.{child_key}")


class TestKernelRange:
    """The half-open release window every scoped answer carries."""

    def test_open_range_contains_everything(self) -> None:
        """A range with neither bound is the unrestricted window."""
        assert ANY_RELEASE.contains((3, 10))
        assert ANY_RELEASE.contains((6, 14))

    def test_introduced_excludes_earlier_releases(self) -> None:
        """``since`` is inclusive; anything below it is outside."""
        window = KernelRange(introduced=(5, 10))
        assert not window.contains((5, 4))
        assert window.contains((5, 10))
        assert window.contains((6, 1))

    def test_removed_is_exclusive(self) -> None:
        """``until`` is the first release *outside* the window."""
        window = KernelRange(removed=(4, 15))
        assert window.contains((4, 14))
        assert not window.contains((4, 15))

    @pytest.mark.parametrize("release", [None, (0, 0)])
    def test_unknown_release_matches_every_window(self, release: Any) -> None:
        """An unparseable banner must not cost the profile all its types.

        The fail-open direction: a symbol typed from the wrong window is still
        caught by the emitter's `descriptor_resolves` guard, whereas refusing
        to type anything would leave every symbol void.
        """
        assert KernelRange((5, 10), (6, 0)).contains(release)


class TestVolatilityRange:
    """The half-open *build* window, the consumer-side twin of `KernelRange`."""

    def test_open_range_contains_every_build(self) -> None:
        for build in (VOL_ARM64_FORK, VOL_PIP, VOL_LEGACY_CHECKOUT, VOL_STOCK_DEVELOP):
            assert ANY_BUILD.contains(build)

    def test_introduced_excludes_earlier_builds(self) -> None:
        window = VolatilityRange(introduced=VOL_PIP)
        assert not window.contains(VOL_ARM64_FORK)
        assert window.contains(VOL_PIP)
        assert window.contains(VOL_STOCK_DEVELOP)

    def test_removed_is_exclusive(self) -> None:
        """``[introduced, removed)``: the removing build is already outside.

        Load-bearing for ``module_sect_attr``, whose mandatory window ends at
        2.27.1 -- the release that demoted it must not still be asked for it.
        """
        window = VolatilityRange(introduced=VOL_PIP, removed=VOL_LEGACY_CHECKOUT)
        assert window.contains(VOL_PIP)
        assert not window.contains(VOL_LEGACY_CHECKOUT)

    def test_the_patch_level_separates_two_builds_of_one_minor(self) -> None:
        """2.27.0 and 2.27.1 differ, which a two-field version could not say."""
        window = VolatilityRange(introduced=VOL_PIP, removed=VOL_LEGACY_CHECKOUT)
        assert window.contains((2, 27, 0))
        assert not window.contains((2, 27, 1))

    def test_disjoint_windows_admit_exactly_one_build_each(self) -> None:
        """The property that lets one requirement be written as two entries.

        `VolatilityRange` has no fail-open branch precisely so that a build
        cannot fall into both halves and be counted twice.
        """
        mandatory = VolatilityRange(introduced=VOL_PIP, removed=VOL_LEGACY_CHECKOUT)
        optional = VolatilityRange(introduced=VOL_LEGACY_CHECKOUT)
        for build in (VOL_ARM64_FORK, VOL_PIP, VOL_LEGACY_CHECKOUT, VOL_STOCK_DEVELOP):
            assert not (mandatory.contains(build) and optional.contains(build))


class TestScopeFiltering:
    """Release and architecture filtering, as the descriptor forms apply it."""

    def test_arch_scope_excludes_other_architectures(self) -> None:
        """A descriptor scoped to one architecture does not apply to another."""
        descriptor = named({"kind": "base", "name": "int"}, arches=frozenset({ARCH_X86_64}))
        assert descriptor.applies_to((6, 1), ARCH_X86_64)
        assert not descriptor.applies_to((6, 1), ARCH_AARCH64)

    def test_unknown_arch_matches_every_scope(self) -> None:
        """An unknown architecture is treated the way an unknown release is."""
        descriptor = named({"kind": "base", "name": "int"}, arches=frozenset({ARCH_AARCH64}))
        assert descriptor.applies_to((6, 1), None)

    def test_symbol_level_scope_is_independent_of_descriptor_scope(self) -> None:
        """A symbol can exist everywhere and still be spelled differently."""
        requirement = SYMBOL_REQUIREMENTS["kallsyms_num_syms"]
        assert requirement.applies_to((3, 10), ARCH_X86_64)
        assert requirement.applies_to((6, 14), ARCH_X86_64)


class TestNamedDescriptor:
    """The literal spelling, and the copy it hands out."""

    def test_as_isf_returns_a_deep_copy(self) -> None:
        """Mutating the result cannot reach back into the table."""
        descriptor = SYMBOL_REQUIREMENTS["module_kset"].alternatives[0]
        assert isinstance(descriptor, NamedDescriptor)
        first = descriptor.as_isf()
        first["subtype"]["name"] = "clobbered"
        assert descriptor.as_isf() == {
            "kind": "pointer",
            "subtype": {"kind": "struct", "name": "kset"},
        }


class TestShapeDescriptor:
    """The WI-3 placeholder for symbols whose kernel type is anonymous."""

    def test_tk_core_carries_a_shape_alternative(self) -> None:
        """tk_core's pre-6.13 answer is its member shape, not a name."""
        alternatives = SYMBOL_REQUIREMENTS["tk_core"].alternatives
        shapes = [alt for alt in alternatives if isinstance(alt, ShapeDescriptor)]
        assert [alt.members for alt in shapes] == [("seq", "timekeeper")]

    def test_shape_is_skipped_by_resolution(self) -> None:
        """Nothing resolves a shape yet, so a pre-6.13 kernel gets no answer."""
        assert resolve_symbol_type("tk_core", release=(5, 4)) is None

    def test_shape_only_requirement_has_no_default(self) -> None:
        """A symbol with no literal spelling contributes nothing to the flat map."""
        requirement = SymbolRequirement("anon", (shape("a", "b"),))
        assert requirement.default_descriptor is None


class TestResolveSymbolType:
    """Alternative selection: scope first, then what the profile can define."""

    def test_unknown_symbol_resolves_to_none(self) -> None:
        """A name the table has never heard of has no answer, not a void one."""
        assert resolve_symbol_type("not_a_real_symbol") is None

    def test_kernel_range_selects_the_right_width(self) -> None:
        """kallsyms_num_syms narrowed to `unsigned int` at 4.20."""
        assert resolve_symbol_type("kallsyms_num_syms", release=(4, 19)) == {
            "kind": "base",
            "name": "long unsigned int",
        }
        assert resolve_symbol_type("kallsyms_num_syms", release=(4, 20)) == {
            "kind": "base",
            "name": "unsigned int",
        }
        assert resolve_symbol_type("kallsyms_num_syms", release=(5, 4)) == {
            "kind": "base",
            "name": "unsigned int",
        }

    def test_markers_narrow_on_the_same_release_as_the_count(self) -> None:
        """`80ffbaa5b1bd` retyped `kallsyms_markers` alongside the count.

        Volatility's `KASConfig` derives `markers_type_size` from the count's
        type size, so a profile that disagreed between the two rows would make
        it stride the marker table at the wrong width and mis-resolve every
        symbol name.
        """
        assert resolve_symbol_type("kallsyms_markers", release=(4, 19)) == {
            "kind": "array",
            "count": 0,
            "subtype": {"kind": "base", "name": "long unsigned int"},
        }
        assert resolve_symbol_type("kallsyms_markers", release=(4, 20)) == {
            "kind": "array",
            "count": 0,
            "subtype": {"kind": "base", "name": "unsigned int"},
        }

    def test_arch_scope_selects_the_right_spelling(self) -> None:
        """vmemmap_base is an integer on x86_64 and a pointer on aarch64."""
        assert resolve_symbol_type("vmemmap_base", release=(6, 1), arch=ARCH_X86_64) == {
            "kind": "base",
            "name": "long unsigned int",
        }
        assert resolve_symbol_type("vmemmap_base", release=(6, 1), arch=ARCH_AARCH64) == {
            "kind": "pointer",
            "subtype": {"kind": "base", "name": "void"},
        }

    def test_sections_filter_falls_through_to_the_next_alternative(self) -> None:
        """A profile that cannot define `pg_data_t` gets `pglist_data` instead."""
        sections = {
            "base_types": {},
            "user_types": {"pglist_data": {}},
            "enums": {},
        }
        assert resolve_symbol_type("node_data", sections=sections) == {
            "kind": "array",
            "count": 0,
            "subtype": {"kind": "pointer", "subtype": {"kind": "struct", "name": "pglist_data"}},
        }

    def test_sections_filter_can_exhaust_every_alternative(self) -> None:
        """No spelling the profile can satisfy means no answer at all."""
        empty = {"base_types": {}, "user_types": {}, "enums": {}}
        assert resolve_symbol_type("prb", sections=empty) is None

    def test_result_is_not_shared_between_calls(self) -> None:
        """Two calls hand out two objects, so one caller cannot poison another."""
        first = resolve_symbol_type("init_task")
        second = resolve_symbol_type("init_task")
        assert first == second
        assert first is not second


class TestApplicableDescriptors:
    """Scope filtering without a profile — what the corpus permits."""

    def test_lists_every_in_scope_spelling(self) -> None:
        """node_data's two spellings are both unscoped, so both are permitted."""
        assert len(applicable_descriptors("node_data", release=(6, 1))) == 2

    def test_excludes_out_of_scope_spellings(self) -> None:
        """idt_table's 5.10 boundary leaves exactly one spelling per release."""
        assert len(applicable_descriptors("idt_table", release=(5, 4))) == 1
        assert len(applicable_descriptors("idt_table", release=(6, 1))) == 1

    def test_unknown_symbol_yields_nothing(self) -> None:
        """An unknown name permits no spelling rather than raising."""
        assert applicable_descriptors("not_a_real_symbol") == ()


class TestSymbolTable:
    """Invariants over `SYMBOL_REQUIREMENTS` as a whole."""

    def test_every_row_is_keyed_by_its_own_name(self) -> None:
        """The mapping key and the requirement's name cannot drift apart."""
        mismatched = [
            key for key, requirement in SYMBOL_REQUIREMENTS.items() if key != requirement.name
        ]
        assert mismatched == []

    def test_every_descriptor_is_well_formed(self) -> None:
        """Nothing in the table can produce a reference the grammar cannot parse."""
        for name, requirement in SYMBOL_REQUIREMENTS.items():
            for position, alternative in enumerate(requirement.alternatives):
                if isinstance(alternative, NamedDescriptor):
                    assert_well_formed(alternative.descriptor, path=f"{name}[{position}]")

    def test_every_descriptor_target_is_nameable(self) -> None:
        """`descriptor_targets` finds a target for every non-terminal descriptor.

        A descriptor whose walk yields nothing is either a bare ``function`` or
        a shape the grammar does not recognise; only the former is intended.
        """
        for name, requirement in SYMBOL_REQUIREMENTS.items():
            for alternative in requirement.alternatives:
                if not isinstance(alternative, NamedDescriptor):
                    continue
                targets = descriptor_targets(alternative.descriptor)
                assert len(targets) <= 1, name
                for section, target in targets:
                    assert section in ("base_types", "user_types", "enums")
                    assert isinstance(target, str) and target

    def test_only_per_cpu_offset_carries_the_cpu_sentinel(self) -> None:
        """A genuine count of 1 would be silently rewritten to NR_CPUS.

        `ISFGenerator._resolve_cpu_dimensioned_array` matches structurally on
        ``kind == "array" and count == CPU_COUNT_SENTINEL``, and the sentinel is
        deliberately 1 so BTF-unaware callers keep today's behaviour. That makes
        it indistinguishable from a real one-element array, so this fails the
        moment such an array is added -- whoever adds it has to give the
        sentinel a distinct value rather than discover the bug through a wrong
        emitted count.
        """
        colliding = sorted(
            name
            for name, requirement in SYMBOL_REQUIREMENTS.items()
            for alternative in requirement.alternatives
            if isinstance(alternative, NamedDescriptor)
            and alternative.descriptor.get("kind") == "array"
            and alternative.descriptor.get("count") == CPU_COUNT_SENTINEL
        )
        assert colliding == ["__per_cpu_offset"]

    def test_vol3_required_symbols_are_all_covered(self) -> None:
        """Every name the profile-viability gate demands can also be typed.

        The two lists answer different questions -- `VOL3_REQUIRED_SYMBOLS` asks
        whether a name was recovered, this table asks what type it takes -- but
        a required name with no entry here is emitted as void, which is exactly
        the failure this work item exists to close.
        """
        uncovered = [name for name in VOL3_REQUIRED_SYMBOLS if name not in SYMBOL_REQUIREMENTS]
        assert uncovered == []


class TestDerivedMap:
    """The flat map `generators.known_symbols` publishes."""

    def test_derivation_takes_the_head_literal_alternative(self) -> None:
        """The preferred spelling is the first literal one, scope ignored."""
        derived = derive_symbol_type_map()
        assert derived["vmemmap_base"] == {"kind": "base", "name": "long unsigned int"}
        assert derived["kallsyms_num_syms"] == {"kind": "base", "name": "unsigned int"}

    def test_shape_only_symbols_are_absent(self) -> None:
        """A symbol with no literal spelling has no context-free answer."""
        derived = derive_symbol_type_map()
        assert "wall_to_monotonic" not in derived
        assert "wall_to_monotonic" in SYMBOL_REQUIREMENTS

    def test_derivation_is_not_shared_between_calls(self) -> None:
        """Two derivations share no descriptor object."""
        first = derive_symbol_type_map()
        second = derive_symbol_type_map()
        assert first == second
        assert first["init_task"] is not second["init_task"]


class TestPluginContracts:
    """Invariants over `PLUGIN_CONTRACTS`."""

    #: Every plugin WI-2 was asked to cover, spelled as the contract keys it.
    EXPECTED_PLUGINS = (
        "linux.pslist.PsList",
        "linux.pstree.PsTree",
        "linux.psscan.PsScan",
        "linux.psaux.PsAux",
        "linux.lsof.Lsof",
        "linux.elfs.Elfs",
        "linux.bash.Bash",
        "linux.lsmod.Lsmod",
        "linux.check_modules.Check_modules",
        "linux.hidden_modules.Hidden_modules",
        "linux.netfilter.Netfilter",
        "linux.tty_check.tty_check",
        "linux.check_afinfo.Check_afinfo",
        "linux.check_syscall.Check_syscall",
        "linux.check_idt.Check_idt",
        "linux.keyboard_notifiers.Keyboard_notifiers",
        "linux.boottime.Boottime",
        "linux.capabilities.Capabilities",
        "linux.ip.Addr",
        "linux.sockstat.Sockstat",
        "linux.mountinfo.MountInfo",
        "linux.kmsg.Kmsg",
        "linux.iomem.IOMem",
        "linux.ebpf.EBPF",
        "linux.pidhashtable.PIDHashTable",
        "linux.tracing.ftrace.CheckFtrace",
        "linux.tracing.tracepoints.CheckTracepoints",
        "linux.graphics.fbdev.Fbdev",
    )

    def test_every_requested_plugin_is_covered(self) -> None:
        """The 28 plugins WI-2 named all have a contract."""
        missing = [name for name in self.EXPECTED_PLUGINS if name not in PLUGIN_CONTRACTS]
        assert missing == []

    def test_the_framework_preconditions_are_contracts_too(self) -> None:
        """The type-class gate and the automagic layer run before any plugin.

        They are the highest-leverage entries in the file: a profile missing
        one of the mandatory types fails at symbol-table construction, so every
        plugin fails at once rather than one. How many "mandatory" is depends
        on the Volatility build and is pinned per build below; this test holds
        only the part that is true of all of them.
        """
        gate = PLUGIN_CONTRACTS["volatility3.LinuxKernelIntermedSymbols"]
        required = [
            requirement.name
            for requirement in gate.types_for()
            if not requirement.optional
        ]
        assert "hlist_head" in required
        assert "idr" in required

    # `grep -c 'self.set_type_class('` on each checkout's
    # `framework/symbols/linux/__init__.py`, 2026-08-30. The two entries that
    # move are `hlist_head` (absent from the arm64 fork) and
    # `module_sect_attr` (mandatory on pip 2.27.0, demoted to
    # `optional_set_type_class` in 2.27.1).
    GATE_COUNTS = (
        pytest.param(VOL_ARM64_FORK, 22, id="2.10.0-arm64-fork"),
        pytest.param(VOL_PIP, 24, id="2.27.0-pip"),
        pytest.param(VOL_LEGACY_CHECKOUT, 23, id="2.27.1-legacy-checkout"),
        pytest.param(VOL_STOCK_DEVELOP, 23, id="2.28.2-stock-develop"),
    )

    @pytest.mark.parametrize(("build", "expected"), GATE_COUNTS)
    def test_the_gate_is_the_size_that_build_makes_it(
        self, build: tuple[int, int, int], expected: int
    ) -> None:
        """One count per build, because no single count is right for all four.

        A contract that named 23 would be wrong on pip 2.27.0 by demanding one
        type too few, and wrong on the arm64 fork by demanding one too many.
        """
        gate = PLUGIN_CONTRACTS["volatility3.LinuxKernelIntermedSymbols"]
        required = [
            requirement.name
            for requirement in gate.types_for(build)
            if not requirement.optional
        ]
        assert len(required) == expected
        assert len(set(required)) == expected

    def test_only_hlist_head_and_module_sect_attr_move_between_builds(self) -> None:
        """The four gates are nested sets, and these two names are the nesting.

        Stated as a difference rather than as four literal lists so a fifth
        build cannot be added without saying which of the two it changes.
        """
        gate = PLUGIN_CONTRACTS["volatility3.LinuxKernelIntermedSymbols"]

        def required(build: tuple[int, int, int]) -> set[str]:
            return {r.name for r in gate.types_for(build) if not r.optional}

        arm64, pip = required(VOL_ARM64_FORK), required(VOL_PIP)
        legacy, develop = required(VOL_LEGACY_CHECKOUT), required(VOL_STOCK_DEVELOP)

        assert legacy == develop
        assert pip - legacy == {"module_sect_attr"}
        assert legacy - arm64 == {"hlist_head"}
        assert arm64 < legacy < pip

    def test_module_sect_attr_is_optional_on_every_build_that_survived_the_fix(
        self,
    ) -> None:
        """Demoted, not deleted: 2.27.1 and later still look the type up.

        `optional_set_type_class` catches the `ValueError` and returns False,
        so an absent type costs those builds nothing -- which is a DEGRADED,
        not the BROKEN that the mandatory spelling on 2.27.0 earns.
        """
        gate = PLUGIN_CONTRACTS["volatility3.LinuxKernelIntermedSymbols"]

        def entries(build: tuple[int, int, int]) -> list[bool]:
            return [
                r.optional for r in gate.types_for(build) if r.name == "module_sect_attr"
            ]

        assert entries(VOL_ARM64_FORK) == []
        assert entries(VOL_PIP) == [False]
        assert entries(VOL_LEGACY_CHECKOUT) == [True]
        assert entries(VOL_STOCK_DEVELOP) == [True]

    def test_the_default_build_is_the_pinned_pip_release(self) -> None:
        """The default grades the Volatility the project installs.

        This asserted `VOL_STOCK_DEVELOP` on the argument that x86_64 is
        validated against 2.28.2. The argument was true and the default was
        still wrong, because `pyproject.toml` pins ``volatility3==2.27.0``: a
        grader defaulted to a build the project does not install grades a
        hypothetical, and it graded one -- an i386 profile missing
        ``module_sect_attr`` came back DEGRADED while the pinned build refused
        to construct the symbol table at all.
        """
        assert DEFAULT_VOL_BUILD == VOL_PIP
        gate = PLUGIN_CONTRACTS["volatility3.LinuxKernelIntermedSymbols"]
        assert gate.types_for() == gate.types_for(VOL_PIP)

    def test_the_default_build_is_the_strictest_of_the_four(self) -> None:
        """Which is the only safe direction for a default to err in.

        `VOL_PIP`'s mandatory gate is a superset of every other supported
        build's, so a profile that grades clean under the default constructs
        on all four. Softening a fatal error into an advisory is the failure
        mode that is silent; hardening an advisory into a finding is not.
        """
        default = set(mandatory_type_class_names([DEFAULT_VOL_BUILD]))
        for build in SUPPORTED_VOL_BUILDS:
            assert set(mandatory_type_class_names([build])) <= default, build
        assert default == set(mandatory_type_class_names(SUPPORTED_VOL_BUILDS))

    def test_no_other_contract_scopes_a_type_by_build(self) -> None:
        """The gate is the only place the builds disagree, and must stay so.

        Every other contract's types come from plugin code that is the same in
        all four checkouts. A `vol_range` appearing elsewhere means someone
        measured a second divergence, which deserves its own evidence.
        """
        scoped = {
            key: [r.name for r in c.types if r.vol_range != ANY_BUILD]
            for key, c in PLUGIN_CONTRACTS.items()
            if any(r.vol_range != ANY_BUILD for r in c.types)
        }
        assert list(scoped) == ["volatility3.LinuxKernelIntermedSymbols"]

    def test_the_type_class_gate_is_declared_as_a_name_only_check(self) -> None:
        """`set_type_class` inspects no members, and only that contract says so.

        ``intermed.py:442-447`` -- byte-identical in the 2.27.1 evaluation
        checkout and 2.28.2 stock develop, ``:430-435`` in the arm64 fork -- is
        ``if name not in self.types: raise ValueError(...)`` and reads nothing
        else. Every other contract names members its plugin really does
        dereference, so the flag must stay on exactly one entry.
        """
        flagged = [
            key for key, c in PLUGIN_CONTRACTS.items() if c.types_checked_by_name_only
        ]
        assert flagged == ["volatility3.LinuxKernelIntermedSymbols"]

    def test_the_network_gate_is_a_second_mandatory_set_type_class_site(self) -> None:
        """``NetSymbols.apply`` raises the same way, only later.

        ``symbols/linux/network.py:12-21`` is ten bare ``set_type_class``
        calls and five ``optional_set_type_class`` ones, and `linux.sockstat`
        runs it at ``sockstat.py:42`` and ``:614`` -- when the plugin starts,
        not when the table loads. So a profile missing one of the ten loads,
        answers ``pslist``, and then raises ``ValueError: Symbol type not in
        <name> SymbolTable: <type>``. The optional five are deliberately out.
        """
        assert len(NET_SYMBOLS_TYPE_CLASS_GATE) == 10
        assert "inet6_ifaddr" in NET_SYMBOLS_TYPE_CLASS_GATE
        for skipped in ("netlink_sock", "vsock_sock", "packet_sock", "bt_sock", "xdp_sock"):
            assert skipped not in NET_SYMBOLS_TYPE_CLASS_GATE

    def test_the_raising_set_is_the_two_gates_with_the_load_gate_first(self) -> None:
        """A prefix and a union, so a reader diffing it sees the load gate first."""
        raising = raising_type_class_names()
        mandatory = mandatory_type_class_names()
        assert raising[: len(mandatory)] == mandatory
        assert len(set(raising)) == len(raising)
        assert set(raising) == set(mandatory) | set(NET_SYMBOLS_TYPE_CLASS_GATE)

    def test_the_second_gate_adds_five_names_and_repeats_five(self) -> None:
        """``net``/``socket``/``sock``/``inet_sock``/``unix_sock`` are in both.

        ``symbols/linux/__init__.py:80-84`` binds those five at load time as
        well, so only the other half of ``NetSymbols.apply`` is new.
        """
        added = set(raising_type_class_names()) - set(mandatory_type_class_names())
        assert added == {
            "net_device",
            "in_device",
            "in_ifaddr",
            "inet6_dev",
            "inet6_ifaddr",
        }

    def test_the_second_gate_makes_nothing_newly_mandatory_at_load(self) -> None:
        """The load gate is untouched, so no donor that converts today is refused.

        `generators.dwarfdump_isf.missing_required_types` reads
        `mandatory_type_class_names`, and a name entering *that* set turns a
        converting donor into a refused one. The network gate names are a
        reason to emit a *key*, never a reason to refuse a profile.
        """
        for name in NET_SYMBOLS_TYPE_CLASS_GATE:
            if name in ("net", "socket", "sock", "inet_sock", "unix_sock"):
                continue
            assert name not in mandatory_type_class_names()

    def test_every_raising_name_is_already_an_emission_root(self) -> None:
        """The second gate widens no closure: all ten are types a contract reads."""
        assert set(raising_type_class_names()) <= set(plugin_root_type_names())

    def test_the_stacker_reads_its_task_symbols_for_their_address_only(self) -> None:
        """`automagic/linux.py` takes ``.address`` off all three and nothing more.

        :136, :165 and :183 respectively. The object it does dereference is
        built from the *type* ``task_struct`` at a scan-derived address
        (:154-156), so the declared type of the symbols never matters -- while
        ``linux.pslist.PsList`` calls ``object_from_symbol`` on the same
        ``init_task`` and needs the type. The marker is per contract for
        exactly that reason.
        """
        stacker = PLUGIN_CONTRACTS["volatility3.automagic.LinuxStacker"]
        assert {"init_task", "init_mm", "init_files"} <= stacker.address_only_symbols
        assert not PLUGIN_CONTRACTS["linux.pslist.PsList"].address_only_symbols

    def test_the_kernel_text_bounds_are_read_for_their_address_only(self) -> None:
        """`_text`/`_etext` are turned into an object only to take its offset.

        ``symbols/linux/utilities/modules.py`` (2.28.2 :1607-1613, 2.27.x
        :869-875) and the arm64 fork's ``symbols/linux/__init__.py:320-324``
        all read ``object_from_symbol(name).vol.offset & address_mask``; the
        template is discarded unread. `symbols/linux/kallsyms.py` does not even
        build one, taking ``get_symbol("_etext").address``. Nothing anywhere
        dereferences either name.
        """
        assert PLUGIN_CONTRACTS["linux.lsmod.Lsmod"].address_only_symbols == frozenset(
            {"_text", "_etext"}
        )

    def test_the_socket_operations_tables_are_read_for_their_address_only(self) -> None:
        """Both are pointer-equality needles, never dereferenced.

        ``plugins/linux/sockstat.py:518-519`` binds them with
        ``object_from_symbol(name).vol.offset`` and uses them only in
        ``if filp.f_op not in (sfop_addr, dfop_addr)``. Same in the arm64
        fork's ``sockstat.py:506-507`` and ``netstat.py:50-51``, and in
        2.28.2's ``sockscan.py``, which packs the two addresses into raw scan
        needles.
        """
        contract = PLUGIN_CONTRACTS["linux.sockstat.Sockstat"]
        assert contract.address_only_symbols == frozenset(
            {"socket_file_ops", "sockfs_dentry_operations"}
        )

    def test_no_contract_exempts_a_symbol_it_does_not_name(self) -> None:
        """An exemption for a name the contract never asks for is dead text.

        It also hides a rename: a symbol dropped from ``symbols`` leaves its
        marker behind, and the next reader takes the marker as evidence the
        contract still reads it.
        """
        orphans = {
            key: sorted(contract.address_only_symbols - contract.all_symbol_names)
            for key, contract in PLUGIN_CONTRACTS.items()
            if contract.address_only_symbols - contract.all_symbol_names
        }
        assert orphans == {}

    def test_only_the_stacker_needs_a_symbol_s_constant_data(self) -> None:
        """T4: the banner-bytes requirement is per contract, like the marker above.

        `LinuxIdentifier.get_identifier` (``automagic/symbol_cache.py:87-93``,
        byte-identical in the 2.10.0 arm64 fork) base64-decodes
        ``symbols.linux_banner.constant_data`` and matches profiles on the
        result. It is the only consumer that reads any symbol's bytes; every
        other contract that names ``linux_banner`` needs the name and nothing
        more, so a profile-wide rule would report them all broken over a field
        they never touch.
        """
        declaring = {
            key
            for key, contract in PLUGIN_CONTRACTS.items()
            if contract.symbols_requiring_constant_data
        }
        assert declaring == {"volatility3.automagic.LinuxStacker"}
        assert PLUGIN_CONTRACTS[
            "volatility3.automagic.LinuxStacker"
        ].symbols_requiring_constant_data == frozenset({"linux_banner"})

    def test_no_contract_demands_constant_data_of_a_symbol_it_does_not_name(
        self,
    ) -> None:
        """The same dead-text and rename trap `address_only_symbols` has.

        A requirement naming a symbol the contract never asks for would be
        reported as broken forever with nothing in `symbols` to explain it.
        """
        orphans = {
            key: sorted(
                contract.symbols_requiring_constant_data - contract.all_symbol_names
            )
            for key, contract in PLUGIN_CONTRACTS.items()
            if contract.symbols_requiring_constant_data - contract.all_symbol_names
        }
        assert orphans == {}

    def test_every_dtb_spelling_is_read_for_its_address_only_too(self) -> None:
        """The DTB group is address-only in whole, not in part.

        ``automagic/linux.py:73-86`` picks one of ``init_top_pgt``,
        ``init_level4_pgt`` and ``swapper_pg_dir``, and :89 consumes whichever
        it picked as ``get_symbol(dtb_symbol_name).address + kaslr_shift`` --
        identical in 2.27.1 and 2.28.2. The arm64 fork splits the same branch
        across its Intel sub-stacker (:242-249, address read at :257) and reads
        ``get_symbol("swapper_pg_dir").address + kaslr_shift`` at :331 for
        TTBR1_EL1 on AArch64. Measured on all three checkouts: ``get_symbol``
        on a void-typed symbol returns its address without raising.

        Asserted over the group rather than over three literals, because a
        fourth spelling added to `symbol_alternatives` without the exemption
        would reintroduce exactly the false positive this pins.
        """
        stacker = PLUGIN_CONTRACTS["volatility3.automagic.LinuxStacker"]
        dtb_group = next(
            group
            for group in stacker.symbol_alternatives
            if "swapper_pg_dir" in set().union(*group)
        )
        assert set().union(*dtb_group) <= stacker.address_only_symbols

    def test_the_dtb_group_does_not_claim_pkmap_count(self) -> None:
        """`pkmap_count` selects a layer class, it is not a DTB answer.

        ``automagic/linux.py:79-86`` reads it to choose between
        ``intel.LinuxIntelPAE`` and ``intel.LinuxIntel``, and *both* arms then
        set ``dtb_symbol_name = "swapper_pg_dir"``, so its absence costs the
        PAE layer class and never the DTB. It would also be the one member of
        this group that is not address-only -- the branch tests
        ``get_symbol("pkmap_count").type.count in (512, 2048)``, which on a
        void-typed symbol raises ``AttributeError: ObjectTemplate object has no
        attribute count`` on all three checkouts. x86-32 PAE is outside this
        project's supported architectures; whoever adds it must add
        ``pkmap_count`` as a type-consuming requirement, not here.
        """
        stacker = PLUGIN_CONTRACTS["volatility3.automagic.LinuxStacker"]
        assert "pkmap_count" not in stacker.all_symbol_names

    def test_the_task_walk_asks_for_the_field_the_ppid_column_reads(self) -> None:
        """`get_parent_pid` reads ``real_parent``, not ``parent``.

        ``pslist.py:136`` calls ``task.get_parent_pid()`` and
        ``extensions/__init__.py:860-861`` reads ``real_parent``. Only the
        arm64 fork's older ``pslist.py:97`` reads ``parent``, so both names are
        required and neither is scoped -- every kernel has both fields, and
        which Volatility checkout is pointed at the dump is not a scope this
        module models.
        """
        task = next(
            requirement
            for requirement in PLUGIN_CONTRACTS["linux.pslist.PsList"].types
            if requirement.name == "task_struct"
        )
        spellings = {field.name for field in task.members}
        assert {"real_parent", "parent"} <= spellings
        assert all(field.kernel_range is ANY_RELEASE for field in task.members)

    def test_every_contract_is_keyed_by_its_own_plugin(self) -> None:
        """The mapping key and the contract's plugin cannot drift apart."""
        mismatched = [key for key, c in PLUGIN_CONTRACTS.items() if key != c.plugin]
        assert mismatched == []

    def test_every_named_symbol_has_a_requirement(self) -> None:
        """No contract names a symbol the typing table has never heard of."""
        assert sorted(contract_symbol_names() - set(SYMBOL_REQUIREMENTS)) == []

    def test_every_type_requirement_names_something(self) -> None:
        """A requirement with no alternatives could never be satisfied."""
        for contract in PLUGIN_CONTRACTS.values():
            for requirement in contract.types:
                assert requirement.alternatives, contract.plugin
                assert requirement.name == requirement.alternatives[0]

    def test_alternative_groups_read_as_answers(self) -> None:
        """`constants.group_is_answered` reads a contract group unchanged.

        The group shape is deliberately the same as
        `constants.SYMBOL_ALTERNATIVE_GROUPS`, so the project keeps one
        definition of "answered" rather than two.
        """
        contract = PLUGIN_CONTRACTS["linux.hidden_modules.Hidden_modules"]
        group = contract.symbol_alternatives[0]
        assert group_is_answered(group, {"mod_tree"})
        assert group_is_answered(group, {"module_addr_min", "module_addr_max"})
        assert not group_is_answered(group, {"module_addr_min"})

    def test_all_symbol_names_spans_every_field(self) -> None:
        """Hard, optional and alternative names are all reachable in one set."""
        contract = PLUGIN_CONTRACTS["linux.kmsg.Kmsg"]
        names = contract.all_symbol_names
        assert {"log_buf", "log_buf_len", "prb", "log_first_idx", "clear_idx"} <= names


class TestBuildDependentTypeClassNames:
    """Gate names whose absence only the stricter Volatility builds refuse."""

    def test_today_it_is_module_sect_attr_alone(self) -> None:
        assert build_dependent_type_class_names() == ("module_sect_attr",)

    def test_names_mandatory_everywhere_are_excluded(self) -> None:
        """Core types must stay gated: a tombstone for them would mask a failure."""
        dependent = build_dependent_type_class_names()
        for core in ("task_struct", "module", "list_head", "mm_struct"):
            assert core not in dependent

    def test_a_name_a_build_omits_is_not_optional_there(self) -> None:
        """``hlist_head`` is absent from the arm64 fork's gate, not optional in it."""
        assert "hlist_head" in mandatory_type_class_names()
        assert "hlist_head" not in mandatory_type_class_names([VOL_ARM64_FORK])
        assert "hlist_head" not in build_dependent_type_class_names()

    def test_it_needs_both_a_strict_and_a_lenient_build(self) -> None:
        assert build_dependent_type_class_names([VOL_PIP]) == ()
        assert build_dependent_type_class_names([VOL_STOCK_DEVELOP]) == ()
        assert build_dependent_type_class_names([VOL_PIP, VOL_LEGACY_CHECKOUT]) == (
            "module_sect_attr",
        )

    def test_it_is_a_subset_of_the_mandatory_union(self) -> None:
        assert set(build_dependent_type_class_names()) <= set(mandatory_type_class_names())

    def test_no_contract_reads_a_member_of_a_build_dependent_type(self) -> None:
        """Which is what makes a field-less tombstone honest for these names.

        If a contract ever names a member here, the readiness grader reports it
        missing on the tombstone -- correct, but the tombstone would then stop
        being a pure name-gate bridge and this decision needs revisiting.
        """
        dependent = set(build_dependent_type_class_names())
        for key, contract in PLUGIN_CONTRACTS.items():
            for requirement in contract.types:
                if dependent & set(requirement.alternatives):
                    assert requirement.members == (), key


class TestFactories:
    """The three shorthands the table is written with."""

    def test_named_applies_the_scope_it_is_given(self) -> None:
        """``since``/``until``/``arches`` land on the descriptor's own scope."""
        descriptor = named(
            {"kind": "base", "name": "int"},
            since=(5, 0),
            until=(6, 0),
            arches=frozenset({ARCH_X86_64}),
        )
        assert descriptor.kernel_range == KernelRange((5, 0), (6, 0))
        assert descriptor.arch_scope == frozenset({ARCH_X86_64})

    def test_shape_collects_its_members_in_order(self) -> None:
        """Member order is preserved: it is how a shape is matched."""
        assert shape("seq", "timekeeper").members == ("seq", "timekeeper")

    def test_user_type_treats_extra_names_as_alternatives(self) -> None:
        """The first name is preferred; the rest are interchangeable spellings."""
        requirement = user_type("kernel_cap_t", "kernel_cap_struct", members=("val",))
        assert requirement.name == "kernel_cap_t"
        assert requirement.alternatives == ("kernel_cap_t", "kernel_cap_struct")


class TestConfigDependentMembers:
    """The marker that says "this kernel was *built* without the field".

    It is the one entry in the contract that can only ever make a verdict
    kinder, so it is also the one that could hide a real extraction defect
    forever. These tests pin the three things holding that down: the reason
    must name a ``CONFIG_`` option, it cannot double as ``optional``, and the
    table uses it in exactly one place.
    """

    def test_a_plain_member_is_not_config_dependent(self) -> None:
        """The marker is opt-in; nothing in the table gets it by accident."""
        assert member("var").config_dependent == ""
        assert MemberRequirement(("var",)).config_dependent == ""

    def test_the_factory_carries_the_reason_through(self) -> None:
        reason = "gated on CONFIG_SOMETHING since 6.6"
        assert member("dev", config_dependent=reason).config_dependent == reason

    def test_a_reason_that_names_no_config_option_is_refused(self) -> None:
        """A vague excuse is the failure mode, so it cannot be constructed.

        "It depends on the build" is unfalsifiable and would let the marker
        silence any missing member. Naming the option makes the claim checkable
        against a kernel ``.config``.
        """
        with pytest.raises(ValueError, match="CONFIG_"):
            member("dev", config_dependent="this one depends on the build")

    def test_it_cannot_be_optional_at_the_same_time(self) -> None:
        """The two say opposite things about what happens to the plugin."""
        with pytest.raises(ValueError, match="opposite claims"):
            member(
                "dev",
                optional=True,
                config_dependent="gated on CONFIG_SOMETHING",
            )

    def test_fb_info_dev_is_the_only_marked_member_in_the_table(self) -> None:
        """One use site, deliberately. The rest of the candidates are unaudited.

        Applying the marker without the corpus measurement behind it is how a
        genuine extraction gap gets excused, so the count is pinned rather than
        left to grow quietly.
        """
        marked = [
            (contract.plugin, requirement.name, field.name)
            for contract in PLUGIN_CONTRACTS.values()
            for requirement in contract.types
            for field in requirement.members
            if field.config_dependent
        ]
        assert marked == [("linux.graphics.fbdev.Fbdev", "fb_info", "dev")]

    def test_the_fbdev_reason_names_the_option_and_the_consequence(self) -> None:
        """What the readiness report prints has to be actionable to a reader.

        ``CONFIG_FB_DEVICE`` is the fact they can check; "no profile ... can
        supply" is the part that tells them not to go looking for a better one.
        """
        fb_info = next(
            requirement
            for requirement in PLUGIN_CONTRACTS["linux.graphics.fbdev.Fbdev"].types
            if requirement.name == "fb_info"
        )
        dev = next(field for field in fb_info.members if field.name == "dev")
        assert "CONFIG_FB_DEVICE" in dev.config_dependent
        assert "no profile" in dev.config_dependent

    def test_the_marked_member_carries_no_release_window(self) -> None:
        """A build fact must not be smuggled in as a version fact.

        Measured over ``experiments/dumps/acquired/``: 6.8 carries
        ``fb_info.dev`` on Ubuntu 24.04 and lacks it on Fedora 40, and 6.19
        carries it on Arch and lacks it on Tumbleweed. Any `KernelRange` drawn
        through that is wrong on one side of itself.
        """
        fb_info = next(
            requirement
            for requirement in PLUGIN_CONTRACTS["linux.graphics.fbdev.Fbdev"].types
            if requirement.name == "fb_info"
        )
        dev = next(field for field in fb_info.members if field.name == "dev")
        assert dev.kernel_range == ANY_RELEASE
        assert dev.arch_scope == frozenset()


class TestTheRenamedSyscallDispatch:
    """Two spellings of the 32-bit compat syscall dispatch, and no window.

    Kernel 6.9 (commit 1e3ad78334a6) replaced the compat dispatch *arrays* with
    switch-statement *functions*, and the change was backported into the 5.15.y
    and 6.1.y stable trees with the BHI mitigations. The corpus therefore
    splits by presence and not by release, and openSUSE Leap 15.6 is the row
    that proves it: a frozen SLE 6.4 tree still carrying
    ``ia32_sys_call_table`` at a release where mainline has the function. A
    `KernelRange` drawn anywhere through that would excuse the symbol on Leap,
    where it genuinely exists.
    """

    CONTRACT = PLUGIN_CONTRACTS["linux.check_syscall.Check_syscall"]
    GROUP = CONTRACT.optional_symbol_alternatives[0]

    def test_either_spelling_answers_the_question(self) -> None:
        assert group_is_answered(self.GROUP, {"ia32_sys_call_table"})
        assert group_is_answered(self.GROUP, {"ia32_sys_call"})

    def test_neither_spelling_leaves_the_question_open(self) -> None:
        """The guard on the fix: a kernel with neither is still asked."""
        assert not group_is_answered(self.GROUP, {"sys_call_table"})

    def test_the_question_is_guarded_rather_than_required(self) -> None:
        """`malware/check_syscall.py:161-166` catches ``SymbolError`` and skips.

        A kernel built without 32-bit emulation reports one table instead of
        two, so the group belongs with the optional questions; asking it as a
        hard requirement would call such a profile broken.
        """
        assert self.GROUP not in self.CONTRACT.symbol_alternatives
        assert "ia32_sys_call_table" not in self.CONTRACT.optional_symbols

    def test_both_spellings_are_reachable_as_contract_symbols(self) -> None:
        assert {"ia32_sys_call_table", "ia32_sys_call"} <= self.CONTRACT.all_symbol_names
        assert {"ia32_sys_call_table", "ia32_sys_call"} <= contract_symbol_names()

    @pytest.mark.parametrize(
        "name",
        ["ia32_sys_call_table", "ia32_sys_call", "x32_sys_call_table", "x32_sys_call"],
    )
    def test_no_spelling_carries_a_release_window(self, name: str) -> None:
        """The backport is why: a window is wrong on one side of itself."""
        assert SYMBOL_REQUIREMENTS[name].kernel_range == ANY_RELEASE

    @pytest.mark.parametrize("name", ["ia32_sys_call", "x32_sys_call"])
    def test_the_function_spellings_are_x86_64_only(self, name: str) -> None:
        """The aarch64 32-bit compat table is ``compat_sys_call_table``.

        A different symbol on a different architecture: it is present on all
        five aarch64 profiles in the corpus and never alongside either name
        here. Without this scope the group would report a gap on every ARM64
        profile.
        """
        requirement = SYMBOL_REQUIREMENTS[name]
        assert requirement.arch_scope == frozenset({ARCH_X86_64})
        assert not requirement.applies_to((6, 11), ARCH_AARCH64)

    @pytest.mark.parametrize("name", ["ia32_sys_call", "x32_sys_call"])
    def test_the_function_spellings_are_typed_void_by_measurement(self, name: str) -> None:
        """Not a gap in the table -- what dwarf2json emits for a function.

        All four x86_64 ground-truth profiles carrying ``ia32_sys_call``
        (debian-12 6.1, fedora-40 6.8, fedora-41 6.11, ubuntu-24.04 6.8) spell
        it ``{"kind": "base", "name": "void"}``. Stated here so nobody
        "corrects" it into the array descriptor its predecessor took.
        """
        assert applicable_descriptors(name, release=(6, 11), arch=ARCH_X86_64) == (
            {"kind": "base", "name": "void"},
        )

    def test_the_function_spelling_is_read_for_its_address_only(self) -> None:
        """A void type costs this consumer nothing; an absent symbol still does.

        The table spellings are deliberately not exempt: dwarf2json types those
        as arrays of function pointers, so a void one is a real typing gap.
        """
        assert self.CONTRACT.address_only_symbols == frozenset({"ia32_sys_call"})


class TestKallsymsMachinerySymbols:
    """The nine symbols Volatility's kallsyms machinery reads.

    Each descriptor below is quoted from two independent dwarf2json ground
    truths -- ``linux-6.14.0-37-generic-x86-64-vm.json`` (dwarf2json 0.9.0) and
    ``Ubuntu22.04.6.5.0-41-generic.json`` (0.7.0) -- which agree byte for byte.
    Before this table carried them, `ISFGenerator._symbol_type` fell through to
    ``void`` for all nine and every consumer that dereferences one saw a
    ``Void`` object.
    """

    _KSYMTAB = {
        "kind": "array",
        "count": 0,
        "subtype": {"kind": "struct", "name": "kernel_symbol"},
    }
    _LINKER_CHAR_ARRAY = {
        "kind": "array",
        "count": 0,
        "subtype": {"kind": "base", "name": "char"},
    }

    @pytest.mark.parametrize(
        ("name", "expected"),
        [
            ("__start___ksymtab", _KSYMTAB),
            ("__stop___ksymtab", _KSYMTAB),
            ("__start___ksymtab_gpl", _KSYMTAB),
            ("__stop___ksymtab_gpl", _KSYMTAB),
            ("_sinittext", _LINKER_CHAR_ARRAY),
            ("_einittext", _LINKER_CHAR_ARRAY),
            ("_end", _LINKER_CHAR_ARRAY),
            ("bpf_tree", {"kind": "struct", "name": "latch_tree_root"}),
            (
                "kallsyms_seqs_of_names",
                {
                    "kind": "array",
                    "count": 0,
                    "subtype": {"kind": "base", "name": "unsigned char"},
                },
            ),
        ],
    )
    def test_the_descriptor_matches_dwarf2json(
        self, name: str, expected: dict[str, Any]
    ) -> None:
        assert applicable_descriptors(name) == (expected,)

    @pytest.mark.parametrize(
        "name",
        [
            "__start___ksymtab",
            "__stop___ksymtab",
            "__start___ksymtab_gpl",
            "__stop___ksymtab_gpl",
            "_sinittext",
            "_einittext",
            "_end",
            "bpf_tree",
            "kallsyms_seqs_of_names",
        ],
    )
    def test_no_spelling_carries_a_release_window(self, name: str) -> None:
        """None of these nine declarations moved across a release.

        A ``since=`` gate would only claim the symbol cannot exist below some
        version, and that claim is false at least once: ``bpf_tree`` reads as
        4.11 work in mainline yet appears in CentOS 7's
        ``System.map-3.10.0-1062.el7.x86_64`` as ``ffffffff81c08a40 d
        bpf_tree``. Absence is handled by `descriptor_resolves` dropping an
        alternative whose target struct the profile never defined.
        """
        assert SYMBOL_REQUIREMENTS[name].kernel_range == ANY_RELEASE
        assert SYMBOL_REQUIREMENTS[name].arch_scope == ANY_ARCH

    @pytest.mark.parametrize(
        ("name", "optional"),
        [
            ("__start___ksymtab", False),
            ("__stop___ksymtab", False),
            ("__start___ksymtab_gpl", False),
            ("__stop___ksymtab_gpl", False),
            ("_sinittext", False),
            ("_einittext", False),
            ("_end", False),
            ("bpf_tree", True),
            ("kallsyms_seqs_of_names", True),
        ],
    )
    def test_only_the_two_non_universal_symbols_are_optional(
        self, name: str, optional: bool
    ) -> None:
        """The seven mandatory ones are in Debian lenny's 2.6.26 System.map.

        ``bpf_tree`` needs a BPF JIT and ``kallsyms_seqs_of_names`` needs 6.2,
        so neither is universal and both are guarded instead.
        """
        assert SYMBOL_REQUIREMENTS[name].optional is optional

    def test_seqs_of_names_carries_an_expected_absence_marker_not_a_gate(self) -> None:
        """6.2 is stated as an expectation; typing still covers a 5.14 kernel."""
        assert SYMBOL_REQUIREMENTS["kallsyms_seqs_of_names"].expected_from == (6, 2)
        assert applicable_descriptors("kallsyms_seqs_of_names", release=(5, 14))

    def test_no_ksymtab_row_uses_the_cpu_count_sentinel(self) -> None:
        """``count`` is 0 because the linker sizes these, not ``NR_CPUS``."""
        for name in ("__start___ksymtab", "__stop___ksymtab_gpl", "_end"):
            (descriptor,) = applicable_descriptors(name)
            assert descriptor["count"] != CPU_COUNT_SENTINEL


class TestKallsymsPluginContract:
    """`linux.kallsyms.Kallsyms` -- what the plugin needs, not what parity wants."""

    CONTRACT = PLUGIN_CONTRACTS["linux.kallsyms.Kallsyms"]

    def test_only_the_two_unguarded_lookups_are_hard_requirements(self) -> None:
        """Everything else goes through `_get_symbol_address`, which returns None.

        ``kallsyms_num_syms`` is the one name read for its *type* rather than
        its address (``symbols/linux/kallsyms.py:68``), and ``modules`` is
        dereferenced with an unguarded ``object_from_symbol``
        (``utilities/modules.py:495``).
        """
        assert self.CONTRACT.symbols == ("kallsyms_num_syms", "modules")

    @pytest.mark.parametrize(
        "name",
        [
            "_stext",
            "_etext",
            "_sinittext",
            "_einittext",
            "_end",
            "__start___ksymtab",
            "__stop___ksymtab",
            "bpf_tree",
            "kallsyms_seqs_of_names",
        ],
    )
    def test_the_integer_reads_are_exempt_from_the_typed_void_verdict(
        self, name: str
    ) -> None:
        """A void type costs a caller that only takes `.address` nothing.

        The new descriptors these names carry in `SYMBOL_REQUIREMENTS` exist
        for dwarf2json parity, and parity is not this contract's job to
        enforce -- the generator tests hold it instead.
        """
        assert name in self.CONTRACT.address_only_symbols

    @pytest.mark.parametrize(
        "name", ["kallsyms_num_syms", "modules", "ftrace_mod_maps", "bpf_kallsyms"]
    )
    def test_the_dereferenced_symbols_are_not_exempt(self, name: str) -> None:
        """These four are built into objects, so a void type really does break them."""
        assert name not in self.CONTRACT.address_only_symbols

    @pytest.mark.parametrize(
        "name",
        ["__start___ksymtab_gpl", "__stop___ksymtab_gpl", "gpl_syms", "num_gpl_syms"],
    )
    def test_the_gpl_export_table_is_never_named(self, name: str) -> None:
        """`_is_symbol_exported` searches the plain ksymtab only.

        No occurrence of either GPL bound or either GPL module field exists in
        ``symbols/linux/kallsyms.py``. The four symbols are typed in
        `SYMBOL_REQUIREMENTS` all the same, because dwarf2json emits them.
        """
        module_members = {
            requirement.name
            for entry in self.CONTRACT.types
            if entry.name == "module"
            for requirement in entry.members
        }
        assert name not in self.CONTRACT.all_symbol_names
        assert name not in module_members

    def test_the_elf_symbol_types_come_from_volatility_not_the_profile(self) -> None:
        """``IntermediateSymbolTable.create(..., "linux", "elf", ...)`` builds them.

        Requiring `elf64_sym` of the kernel profile would bill it for a type
        Volatility resolves against its own bundled table.
        """
        declared = {entry.name for entry in self.CONTRACT.types}
        assert "elf64_sym" not in declared
        assert "Elf64_Sym" not in declared

    def test_no_enumeration_is_resolved(self) -> None:
        """`mod_mem_type` is reached only through module-geometry helpers.

        This plugin derives module bounds from ELF symbols instead, so no
        `get_enumeration` call is on any path it takes.
        """
        assert self.CONTRACT.enums == ()

    def test_the_module_bounds_group_is_optional_here(self) -> None:
        """`KASConfig` stores whichever answer exists and tolerates neither."""
        assert self.CONTRACT.optional_symbol_alternatives == (
            (frozenset({"mod_tree"}), frozenset({"module_addr_min", "module_addr_max"})),
        )
        assert self.CONTRACT.symbol_alternatives == ()

    def test_kernel_symbol_declares_both_layouts_of_each_field(self) -> None:
        """4.19's PREL32 rework renamed the pair; the extension probes for both."""
        (kernel_symbol,) = [e for e in self.CONTRACT.types if e.name == "kernel_symbol"]
        spellings = {requirement.alternatives for requirement in kernel_symbol.members}
        assert spellings == {("value_offset", "value"), ("name_offset", "name")}


def _member(type_requirement: Any, name: str) -> MemberRequirement:
    """The one member of *type_requirement* spelled *name*."""
    (requirement,) = [m for m in type_requirement.members if m.name == name]
    return requirement


def _type_in(plugin: str, name: str) -> Any:
    """The one type requirement named *name* in *plugin*'s contract."""
    (entry,) = [e for e in PLUGIN_CONTRACTS[plugin].types if e.name == name]
    return entry


class TestTaintFlagModuleMember:
    """`taint_flag.module` exists up to 6.18 and is gone from 6.19.

    `37ade54f386c` removed the field and left nothing in its place, so a 6.19
    profile that omits it is correct rather than degraded.
    """

    TAINT_FLAG = _type_in("linux.lsmod.Lsmod", "taint_flag")

    def test_module_is_required_on_the_last_kernel_that_has_it(self) -> None:
        assert _member(self.TAINT_FLAG, "module").applies_to((6, 18), ARCH_X86_64)

    def test_module_is_not_required_once_the_field_is_removed(self) -> None:
        assert not _member(self.TAINT_FLAG, "module").applies_to((6, 19), ARCH_X86_64)

    def test_the_surviving_members_carry_no_window(self) -> None:
        """Only `module` moved; the two description pointers are unbounded."""
        for name in ("c_true", "c_false"):
            assert _member(self.TAINT_FLAG, name).kernel_range == ANY_RELEASE

    def test_an_unknown_release_still_asks_for_module(self) -> None:
        """Scope filtering fails open, so a release-less profile is unaffected."""
        assert _member(self.TAINT_FLAG, "module").applies_to(None, ARCH_X86_64)


class TestTracepointRegistrationMembers:
    """`tracepoint.regfunc`/`unregfunc` exist up to 6.12, not from 6.13.

    `a9cfb8778c43` moved both behind `tracepoint.ext`. Volatility reads
    neither on any kernel, so the pre-6.13 half is documentation, not a gate.
    """

    TRACEPOINT = _type_in("linux.tracing.tracepoints.CheckTracepoints", "tracepoint")

    @pytest.mark.parametrize("name", ["regfunc", "unregfunc"])
    def test_required_on_the_last_kernel_that_has_them(self, name: str) -> None:
        assert _member(self.TRACEPOINT, name).applies_to((6, 12), ARCH_X86_64)

    @pytest.mark.parametrize("name", ["regfunc", "unregfunc"])
    def test_not_required_once_they_move_into_tracepoint_ext(self, name: str) -> None:
        assert not _member(self.TRACEPOINT, name).applies_to((6, 13), ARCH_X86_64)

    def test_the_members_volatility_actually_reads_are_unbounded(self) -> None:
        """`name`, `key` and `funcs` never moved, so no window belongs on them."""
        for name in ("name", "key", "funcs"):
            assert _member(self.TRACEPOINT, name).kernel_range == ANY_RELEASE

    @pytest.mark.parametrize("name", ["regfunc", "unregfunc"])
    def test_an_unknown_release_still_asks_for_them(self, name: str) -> None:
        """Scope filtering fails open, so a release-less profile is unaffected."""
        assert _member(self.TRACEPOINT, name).applies_to(None, ARCH_X86_64)


class TestKallsymsRelativeBaseWindow:
    """`kallsyms_relative_base` spans 4.15 to 7.0 and stops there.

    `a081b5789255` deleted it in the 7.0 merge window, so it is absent from
    v7.0-rc1 onwards while every 6.19.x stable still carries it.
    """

    REQUIREMENT = SYMBOL_REQUIREMENTS["kallsyms_relative_base"]

    def test_required_on_the_last_base_relative_release(self) -> None:
        assert self.REQUIREMENT.applies_to((6, 19), ARCH_X86_64)

    def test_not_required_on_the_release_that_removed_it(self) -> None:
        assert not self.REQUIREMENT.applies_to((7, 0), ARCH_X86_64)

    def test_still_absent_before_the_base_relative_encoding_existed(self) -> None:
        """The lower bound predates the change and is untouched by the upper one."""
        assert not self.REQUIREMENT.applies_to((4, 14), ARCH_X86_64)
        assert self.REQUIREMENT.applies_to((4, 15), ARCH_X86_64)

    def test_an_unknown_release_still_asks_for_it(self) -> None:
        """Scope filtering fails open, so a release-less profile is unaffected."""
        assert self.REQUIREMENT.applies_to(None, ARCH_X86_64)

    def test_the_absolute_table_keeps_its_own_window(self) -> None:
        """`kallsyms_addresses` is the pre-5.10 alternative and did not move."""
        assert SYMBOL_REQUIREMENTS["kallsyms_addresses"].kernel_range == KernelRange(
            None, (5, 10)
        )


class TestExpectedAbsenceMarker:
    """`expected_from` excuses an absence on an older known kernel, and nothing else."""

    def test_a_required_symbol_refuses_the_marker(self) -> None:
        with pytest.raises(ValueError, match="optional"):
            SymbolRequirement(
                name="init_task", alternatives=(), expected_from=(6, 2)
            )

    def test_a_required_member_refuses_the_marker(self) -> None:
        with pytest.raises(ValueError, match="optional"):
            member("full_name", expected_from=(5, 17))

    def test_an_optional_member_accepts_it(self) -> None:
        requirement = member("full_name", optional=True, expected_from=(5, 17))

        assert requirement.expected_from == (5, 17)

    def test_kthread_full_name_is_marked_5_17(self) -> None:
        (kthread,) = (
            requirement
            for requirement in PLUGIN_CONTRACTS["linux.kthreads.Kthreads"].types
            if requirement.name == "kthread"
        )
        (full_name,) = (m for m in kthread.members if m.name == "full_name")

        assert full_name.optional is True
        assert full_name.expected_from == (5, 17)
        # Not a scope: the field is still owed, and judged, on every release.
        assert full_name.kernel_range == ANY_RELEASE

    @pytest.mark.parametrize(
        ("expected_from", "release", "excused"),
        [
            ((6, 2), (5, 14), True),
            ((6, 2), (6, 1), True),
            ((6, 2), (6, 2), False),
            ((6, 2), (6, 12), False),
            ((6, 2), None, False),
            ((6, 2), (0, 0), False),  # VERSION_UNAVAILABLE
            (None, (5, 14), False),
        ],
    )
    def test_expected_absence_fails_closed_on_anything_unknown(
        self, expected_from: Any, release: Any, excused: bool
    ) -> None:
        assert expected_absence(expected_from, release) is excused


#: The two VMA-walking contracts, which share one type list.
MAPS = "linux.proc.Maps"
MALFIND = "linux.malware.malfind.Malfind"
VMA_WALKERS = (MAPS, MALFIND)


def _members_of(plugin: str, type_name: str) -> dict[str, MemberRequirement]:
    """Every member *plugin* asks of *type_name*, across all its entries for it.

    A contract may name one type in several entries -- a shared tuple plus a
    plugin-specific addition -- so this unions them rather than insisting on
    exactly one the way `_type_in` does.
    """
    return {
        requirement.name: requirement
        for entry in PLUGIN_CONTRACTS[plugin].types
        if entry.name == type_name
        for requirement in entry.members
    }


def _types_named(plugin: str, type_name: str) -> list[Any]:
    return [e for e in PLUGIN_CONTRACTS[plugin].types if e.name == type_name]


class TestVmaWalkingContracts:
    """`linux.proc.Maps` and `linux.malware.malfind.Malfind` walk and name VMAs.

    Both reach `mm_struct.get_vma_iter` and `vm_area_struct.get_name`, so both
    owe the pre-6.1 list walk or the 6.1+ maple-tree walk, and the heap/stack
    labelling fields of `mm_struct`.
    """

    @pytest.mark.parametrize("plugin", VMA_WALKERS)
    def test_the_contract_exists_and_needs_only_init_task(self, plugin: str) -> None:
        contract = PLUGIN_CONTRACTS[plugin]

        assert contract.symbols == ("init_task",)
        assert contract.optional_symbols == ()
        assert contract.symbol_alternatives == ()

    @pytest.mark.parametrize("plugin", VMA_WALKERS)
    def test_neither_is_scoped_to_one_architecture(self, plugin: str) -> None:
        """The arm64 fork declares AArch64 on both; the kernel has VMAs everywhere."""
        assert PLUGIN_CONTRACTS[plugin].arch_scope == ANY_ARCH
        assert PLUGIN_CONTRACTS[plugin].kernel_range == ANY_RELEASE

    @pytest.mark.parametrize("plugin", VMA_WALKERS)
    def test_the_task_rows_cover_the_list_walk_and_the_process_layer(
        self, plugin: str
    ) -> None:
        members = _members_of(plugin, "task_struct")

        for name in ("comm", "pid", "tgid", "tasks", "mm", "active_mm", "files", "fs"):
            assert name in members, name

    @pytest.mark.parametrize("plugin", VMA_WALKERS)
    def test_the_vma_list_or_the_maple_tree_answers_the_walk(self, plugin: str) -> None:
        """Reuses `_MM_TYPE`: one requirement with two spellings, not two."""
        walk = _members_of(plugin, "mm_struct")

        assert walk["mm_mt"].alternatives == ("mm_mt", "mmap")
        assert walk["mm_mt"].satisfied_by({"mmap"})
        assert walk["mm_mt"].satisfied_by({"mm_mt"})
        assert "pgd" in walk

    @pytest.mark.parametrize("plugin", VMA_WALKERS)
    def test_the_heap_and_stack_labels_are_hard_and_vdso_is_guarded(
        self, plugin: str
    ) -> None:
        members = _members_of(plugin, "mm_struct")

        for name in ("start_brk", "brk", "start_stack"):
            assert members[name].optional is False, name
        assert members["context"].optional is True

    @pytest.mark.parametrize("plugin", VMA_WALKERS)
    def test_the_vma_fields_read_on_every_kernel(self, plugin: str) -> None:
        members = _members_of(plugin, "vm_area_struct")

        for name in ("vm_start", "vm_end", "vm_flags", "vm_file", "vm_pgoff", "vm_mm"):
            assert members[name].kernel_range == ANY_RELEASE, name
            assert members[name].optional is False, name

    @pytest.mark.parametrize("plugin", VMA_WALKERS)
    def test_vm_next_is_owed_only_before_6_1(self, plugin: str) -> None:
        vm_next = _members_of(plugin, "vm_area_struct")["vm_next"]

        assert vm_next.applies_to((6, 0), ARCH_X86_64)
        assert not vm_next.applies_to((6, 1), ARCH_X86_64)
        assert vm_next.applies_to(None, ARCH_X86_64)

    @pytest.mark.parametrize("plugin", VMA_WALKERS)
    @pytest.mark.parametrize(
        ("type_name", "members"),
        [
            ("maple_tree", {"ma_flags", "ma_root"}),
            ("maple_node", {"mr64", "ma64", "alloc"}),
            ("maple_range_64", {"slot"}),
            ("maple_arange_64", {"slot"}),
        ],
    )
    def test_the_maple_types_are_owed_from_6_1(
        self, plugin: str, type_name: str, members: set[str]
    ) -> None:
        (entry,) = _types_named(plugin, type_name)

        assert entry.optional is False
        assert entry.applies_to((6, 1), ARCH_AARCH64)
        assert not entry.applies_to((6, 0), ARCH_X86_64)
        assert set(_members_of(plugin, type_name)) == members

    @pytest.mark.parametrize("plugin", VMA_WALKERS)
    def test_only_the_dense_node_branch_is_optional(self, plugin: str) -> None:
        """`alloc` is read only for a MAPLE_DENSE node, which mm_mt never builds."""
        node = _members_of(plugin, "maple_node")
        (maple_alloc,) = _types_named(plugin, "maple_alloc")

        assert node["alloc"].optional is True
        assert node["mr64"].optional is False
        assert node["ma64"].optional is False
        assert maple_alloc.optional is True

    @pytest.mark.parametrize("plugin", VMA_WALKERS)
    def test_the_file_name_walk_matches_lsof(self, plugin: str) -> None:
        """The path half of `get_name` is `path_for_file`, lsof's walk."""
        for type_name, names in (
            ("file", {"f_path", "f_inode"}),
            ("path", {"dentry", "mnt"}),
            ("dentry", {"d_inode", "d_parent", "d_name", "d_op"}),
            ("qstr", {"name", "len"}),
            ("fs_struct", {"root"}),
        ):
            assert names <= set(_members_of(plugin, type_name)), type_name
        assert "i_size" in _members_of(plugin, "inode")

    def test_maps_alone_reads_the_device_numbers(self) -> None:
        assert "i_sb" in _members_of(MAPS, "inode")
        assert "s_dev" in _members_of(MAPS, "super_block")
        assert "i_sb" not in _members_of(MALFIND, "inode")
        assert _types_named(MALFIND, "super_block") == []

    def test_the_two_share_one_walk(self) -> None:
        """Malfind's types are exactly the prefix Maps extends."""
        maps_types = PLUGIN_CONTRACTS[MAPS].types
        malfind_types = PLUGIN_CONTRACTS[MALFIND].types

        assert maps_types[: len(malfind_types)] == malfind_types
