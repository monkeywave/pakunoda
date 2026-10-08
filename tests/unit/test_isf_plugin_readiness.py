"""WI-6: which Volatility plugins a finished profile will actually run.

The measured baseline this suite encodes was taken by running the whole Linux
plugin set against a real Debian 6.12 x86_64 dump with a Pakunoda profile:
twenty-one plugins produced rows and ten did not, and every one of the ten
failed for one of five reasons -- a void-typed ``mod_tree``, a void-typed
``tk_core``, four void-typed ``*_seq_ops`` tables, a ``cred`` whose capability
members were absent, and the producer block ``hidden_modules`` refuses.

`test_the_debian_6_12_baseline` reproduces exactly those five defects on a
synthetic profile and asserts the report names exactly those ten plugins. The
baseline profile it starts from is generated from the contracts themselves, so
the *interesting* half of the test is the defects: each is introduced alone in
`TestEachDefectAlone` to show which plugins it, and only it, takes down.

`TestTheMeasuredProfile` is the same claim from the other end. A 57-plugin
Volatility sweep against a repaired profile for the same class of kernel
(Debian 6.12.48+deb13-amd64) measured 55 OK, 0 FAIL and 2 MISSING -- the two
being modules that build does not ship -- so the report must find nothing
broken in it. It reads that profile, distilled to the parts the
report consults, out of ``tests/fixtures/isf/debian_6_12_readiness.json``. The
two halves have to hold together: a checker that passed the real profile by
having stopped checking would fail the defect tests above.

`TestTheArm64Profile` and `TestTheCentOs7Profile` are the same claim for the
other two measured regimes, distilled the same way. Both were reported with
BROKEN plugins that the real Volatility matrix had run: `linux.check_idt` on a
kernel with no interrupt descriptor table to describe, and four on CentOS 7
that between them are the pre-4.3 global ``nf_hooks`` table, the pre-3.17
``ftrace_ops.filter_hash``, a guarded eBPF program type and a plugin Volatility
refuses to run below 5.8. `TestPluginApplicability` states the mechanism those
two rest on in isolation.
"""

from __future__ import annotations

import base64
import json
import logging
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from pakunoda.core.isf_flatten import flatten_isf_fields
from pakunoda.core.vol3_contract import (
    CONFIG_GATED_OPTIONS,
    DEFAULT_VOL_BUILD,
    PLUGIN_CONTRACTS,
    PluginContract,
    SYMBOL_REQUIREMENTS,
    VOID_TYPE,
    VOL_ARM64_FORK,
    VOL_PIP,
    VOL_STOCK_DEVELOP,
)
from pakunoda.generators.isf_validator import (
    KIND_CONSTANT_DATA,
    KIND_ENUM,
    KIND_MEMBER,
    KIND_PRODUCER,
    KIND_SYMBOL,
    KIND_SYMBOL_GROUP,
    KIND_TYPE,
    PluginReadiness,
    Verdict,
    document_plugin_readiness,
    readiness_summary,
)
from pakunoda.generators.isf_validator import (
    _profile_scope,  # the machinery under test here, named in the docstring below
)

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable

    from pakunoda.core.version_utils import Release

# ---------------------------------------------------------------------------
# The dump the baseline was measured on
# ---------------------------------------------------------------------------

#: A real Debian banner for the kernel the baseline was measured on. Both the
#: release and the architecture are read back out of this string -- ISF 6.2.0
#: closes ``metadata`` to additional keys, so the banner is the only place a
#: profile can record either.
DEBIAN_6_12_BANNER = (
    "Linux version 6.12.9-amd64 (debian-kernel@lists.debian.org) "
    "(x86_64-linux-gnu-gcc-14 (Debian 14.2.0-11) 14.2.0, GNU ld (GNU Binutils "
    "for Debian) 2.43.1) #1 SMP PREEMPT_DYNAMIC Debian 6.12.9-1 (2025-01-02)"
)

_RELEASE: Release = (6, 12)
_ARCH = "x86_64"

#: Any non-``void`` descriptor. The readiness check asks whether a symbol is
#: usable, not whether it is correctly typed, so the baseline profile does not
#: need the real dwarf2json spelling of two hundred symbols -- only something
#: that is not the void fallback.
_TYPED = {"kind": "base", "name": "long unsigned int"}


# ---------------------------------------------------------------------------
# A profile that satisfies every contract, built from the contracts
# ---------------------------------------------------------------------------


def _first_in_scope_answer(group: Iterable[frozenset[str]]) -> frozenset[str]:
    """The alternative answer a 6.12 x86_64 kernel is the one that has.

    Answers naming a symbol this kernel does not have are skipped, so the
    generated profile carries ``mod_tree`` and not ``module_addr_min`` -- which
    is what makes the ``*_seq_ops`` defect below reach `check_afinfo` instead of
    being papered over by a ``*_seq_afinfo`` table no 6.12 kernel has.
    """
    for answer in group:
        if all(_symbol_exists(name) for name in answer):
            return answer
    return frozenset()


def _symbol_exists(name: str) -> bool:
    """Whether the contract says a 6.12 x86_64 kernel defines *name* at all."""
    requirement = SYMBOL_REQUIREMENTS.get(name)
    return requirement is None or requirement.applies_to(_RELEASE, _ARCH)


def _add_symbols(symbols: dict[str, Any], contract: PluginContract) -> None:
    """Every symbol this contract names that a 6.12 x86_64 kernel has."""
    named = (*contract.symbols, *contract.optional_symbols)
    answered = (
        name
        for group in (*contract.symbol_alternatives, *contract.optional_symbol_alternatives)
        for name in _first_in_scope_answer(group)
    )
    for name in (*filter(_symbol_exists, named), *answered):
        symbols[name] = {"address": 0xFFFF_8000_0000_0000, "type": dict(_TYPED)}


def _add_types(user_types: dict[str, Any], contract: PluginContract) -> None:
    """Every type this contract walks, carrying the members this kernel spells."""
    for requirement in contract.types:
        if not requirement.applies_to(_RELEASE, _ARCH):
            continue
        fields = user_types.setdefault(
            requirement.name, {"kind": "struct", "size": 4096, "fields": {}}
        )["fields"]
        for member in requirement.members:
            if member.applies_to(_RELEASE, _ARCH):
                fields.setdefault(member.name, {"offset": 0, "type": dict(_TYPED)})


def _add_enums(enums: dict[str, Any], contract: PluginContract) -> None:
    """Every enum this contract resolves, with the enumerators it compares against."""
    for requirement in contract.enums:
        if not requirement.applies_to(_RELEASE, _ARCH):
            continue
        constants = enums.setdefault(
            requirement.name, {"size": 4, "base": "long", "constants": {}}
        )["constants"]
        for index, enumerator in enumerate(requirement.enumerators):
            constants.setdefault(enumerator, index)


def _healthy_isf() -> dict[str, Any]:
    """A profile that answers every contract in `PLUGIN_CONTRACTS`.

    Generated rather than written out because the union of thirty contracts is
    roughly two hundred symbols, a hundred and forty types and six enums, and a
    hand-written fixture of that size documents nothing while going stale
    silently. What the *tests* assert is never this profile; it is which
    plugins a named defect against it takes down.
    """
    symbols: dict[str, Any] = {}
    user_types: dict[str, Any] = {}
    enums: dict[str, Any] = {}

    for contract in PLUGIN_CONTRACTS.values():
        _add_symbols(symbols, contract)
        _add_types(user_types, contract)
        _add_enums(enums, contract)

    symbols["linux_banner"] = {
        "address": 0xFFFF_8000_0000_0000,
        "type": {"kind": "array", "count": 256, "subtype": {"kind": "base", "name": "char"}},
        "constant_data": base64.b64encode(DEBIAN_6_12_BANNER.encode()).decode(),
    }

    return {
        "metadata": {
            "format": "6.2.0",
            # The identity Volatility's producer gate was written to accept;
            # `metadata.producer.pakunoda` carries the true provenance.
            "producer": {
                "name": "dwarf2json",
                "version": "0.9.0",
                "pakunoda": {"name": "pakunoda", "version": "0.0.0-test"},
            },
            "linux": {
                "symbols": [{"kind": "system-map", "name": "kallsyms"}],
                "types": [{"kind": "dwarf", "name": "vmlinux_btf"}],
            },
        },
        "base_types": {
            "pointer": {"size": 8, "signed": False, "kind": "int", "endian": "little"},
            "void": {"size": 0, "signed": False, "kind": "void", "endian": "little"},
            "long unsigned int": {
                "size": 8, "signed": False, "kind": "int", "endian": "little"
            },
            "char": {"size": 1, "signed": True, "kind": "char", "endian": "little"},
        },
        "user_types": user_types,
        "enums": enums,
        "symbols": symbols,
    }


# ---------------------------------------------------------------------------
# The five measured defects
# ---------------------------------------------------------------------------

#: Symbols the Debian 6.12 profile carried with no BTF type behind them. Each
#: satisfies `has_symbol`, which is what makes them worse than absent: the
#: plugin's own guard passes and the dereference one line later does not.
VOID_MOD_TREE = ("mod_tree",)
VOID_SEQ_OPS = ("tcp4_seq_ops", "tcp6_seq_ops", "udp_seq_ops", "udp6_seq_ops")
VOID_TK_CORE = ("tk_core",)

#: `cred`'s capability members, which the profile named ``cap_effective`` etc.
#: did not carry under the spellings `linux.capabilities` looks up.
ABSENT_CRED_MEMBERS = (
    "cap_inheritable", "cap_permitted", "cap_effective", "cap_bset", "cap_ambient",
)


def _void_out(isf: dict[str, Any], names: Iterable[str]) -> dict[str, Any]:
    """Keep each symbol's address but throw its type away."""
    for name in names:
        isf["symbols"][name]["type"] = dict(VOID_TYPE)
    return isf


def _drop_cred_capability_members(isf: dict[str, Any]) -> dict[str, Any]:
    for member in ABSENT_CRED_MEMBERS:
        isf["user_types"]["cred"]["fields"].pop(member, None)
    return isf


def _truthful_producer(isf: dict[str, Any]) -> dict[str, Any]:
    """The producer block before WI-4: honest, and refused by `hidden_modules`."""
    isf["metadata"]["producer"] = {"name": "pakunoda", "version": "0.0.0-test"}
    return isf


def _debian_6_12_profile() -> dict[str, Any]:
    """The healthy profile with all five measured defects reintroduced."""
    isf = _healthy_isf()
    _void_out(isf, (*VOID_MOD_TREE, *VOID_SEQ_OPS, *VOID_TK_CORE))
    _drop_cred_capability_members(isf)
    return _truthful_producer(isf)


#: The module-bounds question, read out of the contract that states it so this
#: file and `core.vol3_contract` cannot come to name different symbols.
MODULE_BOUNDS_GROUP = PLUGIN_CONTRACTS[
    "linux.hidden_modules.Hidden_modules"
].symbol_alternatives[0]

#: Every plugin whose contract asks the module-bounds question -- the plugins
#: that call ``run_modules_scanners`` plus ``hidden_modules`` itself, which is
#: where the question is stated. Derived rather than listed: a contract that
#: gains the requirement must gain the expectation with it.
MODULE_BOUNDS_PLUGINS = frozenset(
    plugin
    for plugin, contract in PLUGIN_CONTRACTS.items()
    if MODULE_BOUNDS_GROUP in contract.symbol_alternatives
)

#: The ten plugins that produced no rows on the measured Debian 6.12 run.
BROKEN_ON_DEBIAN_6_12 = frozenset({
    "linux.hidden_modules.Hidden_modules",
    "linux.netfilter.Netfilter",
    "linux.tty_check.tty_check",
    "linux.check_idt.Check_idt",
    "linux.keyboard_notifiers.Keyboard_notifiers",
    "linux.tracing.ftrace.CheckFtrace",
    "linux.tracing.tracepoints.CheckTracepoints",
    "linux.check_afinfo.Check_afinfo",
    "linux.boottime.Boottime",
    "linux.capabilities.Capabilities",
})


#: What the report must say about the defective profile: the ten plugins that
#: were seen to produce no rows, plus every other plugin that asks the
#: module-bounds question. Those extras -- `kthreads` and `modxview` -- were
#: contracted after the measured run, from the same ``run_modules_scanners``
#: call the six measured ones make, so the void ``mod_tree`` takes them down
#: for exactly the same reason; the measured ten do not name them only because
#: nobody ran them. Derived, so a contract that gains or loses the question
#: moves this expectation with it.
EXPECTED_BROKEN = BROKEN_ON_DEBIAN_6_12 | MODULE_BOUNDS_PLUGINS


def _broken(reports: Iterable[PluginReadiness]) -> frozenset[str]:
    return frozenset(r.plugin for r in reports if r.verdict is Verdict.BROKEN)


def _named(reports: Iterable[PluginReadiness], plugin: str) -> PluginReadiness:
    return next(r for r in reports if r.plugin == plugin)


def _missing_names(report: PluginReadiness, kind: str) -> frozenset[str]:
    return frozenset(item.name for item in report.missing if item.kind == kind)


# ---------------------------------------------------------------------------
# The baseline
# ---------------------------------------------------------------------------


class TestTheDebian612Baseline:
    """The measured run, reproduced defect for defect."""

    def test_exactly_the_ten_measured_plugins_are_broken(self) -> None:
        reports = document_plugin_readiness(_debian_6_12_profile())

        assert _broken(reports) >= BROKEN_ON_DEBIAN_6_12
        assert _broken(reports) == EXPECTED_BROKEN

    def test_every_other_plugin_is_not_broken(self) -> None:
        """The other half of the claim, stated as the user experiences it."""
        reports = document_plugin_readiness(_debian_6_12_profile())

        survivors = [r for r in reports if r.plugin not in EXPECTED_BROKEN]
        assert [r.plugin for r in survivors if r.verdict is Verdict.BROKEN] == []
        assert len(survivors) == len(PLUGIN_CONTRACTS) - len(EXPECTED_BROKEN)

    def test_the_undamaged_profile_breaks_nothing(self) -> None:
        """Non-vacuity: every BROKEN above is caused by a defect, not by the fixture.

        Without this, a generator that simply failed to emit half the contract
        would produce the same ten names for entirely the wrong reason.
        """
        reports = document_plugin_readiness(_healthy_isf())

        assert _broken(reports) == frozenset()
        assert readiness_summary(reports)["broken"] == 0

    def test_the_summary_counts_agree_with_the_reports(self) -> None:
        reports = document_plugin_readiness(_debian_6_12_profile())

        summary = readiness_summary(reports)
        assert summary["broken"] == len(EXPECTED_BROKEN)
        assert sum(summary.values()) == len(PLUGIN_CONTRACTS)

    @pytest.mark.parametrize(
        ("plugin", "kind", "expected"),
        [
            ("linux.boottime.Boottime", KIND_SYMBOL, {"tk_core"}),
            ("linux.capabilities.Capabilities", KIND_MEMBER, {"cred.cap_permitted"}),
            ("linux.netfilter.Netfilter", KIND_SYMBOL_GROUP, {"mod_tree"}),
            (
                "linux.check_afinfo.Check_afinfo",
                KIND_SYMBOL_GROUP,
                {", ".join(sorted(VOID_SEQ_OPS))},
            ),
            (
                "linux.hidden_modules.Hidden_modules",
                KIND_PRODUCER,
                {"metadata.producer"},
            ),
        ],
    )
    def test_the_report_names_the_item_the_traceback_named(
        self, plugin: str, kind: str, expected: set[str]
    ) -> None:
        """A verdict nobody can act on is not worth emitting.

        Each row is the item the corresponding Volatility traceback named --
        ``Unable to find addr_min for type Void`` on ``mod_tree``, ``Unable to
        find offs_real for type Void`` on ``tk_core``, and so on.
        """
        report = _named(document_plugin_readiness(_debian_6_12_profile()), plugin)

        assert expected <= _missing_names(report, kind)

    def test_a_void_symbol_is_reported_as_void_not_as_absent(self) -> None:
        """The distinction the whole feature turns on."""
        report = _named(
            document_plugin_readiness(_debian_6_12_profile()), "linux.boottime.Boottime"
        )

        detail = next(item.detail for item in report.missing if item.name == "tk_core")
        assert detail == "typed void"


class TestEachDefectAlone:
    """Which plugins each measured defect takes down by itself."""

    def test_void_mod_tree_takes_down_the_module_scanner_plugins(self) -> None:
        """Plugins whose own subject is not modules at all.

        They call ``run_modules_scanners`` to attribute their findings, and the
        scan gatherer raises when neither module-bounds spelling is usable.
        """
        reports = document_plugin_readiness(_void_out(_healthy_isf(), VOID_MOD_TREE))

        assert _broken(reports) == MODULE_BOUNDS_PLUGINS

    def test_void_seq_ops_takes_down_only_check_afinfo(self) -> None:
        reports = document_plugin_readiness(_void_out(_healthy_isf(), VOID_SEQ_OPS))

        assert _broken(reports) == {"linux.check_afinfo.Check_afinfo"}

    def test_void_tk_core_takes_down_only_boottime(self) -> None:
        """An *optional* symbol, and still fatal.

        `tk_core` is guarded with ``has_symbol``, which a void-typed symbol
        passes -- so the guard the contract records as making it optional does
        not in fact protect the plugin.
        """
        reports = document_plugin_readiness(_void_out(_healthy_isf(), VOID_TK_CORE))

        assert _broken(reports) == {"linux.boottime.Boottime"}

    def test_absent_cred_members_take_down_only_capabilities(self) -> None:
        reports = document_plugin_readiness(_drop_cred_capability_members(_healthy_isf()))

        assert _broken(reports) == {"linux.capabilities.Capabilities"}

    def test_the_truthful_producer_takes_down_only_hidden_modules(self) -> None:
        """The regression WI-4 fixed, restated as a readiness verdict."""
        reports = document_plugin_readiness(_truthful_producer(_healthy_isf()))

        assert _broken(reports) == {"linux.hidden_modules.Hidden_modules"}


class TestScoping:
    """A symbol this kernel never had is not a defect."""

    def test_a_removed_symbol_is_not_reported_missing(self) -> None:
        """`module_addr_min` went in 4.15; a 6.12 profile correctly lacks it."""
        reports = document_plugin_readiness(_healthy_isf())

        every_name = {
            item.name for report in reports for item in report.missing
        }
        assert "module_addr_min" not in every_name
        assert "tcp4_seq_afinfo" not in every_name

    def test_an_x86_only_symbol_is_not_asked_of_an_arm64_profile(self) -> None:
        isf = _healthy_isf()
        isf["symbols"]["linux_banner"]["constant_data"] = base64.b64encode(
            b"Linux version 6.8.0-106-generic (buildd@bos03-arm64-013) "
            b"(aarch64-linux-gnu-gcc-13, GNU ld) #1 SMP"
        ).decode()
        del isf["symbols"]["idt_table"]

        report = _named(document_plugin_readiness(isf), "linux.check_idt.Check_idt")

        assert "idt_table" not in _missing_names(report, KIND_SYMBOL)

    def test_an_unreadable_banner_degrades_the_check_instead_of_failing_it(
        self,
    ) -> None:
        """Ignorance about the kernel must not manufacture a BROKEN verdict."""
        isf = _healthy_isf()
        del isf["symbols"]["linux_banner"]["constant_data"]
        del isf["symbols"]["mod_tree"]

        report = _named(
            document_plugin_readiness(isf), "linux.hidden_modules.Hidden_modules"
        )

        assert report.verdict is not Verdict.BROKEN
        assert any("mod_tree" in note for note in report.indeterminate)

    def test_a_member_this_kernel_never_had_is_not_reported_missing(self) -> None:
        """``upid.pid_chain`` went with the pid hash table in 4.15."""
        reports = document_plugin_readiness(_healthy_isf())

        every_name = {item.name for report in reports for item in report.missing}
        assert "upid.pid_chain" not in every_name
        assert "tcp_seq_afinfo.seq_ops" not in every_name

    def test_a_type_this_kernel_never_had_is_not_reported_missing(self) -> None:
        """``tk_data`` is the 6.13 name for a struct anonymous before it."""
        reports = document_plugin_readiness(_healthy_isf())

        every_name = {item.name for report in reports for item in report.missing}
        assert "tk_data" not in every_name

    def test_an_enum_this_kernel_never_had_is_not_reported_missing(self) -> None:
        """`mod_mem_type` arrived in 6.4 with ``module.mem[]``.

        A 5.15 profile has neither, and the report must say so about neither.
        """
        isf = _healthy_isf()
        isf["symbols"]["linux_banner"]["constant_data"] = base64.b64encode(
            b"Linux version 5.15.0-173-generic (buildd@lcy02) "
            b"(x86_64-linux-gnu-gcc-11, GNU ld) #1 SMP"
        ).decode()
        del isf["enums"]["mod_mem_type"]

        report = _named(document_plugin_readiness(isf), "linux.lsmod.Lsmod")

        assert "mod_mem_type" not in _missing_names(report, KIND_ENUM)

    def test_an_enum_this_kernel_does_have_is_reported_missing(self) -> None:
        """Non-vacuity for the scope above: on 6.12 the same gap is real."""
        isf = _healthy_isf()
        del isf["enums"]["mod_mem_type"]

        report = _named(document_plugin_readiness(isf), "linux.lsmod.Lsmod")

        assert "mod_mem_type" in _missing_names(report, KIND_ENUM)
        assert report.verdict is Verdict.BROKEN

    def test_a_scoped_type_on_an_unknown_kernel_is_indeterminate(self) -> None:
        isf = _healthy_isf()
        del isf["symbols"]["linux_banner"]["constant_data"]

        report = _named(document_plugin_readiness(isf), "linux.boottime.Boottime")

        assert "tk_data" not in _missing_names(report, KIND_TYPE)
        assert any("tk_data" in note for note in report.indeterminate)

    def test_a_scoped_member_on_an_unknown_kernel_is_indeterminate(self) -> None:
        """Ignorance about the kernel must not manufacture a member gap either."""
        isf = _healthy_isf()
        del isf["symbols"]["linux_banner"]["constant_data"]

        report = _named(document_plugin_readiness(isf), "linux.pidhashtable.PIDHashTable")

        assert "upid.pid_chain" not in _missing_names(report, KIND_MEMBER)
        assert any("pid_chain" in note for note in report.indeterminate)

    def test_a_scoped_symbol_absent_on_an_unknown_kernel_is_indeterminate(self) -> None:
        isf = _healthy_isf()
        del isf["symbols"]["linux_banner"]["constant_data"]
        del isf["symbols"]["ftrace_mod_maps"]

        report = _named(document_plugin_readiness(isf), "linux.tracing.ftrace.CheckFtrace")

        assert "ftrace_mod_maps" not in _missing_names(report, KIND_SYMBOL)
        assert any("ftrace_mod_maps" in note for note in report.indeterminate)


#: A real Ubuntu aarch64 banner, and a real CentOS 7 x86_64 one. Both are read
#: back for the release *and* the architecture, so a test that wants to move a
#: profile to another kernel only has to swap this string.
ARM64_6_8_BANNER = (
    "Linux version 6.8.0-106-generic (buildd@bos03-arm64-013) "
    "(aarch64-linux-gnu-gcc-13 (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0, GNU ld "
    "(GNU Binutils for Ubuntu) 2.42) #106-Ubuntu SMP PREEMPT_DYNAMIC"
)
CENTOS_7_BANNER = (
    "Linux version 3.10.0-1160.el7.x86_64 (mockbuild@kbuilder.bsys.centos.org) "
    "(gcc version 4.8.5 20150623 (Red Hat 4.8.5-44) (GCC) ) #1 SMP "
    "Mon Oct 19 16:18:59 UTC 2020"
)
#: Read out of ``alma-8_4.18.0-553.16.1.el8_10.isf.json``. The kernel that
#: makes the backport case concrete: a 4.18 tree carrying the 5.10 printk ring
#: buffer, used by `TestABackportedAlternative` below.
ALMA_8_BANNER = (
    "Linux version 4.18.0-553.16.1.el8_10.x86_64 "
    "(mockbuild@x64-builder02.almalinux.org) (gcc version 8.5.0 20210514 "
    "(Red Hat 8.5.0-22) (GCC)) #1 SMP Thu Aug 8 07:11:46 EDT 2024"
)


def _rebanner(isf: dict[str, Any], banner: str) -> dict[str, Any]:
    """Move a profile to another kernel by giving it another banner."""
    isf["symbols"]["linux_banner"]["constant_data"] = base64.b64encode(
        banner.encode()
    ).decode()
    return isf


def _not_applicable(reports: Iterable[PluginReadiness]) -> frozenset[str]:
    return frozenset(r.plugin for r in reports if r.verdict is Verdict.NOT_APPLICABLE)


class TestPluginApplicability:
    """A plugin this kernel cannot host is not a defect in the profile.

    Individual requirements have been scoped since the contract existed, which
    was enough for a field that came and went inside a plugin's lifetime and
    not enough for a plugin that never existed here at all. `linux.check_idt`
    reads an x86 interrupt descriptor table and `linux.ebpf` reads a program
    IDR no pre-eBPF kernel has: on aarch64 and on 3.10 respectively every
    requirement they name is legitimately absent, and the report used to bill
    that to the profile.
    """

    def test_an_x86_only_plugin_is_not_applicable_on_aarch64(self) -> None:
        reports = document_plugin_readiness(_rebanner(_healthy_isf(), ARM64_6_8_BANNER))

        report = _named(reports, "linux.check_idt.Check_idt")
        assert report.verdict is Verdict.NOT_APPLICABLE
        assert "aarch64" in report.reason

    def test_an_inapplicable_plugin_reports_no_gaps(self) -> None:
        """The whole point: no requirement of it is judged, so none is missing."""
        isf = _rebanner(_healthy_isf(), ARM64_6_8_BANNER)
        del isf["user_types"]["gate_struct64"]

        report = _named(document_plugin_readiness(isf), "linux.check_idt.Check_idt")

        assert report.missing == ()
        assert report.indeterminate == ()

    def test_the_same_plugin_is_still_judged_on_x86_64(self) -> None:
        """Non-vacuity: the scope excuses an architecture, not the check."""
        isf = _healthy_isf()
        del isf["user_types"]["gate_struct64"]

        report = _named(document_plugin_readiness(isf), "linux.check_idt.Check_idt")

        assert report.verdict is Verdict.BROKEN
        assert "gate_struct64" in {item.name for item in report.required_missing}

    def test_a_plugin_older_than_its_kernel_feature_is_not_applicable(self) -> None:
        reports = document_plugin_readiness(_rebanner(_healthy_isf(), CENTOS_7_BANNER))

        report = _named(reports, "linux.ebpf.EBPF")
        assert report.verdict is Verdict.NOT_APPLICABLE
        assert "3.10" in report.reason

    def test_a_modern_profile_puts_nothing_out_of_scope(self) -> None:
        """The measured 6.12 x86_64 baseline hosts every contracted plugin."""
        assert _not_applicable(document_plugin_readiness(_healthy_isf())) == frozenset()

    def test_an_unreadable_banner_judges_the_plugin_rather_than_excusing_it(
        self,
    ) -> None:
        """Ignorance about the kernel must not manufacture an excuse either.

        The fail-open direction that is right for *typing* a symbol is wrong
        here: a profile whose banner will not parse would otherwise report
        half the plugin set as inapplicable on no evidence at all.
        """
        isf = _healthy_isf()
        del isf["symbols"]["linux_banner"]["constant_data"]

        report = _named(document_plugin_readiness(isf), "linux.check_idt.Check_idt")

        assert report.verdict is not Verdict.NOT_APPLICABLE
        assert any("check_idt" in note for note in report.indeterminate)

    def test_the_headline_count_does_not_bill_inapplicable_plugins_as_broken(
        self,
    ) -> None:
        """The regression this feature exists for, stated as the user sees it.

        Only `check_idt` is claimed here. Rebannering the 6.12 x86_64 profile
        does not make it a *correct* aarch64 profile -- it still carries the
        x86 answer to the DTB question, for one -- so "zero broken on aarch64"
        is claimed by `TestTheArm64Profile` against the measured profile
        instead, which is where that claim belongs.
        """
        reports = document_plugin_readiness(_rebanner(_healthy_isf(), ARM64_6_8_BANNER))
        summary = readiness_summary(reports)

        assert "linux.check_idt.Check_idt" not in _broken(reports)
        assert summary["not_applicable"] > 0
        assert sum(summary.values()) == len(PLUGIN_CONTRACTS)

    def test_the_reason_is_carried_into_the_json_shape(self) -> None:
        report = _named(
            document_plugin_readiness(_rebanner(_healthy_isf(), ARM64_6_8_BANNER)),
            "linux.check_idt.Check_idt",
        )

        payload = report.as_dict()
        assert payload["verdict"] == "not_applicable"
        assert payload["reason"] == report.reason
        assert payload["missing"] == []


class TestVerdictGrading:
    """READY, DEGRADED and BROKEN must mean three different things."""

    def test_a_complete_profile_is_ready(self) -> None:
        report = _named(document_plugin_readiness(_healthy_isf()), "linux.pslist.PsList")

        assert report.verdict is Verdict.READY
        assert report.missing == ()

    def test_only_optional_gaps_grade_as_degraded(self) -> None:
        isf = _healthy_isf()
        del isf["symbols"]["taint_flags"]

        report = _named(document_plugin_readiness(isf), "linux.lsmod.Lsmod")

        assert report.verdict is Verdict.DEGRADED
        assert [item.name for item in report.required_missing] == []
        assert "taint_flags" in _missing_names(report, KIND_SYMBOL)

    def test_a_required_gap_outranks_optional_ones(self) -> None:
        isf = _healthy_isf()
        del isf["symbols"]["taint_flags"]
        del isf["symbols"]["modules"]

        report = _named(document_plugin_readiness(isf), "linux.lsmod.Lsmod")

        assert report.verdict is Verdict.BROKEN
        assert "modules" in {item.name for item in report.required_missing}
        assert "taint_flags" in {item.name for item in report.optional_missing}

    def test_a_missing_required_type_breaks_the_plugin(self) -> None:
        isf = _healthy_isf()
        del isf["user_types"]["task_struct"]

        report = _named(document_plugin_readiness(isf), "linux.pslist.PsList")

        assert report.verdict is Verdict.BROKEN
        assert "task_struct" in {item.name for item in report.required_missing}

    def test_a_missing_enumerator_breaks_the_plugin(self) -> None:
        isf = _healthy_isf()
        del isf["enums"]["rt_scope_t"]["constants"]["RT_SCOPE_HOST"]

        report = _named(document_plugin_readiness(isf), "linux.ip.Addr")

        assert report.verdict is Verdict.BROKEN
        assert "rt_scope_t.RT_SCOPE_HOST" in {
            item.name for item in report.required_missing
        }

    def test_an_alternative_type_spelling_satisfies_the_requirement(self) -> None:
        """``kernel_cap_t`` and ``kernel_cap_struct`` are one requirement."""
        isf = _healthy_isf()
        isf["user_types"]["kernel_cap_struct"] = isf["user_types"].pop("kernel_cap_t")

        report = _named(document_plugin_readiness(isf), "linux.capabilities.Capabilities")

        assert report.verdict is Verdict.READY

    def test_an_alternative_member_spelling_satisfies_the_requirement(self) -> None:
        """``module.mem`` and ``module.core_layout`` are one requirement.

        The 6.12 profile carries ``mem``; renaming it to the pre-6.4 spelling
        must not change the verdict, because Volatility probes for both.
        """
        isf = _healthy_isf()
        fields = isf["user_types"]["module"]["fields"]
        fields["core_layout"] = fields.pop("mem")

        report = _named(document_plugin_readiness(isf), "linux.lsmod.Lsmod")

        assert report.verdict is Verdict.READY

    def test_a_member_with_none_of_its_spellings_still_breaks_the_plugin(self) -> None:
        """Non-vacuity for the alternatives above: they are not a blanket excuse."""
        isf = _healthy_isf()
        isf["user_types"]["module"]["fields"].pop("mem")

        report = _named(document_plugin_readiness(isf), "linux.lsmod.Lsmod")

        assert report.verdict is Verdict.BROKEN
        assert "module.mem" in {item.name for item in report.required_missing}

    def test_an_empty_profile_breaks_everything(self) -> None:
        reports = document_plugin_readiness({})

        assert len(reports) == len(PLUGIN_CONTRACTS)
        assert all(r.verdict is Verdict.BROKEN for r in reports)


#: The contract carrying the project's one config-gated member.
FBDEV = "linux.graphics.fbdev.Fbdev"


def _without_fb_info_dev(isf: dict[str, Any]) -> dict[str, Any]:
    """The same profile as a kernel built without ``CONFIG_FB_DEVICE`` yields.

    A deletion, not a rebanner: the whole point is that no version and no
    architecture distinguishes the two profiles. Measured over
    ``experiments/dumps/acquired/``, 6.8 answers both ways (Ubuntu 24.04 has
    the field, Fedora 40 does not) and so does 6.19 (Arch has it, Tumbleweed
    does not).
    """
    del isf["user_types"]["fb_info"]["fields"]["dev"]
    return isf


class TestAConfigGatedMemberIsNotAProfileDefect:
    """``fb_info.dev`` on a kernel built without ``CONFIG_FB_DEVICE``.

    ``fbdev.py:300`` reads ``fb.fb_info.dev.kobj.name`` unguarded, so a kernel
    that has no such field stops the plugin dead -- with any profile,
    dwarf2json's included. Reported as BROKEN that was an instruction to go and
    fix a profile that was already byte-for-byte its ground truth. The verdict
    the reader is owed is that the plugin cannot run here.

    The whole feature is the asymmetry these tests hold in one place: the
    excuse must fire only where the field is genuinely absent, never as a
    blanket exemption for the plugin.
    """

    def test_the_field_present_stays_ready_and_the_field_absent_is_n_a(self) -> None:
        """One contract, two profiles, opposite verdicts. The pin.

        A marker that excused `fbdev` wherever it appeared would pass every
        other test in this class and fail this one.
        """
        with_field = _named(document_plugin_readiness(_healthy_isf()), FBDEV)
        without_field = _named(
            document_plugin_readiness(_without_fb_info_dev(_healthy_isf())), FBDEV
        )

        assert with_field.verdict is Verdict.READY
        assert without_field.verdict is Verdict.NOT_APPLICABLE

    def test_the_reason_names_the_config_option(self) -> None:
        """An excuse a reader cannot check is the failure mode this risks."""
        report = _named(
            document_plugin_readiness(_without_fb_info_dev(_healthy_isf())), FBDEV
        )

        assert "CONFIG_FB_DEVICE" in report.reason
        assert "fb_info.dev" in report.reason

    def test_the_excused_member_is_still_listed(self) -> None:
        """It is excused, not hidden.

        From an ISF alone "the kernel was built without it" and "Pakunoda
        failed to extract it" are indistinguishable, so the item stays in
        `missing` where ``-v`` prints it under the reason and someone can
        disagree with the marker.
        """
        report = _named(
            document_plugin_readiness(_without_fb_info_dev(_healthy_isf())), FBDEV
        )

        assert "fb_info.dev" in _missing_names(report, KIND_MEMBER)
        payload = report.as_dict()
        assert payload["verdict"] == "not_applicable"
        assert payload["reason"] == report.reason
        assert [item["name"] for item in payload["missing"]] == ["fb_info.dev"]

    def test_other_gaps_on_the_same_contract_survive_the_excuse(self) -> None:
        """A config-gated field must not launder the profile's real defects.

        The plugin still cannot run -- that verdict is about the kernel -- but
        a missing ``screen_base`` is a genuine extraction gap and is still
        true, so it is still printed.
        """
        isf = _without_fb_info_dev(_healthy_isf())
        del isf["user_types"]["fb_info"]["fields"]["screen_base"]

        report = _named(document_plugin_readiness(isf), FBDEV)

        assert report.verdict is Verdict.NOT_APPLICABLE
        assert _missing_names(report, KIND_MEMBER) == {
            "fb_info.dev",
            "fb_info.screen_base",
        }

    def test_an_absent_fb_info_is_still_broken(self) -> None:
        """The excuse is about one field, and needs the type there to be about.

        A profile carrying no ``fb_info`` at all has not shown that this kernel
        was built without ``CONFIG_FB_DEVICE``; it has shown that the type was
        never extracted.
        """
        isf = _healthy_isf()
        del isf["user_types"]["fb_info"]

        report = _named(document_plugin_readiness(isf), FBDEV)

        assert report.verdict is Verdict.BROKEN
        assert "fb_info" in {item.name for item in report.required_missing}

    def test_the_headline_count_moves_the_plugin_out_of_broken(self) -> None:
        """What the user sees change, stated as the summary line prints it."""
        isf = _without_fb_info_dev(_healthy_isf())

        summary = readiness_summary(document_plugin_readiness(isf))
        baseline = readiness_summary(document_plugin_readiness(_healthy_isf()))

        assert baseline["broken"] == 0
        assert summary["broken"] == 0
        assert summary["not_applicable"] == baseline["not_applicable"] + 1
        assert summary["ready"] == baseline["ready"] - 1


CONSTRUCTOR = "volatility3.LinuxKernelIntermedSymbols"
STACKER = "volatility3.automagic.LinuxStacker"
PSLIST = "linux.pslist.PsList"


class TestTheConstructorGateReadsNamesOnly:
    """`set_type_class` raises on a missing *name* and never opens the type.

    ``intermed.py:442-447`` is ``if name not in self.types: raise
    ValueError(...)`` -- byte-identical across the 2.27.1 evaluation checkout
    and 2.28.2 stock develop, ``:430-435`` in the arm64 fork. The members this
    contract names are still worth carrying, because a shapeless
    ``hlist_head`` really does break ``extensions.hlist_head`` later, but
    reporting one of them as a construction failure told the reader that no
    plugin would run at all, which was false.
    """

    def test_a_shapeless_required_type_does_not_stop_the_table_constructing(
        self,
    ) -> None:
        isf = _healthy_isf()
        isf["user_types"]["hlist_head"]["fields"].pop("first")

        report = _named(document_plugin_readiness(isf), CONSTRUCTOR)

        assert report.verdict is Verdict.DEGRADED

    def test_the_member_gap_is_still_reported_with_its_real_consequence(self) -> None:
        """Downgraded, not deleted: the reader still learns the field is gone."""
        isf = _healthy_isf()
        isf["user_types"]["hlist_head"]["fields"].pop("first")

        report = _named(document_plugin_readiness(isf), CONSTRUCTOR)

        gap = next(item for item in report.missing if item.kind == KIND_MEMBER)
        assert gap.name == "hlist_head.first"
        assert gap.optional
        assert "name presence only" in gap.detail

    def test_the_plugin_that_does_read_that_field_is_still_broken_by_it(self) -> None:
        """The downgrade is scoped to the gate, not to the field.

        `linux.pidhashtable.PIDHashTable` walks ``hlist_head.first`` for real,
        so the same defect must still break it -- otherwise the fix would have
        traded one false report for another.
        """
        isf = _healthy_isf()
        isf["user_types"]["hlist_head"]["fields"].pop("first")

        reports = document_plugin_readiness(isf)

        assert _named(reports, "linux.pidhashtable.PIDHashTable").verdict is Verdict.BROKEN

    def test_an_absent_required_type_name_still_breaks_the_table(self) -> None:
        isf = _healthy_isf()
        isf["user_types"].pop("hlist_head")

        report = _named(document_plugin_readiness(isf), CONSTRUCTOR)

        assert report.verdict is Verdict.BROKEN
        gap = next(item for item in report.missing if item.name == "hlist_head")
        assert gap.kind == KIND_TYPE
        assert "will not construct" in gap.detail

    def test_an_absent_optional_type_is_not_billed_as_a_construction_failure(
        self,
    ) -> None:
        """The optional entries are `optional_set_type_class`, which swallows it."""
        isf = _healthy_isf()
        isf["user_types"].pop("bpf_prog")

        report = _named(document_plugin_readiness(isf), CONSTRUCTOR)

        gap = next(item for item in report.missing if item.name == "bpf_prog")
        assert gap.optional
        assert "will not construct" not in gap.detail


class TestAddressOnlySymbols:
    """One void symbol, two contracts, two correct and opposite verdicts.

    ``automagic/linux.py`` takes ``.address`` off ``init_task`` (:136),
    ``init_mm`` (:165) and ``init_files`` (:183) and builds the only object it
    dereferences out of the *type* ``task_struct`` at a scan-derived address
    (:154-156), so a void-typed symbol costs the stacker nothing.
    ``plugins/linux/pslist.py:265`` calls
    ``object_from_symbol(symbol_name="init_task")`` and
    ``contexts/__init__.py:307-313`` raises ``TypeError`` when
    ``symbol_val.type`` is ``None``, so the very same defect is fatal there.
    """

    def test_the_same_void_symbol_is_harmless_to_the_stacker_and_fatal_to_pslist(
        self,
    ) -> None:
        """The asymmetry itself, pinned. Editing either half must fail here."""
        reports = document_plugin_readiness(_void_out(_healthy_isf(), ("init_task",)))

        stacker = _named(reports, STACKER)
        pslist = _named(reports, PSLIST)
        assert stacker.verdict is Verdict.READY
        assert "init_task" not in _missing_names(stacker, KIND_SYMBOL)
        assert pslist.verdict is Verdict.BROKEN
        assert "init_task" in _missing_names(pslist, KIND_SYMBOL)

    def test_all_three_address_only_symbols_are_exempt_together(self) -> None:
        """The measured false-positive set on a reconstructed profile."""
        isf = _void_out(_healthy_isf(), ("init_task", "init_mm", "init_files"))

        report = _named(document_plugin_readiness(isf), STACKER)

        assert report.verdict is Verdict.READY
        assert _missing_names(report, KIND_SYMBOL) == frozenset()

    def test_an_absent_address_only_symbol_still_breaks_the_stacker(self) -> None:
        """Exempting `typed void` is not exempting the symbol.

        A symbol that is not in the table has no address either, and the
        stacker reads exactly that address.
        """
        isf = _healthy_isf()
        isf["symbols"].pop("init_mm")

        report = _named(document_plugin_readiness(isf), STACKER)

        assert report.verdict is Verdict.BROKEN
        assert "init_mm" in _missing_names(report, KIND_SYMBOL)

    def test_a_void_symbol_the_stacker_did_not_mark_is_still_broken(self) -> None:
        """`linux_banner` is on the same contract and is not address-only."""
        isf = _void_out(_healthy_isf(), ("linux_banner",))

        report = _named(document_plugin_readiness(isf), STACKER)

        assert report.verdict is Verdict.BROKEN
        assert "linux_banner" in _missing_names(report, KIND_SYMBOL)


class TestTheBannerConstantDataGate:
    """T4: the stacker reads `linux_banner`'s bytes, not just its address.

    ``automagic/symbol_cache.py:87-93`` is
    ``linux_banner = json.get("symbols", {}).get("linux_banner", {})
    .get("constant_data", None)`` followed by ``if linux_banner: return
    base64.b64decode(linux_banner)`` -- byte-identical in the 2.10.0 arm64
    fork. A profile that fails that guard never enters the banner dictionary
    and can never be selected for any image, so there is no degraded mode: the
    verdict is BROKEN and the finding is non-optional.

    The `if` is a truthiness test, which is why ``""`` is checked alongside
    absence. Pakunoda's own two emitters both guard on a truthy
    ``banner_bytes``, so the empty and non-string spellings are unreachable
    from this tool and are defensive hardening against a donor ISF -- which is
    why every case below builds the document directly rather than driving a
    pipeline.
    """

    @staticmethod
    def _with_banner_symbol(**fields: Any) -> dict[str, Any]:
        """`_healthy_isf` with `linux_banner` respelled, address intact."""
        isf = _healthy_isf()
        isf["symbols"]["linux_banner"] = {
            "address": 0xFFFF_8000_0000_0000,
            "type": {
                "kind": "array",
                "count": 256,
                "subtype": {"kind": "base", "name": "char"},
            },
            **fields,
        }
        return isf

    def test_a_valid_constant_data_leaves_the_stacker_ready(self) -> None:
        """The control. Without it every case below could pass vacuously."""
        report = _named(document_plugin_readiness(_healthy_isf()), STACKER)

        assert report.verdict is Verdict.READY
        assert _missing_names(report, KIND_CONSTANT_DATA) == frozenset()

    @pytest.mark.parametrize(
        ("fields", "reason"),
        [
            ({}, "no constant_data"),
            ({"constant_data": ""}, "constant_data is empty"),
            ({"constant_data": 0}, "constant_data is not a string"),
            ({"constant_data": ["TGludXg="]}, "constant_data is not a string"),
            ({"constant_data": "not base64!!"}, "constant_data is not valid base64"),
            ({"constant_data": "!!!!"}, "constant_data decodes to no bytes"),
        ],
        ids=["absent", "empty", "int", "list", "unparseable", "decodes_empty"],
    )
    def test_every_unusable_spelling_breaks_the_stacker(
        self, fields: dict[str, Any], reason: str
    ) -> None:
        isf = self._with_banner_symbol(**fields)

        report = _named(document_plugin_readiness(isf), STACKER)

        assert report.verdict is Verdict.BROKEN
        assert "linux_banner" in _missing_names(report, KIND_CONSTANT_DATA)
        detail = next(
            item.detail for item in report.missing if item.kind == KIND_CONSTANT_DATA
        )
        assert reason in detail

    def test_the_finding_is_not_optional(self) -> None:
        """`required_missing` is what the load gate counts, so it must be there."""
        isf = self._with_banner_symbol()

        report = _named(document_plugin_readiness(isf), STACKER)

        assert KIND_CONSTANT_DATA in {item.kind for item in report.required_missing}

    def test_the_gap_survives_the_indeterminate_scope_it_causes(self) -> None:
        """The defect must not be able to excuse itself.

        `_profile_scope` reads the release *and* the architecture out of this
        very field, so a profile without it has no known kernel and every
        scoped requirement weakens to INDETERMINATE. A check routed through
        that machinery would report the one thing it exists to catch as
        "undecidable" rather than as broken.
        """
        isf = self._with_banner_symbol()
        reports = document_plugin_readiness(isf)

        # The collapse is this profile's own, and total: `_profile_scope` reads
        # both halves out of the banner's bytes, so with no usable
        # `constant_data` neither the release nor the architecture survives.
        assert _profile_scope(isf) == (None, None)
        # And it is profile-wide: scoped contracts elsewhere in the set now say
        # they cannot tell which kernel this is. `linux.check_idt` is named
        # because its scope is a single, checkable fact -- `arch_scope` is
        # exactly ``{"x86_64"}`` -- and the architecture is one of the two
        # halves `_profile_scope` reads out of the banner, so it goes
        # indeterminate for exactly the reason this test is about. The healthy
        # profile has no indeterminate report at all, which is what makes the
        # eight here attributable to the gap rather than to the fixture.
        assert not any(
            report.indeterminate for report in document_plugin_readiness(_healthy_isf())
        )
        assert _named(reports, "linux.check_idt.Check_idt").indeterminate
        assert _named(reports, STACKER).verdict is Verdict.BROKEN

    def test_an_absent_banner_symbol_is_reported_once_not_twice(self) -> None:
        """The symbol gap is `_check_symbols`'s to report, not this check's.

        Naming it in both places would count one defect twice in the
        `readiness_summary` missing tally.
        """
        isf = _healthy_isf()
        isf["symbols"].pop("linux_banner")

        report = _named(document_plugin_readiness(isf), STACKER)

        assert report.verdict is Verdict.BROKEN
        assert "linux_banner" in _missing_names(report, KIND_SYMBOL)
        assert _missing_names(report, KIND_CONSTANT_DATA) == frozenset()

    def test_no_other_contract_is_dragged_down_with_the_stacker(self) -> None:
        """The rule is per contract because only one consumer reads the bytes.

        Measured: the stacker is the only contract in `PLUGIN_CONTRACTS` that
        names `linux_banner` at all, so the thirty-one others must be untouched
        by its gap. A profile-wide "linux_banner must have constant_data" rule
        would report them broken over a field they never read.
        """
        isf = self._with_banner_symbol()

        broken = _broken(document_plugin_readiness(isf))

        assert broken == {STACKER}


class TestTheAddressOnlyDtbGroup:
    """The same exemption, asked of a group instead of a single symbol.

    ``automagic/linux.py:73-86`` picks one of ``init_top_pgt``,
    ``init_level4_pgt`` and ``swapper_pg_dir`` and consumes it at :89 as
    ``get_symbol(dtb_symbol_name).address + kaslr_shift`` -- the address and
    nothing else, identical in 2.27.1 and 2.28.2. The arm64 fork does the same
    in its Intel sub-stacker (:242-249, address read at :257) and reads
    ``get_symbol("swapper_pg_dir").address + kaslr_shift`` at :331 for
    TTBR1_EL1 on AArch64. Measured on all three checkouts by loading a
    hand-built ISF whose symbol carries Pakunoda's ``VOID_TYPE``:
    ``get_symbol(name).address`` returns the address in every one of them.

    Before this, the exemption reached the single-symbol path only, so a
    profile whose only DTB spelling was present-but-void was told
    ``init_top_pgt: absent, and no alternative answer this kernel has is
    usable`` -- a finding that names the wrong symbol *and* asks for one the
    kernel may not have, on a profile the stacker would have run.
    """

    def test_a_void_dtb_symbol_does_not_report_the_group_as_unanswered(self) -> None:
        """One member void, the other two absent, and the group is still answered.

        This is the joint reading a group deficit asserts: the question is
        "does any whole alternative work", not "is every alternative healthy".
        The baseline profile carries ``init_top_pgt`` alone, so voiding it
        leaves the other two spellings absent -- exactly the mixed state.
        """
        isf = _void_out(_healthy_isf(), ("init_top_pgt",))
        assert "init_level4_pgt" not in isf["symbols"]
        assert "swapper_pg_dir" not in isf["symbols"]

        report = _named(document_plugin_readiness(isf), STACKER)

        assert report.verdict is Verdict.READY
        assert _missing_names(report, KIND_SYMBOL_GROUP) == frozenset()

    def test_a_void_swapper_pg_dir_answers_the_group_on_its_own(self) -> None:
        """The measured reconstructed-profile shape, and the AArch64 one.

        ``swapper_pg_dir`` is the spelling a kernel without ``init_top_pgt``
        carries, and the only one the arm64 fork's AArch64 path reads at all.
        """
        isf = _healthy_isf()
        isf["symbols"].pop("init_top_pgt")
        isf["symbols"]["swapper_pg_dir"] = {"address": 0x1000, "type": dict(VOID_TYPE)}

        report = _named(document_plugin_readiness(isf), STACKER)

        assert report.verdict is Verdict.READY
        assert _missing_names(report, KIND_SYMBOL_GROUP) == frozenset()

    def test_every_dtb_spelling_absent_still_breaks_the_stacker(self) -> None:
        """Presence is not what the exemption relaxes.

        A symbol that is not in the table has no address either, so an
        address-only member can only ever land in a group deficit as
        ``absent`` -- and it must still land there.
        """
        isf = _healthy_isf()
        isf["symbols"].pop("init_top_pgt")

        report = _named(document_plugin_readiness(isf), STACKER)

        assert report.verdict is Verdict.BROKEN
        gap = next(item for item in report.missing if item.kind == KIND_SYMBOL_GROUP)
        assert gap.detail.startswith("absent")
        assert "no alternative answer this kernel has is usable" in gap.detail

    def test_a_void_group_member_that_is_not_address_only_is_still_broken(self) -> None:
        """The relaxation is per contract and per name, never global.

        `linux.netfilter.Netfilter` reads the same kind of alternative group
        and really does dereference ``mod_tree``, so the identical defect must
        still be reported there. This is the measured Debian 6.12 case.
        """
        isf = _void_out(_healthy_isf(), ("mod_tree",))

        report = _named(document_plugin_readiness(isf), "linux.netfilter.Netfilter")

        assert report.verdict is Verdict.BROKEN
        gap = next(item for item in report.missing if item.kind == KIND_SYMBOL_GROUP)
        assert gap.name == "mod_tree"
        assert gap.detail.startswith("typed void")


CHECK_SYSCALL = "linux.check_syscall.Check_syscall"
KMSG = "linux.kmsg.Kmsg"
CHECK_AFINFO = "linux.check_afinfo.Check_afinfo"


class TestTheRenamedSyscallDispatch:
    """One capability, two spellings, and a guard around the whole question.

    Kernel 6.9 replaced the compat syscall dispatch *arrays* with
    switch-statement *functions*, so a kernel carrying ``ia32_sys_call`` has no
    ``ia32_sys_call_table`` and needs none. Measured on Fedora 41 (6.11):
    ``ia32_sys_call`` and ``x64_sys_call`` are both in the profile and
    ``ia32_sys_call_table`` is not, and the report called that a gap.

    ``ia32_sys_call`` is void in dwarf2json's own output -- it is a function,
    and dwarf2json emits no type for one -- so the contract marks it
    address-only for this consumer; judging it by its type would report every
    correct 6.9-or-backported profile as defective.
    """

    def _with_the_function_spelling(self) -> dict[str, Any]:
        """The Fedora 41 shape: the function, void-typed, and no table."""
        isf = _healthy_isf()
        isf["symbols"].pop("ia32_sys_call_table")
        isf["symbols"]["ia32_sys_call"] = {"address": 0x1000, "type": dict(VOID_TYPE)}
        return isf

    def test_the_function_spelling_answers_for_the_table(self) -> None:
        report = _named(document_plugin_readiness(self._with_the_function_spelling()), CHECK_SYSCALL)

        assert report.verdict is Verdict.READY
        assert _missing_names(report, KIND_SYMBOL_GROUP) == frozenset()

    def test_neither_spelling_is_still_reported(self) -> None:
        """The guard against the fix: a real gap must stay a reported gap.

        A kernel built without 32-bit emulation has neither name, and the
        plugin then reports one table instead of two -- a loss of output, so
        the finding is optional and the verdict DEGRADED rather than BROKEN.
        """
        isf = _healthy_isf()
        isf["symbols"].pop("ia32_sys_call_table")
        assert "ia32_sys_call" not in isf["symbols"]

        report = _named(document_plugin_readiness(isf), CHECK_SYSCALL)

        assert report.verdict is Verdict.DEGRADED
        gap = next(item for item in report.missing if item.kind == KIND_SYMBOL_GROUP)
        assert gap.name == "ia32_sys_call_table"
        assert gap.detail.startswith("absent")
        assert gap.optional

    def test_a_void_table_is_not_excused_by_the_group(self) -> None:
        """Absent is degraded; present-and-void is broken, groups included.

        The measured case is openSUSE Leap 15.6, whose reconstructed profile
        carries ``ia32_sys_call_table`` with no type behind it. That is a real
        typing gap and an optional *question* does not make a void answer
        readable.
        """
        isf = _void_out(_healthy_isf(), ("ia32_sys_call_table",))

        report = _named(document_plugin_readiness(isf), CHECK_SYSCALL)

        assert report.verdict is Verdict.BROKEN
        gap = next(item for item in report.missing if item.kind == KIND_SYMBOL_GROUP)
        assert gap.detail.startswith("typed void")
        assert not gap.optional

    def test_neither_spelling_is_asked_of_an_aarch64_profile(self) -> None:
        """Both names are x86_64-only; the aarch64 compat table is another symbol."""
        isf = _rebanner(_healthy_isf(), ARM64_6_8_BANNER)
        isf["symbols"].pop("ia32_sys_call_table")

        report = _named(document_plugin_readiness(isf), CHECK_SYSCALL)

        assert _missing_names(report, KIND_SYMBOL_GROUP) == frozenset()


class TestABackportedAlternative:
    """An answer the kernel is not supposed to have, and does.

    AlmaLinux 8's 4.18 kernel carries ``prb``, ``printk_rb_static`` and
    ``_printk_rb_static_descs`` -- the 5.10 lockless ring buffer, backported --
    and none of the ``log_first_idx``/``log_next_idx``/``clear_idx`` trio.
    ``prb``'s ``since=5.10`` window is right about mainline and wrong about
    this kernel, so dropping the ring-buffer answer as out of scope left only
    the legacy answer and reported `linux.kmsg` BROKEN against a profile that
    is exactly right.
    """

    def test_a_backported_ring_buffer_answers_the_legacy_question(self) -> None:
        """The generated 6.12 profile is the alma-8 shape once rebannered.

        It carries ``prb`` and no legacy trio, because that is what the
        contract says a 6.12 kernel has; moving it to 4.18 changes only what
        the checker believes the kernel *should* have.
        """
        isf = _rebanner(_healthy_isf(), ALMA_8_BANNER)
        assert "prb" in isf["symbols"]
        assert "log_first_idx" not in isf["symbols"]

        report = _named(document_plugin_readiness(isf), KMSG)

        assert report.verdict is not Verdict.BROKEN
        assert _missing_names(report, KIND_SYMBOL_GROUP) == frozenset()

    def test_neither_printk_mechanism_is_still_reported(self) -> None:
        """The guard against the fix, on the other bug.

        With no ring buffer and no legacy trio the plugin has nothing to read,
        and the report must still say so -- naming the answer this kernel is
        supposed to have rather than the one it is not.
        """
        isf = _rebanner(_healthy_isf(), ALMA_8_BANNER)
        isf["symbols"].pop("prb")

        report = _named(document_plugin_readiness(isf), KMSG)

        assert report.verdict is Verdict.BROKEN
        gap = next(item for item in report.missing if item.kind == KIND_SYMBOL_GROUP)
        assert gap.name == "clear_idx, log_first_idx, log_next_idx"
        assert not gap.optional

    def test_a_void_backported_answer_is_not_an_answer(self) -> None:
        """Presence is not enough on its own: the plugin dereferences ``prb``."""
        isf = _void_out(_rebanner(_healthy_isf(), ALMA_8_BANNER), ("prb",))

        report = _named(document_plugin_readiness(isf), KMSG)

        assert report.verdict is Verdict.BROKEN
        assert _missing_names(report, KIND_SYMBOL_GROUP) != frozenset()

    def test_stale_symbols_do_not_answer_for_a_defective_modern_table(self) -> None:
        """The narrowness of the rule, pinned to the profile that needed it.

        The ``arch`` 6.19 corpus profile carries all four ``*_seq_ops`` typed
        void *and* a full set of ``*_seq_afinfo`` symbols the kernel dropped at
        4.18. Taking mere presence as an answer let those four stale names
        silence a genuine `linux.check_afinfo` finding, so a backported answer
        counts only where no in-scope name is present at all.
        """
        isf = _void_out(_healthy_isf(), VOID_SEQ_OPS)
        for name in ("tcp4_seq_afinfo", "tcp6_seq_afinfo", "udp4_seq_afinfo", "udp6_seq_afinfo"):
            isf["symbols"][name] = {"address": 0x1000, "type": dict(_TYPED)}

        report = _named(document_plugin_readiness(isf), CHECK_AFINFO)

        assert report.verdict is Verdict.BROKEN
        gap = next(item for item in report.missing if item.kind == KIND_SYMBOL_GROUP)
        assert gap.name == "tcp4_seq_ops, tcp6_seq_ops, udp6_seq_ops, udp_seq_ops"


class TestTheJsonShape:
    """`PluginReadiness.as_dict` is what the CLI serialises under ``--json``."""

    def test_it_round_trips_through_json(self) -> None:
        payload = [r.as_dict() for r in document_plugin_readiness(_debian_6_12_profile())]

        assert json.loads(json.dumps(payload)) == payload

    def test_it_carries_the_verdict_and_the_items(self) -> None:
        report = _named(
            document_plugin_readiness(_debian_6_12_profile()), "linux.boottime.Boottime"
        )

        payload = report.as_dict()
        assert payload["plugin"] == "linux.boottime.Boottime"
        assert payload["verdict"] == "broken"
        assert {"kind": "symbol", "name": "tk_core", "detail": "typed void",
                "optional": False} in payload["missing"]


# ---------------------------------------------------------------------------
# The measured profile itself
# ---------------------------------------------------------------------------

#: A Pakunoda profile reconstructed from a real Debian 6.12.48+deb13-amd64
#: dump, distilled to the parts the report reads by
#: ``experiments/distill_readiness_fixture.py``. A 57-plugin Volatility sweep
#: against that dump measured 55 OK, 0 FAIL and 2 MISSING -- the two are
#: modules the targeted Volatility build does not ship, not failures -- so the
#: report must find nothing broken in it.
#:
#: Re-distilled 2026-08-31 from a Pakunoda 0.6.0 reconstruction of the same
#: kernel build, replacing a 0.5.0 one that is no longer on disk. The change is
#: purely additive: sixteen symbols and five types the older run did not
#: recover, none removed, same ``linux_banner``.
#:
#: Re-distilled again 2026-10-08 from that same 0.6.0 profile (identical
#: ``metadata``) when `linux.proc.Maps` and `linux.malware.malfind.Malfind`
#: were contracted. Purely additive once more: the four maple-tree node types
#: the 6.1+ VMA walk builds and their five anonymous aggregates, which no
#: earlier contract named and the distiller therefore dropped.
MEASURED_PROFILE_PATH = (
    Path(__file__).parent.parent / "fixtures" / "isf" / "debian_6_12_readiness.json"
)

#: The version-specific spellings the contract asked for before it learned
#: about kernel drift, and the modern spelling this 6.12 kernel has instead.
#: Every row is a BROKEN or DEGRADED verdict the report used to emit against a
#: plugin that was measured to run: the whole point of the fixture is that it
#: carries the right-hand column and not the left.
DRIFTED_SPELLINGS = (
    ("kernel_cap_t", "cap", "val"),
    ("mm_struct", "mmap", "mm_mt"),
    ("module", "core_layout", "mem"),
    ("netns_nf", "hooks", "hooks_ipv4"),
    ("tcp_seq_afinfo", "seq_ops", "family"),
    ("upid", "pid_chain", "nr"),
    ("mnt_namespace", "list", "mounts"),
)


@pytest.fixture
def measured_profile() -> dict[str, Any]:
    """A private copy per test: this file's idiom is mutate-then-check."""
    return json.loads(MEASURED_PROFILE_PATH.read_text(encoding="utf-8"))


class TestTheTargetedVolatilityBuild:
    """`document_plugin_readiness` answers for one build, and says which."""

    def _gate(self, profile: dict[str, Any], **kwargs: Any) -> PluginReadiness:
        return next(
            r
            for r in document_plugin_readiness(profile, **kwargs)
            if r.plugin == "volatility3.LinuxKernelIntermedSymbols"
        )

    def test_the_default_is_the_pinned_pip_release(
        self, measured_profile: dict[str, Any]
    ) -> None:
        """Omitting the argument must not mean "every build at once".

        Retargeted from `VOL_STOCK_DEVELOP` to `VOL_PIP`, which is what
        ``pyproject.toml`` installs and the strictest of the four gates. The
        test below is the reason it matters: the two verdicts differ, and the
        default has to be the one that does not soften a refused profile into
        an advisory.
        """
        assert DEFAULT_VOL_BUILD == VOL_PIP
        assert self._gate(measured_profile) == self._gate(
            measured_profile, build=VOL_PIP
        )

    def test_a_profile_the_pinned_build_cannot_load_is_broken_by_default(
        self, measured_profile: dict[str, Any]
    ) -> None:
        """The fail-open this default change closes, stated as a verdict.

        Same absence, no ``build=`` argument. It graded DEGRADED, which reads
        as "runs with reduced output", against a build that raises
        ``ValueError: Symbol type not in <name> SymbolTable: module_sect_attr``
        before any plugin starts.
        """
        del measured_profile["user_types"]["module_sect_attr"]
        assert self._gate(measured_profile).verdict is Verdict.BROKEN

    def test_pip_2_27_0_is_fatal_where_2_28_2_is_merely_degraded(
        self, measured_profile: dict[str, Any]
    ) -> None:
        """The same profile, the same absence, two correct verdicts.

        2.27.0 calls `set_type_class("module_sect_attr", ...)`, which raises
        and takes the whole symbol table with it; 2.28.2 calls
        `optional_set_type_class`, which returns False and carries on. A report
        that gave one answer would be wrong for one of the two readers.

        The measured profile carries ``module_sect_attr``, so the absence is
        introduced here rather than found -- this file's mutate-then-check
        idiom. A profile that already lacked it would make the two verdicts
        look like a property of the fixture instead of a property of the build.
        """
        del measured_profile["user_types"]["module_sect_attr"]

        degraded = self._gate(measured_profile, build=VOL_STOCK_DEVELOP)
        broken = self._gate(measured_profile, build=VOL_PIP)

        assert degraded.verdict is Verdict.DEGRADED
        assert broken.verdict is Verdict.BROKEN
        assert [m.name for m in broken.missing] == ["module_sect_attr"]

    def test_the_arm64_fork_never_asks_for_the_type_at_all(
        self, measured_profile: dict[str, Any]
    ) -> None:
        """Absent from that fork's gate, so its absence cannot be a finding.

        The type is removed first for the same reason as the test above: with
        it present every build answers READY, and the claim being made here is
        specifically that this fork does not ask.
        """
        del measured_profile["user_types"]["module_sect_attr"]

        gate = self._gate(measured_profile, build=VOL_ARM64_FORK)

        assert gate.verdict is Verdict.READY
        assert gate.missing == ()

    def test_the_build_reaches_every_contract_and_not_just_the_gate(
        self, measured_profile: dict[str, Any]
    ) -> None:
        """Threading it to one contract by hand is how the next one is missed."""
        for build in (VOL_ARM64_FORK, VOL_PIP, VOL_STOCK_DEVELOP):
            reports = document_plugin_readiness(measured_profile, build=build)
            assert len(reports) == len(PLUGIN_CONTRACTS)


class TestTheMeasuredProfile:
    """The acceptance case: a profile a 57-plugin sweep measured 0 FAIL on."""

    def test_nothing_is_broken(self, measured_profile: dict[str, Any]) -> None:
        """Zero BROKEN, because zero plugins failed on the real dump."""
        reports = document_plugin_readiness(measured_profile)

        assert [r.plugin for r in reports if r.verdict is Verdict.BROKEN] == []
        assert len(reports) == len(PLUGIN_CONTRACTS)

    def test_the_gate_is_ready_and_nothing_degrades_it(
        self, measured_profile: dict[str, Any]
    ) -> None:
        """The symbol-table gate is now clean, and the fixture is why.

        This cell used to read DEGRADED. `core.vol3_contract`'s type-class gate
        had learned to ask for ``module_sect_attr`` after the then-current
        fixture was distilled, the fixture was silent about it, and the report
        correctly read that silence as absence -- an artifact of a stale
        distillation rather than a defect in any profile.

        The fixture is now distilled from a Pakunoda 0.6.0 reconstruction of
        the same kernel build, and that reconstruction recovers the type. The
        gate did not get weaker: it still asks for ``module_sect_attr``, and
        `TestTheTargetedVolatilityBuild` above deletes the type to show that
        the same gate still answers DEGRADED on 2.28.2 and BROKEN on 2.27.0
        without it.

        Note that the fixture carries the singular ``module_sect_attr`` as a
        type while ``module.sect_attrs`` still points at the plural
        ``module_sect_attrs``: they are two different structs, the array
        element and the array wrapper, and Volatility's gate names the element.
        """
        gate = next(
            r
            for r in document_plugin_readiness(measured_profile)
            if r.plugin == "volatility3.LinuxKernelIntermedSymbols"
        )

        assert gate.verdict is Verdict.READY
        assert gate.missing == ()

        assert "module_sect_attr" in measured_profile["user_types"]
        sect_attrs = measured_profile["user_types"]["module"]["fields"]["sect_attrs"]
        assert sect_attrs["type"]["subtype"]["name"] == "module_sect_attrs"

    def test_the_compat_syscall_dispatch_is_the_6_9_spelling(
        self, measured_profile: dict[str, Any]
    ) -> None:
        """`linux.check_syscall` is READY on the modern name, not the array.

        Commit 1e3ad78334a6 (6.9) replaced the ``ia32_sys_call_table`` array
        with an ``ia32_sys_call()`` switch function, so this 6.12 kernel has
        the function and no table at all. The contract states the pair as one
        guarded alternative group, so recovering either answers the question.

        The 0.5.0 reconstruction this fixture replaced recovered neither and
        was reported DEGRADED for a table the kernel does not contain; the
        0.6.0 one recovers ``ia32_sys_call``. Asserting the table's *absence*
        is what keeps this from passing on a profile that carried both.
        """
        assert "ia32_sys_call" in measured_profile["symbols"]
        assert "ia32_sys_call_table" not in measured_profile["symbols"]

        report = _named(
            document_plugin_readiness(measured_profile), "linux.check_syscall.Check_syscall"
        )

        assert report.verdict is Verdict.READY
        assert report.missing == ()

    @pytest.mark.parametrize(("type_name", "old", "current"), DRIFTED_SPELLINGS)
    def test_the_fixture_carries_the_drift_it_is_evidence_of(
        self,
        measured_profile: dict[str, Any],
        type_name: str,
        old: str,
        current: str,
    ) -> None:
        """Non-vacuity: this profile really does lack the old spellings.

        Without this the test above would pass just as happily against a
        profile that carried both spellings of everything, which would prove
        nothing about whether the contract understands kernel drift.
        """
        members = flatten_isf_fields(measured_profile["user_types"], type_name)

        assert current in members
        assert old not in members

    def test_the_6_13_timekeeper_struct_is_not_asked_of_a_6_12_profile(
        self, measured_profile: dict[str, Any]
    ) -> None:
        """`tk_data` is the 6.13 name for a struct that is anonymous here.

        ``linux.boottime`` reads ``tk_core.timekeeper`` by member and was
        measured to return a real timestamp, so the report must not mention
        the name at all -- not as missing, and not as degraded.
        """
        assert "tk_data" not in measured_profile["user_types"]

        report = _named(document_plugin_readiness(measured_profile), "linux.boottime.Boottime")

        assert report.verdict is Verdict.READY
        assert "tk_data" not in {item.name for item in report.missing}

    def test_the_banner_is_the_kernel_the_baseline_was_measured_on(
        self, measured_profile: dict[str, Any]
    ) -> None:
        """The scoping above is only right for the kernel it was applied to."""
        banner = base64.b64decode(
            measured_profile["symbols"]["linux_banner"]["constant_data"]
        )

        assert b"Linux version 6.12." in banner
        assert b"x86_64" in banner


# ---------------------------------------------------------------------------
# The other two measured regimes
# ---------------------------------------------------------------------------

#: Pakunoda profiles reconstructed from the ARM64 and the pre-BTF CentOS 7
#: dumps, distilled by ``experiments/distill_readiness_fixture.py`` exactly as
#: the Debian one above. Both were measured against the real Volatility plugin
#: matrix, and both used to be reported with BROKEN plugins that had in fact
#: run -- which is what these two classes exist to stop coming back.
#:
#: The ARM64 fixture gained the same nine maple-tree types as the Debian one
#: on 2026-10-08, merged in additively from a 0.6.0 reconstruction of the same
#: 6.8.0-106 kernel made two days after this one; every type the two share is
#: byte-identical, so nothing already in the fixture was changed.
ARM64_PROFILE_PATH = (
    Path(__file__).parent.parent
    / "fixtures" / "isf" / "ubuntu_24_04_arm64_readiness.json"
)
CENTOS_7_PROFILE_PATH = (
    Path(__file__).parent.parent / "fixtures" / "isf" / "centos_7_readiness.json"
)


@pytest.fixture
def arm64_profile() -> dict[str, Any]:
    return json.loads(ARM64_PROFILE_PATH.read_text(encoding="utf-8"))


@pytest.fixture
def centos_7_profile() -> dict[str, Any]:
    return json.loads(CENTOS_7_PROFILE_PATH.read_text(encoding="utf-8"))


class TestTheArm64Profile:
    """Ubuntu 24.04, kernel 6.8, aarch64: one plugin out of scope, none broken.

    The measured run reported ``1 broken`` here, and the one was
    ``linux.check_idt`` wanting a ``gate_struct64``. No aarch64 kernel has an
    interrupt descriptor table to describe, so the profile was right and the
    question was wrong.
    """

    def test_nothing_is_broken(self, arm64_profile: dict[str, Any]) -> None:
        reports = document_plugin_readiness(arm64_profile)

        assert [r.plugin for r in reports if r.verdict is Verdict.BROKEN] == []
        assert len(reports) == len(PLUGIN_CONTRACTS)

    def test_check_idt_is_the_one_plugin_out_of_scope(
        self, arm64_profile: dict[str, Any]
    ) -> None:
        reports = document_plugin_readiness(arm64_profile)

        assert _not_applicable(reports) == {"linux.check_idt.Check_idt"}
        assert "aarch64" in _named(reports, "linux.check_idt.Check_idt").reason

    def test_the_profile_really_lacks_every_idt_type(
        self, arm64_profile: dict[str, Any]
    ) -> None:
        """Non-vacuity: the verdict is an excuse, not a pass on evidence."""
        spellings = PLUGIN_CONTRACTS["linux.check_idt.Check_idt"].types[0].alternatives

        assert not any(name in arm64_profile["user_types"] for name in spellings)

    def test_the_banner_is_the_kernel_this_was_measured_on(
        self, arm64_profile: dict[str, Any]
    ) -> None:
        banner = base64.b64decode(
            arm64_profile["symbols"]["linux_banner"]["constant_data"]
        )

        assert b"Linux version 6.8.0-" in banner
        assert b"aarch64" in banner


class TestTheCentOs7Profile:
    """CentOS 7, kernel 3.10.0-1160.el7, x86_64, reconstructed without BTF.

    The measured Volatility run produced 30 of 31 plugins clean and identical
    to the dwarf2json ground truth for the same kernel, and the readiness
    report still said ``4 broken``. Three of the four were kernel drift the
    contract had not been taught -- the pre-4.3 global ``nf_hooks`` table, the
    pre-3.17 ``ftrace_ops.filter_hash``, and the guarded eBPF program type --
    and the fourth, ``kthreads``, is a plugin Volatility refuses to run below
    5.8 in its own words.
    """

    def test_nothing_is_broken(self, centos_7_profile: dict[str, Any]) -> None:
        reports = document_plugin_readiness(centos_7_profile)

        assert [r.plugin for r in reports if r.verdict is Verdict.BROKEN] == []
        assert len(reports) == len(PLUGIN_CONTRACTS)

    def test_ebpf_is_out_of_scope_rather_than_broken(
        self, centos_7_profile: dict[str, Any]
    ) -> None:
        report = _named(document_plugin_readiness(centos_7_profile), "linux.ebpf.EBPF")

        assert report.verdict is Verdict.NOT_APPLICABLE
        assert "4.13" in report.reason

    def test_only_the_two_pre_feature_plugins_are_out_of_scope(
        self, centos_7_profile: dict[str, Any]
    ) -> None:
        reports = document_plugin_readiness(centos_7_profile)

        assert _not_applicable(reports) == {
            "linux.ebpf.EBPF",
            "linux.kthreads.Kthreads",
        }

    @pytest.mark.parametrize(
        "plugin",
        [
            # Both were reported BROKEN and both executed against the real
            # dump -- netfilter returning six rows, ftrace returning the same
            # empty result the ground-truth profile returns.
            "linux.netfilter.Netfilter",
            "linux.tracing.ftrace.CheckFtrace",
        ],
    )
    def test_the_plugins_volatility_ran_are_judged_and_not_broken(
        self, centos_7_profile: dict[str, Any], plugin: str
    ) -> None:
        """A plugin that ran is neither broken nor excused from the check."""
        report = _named(document_plugin_readiness(centos_7_profile), plugin)

        assert report.verdict is not Verdict.BROKEN
        assert report.verdict is not Verdict.NOT_APPLICABLE

    def test_the_profile_carries_the_pre_4_3_netfilter_answer(
        self, centos_7_profile: dict[str, Any]
    ) -> None:
        """Non-vacuity: netfilter passes on the old spelling, not on nothing.

        Volatility's ``NetfilterImp_to_4_3`` gates on nothing but
        ``has_symbol("nf_hooks")`` and walks the global
        ``list_head[13][8]`` table, which is how the plugin returned six rows
        against a kernel whose ``netns_nf`` has no hooks member at all.
        """
        assert "nf_hooks" in centos_7_profile["symbols"]
        assert "hooks" not in flatten_isf_fields(
            centos_7_profile["user_types"], "netns_nf"
        )

    def test_the_profile_carries_the_pre_3_17_ftrace_answer(
        self, centos_7_profile: dict[str, Any]
    ) -> None:
        """Non-vacuity for the other half: ``func_hash`` really is absent."""
        members = flatten_isf_fields(centos_7_profile["user_types"], "ftrace_ops")

        assert "filter_hash" in members
        assert "func_hash" not in members

    def test_the_banner_is_the_kernel_this_was_measured_on(
        self, centos_7_profile: dict[str, Any]
    ) -> None:
        banner = base64.b64decode(
            centos_7_profile["symbols"]["linux_banner"]["constant_data"]
        )

        assert b"Linux version 3.10.0-1160.el7" in banner
        assert b"x86_64" in banner


class TestTheVmaWalkersOnEveryMeasuredRegime:
    """`linux.proc.Maps` and `linux.malware.malfind.Malfind` against real profiles.

    The three distilled fixtures straddle the 6.1 boundary the VMA walk turns
    on: CentOS 7 walks ``mmap``/``vm_next``, the 6.8 and 6.12 profiles walk the
    ``mm_mt`` maple tree. Each must answer whichever walk its kernel has.
    """

    VMA_WALKERS = ("linux.proc.Maps", "linux.malware.malfind.Malfind")

    @pytest.mark.parametrize(
        "path", [MEASURED_PROFILE_PATH, ARM64_PROFILE_PATH, CENTOS_7_PROFILE_PATH]
    )
    @pytest.mark.parametrize("plugin", VMA_WALKERS)
    def test_every_measured_profile_satisfies_them(self, path: Path, plugin: str) -> None:
        profile = json.loads(path.read_text(encoding="utf-8"))

        report = _named(document_plugin_readiness(profile), plugin)

        assert report.verdict is Verdict.READY, report.missing

    @pytest.mark.parametrize("plugin", VMA_WALKERS)
    def test_a_6_12_profile_without_maple_node_cannot_walk(
        self, measured_profile: dict[str, Any], plugin: str
    ) -> None:
        """Non-vacuity: the maple types are judged, not merely tolerated."""
        del measured_profile["user_types"]["maple_node"]

        report = _named(document_plugin_readiness(measured_profile), plugin)

        assert report.verdict is Verdict.BROKEN
        assert "maple_node" in _missing_names(report, KIND_TYPE)

    @pytest.mark.parametrize("plugin", VMA_WALKERS)
    def test_a_pre_6_1_profile_is_never_asked_for_the_maple_tree(
        self, centos_7_profile: dict[str, Any], plugin: str
    ) -> None:
        assert "maple_node" not in centos_7_profile["user_types"]

        report = _named(document_plugin_readiness(centos_7_profile), plugin)

        assert report.verdict is Verdict.READY

    @pytest.mark.parametrize("plugin", VMA_WALKERS)
    def test_a_pre_6_1_profile_without_vm_next_cannot_walk(
        self, centos_7_profile: dict[str, Any], plugin: str
    ) -> None:
        del centos_7_profile["user_types"]["vm_area_struct"]["fields"]["vm_next"]

        report = _named(document_plugin_readiness(centos_7_profile), plugin)

        assert report.verdict is Verdict.BROKEN


# ---------------------------------------------------------------------------
# Upstream defects: annotated, never counted
# ---------------------------------------------------------------------------

#: The plugin `core.upstream_defects` was written for.
KALLSYMS = "linux.kallsyms.Kallsyms"


def _paging(isf: dict[str, Any], levels: int) -> dict[str, Any]:
    """Stamp the paging record `pipeline` writes from the kernel's vmcoreinfo."""
    isf["metadata"]["producer"]["pakunoda"]["paging_levels"] = {
        "levels": levels,
        "source": "vmcoreinfo NUMBER(pgtable_l5_enabled)",
    }
    return isf


def _la57_defects(report: PluginReadiness) -> list[str | None]:
    return [
        d.image_condition for d in report.upstream_defects if d.image_condition
    ]


class TestUpstreamDefectAnnotation:
    """A Volatility bug is reported beside the verdict and never inside it.

    ``linux.kallsyms.Kallsyms`` is the case that motivated
    `core.upstream_defects`: it fails on every kernel since 4.19 for a reason
    no ISF can fix, and it FAILed a sweep against a profile that was, for that
    plugin, complete. The gate must keep answering "is our profile sufficient?"
    -- so the annotation appears and the verdict stays READY.
    """

    def test_a_plugin_with_a_known_defect_is_still_ready(self) -> None:
        report = _named(document_plugin_readiness(_healthy_isf()), KALLSYMS)

        assert report.verdict is Verdict.READY
        assert report.missing == ()

    def test_the_defect_is_reported_alongside_the_verdict(self) -> None:
        report = _named(document_plugin_readiness(_healthy_isf()), KALLSYMS)

        assert {defect.issue_url for defect in report.upstream_defects} == {
            "https://github.com/volatilityfoundation/volatility3/issues/1808",
            None,
        }

    def test_a_plugin_with_no_known_defect_is_annotated_with_nothing(self) -> None:
        """On a profile that states a 4-level image, lsof carries no defect."""
        four_level = _paging(_healthy_isf(), 4)
        report = _named(document_plugin_readiness(four_level), "linux.lsof.Lsof")

        assert report.upstream_defects == ()

    def test_a_5_level_profile_carries_the_la57_defect_on_every_plugin(self) -> None:
        reports = document_plugin_readiness(_paging(_healthy_isf(), 5))

        assert all(_la57_defects(r) == ["la57"] for r in reports)

    def test_a_profile_that_states_no_depth_keeps_the_conditional_note(self) -> None:
        """Unknown is not absent: a dwarf2json profile still hears about LA57."""
        report = _named(document_plugin_readiness(_healthy_isf()), "linux.lsof.Lsof")

        assert _la57_defects(report) == ["la57"]
        assert report.as_dict()["upstream_defects"][0]["image_condition"] == "la57"

    def test_a_malformed_paging_record_reads_as_unknown(self) -> None:
        isf = _healthy_isf()
        isf["metadata"]["producer"]["pakunoda"]["paging_levels"] = "five"
        report = _named(document_plugin_readiness(isf), "linux.lsof.Lsof")

        assert _la57_defects(report) == ["la57"]

    def test_the_la57_note_changes_no_verdict(self) -> None:
        four = document_plugin_readiness(_paging(_healthy_isf(), 4))
        five = document_plugin_readiness(_paging(_healthy_isf(), 5))

        assert [r.verdict for r in four] == [r.verdict for r in five]

    def test_the_defects_do_not_change_any_verdict(self) -> None:
        """The verdicts are exactly what they were before the registry existed."""
        reports = document_plugin_readiness(_healthy_isf())

        annotated = {r.plugin for r in reports if r.upstream_defects}
        assert annotated
        assert {r.verdict for r in reports if r.plugin in annotated} == {Verdict.READY}

    def test_a_plugin_that_is_not_ready_is_annotated_all_the_same(self) -> None:
        """The annotation does not depend on the verdict it must not influence."""
        centos_7 = _rebanner(_healthy_isf(), CENTOS_7_BANNER)
        report = _named(document_plugin_readiness(centos_7), KALLSYMS)

        assert report.verdict is Verdict.DEGRADED
        assert report.upstream_defects

    def test_the_annotation_follows_the_profiles_own_kernel(self) -> None:
        """3.10 predates PREL32, so it gets the module-window defect and not those."""
        centos_7 = _rebanner(_healthy_isf(), CENTOS_7_BANNER)
        report = _named(document_plugin_readiness(centos_7), KALLSYMS)

        summaries = [d.summary for d in report.upstream_defects]
        assert len(summaries) == 1
        assert summaries[0].startswith("kallsyms.py:943-947")

    def test_the_json_shape_carries_the_evidence_class(self) -> None:
        report = _named(document_plugin_readiness(_paging(_healthy_isf(), 4)), KALLSYMS)

        rendered = report.as_dict()["upstream_defects"]
        assert [entry["evidence"] for entry in rendered] == [
            "ground-truth-run",
            "ground-truth-run",
            "source-read",
        ]


class TestDocumentOnlyNaming:
    """T2.4: the entry point is named for its evidence, not its conclusion.

    `plugin_readiness` read as a verdict on the run -- "N plugins are ready" --
    when every check it makes is a lookup in the ISF the caller handed it. The
    rename is a move, not a behaviour change, so these pin both halves: the old
    spelling is gone, and the signature that made the misreading possible (an
    ISF and nothing else) is still the whole signature.
    """

    def test_the_unqualified_spelling_is_gone(self) -> None:
        import pakunoda.generators.isf_validator as module

        assert not hasattr(module, "plugin_readiness")

    def test_the_dump_is_not_a_parameter(self) -> None:
        """Nothing here can consult the image; the signature says so.

        The exhaustive list is the older half of this guard and stays, so a new
        parameter has to be argued for rather than slipped in. The annotation
        check is the half that carries the *reason*: every parameter is inert
        data the caller already holds, and a future ``dump: MemoryDump`` would
        fail here even if someone had updated the list to match it.
        """
        import inspect

        signature = inspect.signature(document_plugin_readiness)
        assert list(signature.parameters) == [
            "isf", "build", "arch", "kernel_config",
        ]
        for name, parameter in signature.parameters.items():
            annotation = str(parameter.annotation)
            assert not any(
                reaches_the_image in annotation
                for reaches_the_image in ("MemoryDump", "Path", "IO", "BinaryIO")
            ), f"{name} could reach the image"

    def test_the_docstring_denies_the_stronger_claim(self) -> None:
        doc = document_plugin_readiness.__doc__ or ""

        assert "no memory image is opened" in doc
        assert "correct rows" in doc

    def test_verdicts_are_unchanged_by_the_rename(self) -> None:
        """A skeleton profile still grades exactly as the rest of this file pins."""
        reports = document_plugin_readiness(_healthy_isf())

        assert len(reports) == len(PLUGIN_CONTRACTS)
        assert _named(reports, "linux.pslist.PsList").verdict is Verdict.READY


#: The Pixel 7's real banner. Android GKI is built by clang and carries no
#: target triple, so `detect_arch_from_banner` reads a release from it and no
#: architecture at all -- the case this whole class exists for, and one no
#: other fixture in this file covers.
PIXEL7_ANDROID_BANNER = (
    "Linux version 6.1.134-android14-11-g66e758f7d0c0-ab13748739 "
    "(build-user@build-host) (Android (10087095, +pgo, +bolt, +lto, -mlgo, "
    "based on r487747c) clang version 17.0.2, LLD 17.0.2) #1 SMP PREEMPT "
    "Tue Jul  8 09:17:32 UTC 2025\n"
)


class TestCallerSuppliedScope:
    """An architecture the caller measured, for a banner that names none.

    `linux.check_idt` reads an x86 interrupt descriptor table and is the one
    contract carrying `arch_scope`. Against an aarch64 profile whose banner is
    silent about the architecture it was reported BROKEN -- the requirement was
    right and the question was never owed. The extracting run knows the answer;
    these pin that it is now asked.
    """

    def test_the_android_banner_names_no_architecture(self) -> None:
        """The premise. If this ever fails, the rest of the class is vacuous."""
        isf = _rebanner(_healthy_isf(), PIXEL7_ANDROID_BANNER)

        release, arch = _profile_scope(isf)

        assert release == (6, 1)
        assert arch is None

    def test_a_supplied_architecture_puts_an_x86_plugin_out_of_scope(self) -> None:
        isf = _rebanner(_healthy_isf(), PIXEL7_ANDROID_BANNER)

        report = _named(
            document_plugin_readiness(isf, arch="aarch64"),
            "linux.check_idt.Check_idt",
        )

        assert report.verdict is Verdict.NOT_APPLICABLE
        assert "aarch64" in report.reason

    def test_without_one_the_same_profile_is_still_judged(self) -> None:
        """Non-vacuity: the exemption comes from the argument, not the fixture."""
        isf = _rebanner(_healthy_isf(), PIXEL7_ANDROID_BANNER)

        report = _named(
            document_plugin_readiness(isf), "linux.check_idt.Check_idt"
        )

        assert report.verdict is not Verdict.NOT_APPLICABLE

    def test_the_banner_still_answers_when_the_caller_does_not(self) -> None:
        isf = _rebanner(_healthy_isf(), ARM64_6_8_BANNER)

        report = _named(
            document_plugin_readiness(isf), "linux.check_idt.Check_idt"
        )

        assert report.verdict is Verdict.NOT_APPLICABLE

    def test_a_contradicted_banner_is_reported_and_the_caller_wins(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """Silence is filled quietly; a contradiction is never silent."""
        isf = _rebanner(_healthy_isf(), ARM64_6_8_BANNER)

        with caplog.at_level(logging.WARNING):
            report = _named(
                document_plugin_readiness(isf, arch="x86_64"),
                "linux.check_idt.Check_idt",
            )

        assert report.verdict is not Verdict.NOT_APPLICABLE
        assert "architecture disagreement" in caplog.text

    def test_no_supplied_fact_can_manufacture_a_ready_verdict(self) -> None:
        """The invariant the entry point's docstring claims.

        Scope can only decide whether a question was *owed*. There is no value
        of *arch* or *kernel_config* that turns a gap into an answer, so
        nothing supplied here may move a contract into READY that was not READY
        without it.
        """
        isf = _rebanner(_healthy_isf(), PIXEL7_ANDROID_BANNER)
        baseline = {
            report.plugin: report.verdict
            for report in document_plugin_readiness(isf)
        }

        supplied = document_plugin_readiness(
            isf,
            arch="aarch64",
            kernel_config={"CONFIG_VT": "n", "CONFIG_FB": "n"},
        )

        promoted = [
            report.plugin
            for report in supplied
            if report.verdict is Verdict.READY
            and baseline[report.plugin] is not Verdict.READY
        ]
        assert promoted == []


class TestConfigGatedContracts:
    """A plugin whose whole subject the kernel was built without.

    ``keyboard_notifier_list`` lives in ``drivers/tty/vt/keyboard.c`` and
    exists only under ``CONFIG_VT``. On a kernel built without it the symbol is
    in no profile of that kernel -- ours or dwarf2json's -- so BROKEN, which
    reads "go and fix your profile", is the wrong verdict and there is nothing
    to fix.
    """

    @staticmethod
    def _without_keyboard_notifier() -> dict[str, Any]:
        isf = _rebanner(_healthy_isf(), PIXEL7_ANDROID_BANNER)
        isf["symbols"].pop("keyboard_notifier_list", None)
        return isf

    def test_an_option_the_kernel_turned_off_excuses_the_plugin(self) -> None:
        report = _named(
            document_plugin_readiness(
                self._without_keyboard_notifier(),
                kernel_config={"CONFIG_VT": "n"},
            ),
            "linux.keyboard_notifiers.Keyboard_notifiers",
        )

        assert report.verdict is Verdict.NOT_APPLICABLE
        assert "CONFIG_VT" in report.reason

    def test_the_excused_gap_stays_on_the_report(self) -> None:
        """The excuse is visible, and so is what it excused."""
        report = _named(
            document_plugin_readiness(
                self._without_keyboard_notifier(),
                kernel_config={"CONFIG_VT": "n"},
            ),
            "linux.keyboard_notifiers.Keyboard_notifiers",
        )

        assert [item.name for item in report.missing] == [
            "keyboard_notifier_list"
        ]

    def test_an_option_that_is_set_refuses_the_excuse(self) -> None:
        """On a kernel that has CONFIG_VT, a missing symbol is a real defect."""
        report = _named(
            document_plugin_readiness(
                self._without_keyboard_notifier(),
                kernel_config={"CONFIG_VT": "y"},
            ),
            "linux.keyboard_notifiers.Keyboard_notifiers",
        )

        assert report.verdict is Verdict.BROKEN

    def test_no_recovered_config_excuses_nothing(self) -> None:
        """Ignorance is not evidence that a kernel was built without something."""
        report = _named(
            document_plugin_readiness(self._without_keyboard_notifier()),
            "linux.keyboard_notifiers.Keyboard_notifiers",
        )

        assert report.verdict is Verdict.BROKEN

    def test_a_half_missing_subject_cannot_launder_itself(self) -> None:
        """``CONFIG_FB=n`` removes both fbdev globals, and a bad decode does not.

        The all-or-nothing rule is what stops a half-failed extraction from
        excusing itself as a build fact forever.
        """
        isf = _rebanner(_healthy_isf(), PIXEL7_ANDROID_BANNER)
        isf["symbols"].pop("num_registered_fb", None)

        report = _named(
            document_plugin_readiness(isf, kernel_config={"CONFIG_FB": "n"}),
            "linux.graphics.fbdev.Fbdev",
        )

        assert report.verdict is Verdict.BROKEN

    def test_a_gated_contract_must_name_a_config_option(self) -> None:
        with pytest.raises(ValueError, match="CONFIG_"):
            PluginContract(plugin="x", symbols=("a",), config_option="VT")

    def test_a_gated_contract_must_have_something_to_gate(self) -> None:
        with pytest.raises(ValueError, match="hard symbol"):
            PluginContract(plugin="x", config_option="CONFIG_VT")

    def test_the_recovered_option_set_is_derived_from_the_table(self) -> None:
        """The scanner's projection and the checker's questions cannot drift."""
        assert CONFIG_GATED_OPTIONS == {
            contract.config_option
            for contract in PLUGIN_CONTRACTS.values()
            if contract.config_option
        }


# ---------------------------------------------------------------------------
# Expected absence: an optional item a kernel predates is not a gap
# ---------------------------------------------------------------------------

#: A RHEL 9 banner shape. 5.14 predates both marked items: `kthread.full_name`
#: (5.17, `d6986ce24fc0`) and `kallsyms_seqs_of_names` (6.2, `60443c88f3a8`).
RHEL_9_BANNER = (
    "Linux version 5.14.0-742.el9.x86_64 (mockbuild@x86-05.build.eng.rdu2.redhat.com) "
    "(gcc (GCC) 11.5.0 20240719 (Red Hat 11.5.0-11), GNU ld version 2.35.2-67.el9) "
    "#1 SMP PREEMPT_DYNAMIC Mon Aug 11 12:00:00 EDT 2025"
)
#: A Debian 12 banner: 6.1 predates `kallsyms_seqs_of_names` but not `full_name`.
DEBIAN_6_1_BANNER = (
    "Linux version 6.1.0-53-amd64 (debian-kernel@lists.debian.org) "
    "(gcc-12 (Debian 12.2.0-14+deb12u1) 12.2.0, GNU ld (GNU Binutils for Debian) "
    "2.40) #1 SMP PREEMPT_DYNAMIC Debian 6.1.140-1 (2025-05-22)"
)
KTHREADS = "linux.kthreads.Kthreads"


def _without_seqs_of_names(isf: dict[str, Any]) -> dict[str, Any]:
    del isf["symbols"]["kallsyms_seqs_of_names"]
    return isf


def _without_full_name(isf: dict[str, Any]) -> dict[str, Any]:
    del isf["user_types"]["kthread"]["fields"]["full_name"]
    return isf


class TestExpectedAbsence:
    """`expected_from` excuses an absent optional item on an older known kernel.

    Presence is always judged first, so a backport still counts; an unknown or
    newer release keeps today's DEGRADED line.
    """

    @pytest.mark.parametrize(
        ("banner", "strip", "plugin", "note"),
        [
            pytest.param(
                RHEL_9_BANNER,
                _without_seqs_of_names,
                KALLSYMS,
                "symbol kallsyms_seqs_of_names: absent, not expected before 6.2",
                id="rhel9-symbol",
            ),
            pytest.param(
                RHEL_9_BANNER,
                _without_full_name,
                KTHREADS,
                "member kthread.full_name: absent, not expected before 5.17",
                id="rhel9-member",
            ),
            pytest.param(
                DEBIAN_6_1_BANNER,
                _without_seqs_of_names,
                KALLSYMS,
                "symbol kallsyms_seqs_of_names: absent, not expected before 6.2",
                id="debian-6.1-symbol",
            ),
        ],
    )
    def test_an_absence_on_an_older_kernel_is_ready_with_a_note(
        self,
        banner: str,
        strip: Callable[[dict[str, Any]], dict[str, Any]],
        plugin: str,
        note: str,
    ) -> None:
        isf = strip(_rebanner(_healthy_isf(), banner))

        report = _named(document_plugin_readiness(isf), plugin)

        assert report.verdict is Verdict.READY
        assert report.missing == ()
        assert report.expected_absent == (note,)
        assert report.as_dict()["expected_absent"] == [note]

    def test_the_same_absence_on_a_newer_kernel_is_still_degraded(self) -> None:
        """Non-vacuity: 6.12 postdates both, so both are real gaps there."""
        isf = _without_full_name(_without_seqs_of_names(_healthy_isf()))
        reports = document_plugin_readiness(isf)

        for plugin, name in (
            (KALLSYMS, "kallsyms_seqs_of_names"),
            (KTHREADS, "kthread.full_name"),
        ):
            report = _named(reports, plugin)
            assert report.verdict is Verdict.DEGRADED
            assert name in {item.name for item in report.missing}
            assert report.expected_absent == ()

    def test_an_unreadable_banner_excuses_nothing(self) -> None:
        isf = _without_seqs_of_names(_rebanner(_healthy_isf(), "not a kernel banner"))
        assert _profile_scope(isf)[0] is None

        report = _named(document_plugin_readiness(isf), KALLSYMS)

        assert report.verdict is Verdict.DEGRADED
        assert report.expected_absent == ()

    def test_a_backported_symbol_counts_and_earns_no_note(self) -> None:
        """Pixel 7's 6.1 GKI carries the 6.2 array; presence wins over the marker."""
        isf = _rebanner(_healthy_isf(), PIXEL7_ANDROID_BANNER)
        assert "kallsyms_seqs_of_names" in isf["symbols"]

        report = _named(document_plugin_readiness(isf), KALLSYMS)

        assert report.verdict is Verdict.READY
        assert report.expected_absent == ()

    def test_a_present_marked_member_is_satisfied_without_a_note(self) -> None:
        """The member-level twin of the backport case, on a 5.14 kernel.

        A present-and-*void* marked item has no meaningful construction here:
        `kallsyms_seqs_of_names` is address-only for this contract, so void is
        usable, and a member has no void state. Presence-first is what is pinned.
        """
        isf = _rebanner(_healthy_isf(), RHEL_9_BANNER)

        report = _named(document_plugin_readiness(isf), KTHREADS)

        assert report.verdict is Verdict.READY
        assert report.expected_absent == ()
