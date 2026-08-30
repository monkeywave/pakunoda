"""Synthesizing a minimal loadable ISF from a vmcoreinfo note's layout.

Tier 1's premise is that a cross-validated note carries this exact build's
``OFFSET()``/``SIZE()`` lines, which beat a donor's near match. These tests pin
what the generator emits from those lines: the ``LinuxKernelIntermedSymbols``
and ``linux.pslist`` contracts satisfied, a genuinely-shaped ``task_struct``, a
synthetic ``list_head``, and a clean decline when the load-bearing offsets are
absent. Every check runs on both supported architectures via the arch
registry, because the whole point is that the note describes the layout and the
architecture only sets endianness and pointer width.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.registry import AARCH64, X86_64
from pakunoda.core.vmcoreinfo import VMCoreinfoFacts
from pakunoda.generators.isf_validator import validate_isf
from pakunoda.generators.vmcoreinfo_types import synthesize_vmcoreinfo_isf
from pakunoda.pipeline import assess_vol3_loadability, stamp_reconstructed_provenance

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition

BOTH_ARCHES = pytest.mark.parametrize("arch", [X86_64, AARCH64], ids=["x86_64", "aarch64"])

#: A full task_struct layout: every member the two load gates and pslist read,
#: at plausible offsets, plus SIZE(task_struct).
_TASK_LAYOUT = {
    "comm": 3000,
    "pid": 2464,
    "tgid": 2468,
    "tasks": 2000,
    "mm": 2200,
    "active_mm": 2208,
    "real_parent": 2300,
    "parent": 2308,
    "cred": 2600,
    "files": 2700,
}

#: The de-shifted symbol table the pipeline would hold: kallsyms supplies the
#: globals the automagic stacker dereferences by name; the note supplies the DTB.
_SYMBOLS = {
    "init_task": 0xFFFFFFFF82000000,
    "init_mm": 0xFFFFFFFF82001000,
    "init_files": 0xFFFFFFFF82002000,
    "linux_banner": 0xFFFFFFFF82100000,
}


def _facts(
    *,
    task_layout: dict[str, int] | None = None,
    task_size: int | None = 9088,
    cred_layout: dict[str, int] | None = None,
    cred_size: int | None = 176,
    symbols: dict[str, int] | None = None,
) -> VMCoreinfoFacts:
    offsets: dict[str, MappingProxyType[str, int]] = {}
    layout = _TASK_LAYOUT if task_layout is None else task_layout
    if layout is not None:
        offsets["task_struct"] = MappingProxyType(dict(layout))
    cl = {"uid": 4} if cred_layout is None else cred_layout
    if cl is not None:
        offsets["cred"] = MappingProxyType(dict(cl))
    sizes: dict[str, int] = {}
    if task_size is not None:
        sizes["task_struct"] = task_size
    if cred_size is not None:
        sizes["cred"] = cred_size
    return VMCoreinfoFacts(
        osrelease="6.1.0-x",
        kernel_offset=0,
        symbols=MappingProxyType({"swapper_pg_dir": 0xFFFFFFFF81000000}),
        numbers=MappingProxyType({}),
        page_size=4096,
        cross_validated=True,
        compared_symbols=3,
        struct_offsets=MappingProxyType(offsets),
        struct_sizes=MappingProxyType(sizes),
    )


class TestMinimumContract:
    @BOTH_ARCHES
    def test_emits_a_schema_valid_loadable_profile(self, arch: ArchDefinition) -> None:
        isf = synthesize_vmcoreinfo_isf(
            _facts(), arch, symbols=_SYMBOLS, banner_bytes=b"Linux version 6.1.0"
        )
        assert isf is not None
        stamp_reconstructed_provenance(isf)
        validation = validate_isf(isf, check_schema=True)
        assert validation.is_valid, validation.errors
        assert assess_vol3_loadability(isf, validation).loadable

    @BOTH_ARCHES
    def test_task_struct_is_genuinely_shaped(self, arch: ArchDefinition) -> None:
        isf = synthesize_vmcoreinfo_isf(_facts(), arch, symbols=_SYMBOLS)
        assert isf is not None
        task = isf["user_types"]["task_struct"]
        assert task["size"] == 9088
        assert task["fields"]["pid"]["offset"] == 2464
        assert task["fields"]["comm"]["type"]["kind"] == "array"
        assert task["fields"]["comm"]["type"]["count"] == 16
        assert task["fields"]["tasks"]["type"] == {"kind": "struct", "name": "list_head"}

    @BOTH_ARCHES
    def test_synthetic_list_head_and_cred(self, arch: ArchDefinition) -> None:
        isf = synthesize_vmcoreinfo_isf(_facts(), arch, symbols=_SYMBOLS)
        assert isf is not None
        lh = isf["user_types"]["list_head"]
        assert lh["size"] == 16
        assert set(lh["fields"]) == {"next", "prev"}
        assert lh["fields"]["prev"]["offset"] == 8
        assert isf["user_types"]["cred"]["fields"]["uid"]["offset"] == 4

    @BOTH_ARCHES
    def test_base_types_include_pointer(self, arch: ArchDefinition) -> None:
        """Without a pointer base type the automagic layer cannot detect arch."""
        isf = synthesize_vmcoreinfo_isf(_facts(), arch, symbols=_SYMBOLS)
        assert isf is not None
        assert "pointer" in isf["base_types"]
        assert isf["base_types"]["pointer"]["size"] == arch.pointer_size
        assert isf["base_types"]["pointer"]["endian"] == str(arch.endianness)

    @BOTH_ARCHES
    def test_gate_type_names_present_as_stubs(self, arch: ArchDefinition) -> None:
        """Every set_type_class name the gate requires must exist, if only empty."""
        isf = synthesize_vmcoreinfo_isf(_facts(), arch, symbols=_SYMBOLS)
        assert isf is not None
        ut = isf["user_types"]
        for name in ("file", "hlist_head", "super_block", "inode", "sock"):
            assert name in ut
            assert ut[name] == {"kind": "struct", "size": 0, "fields": {}}

    @BOTH_ARCHES
    def test_the_stub_set_is_the_default_build_and_not_the_union(
        self, arch: ArchDefinition
    ) -> None:
        """One build's gate, not every build's, so the output stays one shape.

        The contract's gate is scoped per Volatility release and pip 2.27.0
        asks for one type more than the rest. Taking the union here would emit
        a `module_sect_attr` tombstone that no other Pakunoda path supplies,
        making the kallsyms-free profile silently differ from the BTF one.
        """
        isf = synthesize_vmcoreinfo_isf(_facts(), arch, symbols=_SYMBOLS)
        assert isf is not None

        assert "module_sect_attr" not in isf["user_types"]

    @BOTH_ARCHES
    def test_symbols_and_banner_constant_data(self, arch: ArchDefinition) -> None:
        isf = synthesize_vmcoreinfo_isf(
            _facts(), arch, symbols=_SYMBOLS, banner_bytes=b"Linux version 6.1.0"
        )
        assert isf is not None
        syms = isf["symbols"]
        assert syms["init_task"]["type"] == {"kind": "struct", "name": "task_struct"}
        assert syms["init_task"]["address"] == _SYMBOLS["init_task"]
        assert "constant_data" in syms["linux_banner"]
        # The DTB comes from the note's own symbols, not kallsyms.
        assert syms["swapper_pg_dir"]["type"]["name"] == "long unsigned int"

    @BOTH_ARCHES
    def test_banner_constant_data_is_byte_identical_to_the_open_coded_encoder(
        self, arch: ArchDefinition
    ) -> None:
        """T4: routing this emitter through `encode_banner_constant_data`.

        Hardcoded rather than recomputed with the shared helper, so the test
        pins the bytes this emitter produced before the refactor instead of
        proving the helper agrees with itself. The two emitters must agree
        exactly: the same profile can be produced by either leg, and
        Volatility's `MultiStringScanner` needle is not negotiable.

        A *third* writer of this field does not agree, deliberately.
        `profile_selector.stamp_banner_constant_data` open-codes its own
        `base64.b64encode` and emits the suffix-less spelling -- the observed
        banner text with no trailing ``\n\x00`` -- and 6 of the 24 ISFs in
        ``experiments/ground_truth/isf_cache/`` carry it (``centos-7``,
        ``centos7_dump_mem``, ``debian-10``, ``ubuntu-18.04`` and both
        ``victoria_v8``); the other 18 carry the suffixed spelling. Both were
        measured safe in both Volatility forks: a substring for the x86_64
        `MultiStringScanner`, and a valid byte-exact prefix for the arm64
        `verify_translation_by_banner` check, which reads exactly
        ``len(constant_data)`` bytes from the symbol's own address. Unifying
        the three on `encode_banner_constant_data` is deferred, not rejected --
        `profile_selector` is owned by another change in flight.
        """
        isf = synthesize_vmcoreinfo_isf(
            _facts(), arch, symbols=_SYMBOLS, banner_bytes=b"Linux version 6.1.0"
        )
        assert isf is not None
        assert (
            isf["symbols"]["linux_banner"]["constant_data"]
            == "TGludXggdmVyc2lvbiA2LjEuMAoA"
        )


class TestDeclines:
    @BOTH_ARCHES
    def test_declines_without_task_size(self, arch: ArchDefinition) -> None:
        assert synthesize_vmcoreinfo_isf(_facts(task_size=None), arch) is None

    @BOTH_ARCHES
    def test_declines_when_a_load_bearing_member_is_absent(
        self, arch: ArchDefinition
    ) -> None:
        no_tasks = dict(_TASK_LAYOUT)
        del no_tasks["tasks"]
        assert synthesize_vmcoreinfo_isf(_facts(task_layout=no_tasks), arch) is None

    @BOTH_ARCHES
    def test_declines_with_no_task_struct_at_all(self, arch: ArchDefinition) -> None:
        assert synthesize_vmcoreinfo_isf(
            _facts(task_layout=None, task_size=None), arch
        ) is None


class TestOptionalInputs:
    @BOTH_ARCHES
    def test_no_symbols_yields_a_typed_profile_without_addresses(
        self, arch: ArchDefinition
    ) -> None:
        """Facts alone still describe the layout; only the addressed symbols drop.

        The note's own DTB symbol survives because it lives in ``facts.symbols``.
        """
        isf = synthesize_vmcoreinfo_isf(_facts(), arch)
        assert isf is not None
        assert "task_struct" in isf["user_types"]
        assert "init_task" not in isf["symbols"]
        assert "swapper_pg_dir" in isf["symbols"]

    @BOTH_ARCHES
    def test_banner_symbol_omits_constant_data_without_bytes(
        self, arch: ArchDefinition
    ) -> None:
        isf = synthesize_vmcoreinfo_isf(_facts(), arch, symbols=_SYMBOLS)
        assert isf is not None
        assert "constant_data" not in isf["symbols"]["linux_banner"]

    @BOTH_ARCHES
    def test_cred_size_falls_back_to_span_when_note_omits_it(
        self, arch: ArchDefinition
    ) -> None:
        isf = synthesize_vmcoreinfo_isf(
            _facts(cred_size=None), arch, symbols=_SYMBOLS
        )
        assert isf is not None
        # uid at offset 4, unsigned int is 4 bytes -> span 8.
        assert isf["user_types"]["cred"]["size"] == 8

    @BOTH_ARCHES
    def test_cred_uid_absent_falls_back_to_a_stub_not_a_guessed_offset(
        self, arch: ArchDefinition
    ) -> None:
        """A note without OFFSET(cred.uid) must not ship uid at a guessed 0."""
        isf = synthesize_vmcoreinfo_isf(
            _facts(cred_layout={}), arch, symbols=_SYMBOLS
        )
        assert isf is not None
        # cred is still present by name (the load gate needs it) but as an empty
        # stub -- no uid field read from the wrong place.
        cred = isf["user_types"]["cred"]
        assert cred["fields"] == {}
        assert cred["size"] == 0
