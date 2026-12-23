"""Synthesizing a minimal loadable ISF from a vmcoreinfo note's layout.

Tier 1's premise is that a cross-validated note carries this exact build's
``OFFSET()``/``SIZE()`` lines, which beat a donor's near match. These tests pin
what the generator emits from those lines: the ``LinuxKernelIntermedSymbols``
and ``linux.pslist`` contracts satisfied, a genuinely-shaped ``task_struct``, a
``list_head`` at the width the note published for it, and a clean decline when
the load-bearing offsets are absent. Every check runs on both supported
architectures via the arch registry, because the whole point is that the note
describes the layout and the architecture only sets endianness and pointer
width -- the latter now only as the fallback for a note that says nothing about
``list_head``. See `TestListHeadLayoutComesFromTheNote`.

Two fixture families run here and they answer different questions. `_facts`
supplies a synthetic note that does publish a full ``task_struct`` layout, and
pins what the emitter produces from one; no Linux kernel emits such a note, so
that family tests the emitter and nothing about the input. `_real_note_facts`
supplies the measured key sets of two actual notes, eighteen kernel years
apart, and pins the decline that follows from them. See `TestRealNoteShapes`.
"""

from __future__ import annotations

import hashlib
import json
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

import pytest

import pakunoda
from pakunoda.arch.registry import AARCH64, X86_32, X86_64
from pakunoda.core.layout_claims import LayoutClaim, LayoutTier, RecoveredLayout
from pakunoda.core.vmcoreinfo import VMCoreinfoFacts
from pakunoda.generators.isf_validator import validate_isf
from pakunoda.generators.vmcoreinfo_types import (
    _LIST_HEAD_POINTERS,
    _TASK_MEMBER_TYPES,
    EMITTED_LAYOUT_MEMBERS,
    EMITTED_SIZED_STRUCTS,
    VMCOREINFO_PROVENANCE,
    _gate_type_names,
    _list_head_layout,
    build_layout_type_store,
    build_vmcoreinfo_type_store,
    synthesize_vmcoreinfo_isf,
)
from pakunoda.pipeline import (
    PipelineResult,
    assess_vol3_loadability,
    stamp_reconstructed_provenance,
)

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
    list_head_layout: dict[str, int] | None = None,
    list_head_size: int | None = None,
) -> VMCoreinfoFacts:
    offsets: dict[str, MappingProxyType[str, int]] = {}
    layout = _TASK_LAYOUT if task_layout is None else task_layout
    if layout is not None:
        offsets["task_struct"] = MappingProxyType(dict(layout))
    cl = {"uid": 4} if cred_layout is None else cred_layout
    if cl is not None:
        offsets["cred"] = MappingProxyType(dict(cl))
    # ``list_head`` defaults to *unpublished*, unlike every other knob here, so
    # the tests written before the note was consulted keep exercising the
    # arch-derived fallback rather than silently switching to the note.
    if list_head_layout is not None:
        offsets["list_head"] = MappingProxyType(dict(list_head_layout))
    sizes: dict[str, int] = {}
    if task_size is not None:
        sizes["task_struct"] = task_size
    if list_head_size is not None:
        sizes["list_head"] = list_head_size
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
        stamp_reconstructed_provenance(PipelineResult(), isf)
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
    def test_the_stub_set_is_the_union_over_supported_builds(self, arch: ArchDefinition) -> None:
        """Every build's gate, so no supported build refuses the profile.

        This asserted the opposite -- that ``module_sect_attr`` stays *out* --
        on the reasoning that the union would "emit a tombstone that no other
        Pakunoda path supplies, making the kallsyms-free profile silently
        differ from the BTF one". Both halves of that have been retired.

        The consistency half: the donor leg now supplies the name too, from the
        same `core.vol3_contract.mandatory_type_class_names`, and a BTF kernel
        carries ``struct module_sect_attr`` in its own types. So the union is
        what makes the three legs agree, not what makes them differ.

        The substantive half: the omitted tombstone was measured to be fatal.
        ``volatility3==2.27.0`` -- the version the ``reproduce`` extra pins -- binds
        the type with a plain ``set_type_class``, so a profile without it dies
        with ``ValueError: Symbol type not in <name> SymbolTable:
        module_sect_attr`` during symbol-table construction. One surplus
        size-0 entry on the builds that ask optionally is the entire cost of
        avoiding that.
        """
        isf = synthesize_vmcoreinfo_isf(_facts(), arch, symbols=_SYMBOLS)
        assert isf is not None

        assert isf["user_types"]["module_sect_attr"] == {
            "kind": "struct",
            "size": 0,
            "fields": {},
        }
        assert frozenset(_gate_type_names()) <= frozenset(isf["user_types"])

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
        assert isf["symbols"]["linux_banner"]["constant_data"] == "TGludXggdmVyc2lvbiA2LjEuMAoA"


class TestDeclines:
    @BOTH_ARCHES
    def test_declines_without_task_size(self, arch: ArchDefinition) -> None:
        assert synthesize_vmcoreinfo_isf(_facts(task_size=None), arch) is None

    @BOTH_ARCHES
    def test_declines_when_a_load_bearing_member_is_absent(self, arch: ArchDefinition) -> None:
        no_tasks = dict(_TASK_LAYOUT)
        del no_tasks["tasks"]
        assert synthesize_vmcoreinfo_isf(_facts(task_layout=no_tasks), arch) is None

    @BOTH_ARCHES
    def test_declines_with_no_task_struct_at_all(self, arch: ArchDefinition) -> None:
        assert synthesize_vmcoreinfo_isf(_facts(task_layout=None, task_size=None), arch) is None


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
    def test_banner_symbol_omits_constant_data_without_bytes(self, arch: ArchDefinition) -> None:
        isf = synthesize_vmcoreinfo_isf(_facts(), arch, symbols=_SYMBOLS)
        assert isf is not None
        assert "constant_data" not in isf["symbols"]["linux_banner"]

    @BOTH_ARCHES
    def test_cred_size_falls_back_to_span_when_note_omits_it(self, arch: ArchDefinition) -> None:
        isf = synthesize_vmcoreinfo_isf(_facts(cred_size=None), arch, symbols=_SYMBOLS)
        assert isf is not None
        # uid at offset 4, unsigned int is 4 bytes -> span 8.
        assert isf["user_types"]["cred"]["size"] == 8

    @BOTH_ARCHES
    def test_every_pinned_cred_id_is_emitted_and_the_span_covers_the_last(
        self, arch: ArchDefinition
    ) -> None:
        """pslist (Vol3 2.28) reads uid/gid/euid/egid by name, so each pinned
        id is emitted; a cred carrying only uid makes the plugin raise."""
        ids = {"uid": 4, "gid": 8, "suid": 12, "sgid": 16, "euid": 20, "egid": 24}
        isf = synthesize_vmcoreinfo_isf(
            _facts(cred_layout=ids, cred_size=None), arch, symbols=_SYMBOLS
        )
        assert isf is not None
        fields = isf["user_types"]["cred"]["fields"]
        assert {name: f["offset"] for name, f in fields.items()} == ids
        assert all(f["type"] == {"kind": "base", "name": "unsigned int"} for f in fields.values())
        assert isf["user_types"]["cred"]["size"] == 24 + 4

    @BOTH_ARCHES
    def test_a_cred_id_other_than_uid_is_not_emitted_unpinned(self, arch: ArchDefinition) -> None:
        isf = synthesize_vmcoreinfo_isf(_facts(cred_layout={"uid": 4}), arch, symbols=_SYMBOLS)
        assert isf is not None
        assert list(isf["user_types"]["cred"]["fields"]) == ["uid"]

    @BOTH_ARCHES
    def test_cred_uid_absent_falls_back_to_a_stub_not_a_guessed_offset(
        self, arch: ArchDefinition
    ) -> None:
        """A note without OFFSET(cred.uid) must not ship uid at a guessed 0."""
        isf = synthesize_vmcoreinfo_isf(_facts(cred_layout={}), arch, symbols=_SYMBOLS)
        assert isf is not None
        # cred is still present by name (the load gate needs it) but as an empty
        # stub -- no uid field read from the wrong place.
        cred = isf["user_types"]["cred"]
        assert cred["fields"] == {}
        assert cred["size"] == 0


#: The `SIZE()`/`OFFSET()` key set of the note in
#: ``victoria-v8.memdump.img`` -- Debian lenny 2.6.26-2-686, i386 -- read out of
#: the image at file offset 4,225,376. Six `SIZE()` lines and sixteen
#: `OFFSET()` lines, all of them memory management. Values are verbatim.
_REAL_NOTE_2_6_26_I386_SIZES = {
    "page": 32,
    "pglist_data": 4960,
    "zone": 1216,
    "free_area": 44,
    "list_head": 8,
    "nodemask_t": 4,
}
_REAL_NOTE_2_6_26_I386_OFFSETS = {
    "page": {"flags": 0, "_count": 4, "mapping": 16, "lru": 24},
    "pglist_data": {
        "node_zones": 0,
        "nr_zones": 4908,
        "node_mem_map": 4912,
        "node_start_pfn": 4920,
        "node_spanned_pages": 4928,
        "node_id": 4932,
    },
    "zone": {"free_area": 548, "vm_stat": 1092, "spanned_pages": 1204},
    "free_area": {"free_list": 0},
    "list_head": {"next": 0, "prev": 4},
}

#: The same key set for the note in ``memory.vmem`` -- Ubuntu 6.5.0-41-generic,
#: x86-64 -- at file offset 3,223,961,624. Sixteen `SIZE()` lines and
#: forty-nine `OFFSET()` lines: the 2.6.26 set plus sparsemem (`mem_section`),
#: folios, `vmap_area` and the whole printk ring vocabulary. Abridged to one
#: member per printk structure, because the point is which *structures* appear.
_REAL_NOTE_6_5_X86_64_SIZES = {
    "mem_section": 16,
    "page": 64,
    "pglist_data": 174464,
    "zone": 1536,
    "free_area": 88,
    "list_head": 16,
    "nodemask_t": 128,
    "printk_ringbuffer": 88,
    "prb_desc_ring": 48,
    "prb_desc": 24,
    "prb_data_blk_lpos": 16,
    "printk_info": 88,
    "dev_printk_info": 64,
    "prb_data_ring": 32,
    "atomic_long_t": 8,
    "latched_seq": 24,
}
_REAL_NOTE_6_5_X86_64_OFFSETS = {
    "uts_namespace": {"name": 0},
    "mem_section": {"section_mem_map": 0},
    "page": {
        "flags": 0,
        "_refcount": 52,
        "mapping": 24,
        "lru": 8,
        "_mapcount": 48,
        "private": 40,
        "compound_head": 8,
    },
    "folio": {"_folio_dtor": 80, "_folio_order": 81},
    "pglist_data": {
        "node_zones": 0,
        "nr_zones": 171552,
        "node_start_pfn": 171560,
        "node_spanned_pages": 171576,
        "node_id": 171584,
    },
    "zone": {"free_area": 256, "vm_stat": 1344, "spanned_pages": 144},
    "free_area": {"free_list": 0},
    "list_head": {"next": 0, "prev": 8},
    "vmap_area": {"va_start": 0, "list": 40},
    "printk_ringbuffer": {"desc_ring": 0, "text_data_ring": 48, "fail": 80},
    "prb_desc_ring": {"count_bits": 0, "descs": 8, "infos": 16},
    "prb_desc": {"state_var": 0, "text_blk_lpos": 8},
    "printk_info": {"seq": 0, "ts_nsec": 8, "text_len": 16},
    "atomic_long_t": {"counter": 0},
    "latched_seq": {"val": 8},
}

#: The two measured notes, as the ``(sizes, offsets, symbols)`` triples a real
#: `VMCoreinfoScanner` would hand the generator.
_REAL_NOTES = {
    "2.6.26-2-686/i386": (
        _REAL_NOTE_2_6_26_I386_SIZES,
        _REAL_NOTE_2_6_26_I386_OFFSETS,
        {
            "init_uts_ns": 0xC0000000,
            "swapper_pg_dir": 0xC0101000,
            "_stext": 0xC0100000,
            "mem_map": 0xC0400000,
            "contig_page_data": 0xC0500000,
            "node_online_map": 0xC0600000,
        },
    ),
    "6.5.0-41-generic/x86_64": (
        _REAL_NOTE_6_5_X86_64_SIZES,
        _REAL_NOTE_6_5_X86_64_OFFSETS,
        {
            "init_uts_ns": 0xFFFFFFFF82000000,
            "swapper_pg_dir": 0xFFFFFFFF82001000,
            "_stext": 0xFFFFFFFF81000000,
            "init_top_pgt": 0xFFFFFFFF82002000,
            "mem_section": 0xFFFFFFFF82003000,
            "node_data": 0xFFFFFFFF82004000,
        },
    ),
}


def _real_note_facts(name: str) -> VMCoreinfoFacts:
    """Build `VMCoreinfoFacts` from one of the two measured note key sets."""
    sizes, offsets, symbols = _REAL_NOTES[name]
    return VMCoreinfoFacts(
        osrelease=name.split("/")[0],
        kernel_offset=0,
        symbols=MappingProxyType(dict(symbols)),
        numbers=MappingProxyType({}),
        page_size=4096,
        cross_validated=True,
        compared_symbols=len(symbols),
        struct_offsets=MappingProxyType({s: MappingProxyType(dict(m)) for s, m in offsets.items()}),
        struct_sizes=MappingProxyType(dict(sizes)),
    )


class TestRealNoteShapes:
    """The shape every measured note has, as opposed to the shape above.

    `_TASK_LAYOUT` is a note no Linux kernel emits. It is a legitimate test of
    what the emitter does *given* a task layout, but it cannot detect that the
    layout never arrives, and for a while the documentation claimed this rung
    reached the fully metadata-free case on that evidence alone. These tests
    pin the real inputs: 28 notes recovered from 29 corpus images, spanning
    2.6.26 to 6.19.10 on i386, x86-64 and aarch64, publish memory-management
    and printk structures and not one `task_struct` key. So the correct
    behaviour on a real note is to decline, and any change that starts
    assuming the note describes the process model fails here.
    """

    @pytest.mark.parametrize("name", sorted(_REAL_NOTES), ids=sorted(_REAL_NOTES))
    def test_no_measured_note_publishes_a_task_struct_key(self, name: str) -> None:
        facts = _real_note_facts(name)
        assert "task_struct" not in facts.struct_offsets
        assert "task_struct" not in facts.struct_sizes

    @BOTH_ARCHES
    @pytest.mark.parametrize("name", sorted(_REAL_NOTES), ids=sorted(_REAL_NOTES))
    def test_declines_on_every_measured_note(self, name: str, arch: ArchDefinition) -> None:
        """The load gate is unreachable from a real note, on either arch."""
        assert synthesize_vmcoreinfo_isf(_real_note_facts(name), arch) is None

    @pytest.mark.parametrize("name", sorted(_REAL_NOTES), ids=sorted(_REAL_NOTES))
    def test_the_note_still_carries_the_dtb_and_the_kaslr_anchors(self, name: str) -> None:
        """What the rung does deliver: a DTB and a frame, with no kallsyms.

        `swapper_pg_dir` satisfies Volatility's DTB requirement outright, and
        `_stext` plus `init_uts_ns` anchor the KASLR frame. Neither depends on
        the process model, so both survive the decline above.
        """
        facts = _real_note_facts(name)
        for symbol in ("swapper_pg_dir", "_stext", "init_uts_ns"):
            assert facts.symbols[symbol] != 0

    @pytest.mark.parametrize(
        ("name", "list_head_size", "prev_offset"),
        [("2.6.26-2-686/i386", 8, 4), ("6.5.0-41-generic/x86_64", 16, 8)],
        ids=["i386", "x86_64"],
    )
    def test_the_note_cross_validates_a_donor_layout(
        self, name: str, list_head_size: int, prev_offset: int
    ) -> None:
        """The other real contribution: checkable facts against a transplant.

        `list_head` is the one structure both notes publish that a donor
        profile also describes, and its pointer width tracks the architecture,
        so a donor selected for the wrong word size is caught here. The corpus
        run makes 134 such checks across the four donor images and contradicts
        none.
        """
        facts = _real_note_facts(name)
        assert facts.struct_size("list_head") == list_head_size
        assert facts.member_offset("list_head", "prev") == prev_offset


class TestListHeadLayoutComesFromTheNote:
    """`list_head` is measured, not assumed -- and 16 bytes is only LP64's answer.

    This module used to emit ``size: 16`` with ``prev`` at 8 unconditionally,
    justified by ``include/linux/types.h`` fixing the definition. The
    definition fixes two pointers; it does not fix how wide a pointer is, and
    on the i386 kernels the corpus carries the truth is size 8 with ``prev``
    at 4. Reading `arch.pointer_size` would fix that, but the note is the
    better authority: it is the emitting kernel's own statement about its own
    build, so it also survives an architecture mis-detection, and `_REAL_NOTES`
    shows both keys present on every measured kernel from 2.6.26 to 6.19.10.
    """

    @pytest.mark.parametrize(
        ("size", "prev"), [(8, 4), (16, 8)], ids=["i386-widths", "lp64-widths"]
    )
    def test_the_note_decides_the_width(self, size: int, prev: int) -> None:
        """Both measured widths, emitted verbatim from the note's own keys."""
        isf = synthesize_vmcoreinfo_isf(
            _facts(list_head_size=size, list_head_layout={"next": 0, "prev": prev}),
            X86_64,
            symbols=_SYMBOLS,
        )
        assert isf is not None
        lh = isf["user_types"]["list_head"]
        assert lh["size"] == size
        assert lh["fields"]["next"]["offset"] == 0
        assert lh["fields"]["prev"]["offset"] == prev

    def test_the_note_outranks_the_architecture(self) -> None:
        """An 8/4 note handed an x86-64 `ArchDefinition` still emits 8/4.

        The pairing is deliberately impossible as a real system and is the
        whole point: it separates "read the note" from "read
        ``arch.pointer_size``", which agree on every genuine input and so
        cannot be told apart by one. A kernel whose architecture was
        mis-detected -- the case the arch-derived answer gets wrong and this
        one does not -- looks exactly like this.
        """
        isf = synthesize_vmcoreinfo_isf(
            _facts(list_head_size=8, list_head_layout={"next": 0, "prev": 4}),
            X86_64,
            symbols=_SYMBOLS,
        )
        assert isf is not None
        lh = isf["user_types"]["list_head"]
        assert (lh["size"], lh["fields"]["prev"]["offset"]) == (8, 4)
        assert X86_64.pointer_size == 8  # what the old code would have emitted

    @pytest.mark.parametrize(
        ("arch", "size", "prev"),
        [(X86_64, 16, 8), (AARCH64, 16, 8), (X86_32, 8, 4)],
        ids=["x86_64", "aarch64", "x86_32"],
    )
    def test_a_note_without_the_keys_falls_back_to_pointer_width(
        self, arch: ArchDefinition, size: int, prev: int
    ) -> None:
        """The no-key regime: two pointers of whatever width *arch* says.

        `_facts` publishes no ``list_head`` key by default, so this is also the
        path every pre-existing test in this file takes. `X86_32` is included
        because it is the only registered architecture on which the fallback
        and the old constant disagree.

        The three expectations are **literals**, not ``_LIST_HEAD_POINTERS *
        arch.pointer_size``. Written the derived way -- which is how this test
        read until now -- the assertion was byte-identical to the production
        expression in `_list_head_layout`, so redefining `_LIST_HEAD_POINTERS`
        or changing an `ArchDefinition.pointer_size` moved test and code
        together and the suite stayed green. 8/4 on i386 and 16/8 on the two
        LP64 ports are the measured widths (`_REAL_NOTES` carries both), so
        they are stated as such and a change to either constant now fails
        here.
        """
        isf = synthesize_vmcoreinfo_isf(_facts(), arch, symbols=_SYMBOLS)
        assert isf is not None
        lh = isf["user_types"]["list_head"]
        assert lh["size"] == size
        assert lh["fields"]["next"]["offset"] == 0
        assert lh["fields"]["prev"]["offset"] == prev

    def test_the_fallback_pointer_count_is_pinned(self) -> None:
        """``list_head`` is two pointers, and only two -- stated as a literal.

        The literals in the test above no longer reference
        `_LIST_HEAD_POINTERS`, so the constant itself needs one assertion of
        its own; ``prev`` and ``next`` are the whole struct in
        ``include/linux/types.h`` and have been since the definition existed.
        """
        assert _LIST_HEAD_POINTERS == 2

    @pytest.mark.parametrize(
        ("size", "layout"),
        [
            (8, None),
            (None, {"next": 0, "prev": 4}),
            (8, {"next": 0}),
            (8, {"prev": 4}),
        ],
        ids=["size-only", "offsets-only", "no-prev", "no-next"],
    )
    def test_a_partial_note_falls_back_whole_rather_than_mixing(
        self, size: int | None, layout: dict[str, int] | None
    ) -> None:
        """Three keys, adopted together or not at all.

        A 16-byte struct with ``prev`` at 4, or an 8-byte one with ``prev`` at
        8, is not a wrong guess but an incoherent one: Volatility would walk
        such a node backwards into the middle of a pointer, or past the end of
        the struct. Every partial input therefore yields the arch-derived
        16/0/8 here, never a hybrid.
        """
        isf = synthesize_vmcoreinfo_isf(
            _facts(list_head_size=size, list_head_layout=layout),
            X86_64,
            symbols=_SYMBOLS,
        )
        assert isf is not None
        lh = isf["user_types"]["list_head"]
        assert lh["size"] == 16
        assert lh["fields"]["next"]["offset"] == 0
        assert lh["fields"]["prev"]["offset"] == 8

    @pytest.mark.parametrize(
        ("name", "expected"),
        [("2.6.26-2-686/i386", (8, 0, 4)), ("6.5.0-41-generic/x86_64", (16, 0, 8))],
        ids=["i386", "x86_64"],
    )
    def test_the_measured_notes_reach_the_layout_reader(
        self, name: str, expected: tuple[int, int, int]
    ) -> None:
        """`TestRealNoteShapes`'s cross-validation data, run through the code.

        Those tests read the two widths off `VMCoreinfoFacts` and stop there,
        because `synthesize_vmcoreinfo_isf` declines on every real note -- no
        kernel publishes a ``task_struct`` key -- so no assertion on the
        emitted profile can reach them. `_list_head_layout` is the seam that
        can: it is what the declining path would have used, and it is what the
        donor cross-validation path uses today.
        """
        assert _list_head_layout(_real_note_facts(name), X86_64) == expected


# ---- The oracle refactor: byte identity and the layout-recovery input --------

#: SHA-256 of the canonical JSON (sorted keys, no whitespace,
#: ``metadata.producer.datetime`` removed and nothing else) that
#: `synthesize_vmcoreinfo_isf` emitted for `_facts()` **before** the emitter was
#: generalised over `LayoutOracle`. Measured once at commit ``e3192c9`` and
#: pinned as literals, so a change that moves a field, re-orders a stub or adds
#: a member to the vmcoreinfo leg's output fails here. ``full`` passes
#: `_SYMBOLS` and a banner; ``bare`` passes neither.
_PRE_REFACTOR_DIGESTS: dict[tuple[str, str], str] = {
    ("x86_64", "full"): "9747ec5d21443c8b8953efc201f55f9126685366ba4016b16f9879a8ab079517",
    ("x86_64", "bare"): "9586d681a2785b25cee75bc5254fad0a43fde8a200e6f5dac87f7adc97eb443a",
    ("aarch64", "full"): "9747ec5d21443c8b8953efc201f55f9126685366ba4016b16f9879a8ab079517",
    ("aarch64", "bare"): "9586d681a2785b25cee75bc5254fad0a43fde8a200e6f5dac87f7adc97eb443a",
    ("x86_32", "full"): "bdc69f1f2fbf99261774845aa1c8de508e69532607e4b4de97e2c09ba4a7520f",
    ("x86_32", "bare"): "cb263a1e80c0ecf0d3cbc21120b9d9036190ccb0ee08ba280f59d8d667d173aa",
}

_ARCH_BY_NAME = {"x86_64": X86_64, "aarch64": AARCH64, "x86_32": X86_32}


def _digest_without_datetime(isf: dict[str, Any]) -> str:
    canonical = json.loads(json.dumps(isf))
    canonical["metadata"]["producer"].pop("datetime", None)
    blob = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(blob).hexdigest()


class TestByteIdentityAcrossTheOracleRefactor:
    @pytest.fixture(autouse=True)
    def _release_the_pins_were_measured_at(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Emit as release 1.0.3, where `_PRE_REFACTOR_DIGESTS` were measured (R252).

        ``metadata.producer.pakunoda.version`` stays under the pin; a release
        bump is not a change to what the leg emits, so the release is fixed
        rather than the field dropped.
        """
        monkeypatch.setattr(pakunoda, "__version__", "1.0.3")

    @pytest.mark.parametrize(("arch_name", "inputs"), sorted(_PRE_REFACTOR_DIGESTS))
    def test_a_note_emits_exactly_what_it_emitted_before(self, arch_name: str, inputs: str) -> None:
        kwargs: dict[str, Any] = (
            {"symbols": _SYMBOLS, "banner_bytes": b"Linux version 6.1.0"}
            if inputs == "full"
            else {}
        )
        isf = synthesize_vmcoreinfo_isf(_facts(), _ARCH_BY_NAME[arch_name], **kwargs)
        assert isf is not None
        assert _digest_without_datetime(isf) == _PRE_REFACTOR_DIGESTS[arch_name, inputs]

    def test_the_vmcoreinfo_entry_point_is_the_general_one_under_its_name(self) -> None:
        """One implementation: the note wrapper and the oracle builder agree."""
        via_note = build_vmcoreinfo_type_store(_facts(), X86_64, symbols=_SYMBOLS)
        via_oracle = build_layout_type_store(_facts(), X86_64, symbols=_SYMBOLS)
        assert via_note is not None and via_oracle is not None
        assert via_note.to_isf_dict()["user_types"] == via_oracle.to_isf_dict()["user_types"]
        assert via_note.metadata == via_oracle.metadata
        assert via_note.metadata["linux"]["types"][0]["name"] == VMCOREINFO_PROVENANCE


#: The Stage-1 contract -- `linux.pslist` plus `linux.pstree` plus the
#: automagic stacker's members -- as the layout-recovery legs would pin it.
_STAGE1_TASK_LAYOUT = {
    **_TASK_LAYOUT,
    "group_leader": 2320,
    "fs": 2690,
    "ptrace": 48,
    "ptraced": 2400,
    "ptrace_entry": 2416,
    "thread_pid": 2500,
    "signal": 2800,
    "sighand": 2808,
    "nsproxy": 2820,
    "stack": 24,
    "flags": 44,
    "exit_state": 2440,
    "__state": 32,
}


def _stage1_layout(symbols: dict[str, int] | None = None) -> RecoveredLayout:
    member_claims = tuple(
        LayoutClaim(
            struct="task_struct",
            member=member,
            offset=offset,
            width=None,
            tier=LayoutTier.EXACT,
            source="anchor",
            evidence=(f"init_task+{offset:#x}",),
        )
        for member, offset in _STAGE1_TASK_LAYOUT.items()
    )
    size_claims = (
        LayoutClaim("task_struct", None, None, 9088, LayoutTier.CRC_CERTIFIED, "crc"),
        LayoutClaim("list_head", None, None, 16, LayoutTier.UPSTREAM_CONSTANT, "upstream"),
        LayoutClaim("list_head", "next", 0, 8, LayoutTier.UPSTREAM_CONSTANT, "upstream"),
        LayoutClaim("list_head", "prev", 8, 8, LayoutTier.UPSTREAM_CONSTANT, "upstream"),
        LayoutClaim("cred", "uid", 4, 4, LayoutTier.POPULATION, "population"),
    )
    return RecoveredLayout(
        claims=member_claims + size_claims,
        symbols=MappingProxyType(symbols or {"swapper_pg_dir": 0xFFFFFFFF81000000}),
        regime="kallsyms_all",
    )


class TestRecoveredLayoutInput:
    @BOTH_ARCHES
    def test_a_recovered_layout_emits_a_loadable_profile(self, arch: ArchDefinition) -> None:
        store = build_layout_type_store(
            _stage1_layout(),
            arch,
            symbols=_SYMBOLS,
            banner_bytes=b"Linux version 6.6.51",
            provenance="layout",
        )
        assert store is not None
        isf = store.to_isf_dict()
        stamp_reconstructed_provenance(PipelineResult(), isf)
        validation = validate_isf(isf, check_schema=True)
        assert validation.is_valid, validation.errors
        assert assess_vol3_loadability(isf, validation, arch.name).loadable
        assert isf["metadata"]["linux"]["types"] == [{"kind": "dwarf", "name": "layout"}]

    def test_the_pstree_members_are_emitted_with_their_types(self) -> None:
        store = build_layout_type_store(_stage1_layout(), X86_64, symbols=_SYMBOLS)
        assert store is not None
        fields = store.user_types["task_struct"]["fields"]
        assert set(fields) == set(_STAGE1_TASK_LAYOUT)
        assert fields["ptraced"]["type"] == {"kind": "struct", "name": "list_head"}
        assert fields["ptrace"]["type"] == {"kind": "base", "name": "unsigned int"}
        assert fields["exit_state"]["type"] == {"kind": "base", "name": "int"}
        assert fields["stack"]["type"]["subtype"] == {"kind": "base", "name": "void"}
        assert fields["signal"]["type"]["subtype"] == {
            "kind": "struct",
            "name": "signal_struct",
        }
        assert fields["group_leader"]["offset"] == 2320

    def test_every_struct_a_member_points_at_exists_at_least_as_a_stub(self) -> None:
        """``pid``/``signal_struct``/``sighand_struct``/``nsproxy`` are outside
        the gate set, so without this they would dangle."""
        store = build_layout_type_store(_stage1_layout(), X86_64, symbols=_SYMBOLS)
        assert store is not None
        for name in ("pid", "signal_struct", "sighand_struct", "nsproxy", "fs_struct"):
            assert store.user_types[name] == {"kind": "struct", "size": 0, "fields": {}}
        isf = store.to_isf_dict()
        validation = validate_isf(isf, check_schema=False)
        assert not [w for w in validation.warnings if "resolve to no definition" in w]

    def test_the_list_head_width_comes_from_the_layout_not_the_arch(self) -> None:
        layout = _stage1_layout()
        lh = build_layout_type_store(layout, X86_32, symbols=_SYMBOLS)
        assert lh is not None
        assert lh.user_types["list_head"]["size"] == 16  # the claim, not X86_32's 8

    def test_a_layout_without_the_walkable_floor_declines(self) -> None:
        claims = tuple(c for c in _stage1_layout().claims if c.describe() != "task_struct.tasks")
        layout = RecoveredLayout(claims=claims)
        assert build_layout_type_store(layout, X86_64, symbols=_SYMBOLS) is None

    def test_the_layouts_own_symbols_fill_what_the_pipeline_lacks(self) -> None:
        store = build_layout_type_store(_stage1_layout(), X86_64)
        assert store is not None
        assert "swapper_pg_dir" in store.symbols
        assert "init_task" not in store.symbols


class TestSharedLayoutConstants:
    """The emitter reads ``TASK_COMM_LEN`` and the cred id octet from `core.layout_claims`."""

    def test_the_constants_are_the_layout_claims_objects(self) -> None:
        from pakunoda.core import layout_claims
        from pakunoda.generators import vmcoreinfo_types

        assert vmcoreinfo_types.TASK_COMM_LEN is layout_claims.TASK_COMM_LEN
        assert vmcoreinfo_types.CRED_ID_MEMBERS is layout_claims.CRED_ID_MEMBERS


class TestEmittedLayoutMembers:
    """`EMITTED_LAYOUT_MEMBERS`/`EMITTED_SIZED_STRUCTS` are what a fully pinned oracle emits."""

    @staticmethod
    def _full_store() -> dict[str, Any]:
        from pakunoda.core.layout_claims import CRED_ID_MEMBERS

        facts = _facts(
            task_layout={member: 8 * i for i, member in enumerate(_TASK_MEMBER_TYPES)},
            cred_layout={member: 4 * (i + 1) for i, member in enumerate(CRED_ID_MEMBERS)},
            list_head_layout={"next": 0, "prev": 8},
            list_head_size=16,
        )
        store = build_vmcoreinfo_type_store(facts, X86_64)
        assert store is not None
        return store.user_types

    def test_members_are_exactly_the_emitted_fields(self) -> None:
        emitted = {
            (name, member)
            for name, entry in self._full_store().items()
            for member in entry.get("fields", {})
        }
        assert emitted == EMITTED_LAYOUT_MEMBERS

    def test_sized_structs_are_exactly_the_shaped_types(self) -> None:
        sized = {name for name, entry in self._full_store().items() if entry.get("size")}
        assert sized == EMITTED_SIZED_STRUCTS
