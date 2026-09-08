"""Tests for the three symbols that no pointer chain reaches.

`idt_table`, `iomem_resource` and `sys_call_table` are all recovered from what
memory *contains* rather than from what points at them, and each by a different
kind of evidence:

* ``idt_table`` is the CPU-mandated Interrupt Descriptor Table, located by gate
  geometry alone. It is the only symbol in the tool that needs neither a symbol
  table nor BTF, and the carve already had its address and threw it away.
* ``iomem_resource`` is the root of the I/O memory tree. Nothing points at it --
  everything it reaches is a *child* -- so it is identified by the field values
  only a root can hold, and corroborated against the symbol table's own value.
* ``sys_call_table`` comes from `recover_array_symbols`, which shipped fully
  tested and unwired; these tests pin the wiring rather than the recovery.

The dumps here are synthetic. That is not a compromise: the whole claim being
tested is that a handful of field values identify one object among the many in
a ``.data`` window, so a window laid out byte for byte -- with the decoys that
share most of those values -- expresses it more sharply than a real image can.
"""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING
from unittest.mock import patch

import pytest

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.data_symbols import (
    HARDWARE_ANCHOR_NOT_CARVED_SILENCE,
    SYNTHESIZABLE_SYMBOLS,
    UNEXPLAINED_ABSENCE_WARNING,
    DerivationSource,
    _adopt_recovered,
    _iomem_field_offsets,
    _is_all_ones,
    _recover_hardware_anchor_table,
    _recover_iomem_resource,
    _RefusalReporter,
    _scan_for_iomem_resource,
    synthesize_data_symbols,
)
from pakunoda.parsers.btf.parser import BTFKind, BTFMember, BTFType, BTFTypeTable
from pakunoda.recovery.fingerprints import ARRAY_SIGNATURE_SYMBOLS
from pakunoda.recovery.hardware_anchors import HARDWARE_ANCHOR_SYMBOLS, AnchorResult
from tests.unit.test_pipeline_pointer_following import _StubDump

if TYPE_CHECKING:
    from collections.abc import Callable

# ── the synthetic address space ──────────────────────────────────────────────

#: The kernel image's virtual-to-physical delta: ``va = phys + _DELTA``.
_DELTA = 0xFFFF_FFFF_8000_0000
_INIT_TASK_PHYS = 0x1000
#: Small enough that a scan window fits in a test-sized buffer; see the
#: `_IOMEM_SCAN_RADIUS` patch on every scan test below.
_RADIUS = 0x400
_DUMP_SIZE = 0x4000

#: ``struct resource`` as every release from 2.6 to 6.x lays it out, and as the
#: 6.5.0-41 ground-truth profile confirms: two ``resource_size_t`` bounds, the
#: name pointer, two unsigned longs, then the three tree pointers.
_RESOURCE_OFFSETS = {
    "start": 0, "end": 8, "name": 16, "flags": 24,
    "desc": 32, "parent": 40, "sibling": 48, "child": 56,
}
#: 45 physical address bits, the value measured on ``memory.vmem`` after
#: ``setup_arch`` narrows ``iomem_resource.end`` from ``-1``.
_MAX_PHYS = (1 << 45) - 1

_PCI_MEM_PHYS = 0x2000
_PCI_IO_PHYS = 0x2008


def _va_to_phys(va: int) -> int | None:
    """The image regime's translation, and nothing else -- like the real one."""
    phys = va - _DELTA
    return phys if 0 <= phys < _DUMP_SIZE else None


def _resource_btf(**overrides: int) -> BTFTypeTable:
    """A BTF table describing ``struct resource``, minus any member dropped.

    *overrides* replaces a member's byte offset; passing ``None`` is expressed
    by omitting the member from `_resource_btf_missing` instead, because a BTF
    table cannot describe a member at "no offset".
    """
    offsets = {**_RESOURCE_OFFSETS, **overrides}
    return _table_for(offsets)


def _resource_btf_missing(*dropped: str) -> BTFTypeTable:
    """The same table with *dropped* members absent, as a pre-BTF kernel has."""
    return _table_for(
        {k: v for k, v in _RESOURCE_OFFSETS.items() if k not in dropped},
    )


def _table_for(offsets: dict[str, int]) -> BTFTypeTable:
    void = BTFType(id=0, kind=BTFKind.VOID, name="", size=0, members=[])
    resource = BTFType(
        id=1, kind=BTFKind.STRUCT, name="resource", size=64,
        members=[
            BTFMember(name=member, type_id=0, bit_offset=offset * 8)
            for member, offset in offsets.items()
        ],
    )
    return BTFTypeTable([void, resource])


def _resource_bytes(
    *, start: int, end: int, name_va: int, parent: int = 0,
) -> bytes:
    """One ``struct resource``, packed at the offsets `_RESOURCE_OFFSETS` names."""
    buf = bytearray(64)
    struct.pack_into("<Q", buf, _RESOURCE_OFFSETS["start"], start)
    struct.pack_into("<Q", buf, _RESOURCE_OFFSETS["end"], end)
    struct.pack_into("<Q", buf, _RESOURCE_OFFSETS["name"], name_va)
    struct.pack_into("<Q", buf, _RESOURCE_OFFSETS["parent"], parent)
    return bytes(buf)


def _dump_with(*placements: tuple[int, bytes]) -> _StubDump:
    """A dump carrying the two name strings and each ``(phys, bytes)`` given."""
    buf = bytearray(_DUMP_SIZE)
    buf[_PCI_MEM_PHYS : _PCI_MEM_PHYS + 8] = b"PCI mem\x00"
    buf[_PCI_IO_PHYS : _PCI_IO_PHYS + 8] = b"PCI IO\x00\x00"
    for phys, payload in placements:
        buf[phys : phys + len(payload)] = payload
    return _StubDump(data=bytes(buf))


def _the_root(parent: int = 0) -> bytes:
    return _resource_bytes(
        start=0, end=_MAX_PHYS, name_va=_PCI_MEM_PHYS + _DELTA, parent=parent,
    )


def _the_io_root() -> bytes:
    """``ioport_resource``: the decoy that shares every test but the last two."""
    return _resource_bytes(
        start=0, end=0xFFFF, name_va=_PCI_IO_PHYS + _DELTA,
    )


def _corroborated_iomem(
    dump: _StubDump, symbols: dict[str, int] | None,
) -> tuple[int | None, str]:
    """Drive the whole `iomem_resource` recovery, scan plus corroboration."""
    with patch("pakunoda.data_symbols._IOMEM_SCAN_RADIUS", _RADIUS):
        return _recover_iomem_resource(
            dump, X86_64Arch(), _INIT_TASK_PHYS,
            image_delta=_DELTA,
            btf_table=_resource_btf(),
            va_to_phys=_va_to_phys,
            image_window=(_DELTA, _DELTA + _DUMP_SIZE),
            symbols=symbols,
            # Identity, so the symbol table's value is already in the runtime
            # frame the scan answers in and the two are comparable at all.
            reshift=lambda va: va,
        )


def _scan(dump: _StubDump, btf_table: BTFTypeTable) -> DerivationSource:
    with patch("pakunoda.data_symbols._IOMEM_SCAN_RADIUS", _RADIUS):
        return _scan_for_iomem_resource(
            dump, X86_64Arch(), _INIT_TASK_PHYS,
            image_delta=_DELTA,
            btf_table=btf_table,
            va_to_phys=_va_to_phys,
        )


# ── _is_all_ones ─────────────────────────────────────────────────────────────


class TestIsAllOnes:
    """The shape of a maximum-address bound, told apart from every other value."""

    @pytest.mark.parametrize(
        "value", [0x1, 0x3, 0xFFFF, (1 << 32) - 1, _MAX_PHYS, (1 << 64) - 1],
    )
    def test_accepts_an_unbroken_run_of_ones(self, value: int) -> None:
        assert _is_all_ones(value)

    @pytest.mark.parametrize("value", [0, 2, 0x1000, 0xFFFE, 0x1_0000_0000])
    def test_rejects_everything_else(self, value: int) -> None:
        assert not _is_all_ones(value)

    def test_the_all_ones_64_bit_case_does_not_overflow(self) -> None:
        """``-1`` is how ``kernel/resource.c`` initialises the bound.

        A port that never narrows it keeps that value, so the 64-bit all-ones
        case is a real reading rather than a corner. Written as a mask test
        precisely so it does not have to construct ``1 << 64`` to answer.
        """
        assert _is_all_ones((1 << 64) - 1)


# ── _recover_hardware_anchor_table ───────────────────────────────────────────


def _anchor(
    *, table_symbol: str | None, table_phys: int | None, provenance: str,
) -> AnchorResult:
    return AnchorResult(
        arch="x86_64", text_base=0xFFFF_FFFF_8100_0000, text_base_phys=None,
        kaslr_slide=0, confidence=1.0, evidence=(), provenance=provenance,
        table_symbol=table_symbol, table_phys=table_phys,
    )


def _recover(
    anchor: AnchorResult | None,
    *,
    symbol: str = "idt_table",
    va_to_phys: Callable[[int], int | None] = _va_to_phys,
) -> DerivationSource:
    return _recover_hardware_anchor_table(
        symbol, anchor, X86_64Arch(),
        image_delta=_DELTA,
        va_to_phys=va_to_phys,
    )


class TestHardwareAnchorTable:
    """Publishing the carved table's own address, or saying why not."""

    def test_a_carved_idt_yields_its_virtual_address(self) -> None:
        source = _recover(
            _anchor(
                table_symbol="idt_table", table_phys=0x3000,
                provenance="hardware_anchor:x86_64_idt",
            ),
        )
        assert source.va == 0x3000 + _DELTA
        assert source.silence == ""

    def test_no_carve_is_an_abstention_that_names_itself(self) -> None:
        """The common case on a dump whose kallsyms already supplied a slide.

        The sweep is gated on the run holding no KASLR slide, so most runs
        never carve at all. Saying so is what keeps the backstop from filing
        `UNEXPLAINED_ABSENCE_WARNING` against a symbol that was simply not
        looked for.
        """
        source = _recover(None)
        assert source.va is None
        assert source.silence == HARDWARE_ANCHOR_NOT_CARVED_SILENCE

    def test_an_unnamed_table_is_refused_by_name(self) -> None:
        """What aarch64 produces: a real carve of a table with no symbol.

        The refusal names the provenance rather than claiming the IDT was
        looked for and missed, because on aarch64 it never could be.
        """
        source = _recover(
            _anchor(
                table_symbol=None, table_phys=0x9_0000,
                provenance="hardware_anchor:aarch64_vbar",
            ),
        )
        assert source.va is None
        assert "aarch64_vbar" in source.silence
        assert "idt_table" in source.silence

    def test_an_address_that_does_not_round_trip_is_refused(self) -> None:
        """The gate that stops a physical offset reaching a profile as a VA.

        Adding the image delta is arithmetic, not evidence. Translating the
        result back through the same `VirtualTranslator` every other recovery
        uses has to return the page the 256 gates were actually read from, and
        a translator that answers differently means the two frames disagree
        about where the kernel image is.
        """
        source = _recover(
            _anchor(
                table_symbol="idt_table", table_phys=0x3000,
                provenance="hardware_anchor:x86_64_idt",
            ),
            va_to_phys=lambda _va: 0x4000,
        )
        assert source.va is None
        assert "0x4000" in source.silence

    def test_an_untranslatable_address_is_refused(self) -> None:
        """None from the translator is a decline, not a zero."""
        source = _recover(
            _anchor(
                table_symbol="idt_table", table_phys=0x3000,
                provenance="hardware_anchor:x86_64_idt",
            ),
            va_to_phys=lambda _va: None,
        )
        assert source.va is None
        assert "nothing" in source.silence

    def test_the_coarse_kaslr_slide_is_never_used(self) -> None:
        """Measured: on ``memory.vmem`` it overstates the true slide by 0x1200000.

        `AnchorResult.kaslr_slide` is the lowest IDT handler rounded down to
        the KASLR alignment, and the lowest handler is not ``_stext``. The
        image delta is exact where that is a bound, so a result carrying an
        obviously wrong slide must still produce the right address.
        """
        anchor = AnchorResult(
            arch="x86_64", text_base=0xFFFF_FFFF_8AA0_0000, text_base_phys=None,
            kaslr_slide=0x9A0_0000, confidence=1.0, evidence=(),
            provenance="hardware_anchor:x86_64_idt",
            table_symbol="idt_table", table_phys=0x3000,
        )
        assert _recover(anchor).va == 0x3000 + _DELTA


# ── _iomem_field_offsets ─────────────────────────────────────────────────────


class TestIomemFieldOffsets:
    """Four members, and a named silence for each one BTF cannot describe."""

    def test_resolves_the_four_the_root_test_reads(self) -> None:
        offsets = _iomem_field_offsets(_resource_btf())[0]
        assert offsets == {"start": 0, "end": 8, "name": 16, "parent": 40}

    @pytest.mark.parametrize("dropped", ["start", "end", "name", "parent"])
    def test_a_missing_member_is_named_in_the_silence(self, dropped: str) -> None:
        offsets, silence = _iomem_field_offsets(_resource_btf_missing(dropped))
        assert offsets is None
        assert dropped in silence

    def test_every_missing_member_is_listed_at_once(self) -> None:
        """A pre-BTF kernel describes none of them, and hears all four."""
        _, silence = _iomem_field_offsets(BTFTypeTable([
            BTFType(id=0, kind=BTFKind.VOID, name="", size=0, members=[]),
        ]))
        assert "start/end/name/parent" in silence


# ── _scan_for_iomem_resource ─────────────────────────────────────────────────


class TestScanForIomemResource:
    """Identifying the root of the I/O memory tree by what only a root holds."""

    def test_finds_the_root(self) -> None:
        dump = _dump_with((0x1100, _the_root()))
        assert _scan(dump, _resource_btf()).va == 0x1100 + _DELTA

    def test_ioport_resource_does_not_win(self) -> None:
        """The one decoy that is also a root, sixty-four bytes away in ``.data``.

        It shares ``start == 0`` and a NULL parent with the answer and differs
        only in its bound (0xffff) and its name ("PCI IO"). Measured adjacent
        to `iomem_resource` on ``memory.vmem``, with their name strings eight
        bytes apart in the same pool -- so this is the layout the scan actually
        meets, not a constructed worst case.
        """
        dump = _dump_with((0x1100, _the_root()), (0x1140, _the_io_root()))
        assert _scan(dump, _resource_btf()).va == 0x1100 + _DELTA

    def test_a_child_node_is_rejected_on_its_parent(self) -> None:
        """A child can carry the root's bound and even its name; it has a parent.

        This is the failure the whole scan exists to avoid: publishing a child
        under the root's name makes ``linux.iomem`` print one device's window
        as the entire physical address space.
        """
        dump = _dump_with((0x1100, _the_root(parent=0x1100 + _DELTA)))
        source = _scan(dump, _resource_btf())
        assert source.va is None
        assert "NULL parent" in source.silence

    def test_a_non_maximal_bound_is_rejected(self) -> None:
        dump = _dump_with((0x1100, _resource_bytes(
            start=0, end=0xFFF, name_va=_PCI_MEM_PHYS + _DELTA,
        )))
        assert _scan(dump, _resource_btf()).va is None

    def test_a_nonzero_start_is_rejected(self) -> None:
        dump = _dump_with((0x1100, _resource_bytes(
            start=0x1000, end=_MAX_PHYS, name_va=_PCI_MEM_PHYS + _DELTA,
        )))
        assert _scan(dump, _resource_btf()).va is None

    def test_the_wrong_name_is_rejected(self) -> None:
        """Every other test passes; only the string differs."""
        dump = _dump_with((0x1100, _resource_bytes(
            start=0, end=_MAX_PHYS, name_va=_PCI_IO_PHYS + _DELTA,
        )))
        assert _scan(dump, _resource_btf()).va is None

    def test_an_unresolvable_name_pointer_is_rejected(self) -> None:
        dump = _dump_with((0x1100, _resource_bytes(
            start=0, end=_MAX_PHYS, name_va=0xFFFF_0000_0000_0000,
        )))
        assert _scan(dump, _resource_btf()).va is None

    def test_a_null_name_pointer_is_rejected(self) -> None:
        dump = _dump_with((0x1100, _resource_bytes(
            start=0, end=_MAX_PHYS, name_va=0,
        )))
        assert _scan(dump, _resource_btf()).va is None

    def test_two_roots_are_refused_rather_than_ranked(self) -> None:
        """There is one root; a second match means the test is not decisive.

        Preferring the one nearer ``init_task`` would publish a proximity guess
        under a static symbol's name, which is the defect the whole module is
        organised against.
        """
        dump = _dump_with((0x1100, _the_root()), (0x1180, _the_root()))
        source = _scan(dump, _resource_btf())
        assert source.va is None
        assert "0x1100" in source.silence
        assert "0x1180" in source.silence

    def test_an_empty_window_says_what_it_looked_for(self) -> None:
        source = _scan(_dump_with(), _resource_btf())
        assert source.va is None
        assert "PCI mem" in source.silence

    def test_no_btf_is_a_named_silence(self) -> None:
        source = _scan(_dump_with((0x1100, _the_root())),
                       _resource_btf_missing("parent"))
        assert source.va is None
        assert "BTF does not describe" in source.silence

    def test_an_implausible_field_width_is_refused(self) -> None:
        """``resource_size_t`` is 4 or 8 bytes; the scan learns which from BTF.

        It reads the width as the distance from ``start`` to ``end``, which is
        exact on every release. A layout where that distance is neither is one
        this scan has no right to interpret, and guessing 8 there would read
        two fields as one.
        """
        source = _scan(_dump_with((0x1100, _the_root())),
                       _resource_btf(end=12))
        assert source.va is None
        assert "resource_size_t is 4 or 8 bytes" in source.silence

    def test_an_unreadable_window_says_so(self) -> None:
        """Distinct from a window that was read and held nothing."""
        source = _scan(_StubDump(data=b"\x00" * 0x10), _resource_btf())
        assert source.va is None
        assert "could not be read from the dump" in source.silence

    def test_an_unreadable_name_string_is_rejected(self) -> None:
        """The name pointer translates and the read then fails.

        Distinct from a pointer that does not translate: here the translator
        answers with an address the dump cannot serve, which is what a stale
        pointer into a page the capture missed looks like. Without this the
        `except` around the label read was the one rejection path in the loop
        no test entered.
        """
        dump = _dump_with((0x1100, _resource_bytes(
            start=0, end=_MAX_PHYS, name_va=_DUMP_SIZE - 2 + _DELTA,
        )))
        assert _scan(dump, _resource_btf()).va is None

    def test_a_32_bit_bound_is_accepted(self) -> None:
        """A kernel whose ``resource_size_t`` is four bytes still has a root.

        The floor is 32 bits of ones, which is exactly what an i386 kernel
        without PAE holds -- and still rejects ``ioport_resource``'s 0xffff.
        """
        offsets = {**_RESOURCE_OFFSETS, "end": 4, "name": 8, "parent": 20}
        buf = bytearray(32)
        struct.pack_into("<I", buf, 0, 0)
        struct.pack_into("<I", buf, 4, 0xFFFF_FFFF)
        struct.pack_into("<Q", buf, 8, _PCI_MEM_PHYS + _DELTA)
        dump = _dump_with((0x1100, bytes(buf)))
        source = _scan(dump, _table_for(offsets))
        assert source.va == 0x1100 + _DELTA


# ── _adopt_recovered ─────────────────────────────────────────────────────────


class TestAdoptRecovered:
    """One consumption of the ``(recovered, refusals)`` pair both recoveries return."""

    def test_recovered_addresses_are_de_shifted(self) -> None:
        synthesized: dict[str, int] = {}
        _adopt_recovered(
            {"sys_call_table": 0x1_0000}, {},
            de_shift=lambda va: va - 0x1000,
            synthesized=synthesized,
            reporter=_RefusalReporter(),
        )
        assert synthesized == {"sys_call_table": 0xF000}

    def test_refusals_reach_the_reporter(self) -> None:
        sink: dict[str, str] = {}
        _adopt_recovered(
            {}, {"sys_call_table": "because"},
            de_shift=lambda va: va,
            synthesized={},
            reporter=_RefusalReporter(refusal_sink=sink),
        )
        assert sink == {"sys_call_table": "because"}


# ── the wiring, driven through the public function ───────────────────────────


class TestTheThreeReachTheCaller:
    """Whatever else happens, none of the three may go missing in silence."""

    @staticmethod
    def _refusals(symbols: dict[str, int] | None) -> dict[str, str]:
        from pakunoda.init_task import InitTaskResult
        refusals: dict[str, str] = {}
        synthesize_data_symbols(
            _StubDump(data=b"\x00" * 0x2000),
            X86_64Arch(),
            InitTaskResult(va=_DELTA + 0x1000, phys=0x1000, va_to_pa_delta=_DELTA),
            0,
            BTFTypeTable([
                BTFType(id=0, kind=BTFKind.VOID, name="", size=0, members=[]),
            ]),
            refusal_sink=refusals,
            symbols=symbols,
        )
        return refusals

    @pytest.mark.parametrize(
        "symbol", ["idt_table", "iomem_resource", "sys_call_table"],
    )
    def test_each_has_a_reason_of_its_own(self, symbol: str) -> None:
        """The backstop is a defect report; none of the three may trip it.

        `UNEXPLAINED_ABSENCE_WARNING` means a precondition declined without
        naming itself, so seeing it here would say this module gained a symbol
        and not the refusal that explains its absence.
        """
        refusals = self._refusals({"init_task": 0xFFFF_FFFF_8100_0000})
        assert symbol in refusals
        assert refusals[symbol] != UNEXPLAINED_ABSENCE_WARNING.format(symbol)

    @pytest.mark.parametrize(
        "symbol", ["idt_table", "iomem_resource", "sys_call_table"],
    )
    def test_each_has_a_reason_without_a_symbol_table_too(
        self, symbol: str,
    ) -> None:
        refusals = self._refusals(None)
        assert symbol in refusals
        assert refusals[symbol] != UNEXPLAINED_ABSENCE_WARNING.format(symbol)

    def test_the_array_recovery_is_actually_wired(self) -> None:
        """`recover_array_symbols` shipped tested and unwired; this pins the call.

        The refusal text is the evidence that the recovery ran and declined
        rather than that nothing asked for it: without a symbol table it says
        "was not attempted", which is a sentence only the fingerprint branch
        produces.
        """
        refusals = self._refusals(None)
        for symbol in ARRAY_SIGNATURE_SYMBOLS:
            assert "was not attempted" in refusals[symbol]

    def test_no_hardware_anchor_reports_the_abstention(self) -> None:
        """No anchor is passed here, which is the production default."""
        refusals = self._refusals({"init_task": 0xFFFF_FFFF_8100_0000})
        for symbol in HARDWARE_ANCHOR_SYMBOLS:
            assert HARDWARE_ANCHOR_NOT_CARVED_SILENCE in refusals[symbol]

    def test_a_carved_anchor_publishes_the_table(self) -> None:
        """End to end through the public function, with the anchor supplied.

        The address is checked rather than merely its presence: the conversion
        crosses two frames (physical to virtual, then runtime to link) and a
        sign error in either would still produce a plausible-looking symbol.
        """
        from pakunoda.init_task import InitTaskResult
        delta = 0xFFFF_FFFF_8000_0000
        produced = synthesize_data_symbols(
            _StubDump(data=b"\x00" * 0x2000),
            X86_64Arch(),
            InitTaskResult(va=delta + 0x1000, phys=0x1000, va_to_pa_delta=delta),
            0,
            BTFTypeTable([
                BTFType(id=0, kind=BTFKind.VOID, name="", size=0, members=[]),
            ]),
            hardware_anchor=_anchor(
                table_symbol="idt_table", table_phys=0x1500,
                provenance="hardware_anchor:x86_64_idt",
            ),
        )
        assert produced["idt_table"] == 0x1500 + delta

    def test_two_derivations_that_disagree_are_refused_loudly(self) -> None:
        """No tie-break: a disagreement is a defect signal, not a ranking."""
        source, refusal = _corroborated_iomem(
            _dump_with((0x1100, _the_root())),
            {"iomem_resource": 0x1180 + _DELTA},
        )
        assert source is None
        assert "do not agree" in refusal

    def test_the_two_iomem_derivations_agreeing_publishes_the_symbol(self) -> None:
        """The success arm of the corroboration, which nothing else reaches.

        Every other `iomem_resource` test drives `_scan_for_iomem_resource` in
        isolation, so the scan is well covered and the *publication* above it
        was only ever seen on its refusal arm -- the asymmetry `idt_table`
        does not have. Here the scan and the symbol table are made to agree,
        which is the only way an address reaches the returned dict.
        """
        agreed = 0x1100 + _DELTA
        source, refusal = _corroborated_iomem(
            _dump_with((0x1100, _the_root())), {"iomem_resource": agreed},
        )
        assert refusal == ""
        assert source == agreed

    def test_one_iomem_derivation_alone_is_refused(self) -> None:
        """The corroboration rule, not merely the scan, decides publication.

        Without this, an implementation that published the scan's answer
        directly would pass every other test in this file.
        """
        source, refusal = _corroborated_iomem(
            _dump_with((0x1100, _the_root())), None,
        )
        assert source is None
        assert "only one of its 2 independent derivations answered" in refusal

    def test_the_hardware_refusal_uses_its_own_sentence(self) -> None:
        """`HARDWARE_TABLE_WITHHELD_WARNING`, not the static-global default.

        The `withheld=` parameter exists so a carve that never ran is reported
        as an abstention rather than as "was withheld, not merely absent" --
        a claim that the tool had something and declined it. Nothing asserted
        on the composed sentence, so reverting the argument to the default
        passed the whole suite: this is the test that stops that.
        """
        refusals = self._refusals({"init_task": 0xFFFF_FFFF_8100_0000})
        assert refusals["idt_table"].startswith(
            "'idt_table' was not recovered from hardware geometry:",
        )
        assert "was withheld, not merely absent" not in refusals["idt_table"]

    def test_all_three_are_advertised(self) -> None:
        """The set the caller gates on has to carry them, or nothing runs."""
        assert {"idt_table", "iomem_resource", "sys_call_table"} <= (
            SYNTHESIZABLE_SYMBOLS
        )
