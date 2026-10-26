"""Tests for recovering function-pointer tables by their contents.

The mechanism these pin down replaced nothing -- before it, `socket_file_ops`
was simply absent on every ``CONFIG_KALLSYMS_ALL=n`` kernel and Volatility's
``sockstat`` aborted with ``Unknown symbol``. What the tests guard is the
discipline around it: the search is bounded by ``_etext`` and never runs over
the whole dump, a member the kernel does not export leaves the signature rather
than failing it, and a signature that matches twice has identified nothing and
must abstain instead of picking the lower address.

The dumps here are real `MemoryDump` instances over temporary RAW files rather
than stubs, because `scan_pattern`'s clipping of a scan region to the dump's
own physical ranges is part of what is being tested.

The array half guards one defect the struct half cannot have: ``sys_call_table``
is numbered differently by each ABI, and both layouts resolve on a pre-4.17
kernel where the handlers are spelled bare ``sys_read``. Picking the layout by
which one resolves more names would pick by coin toss there, so the tests below
plant an x86_64-numbered array against a symbol table that satisfies both rows
and require the aarch64 row to contribute nothing.
"""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
from pakunoda.recovery.fingerprints import (
    _MAX_ANCHOR_HITS,
    ARRAY_SIGNATURE_SYMBOLS,
    ARRAY_SIGNATURES,
    EXPECT_NULL,
    SYS_CALL_TABLE_AARCH64,
    SYS_CALL_TABLE_X86_64,
    TABLE_SEARCH_SPAN,
    TABLE_SIGNATURES,
    X86_64_NATIVE_ONLY_SLOTS,
    ArraySignature,
    EntrySignature,
    MemberSignature,
    SiblingDiscriminator,
    TableSignature,
    _resolve_entries,
    recover_array_symbols,
    recover_table_symbols,
)

if TYPE_CHECKING:
    from pathlib import Path

# ---------------------------------------------------------------------------
# Synthetic address space
# ---------------------------------------------------------------------------

#: Kernel-image VA-to-PA delta. Every VA below is this plus a small physical
#: address, so the window's linearity check passes the way it does on a real
#: kernel image.
_DELTA = 0xFFFF_FFFF_8000_0000

_ETEXT_PHYS = 0x1000
_TABLE_PHYS = 0x2000
_DECOY_PHYS = 0x3000
_DUMP_SIZE = 0x8000

#: Where the functions the table points at pretend to live. Only their values
#: matter -- nothing ever reads them.
_FN_BASE_VA = _DELTA + 0x100

_PTR = 8


def _va(phys: int) -> int:
    """Return the kernel VA the synthetic image maps *phys* at."""
    return _DELTA + phys


def _va_to_phys(va: int) -> int | None:
    """Translate through the synthetic image mapping."""
    phys = va - _DELTA
    return phys if phys >= 0 else None


def _fn_va(index: int) -> int:
    """Return the VA of the *index*-th pretend function."""
    return _FN_BASE_VA + index * 0x40


# Six members is the default acceptance threshold, so the fixture signature
# carries exactly enough that a single drop-out tips it below and the abstain
# path can be reached without a second fixture.
_MEMBERS = ("alpha", "bravo", "charlie", "delta", "echo", "foxtrot")

_SIGNATURE = TableSignature(
    symbol="fixture_ops",
    struct_type="fixture_operations",
    members=(
        MemberSignature("alpha", ("fn_alpha",), is_anchor=True),
        MemberSignature("bravo", ("fn_bravo",)),
        MemberSignature("charlie", ("fn_charlie",)),
        MemberSignature("delta", ("fn_delta",)),
        MemberSignature("echo", ("fn_echo",)),
        MemberSignature("foxtrot", ("fn_foxtrot",)),
    ),
)


def _btf_table(members: tuple[str, ...] = _MEMBERS) -> BTFTypeTable:
    """Build a BTF table describing ``fixture_operations`` with *members*."""
    void = BTFType(id=0, kind=BTFKind.VOID, name="", size=0, members=[])
    struct = BTFType(
        id=1,
        kind=BTFKind.STRUCT,
        name="fixture_operations",
        size=len(members) * _PTR,
        members=[
            BTFMember(name=name, type_id=0, bit_offset=index * _PTR * 8)
            for index, name in enumerate(members)
        ],
    )
    return BTFTypeTable([void, struct])


def _symbols(members: tuple[str, ...] = _MEMBERS) -> dict[str, int]:
    """Link-frame symbol table: ``_etext`` plus one address per member."""
    symbols = {"_etext": _va(_ETEXT_PHYS)}
    for index, name in enumerate(_MEMBERS):
        if name in members:
            symbols[f"fn_{name}"] = _fn_va(index)
    return symbols


def _table_bytes(members: tuple[str, ...] = _MEMBERS) -> bytes:
    """Pack the pointer table a matching instance of the struct would hold."""
    return b"".join(
        struct.pack("<Q", _fn_va(index) if name in members else 0)
        for index, name in enumerate(_MEMBERS)
    )


def _write_dump(tmp_path: Path, *tables: tuple[int, bytes]) -> Path:
    """Write a RAW dump with each ``(phys, payload)`` placed at its address."""
    image = bytearray(_DUMP_SIZE)
    for phys, payload in tables:
        image[phys : phys + len(payload)] = payload
    path = tmp_path / "synthetic.raw"
    path.write_bytes(bytes(image))
    return path


def _recover(
    path: Path,
    *,
    symbols: dict[str, int],
    btf_table: BTFTypeTable | None = None,
    kaslr_shift: int = 0,
    signature: TableSignature = _SIGNATURE,
    va_to_phys: object = None,
) -> tuple[dict[str, int], dict[str, str]]:
    """Run the recovery over *path* with the fixture's defaults."""
    arch = X86_64Arch()
    with MemoryDump(path) as dump:
        return recover_table_symbols(
            dump,
            arch,
            symbols=symbols,
            kaslr_shift=kaslr_shift,
            btf_table=btf_table if btf_table is not None else _btf_table(),
            va_to_phys=va_to_phys or _va_to_phys,  # type: ignore[arg-type]
            signatures=[signature],
        )


class TestRecovery:
    """The happy paths: a unique table, found and reported in the right frame."""

    def test_recovers_table_at_its_base(self, tmp_path: Path) -> None:
        path = _write_dump(tmp_path, (_TABLE_PHYS, _table_bytes()))
        recovered, refusals = _recover(path, symbols=_symbols())
        assert recovered == {"fixture_ops": _va(_TABLE_PHYS)}
        assert refusals == {}

    def test_anchor_offset_is_subtracted_not_added(self, tmp_path: Path) -> None:
        """The anchor is member 0 here; a non-zero one must still land on the base."""
        signature = TableSignature(
            symbol="fixture_ops",
            struct_type="fixture_operations",
            members=(
                MemberSignature("alpha", ("fn_alpha",)),
                MemberSignature("bravo", ("fn_bravo",)),
                MemberSignature("charlie", ("fn_charlie",), is_anchor=True),
                MemberSignature("delta", ("fn_delta",)),
                MemberSignature("echo", ("fn_echo",)),
                MemberSignature("foxtrot", ("fn_foxtrot",)),
            ),
        )
        path = _write_dump(tmp_path, (_TABLE_PHYS, _table_bytes()))
        recovered, _ = _recover(path, symbols=_symbols(), signature=signature)
        assert recovered == {"fixture_ops": _va(_TABLE_PHYS)}

    def test_returns_runtime_va_from_deshifted_symbols(self, tmp_path: Path) -> None:
        """Symbols arrive de-shifted; the dump holds runtime addresses."""
        shift = 0x1000
        payload = b"".join(
            struct.pack("<Q", _fn_va(index) + shift) for index, _ in enumerate(_MEMBERS)
        )
        # The window is bounded by the *runtime* _etext, so plant the table
        # above it in the runtime frame.
        path = _write_dump(tmp_path, (_TABLE_PHYS + shift, payload))
        recovered, refusals = _recover(
            path,
            symbols=_symbols(),
            kaslr_shift=shift,
        )
        assert refusals == {}
        assert recovered == {"fixture_ops": _va(_TABLE_PHYS + shift)}

    def test_null_members_count_as_agreement(self, tmp_path: Path) -> None:
        """A table whose evidence is mostly emptiness still resolves."""
        signature = TableSignature(
            symbol="fixture_ops",
            struct_type="fixture_operations",
            members=(
                MemberSignature("alpha", ("fn_alpha",), is_anchor=True),
                *(MemberSignature(name, EXPECT_NULL) for name in _MEMBERS[1:]),
            ),
        )
        path = _write_dump(tmp_path, (_TABLE_PHYS, _table_bytes(("alpha",))))
        recovered, refusals = _recover(path, symbols=_symbols(), signature=signature)
        assert refusals == {}
        assert recovered == {"fixture_ops": _va(_TABLE_PHYS)}


class TestDropOut:
    """Version tolerance: a member that resolves to nothing leaves the signature."""

    def test_missing_symbol_drops_its_member(self, tmp_path: Path) -> None:
        """The kernel did not export ``fn_foxtrot``; the other five still match."""
        present = _MEMBERS[:-1]
        signature = TableSignature(
            symbol="fixture_ops",
            struct_type="fixture_operations",
            members=_SIGNATURE.members,
            min_agreeing=5,
        )
        path = _write_dump(tmp_path, (_TABLE_PHYS, _table_bytes(present)))
        recovered, _ = _recover(
            path,
            symbols=_symbols(present),
            signature=signature,
        )
        assert recovered == {"fixture_ops": _va(_TABLE_PHYS)}

    def test_member_absent_from_btf_drops_out(self, tmp_path: Path) -> None:
        """BTF describing five of six members must not shift the other five."""
        path = _write_dump(tmp_path, (_TABLE_PHYS, _table_bytes()))
        signature = TableSignature(
            symbol="fixture_ops",
            struct_type="fixture_operations",
            members=_SIGNATURE.members,
            min_agreeing=5,
        )
        # Dropping the LAST member keeps every surviving member's offset, which
        # is what makes this a drop-out rather than a re-layout.
        recovered, _ = _recover(
            path,
            symbols=_symbols(),
            btf_table=_btf_table(_MEMBERS[:-1]),
            signature=signature,
        )
        assert recovered == {"fixture_ops": _va(_TABLE_PHYS)}


class TestAbstention:
    """Every path that declines, and the reason each one gives."""

    def test_too_few_members_resolve(self, tmp_path: Path) -> None:
        path = _write_dump(tmp_path, (_TABLE_PHYS, _table_bytes()))
        recovered, refusals = _recover(path, symbols=_symbols(_MEMBERS[:3]))
        assert recovered == {}
        assert "was not looked for" in refusals["fixture_ops"]
        assert "3 of its 6 signature members" in refusals["fixture_ops"]

    def test_without_etext_nothing_is_searched(self, tmp_path: Path) -> None:
        """No lower bound means the only alternative is a whole-dump scan."""
        symbols = _symbols()
        del symbols["_etext"]
        path = _write_dump(tmp_path, (_TABLE_PHYS, _table_bytes()))
        recovered, refusals = _recover(path, symbols=symbols)
        assert recovered == {}
        assert "'_etext' is absent" in refusals["fixture_ops"]

    def test_non_linear_window_is_refused(self, tmp_path: Path) -> None:
        """A window a page-table walk stitched together breaks `va_of`."""

        def scrambled(va: int) -> int | None:
            phys = va - _DELTA
            return None if phys < 0 else phys % 0x10000

        path = _write_dump(tmp_path, (_TABLE_PHYS, _table_bytes()))
        recovered, refusals = _recover(
            path,
            symbols=_symbols(),
            va_to_phys=scrambled,
        )
        assert recovered == {}
        assert "not a linear image" in refusals["fixture_ops"]

    def test_two_matching_tables_are_ambiguous(self, tmp_path: Path) -> None:
        """A signature that matches twice has identified nothing."""
        path = _write_dump(
            tmp_path,
            (_TABLE_PHYS, _table_bytes()),
            (_DECOY_PHYS, _table_bytes()),
        )
        recovered, refusals = _recover(path, symbols=_symbols())
        assert recovered == {}
        assert "2 distinct candidates" in refusals["fixture_ops"]

    def test_table_below_etext_is_out_of_bounds(self, tmp_path: Path) -> None:
        """The bound is ``_etext``, so text-resident matches are never seen.

        Asserted on the phrase unique to the no-match message rather than on
        the "was withheld" both refusals share: the failure being pinned is
        that the table was never *seen*, and an assertion that also passes for
        an ambiguity verdict would not notice the difference.
        """
        path = _write_dump(tmp_path, (_ETEXT_PHYS - 0x800, _table_bytes()))
        recovered, refusals = _recover(path, symbols=_symbols())
        assert recovered == {}
        assert "searched for across" in refusals["fixture_ops"]
        assert "distinct candidates" not in refusals["fixture_ops"]

    def test_window_running_off_the_mapped_range_is_refused(self, tmp_path: Path) -> None:
        """A window whose far end does not translate cannot be scanned.

        Distinct from the scrambled case below it: there both ends translate
        and the span is wrong, here the end does not translate at all. A dump
        truncated mid-image hits this one.
        """

        def bounded(va: int) -> int | None:
            phys = va - _DELTA
            return phys if 0 <= phys < _DUMP_SIZE else None

        path = _write_dump(tmp_path, (_TABLE_PHYS, _table_bytes()))
        recovered, refusals = _recover(
            path,
            symbols=_symbols(),
            va_to_phys=bounded,
        )
        assert recovered == {}
        assert "not a linear image" in refusals["fixture_ops"]

    def test_saturating_the_hit_cap_is_inconclusive(self, tmp_path: Path) -> None:
        """An anchor that is not a rare value has not identified anything.

        The real table is present and would score perfectly, but once the
        anchor address appears everywhere the search is no longer evidence of
        anything, so it declines rather than scoring the first sixty-four.
        """
        flood = struct.pack("<Q", _fn_va(0)) * (_MAX_ANCHOR_HITS + 1)
        path = _write_dump(
            tmp_path,
            (_TABLE_PHYS, _table_bytes()),
            (_DECOY_PHYS, flood),
        )
        recovered, refusals = _recover(path, symbols=_symbols())
        assert recovered == {}
        assert "searched for across" in refusals["fixture_ops"]

    def test_bare_anchor_without_its_table_is_rejected(self, tmp_path: Path) -> None:
        """A lone copy of the anchor address -- a kallsyms address array, say --
        must not outvote the real table, nor make the answer ambiguous."""
        stray = struct.pack("<Q", _fn_va(0)) + b"\xee" * 40
        path = _write_dump(
            tmp_path,
            (_TABLE_PHYS, _table_bytes()),
            (_DECOY_PHYS, stray),
        )
        recovered, refusals = _recover(path, symbols=_symbols())
        assert refusals == {}
        assert recovered == {"fixture_ops": _va(_TABLE_PHYS)}


class TestSignatureDefinitions:
    """Constraints on the shipped data, checked where they are cheap to check."""

    def test_null_member_cannot_anchor(self) -> None:
        """Packing eight zero bytes would find every empty slot in the window."""
        with pytest.raises(ValueError, match="NULL member cannot be an anchor"):
            TableSignature(
                symbol="bad",
                struct_type="whatever",
                members=(MemberSignature("field", EXPECT_NULL, is_anchor=True),),
            )

    @pytest.mark.parametrize("signature", TABLE_SIGNATURES, ids=lambda s: s.symbol)
    def test_shipped_signature_is_usable(self, signature: TableSignature) -> None:
        assert any(m.is_anchor for m in signature.members), "no anchor to search on"
        assert signature.min_agreeing <= len(signature.members)
        assert signature.min_agreeing >= 2, "one member is not a fingerprint"

    def test_search_span_is_bounded(self) -> None:
        """A span this side of the dump is what keeps the scan at ~0.03 s."""
        assert 0 < TABLE_SEARCH_SPAN <= 128 * 1024 * 1024


# ---------------------------------------------------------------------------
# Pointer arrays: sys_call_table
# ---------------------------------------------------------------------------

#: Every handler either ABI row names, keyed by its bare pre-4.17 spelling.
#:
#: Keyed by name rather than by index on purpose: ``read`` is entry 0 on x86_64
#: and entry 63 on aarch64, and a fixture that gave one function two addresses
#: would make the bare-spelling collision below untestable.
_HANDLERS = tuple(sorted({entry.symbols[-1] for sig in ARRAY_SIGNATURES for entry in sig.entries}))

#: Wide enough for aarch64's highest modelled index (226) at eight bytes each.
_ARRAY_PHYS = 0x2000
_ARRAY_DECOY_PHYS = 0x4000

_WRAPPED, _BARE = 0, -1


def _handler_va(bare_name: str) -> int:
    """Return the pretend VA of one syscall handler. Nothing ever reads it."""
    return _FN_BASE_VA + _HANDLERS.index(bare_name) * 0x40


def _abi_symbols(
    signature: ArraySignature,
    *,
    spelling: int = _WRAPPED,
    drop: frozenset[int] = frozenset(),
) -> dict[str, int]:
    """Link-frame symbols for the handlers *signature* names, minus *drop*."""
    symbols = {"_etext": _va(_ETEXT_PHYS)}
    for entry in signature.entries:
        if entry.index not in drop:
            symbols[entry.symbols[spelling]] = _handler_va(entry.symbols[_BARE])
    return symbols


def _abi_array_bytes(
    signature: ArraySignature,
    *,
    drop: frozenset[int] = frozenset(),
) -> bytes:
    """Pack the pointer array a kernel using *signature*'s numbering would hold."""
    words = [0] * (max(entry.index for entry in signature.entries) + 1)
    for entry in signature.entries:
        if entry.index not in drop:
            words[entry.index] = _handler_va(entry.symbols[_BARE])
    return b"".join(struct.pack("<Q", word) for word in words)


def _recover_array(
    path: Path,
    *,
    symbols: dict[str, int],
    kaslr_shift: int = 0,
    signatures: tuple[ArraySignature, ...] = ARRAY_SIGNATURES,
    va_to_phys: object = None,
) -> tuple[dict[str, int], dict[str, str]]:
    """Run the array recovery over *path* with the fixture's defaults."""
    arch = X86_64Arch()
    with MemoryDump(path) as dump:
        return recover_array_symbols(
            dump,
            arch,
            symbols=symbols,
            kaslr_shift=kaslr_shift,
            va_to_phys=va_to_phys or _va_to_phys,  # type: ignore[arg-type]
            signatures=signatures,
        )


class TestArrayRecovery:
    """A pointer array identified by what its ABI indices hold."""

    def test_recovers_syscall_table_at_its_base(self, tmp_path: Path) -> None:
        path = _write_dump(
            tmp_path,
            (_ARRAY_PHYS, _abi_array_bytes(SYS_CALL_TABLE_X86_64)),
        )
        recovered, refusals = _recover_array(
            path,
            symbols=_abi_symbols(SYS_CALL_TABLE_X86_64),
        )
        assert refusals == {}
        assert recovered == {"sys_call_table": _va(_ARRAY_PHYS)}

    def test_needs_no_btf(self) -> None:
        """The offsets are arithmetic, so a kernel with no type information works.

        Guarded by signature rather than by behaviour: `recover_array_symbols`
        taking a ``btf_table`` at all would silently re-couple the pre-BTF leg
        to a parser that has nothing to say about an array of pointers.
        """
        import inspect

        assert "btf_table" not in inspect.signature(recover_array_symbols).parameters

    def test_returns_runtime_va_from_deshifted_symbols(self, tmp_path: Path) -> None:
        """Symbols arrive de-shifted; the dump holds runtime addresses."""
        shift = 0x1000
        payload = b"".join(
            struct.pack("<Q", word + shift if word else 0)
            for (word,) in struct.iter_unpack(
                "<Q",
                _abi_array_bytes(SYS_CALL_TABLE_X86_64),
            )
        )
        path = _write_dump(tmp_path, (_ARRAY_PHYS + shift, payload))
        recovered, refusals = _recover_array(
            path,
            symbols=_abi_symbols(SYS_CALL_TABLE_X86_64),
            kaslr_shift=shift,
        )
        assert refusals == {}
        assert recovered == {"sys_call_table": _va(_ARRAY_PHYS + shift)}

    def test_aarch64_numbering_recovers_its_own_layout(self, tmp_path: Path) -> None:
        """The second row is reached without anything asking the architecture."""
        path = _write_dump(
            tmp_path,
            (_ARRAY_PHYS, _abi_array_bytes(SYS_CALL_TABLE_AARCH64)),
        )
        recovered, refusals = _recover_array(
            path,
            symbols=_abi_symbols(SYS_CALL_TABLE_AARCH64),
        )
        assert refusals == {}
        assert recovered == {"sys_call_table": _va(_ARRAY_PHYS)}


class TestArrayAbiSelection:
    """Which numbering applies is decided by evidence, never by a branch."""

    def test_bare_spelling_resolves_both_rows_and_still_answers(self, tmp_path: Path) -> None:
        """A pre-4.17 kernel satisfies both layouts; only one can find a table.

        This is the coin toss the group rule exists to avoid. Nine handlers are
        spelled ``sys_close``, ``sys_read`` and so on with no ABI in the name,
        so the aarch64 row clears its threshold and searches -- and looks for
        ``read`` at index 63 of an array that has ``uname`` there.
        """
        symbols = _abi_symbols(SYS_CALL_TABLE_X86_64, spelling=_BARE)
        # Asserted, not assumed: if the two entry lists ever stop overlapping
        # in eight bare names the aarch64 row stops searching and this test
        # quietly becomes a duplicate of the plain recovery case.
        rival = _resolve_entries(SYS_CALL_TABLE_AARCH64, symbols, X86_64Arch(), 0)
        assert len(rival) >= SYS_CALL_TABLE_AARCH64.min_agreeing
        assert any(slot.is_anchor for slot in rival)
        path = _write_dump(
            tmp_path,
            (_ARRAY_PHYS, _abi_array_bytes(SYS_CALL_TABLE_X86_64)),
        )
        recovered, refusals = _recover_array(path, symbols=symbols)
        assert refusals == {}
        assert recovered == {"sys_call_table": _va(_ARRAY_PHYS)}

    def test_wrong_abi_row_alone_finds_nothing(self, tmp_path: Path) -> None:
        """The aarch64 row against an x86_64 array must abstain, not guess."""
        path = _write_dump(
            tmp_path,
            (_ARRAY_PHYS, _abi_array_bytes(SYS_CALL_TABLE_X86_64)),
        )
        recovered, refusals = _recover_array(
            path,
            symbols=_abi_symbols(SYS_CALL_TABLE_X86_64, spelling=_BARE),
            signatures=(SYS_CALL_TABLE_AARCH64,),
        )
        assert recovered == {}
        # The no-match phrasing specifically -- an ambiguity verdict also says
        # "at their ABI indices", and the failure being pinned is that the
        # wrong layout saw nothing at all.
        assert "searched for across" in refusals["sys_call_table"]
        assert "distinct candidates" not in refusals["sys_call_table"]


class TestArrayDropOut:
    """Version tolerance: a syscall this kernel lacks leaves the signature."""

    def test_four_missing_handlers_still_match(self, tmp_path: Path) -> None:
        """Eight of twelve is the declared floor, and it must actually hold."""
        drop = frozenset({4, 9, 57, 62})
        path = _write_dump(
            tmp_path,
            (_ARRAY_PHYS, _abi_array_bytes(SYS_CALL_TABLE_X86_64, drop=drop)),
        )
        recovered, refusals = _recover_array(
            path,
            symbols=_abi_symbols(SYS_CALL_TABLE_X86_64, drop=drop),
        )
        assert refusals == {}
        assert recovered == {"sys_call_table": _va(_ARRAY_PHYS)}


class TestArrayAbstention:
    """Every path that declines, and the reason each one gives."""

    def test_too_few_handlers_exported(self, tmp_path: Path) -> None:
        drop = frozenset({4, 9, 57, 60, 62})
        path = _write_dump(
            tmp_path,
            (_ARRAY_PHYS, _abi_array_bytes(SYS_CALL_TABLE_X86_64)),
        )
        recovered, refusals = _recover_array(
            path,
            symbols=_abi_symbols(SYS_CALL_TABLE_X86_64, drop=drop),
        )
        assert recovered == {}
        assert "was not looked for" in refusals["sys_call_table"]
        assert "matched 7 exported handler names, under the 8" in (refusals["sys_call_table"])

    def test_without_etext_nothing_is_searched(self, tmp_path: Path) -> None:
        symbols = _abi_symbols(SYS_CALL_TABLE_X86_64)
        del symbols["_etext"]
        path = _write_dump(
            tmp_path,
            (_ARRAY_PHYS, _abi_array_bytes(SYS_CALL_TABLE_X86_64)),
        )
        recovered, refusals = _recover_array(path, symbols=symbols)
        assert recovered == {}
        assert "'_etext' is absent" in refusals["sys_call_table"]

    def test_two_matching_arrays_are_ambiguous(self, tmp_path: Path) -> None:
        """A signature that matches twice has identified nothing."""
        payload = _abi_array_bytes(SYS_CALL_TABLE_X86_64)
        path = _write_dump(
            tmp_path,
            (_ARRAY_PHYS, payload),
            (_ARRAY_DECOY_PHYS, payload),
        )
        recovered, refusals = _recover_array(
            path,
            symbols=_abi_symbols(SYS_CALL_TABLE_X86_64),
        )
        assert recovered == {}
        assert "2 distinct candidates" in refusals["sys_call_table"]

    def test_array_below_etext_is_out_of_bounds(self, tmp_path: Path) -> None:
        """The bound is ``_etext``, so a text-resident match is never seen."""
        path = _write_dump(
            tmp_path,
            (_ETEXT_PHYS - 0x800, _abi_array_bytes(SYS_CALL_TABLE_X86_64)),
        )
        recovered, refusals = _recover_array(
            path,
            symbols=_abi_symbols(SYS_CALL_TABLE_X86_64),
        )
        assert recovered == {}
        assert "searched for across" in refusals["sys_call_table"]
        assert "distinct candidates" not in refusals["sys_call_table"]

    def test_bare_anchor_without_its_array_is_rejected(self, tmp_path: Path) -> None:
        """A lone copy of a handler's address must not outvote the real array."""
        stray = struct.pack("<Q", _handler_va("sys_read")) + b"\xee" * 64
        path = _write_dump(
            tmp_path,
            (_ARRAY_PHYS, _abi_array_bytes(SYS_CALL_TABLE_X86_64)),
            (_ARRAY_DECOY_PHYS, stray),
        )
        recovered, refusals = _recover_array(
            path,
            symbols=_abi_symbols(SYS_CALL_TABLE_X86_64),
        )
        assert refusals == {}
        assert recovered == {"sys_call_table": _va(_ARRAY_PHYS)}

    def test_non_linear_window_is_refused(self, tmp_path: Path) -> None:
        def scrambled(va: int) -> int | None:
            phys = va - _DELTA
            return None if phys < 0 else phys % 0x10000

        path = _write_dump(
            tmp_path,
            (_ARRAY_PHYS, _abi_array_bytes(SYS_CALL_TABLE_X86_64)),
        )
        recovered, refusals = _recover_array(
            path,
            symbols=_abi_symbols(SYS_CALL_TABLE_X86_64),
            va_to_phys=scrambled,
        )
        assert recovered == {}
        assert "not a linear image" in refusals["sys_call_table"]


#: The not-implemented stub and a stand-in for a real native-only handler.
#: Placed past every `_handler_va` so neither collides with a signature entry.
_NI_SYSCALL_VA = _FN_BASE_VA + 0x4000
_NATIVE_HANDLER_VA = _FN_BASE_VA + 0x5000


def _x86_array_with_native_slots(fill: int) -> bytes:
    """The x86_64 fixture array, extended so every native-only slot holds *fill*.

    *fill* is a real handler for the native table and the stub for an
    x32-shaped sibling, which otherwise carries the identical twelve entries.
    """
    words = list(struct.iter_unpack("<Q", _abi_array_bytes(SYS_CALL_TABLE_X86_64)))
    padded = [word for (word,) in words]
    padded += [0] * (max(X86_64_NATIVE_ONLY_SLOTS.indices) + 1 - len(padded))
    for index in X86_64_NATIVE_ONLY_SLOTS.indices:
        padded[index] = fill
    return b"".join(struct.pack("<Q", word) for word in padded)


def _symbols_with_stub(stub_name: str = "__x64_sys_ni_syscall") -> dict[str, int]:
    """The x86_64 handler symbols plus the ni_syscall stub under *stub_name*."""
    symbols = _abi_symbols(SYS_CALL_TABLE_X86_64)
    symbols[stub_name] = _NI_SYSCALL_VA
    return symbols


class TestArraySiblingTieBreak:
    """``x32_sys_call_table`` matches every entry; only native-only slots differ."""

    def test_native_table_chosen_over_x32_sibling(self, tmp_path: Path) -> None:
        """Measured shape of ubuntu-20.04 5.4.0-216: two 12-of-12 candidates."""
        path = _write_dump(
            tmp_path,
            (_ARRAY_PHYS, _x86_array_with_native_slots(_NI_SYSCALL_VA)),
            (_ARRAY_DECOY_PHYS, _x86_array_with_native_slots(_NATIVE_HANDLER_VA)),
        )
        recovered, refusals = _recover_array(path, symbols=_symbols_with_stub())
        assert refusals == {}
        assert recovered == {"sys_call_table": _va(_ARRAY_DECOY_PHYS)}

    def test_bare_stub_spelling_also_breaks_the_tie(self, tmp_path: Path) -> None:
        """A pre-4.17 kernel stores bare ``sys_ni_syscall`` in the sibling."""
        path = _write_dump(
            tmp_path,
            (_ARRAY_PHYS, _x86_array_with_native_slots(_NATIVE_HANDLER_VA)),
            (_ARRAY_DECOY_PHYS, _x86_array_with_native_slots(_NI_SYSCALL_VA)),
        )
        recovered, refusals = _recover_array(
            path,
            symbols=_symbols_with_stub("sys_ni_syscall"),
        )
        assert refusals == {}
        assert recovered == {"sys_call_table": _va(_ARRAY_PHYS)}

    def test_both_native_shaped_still_refuse(self, tmp_path: Path) -> None:
        """The tie-break needs exactly one survivor, never the lower address."""
        payload = _x86_array_with_native_slots(_NATIVE_HANDLER_VA)
        path = _write_dump(
            tmp_path,
            (_ARRAY_PHYS, payload),
            (_ARRAY_DECOY_PHYS, payload),
        )
        recovered, refusals = _recover_array(path, symbols=_symbols_with_stub())
        assert recovered == {}
        assert "2 distinct candidates" in refusals["sys_call_table"]

    def test_both_stub_shaped_still_refuse(self, tmp_path: Path) -> None:
        payload = _x86_array_with_native_slots(_NI_SYSCALL_VA)
        path = _write_dump(
            tmp_path,
            (_ARRAY_PHYS, payload),
            (_ARRAY_DECOY_PHYS, payload),
        )
        recovered, refusals = _recover_array(path, symbols=_symbols_with_stub())
        assert recovered == {}
        assert "2 distinct candidates" in refusals["sys_call_table"]

    def test_missing_stub_name_keeps_refusing(self, tmp_path: Path) -> None:
        """Without the stub's address nothing distinguishes the two tables."""
        path = _write_dump(
            tmp_path,
            (_ARRAY_PHYS, _x86_array_with_native_slots(_NI_SYSCALL_VA)),
            (_ARRAY_DECOY_PHYS, _x86_array_with_native_slots(_NATIVE_HANDLER_VA)),
        )
        recovered, refusals = _recover_array(
            path,
            symbols=_abi_symbols(SYS_CALL_TABLE_X86_64),
        )
        assert recovered == {}
        assert "2 distinct candidates" in refusals["sys_call_table"]

    def test_single_candidate_is_not_second_guessed(self, tmp_path: Path) -> None:
        """A lone match is chosen even if a native-only slot reads the stub.

        The discriminator breaks ties; it is not an extra acceptance gate, so
        it must not cost a recovery the plain signature already made.
        """
        path = _write_dump(
            tmp_path,
            (_ARRAY_PHYS, _x86_array_with_native_slots(_NI_SYSCALL_VA)),
        )
        recovered, refusals = _recover_array(path, symbols=_symbols_with_stub())
        assert refusals == {}
        assert recovered == {"sys_call_table": _va(_ARRAY_PHYS)}

    def test_row_without_discriminator_keeps_refusing(self, tmp_path: Path) -> None:
        row = ArraySignature(
            symbol="sys_call_table",
            entries=SYS_CALL_TABLE_X86_64.entries,
        )
        path = _write_dump(
            tmp_path,
            (_ARRAY_PHYS, _x86_array_with_native_slots(_NI_SYSCALL_VA)),
            (_ARRAY_DECOY_PHYS, _x86_array_with_native_slots(_NATIVE_HANDLER_VA)),
        )
        recovered, refusals = _recover_array(
            path,
            symbols=_symbols_with_stub(),
            signatures=(row,),
        )
        assert recovered == {}
        assert "2 distinct candidates" in refusals["sys_call_table"]


class TestSiblingDiscriminatorDefinition:
    """The discriminator must be able to exclude something."""

    @pytest.mark.parametrize(
        ("indices", "stubs"),
        [((), ("sys_ni_syscall",)), ((13,), ())],
        ids=["no-slots", "no-stub"],
    )
    def test_empty_halves_are_rejected(
        self,
        indices: tuple[int, ...],
        stubs: tuple[str, ...],
    ) -> None:
        with pytest.raises(ValueError, match="needs slots and a stub"):
            SiblingDiscriminator(indices=indices, stub_symbols=stubs)

    def test_negative_index_is_rejected(self) -> None:
        with pytest.raises(ValueError, match="cannot be negative"):
            SiblingDiscriminator(indices=(-1,), stub_symbols=("sys_ni_syscall",))

    def test_native_only_slots_never_overlap_signature_entries(self) -> None:
        """An entry slot holds a named handler in both tables, so it decides nothing."""
        entry_indices = {entry.index for entry in SYS_CALL_TABLE_X86_64.entries}
        assert not entry_indices & set(X86_64_NATIVE_ONLY_SLOTS.indices)


class TestArraySignatureDefinitions:
    """Constraints on the shipped data, checked where they are cheap to check."""

    def test_entry_naming_nothing_is_rejected(self) -> None:
        """An unimplemented call holds ``sys_ni_syscall``, which some hundred
        slots share, so a nameless entry corroborates nothing."""
        with pytest.raises(ValueError, match="must name what it holds"):
            ArraySignature(
                symbol="bad",
                entries=(
                    EntrySignature(0, ("sys_read",), is_anchor=True),
                    EntrySignature(1, ()),
                ),
            )

    def test_signature_without_an_anchor_is_rejected(self) -> None:
        with pytest.raises(ValueError, match="no anchor to search on"):
            ArraySignature(symbol="bad", entries=(EntrySignature(0, ("sys_read",)),))

    def test_negative_index_is_rejected(self) -> None:
        """A negative index would read behind the base and score a phantom."""
        with pytest.raises(ValueError, match="index cannot be negative"):
            ArraySignature(
                symbol="bad",
                entries=(EntrySignature(-1, ("sys_read",), is_anchor=True),),
            )

    @pytest.mark.parametrize("signature", ARRAY_SIGNATURES, ids=lambda s: s.symbol)
    def test_shipped_signature_is_usable(self, signature: ArraySignature) -> None:
        indices = [entry.index for entry in signature.entries]
        assert len(indices) == len(set(indices)), "one index cannot hold two calls"
        assert 2 <= signature.min_agreeing <= len(signature.entries)

    def test_shipped_rows_never_share_an_index_and_a_bare_name(self) -> None:
        """The two ABIs must disagree, or the group rule has nothing to decide.

        If x86_64 and aarch64 happened to number a call identically, the wrong
        row could corroborate the right one's candidate rather than abstain.
        """
        pairs = [
            (entry.index, entry.symbols[-1]) for sig in ARRAY_SIGNATURES for entry in sig.entries
        ]
        assert len(pairs) == len(set(pairs))

    def test_exported_symbol_names_cover_the_syscall_table(self) -> None:
        """The set a caller unions into its reporting, deduplicated across rows."""
        assert ARRAY_SIGNATURE_SYMBOLS == {"sys_call_table"}  # noqa: SIM300 - operand order kept: R251 does not alter assertion ASTs
        assert len(ARRAY_SIGNATURES) > len(ARRAY_SIGNATURE_SYMBOLS)
