"""R249: the post-BHI x86_64 bound check, a lone 4-byte ``cmp eax, NR``.

On 6.11 and 6.12 ``do_syscall_64`` keeps only ``cmp eax, 0x1cf`` (NR = 463)
feeding the ``sbb`` bound mask; 6.1 and 6.8 pair a pointer-wide compare
against NR with a 4-byte one against NR - 1. These tests pin that the narrow
compare now confirms NR when isolated, that the 6.8 pair is read exactly as
before, and that adjacent compares (whichever is wide) refuse.
"""

from __future__ import annotations

from functools import partial

import pytest

from pakunoda.arch.data_refs import DecodedFunction, ImmediateKind, ImmediateOperand
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.recovery.sys_call_table_end import (
    PAKUNODA_SYS_CALL_TABLE_END,
    nr_candidates,
    recover_sys_call_table_end,
)
from tests.unit.recovery.synthetic_swept import FakeReads, FakeSweptBodies, body, imm

_TABLE = 0xFFFF_FFFF_8240_02C0
_NR_612 = 0x1CF  # 463, measured on fedora41 6.11 and debian13 6.12
_NR_68 = 0x1CE
_NR_61 = 0x1C3
_COMPARE = ImmediateKind.COMPARE

_recover = partial(
    recover_sys_call_table_end,
    table_va=_TABLE,
    btf_table=None,
    word_bytes=8,
    nr_bound_functions=X86_64Arch().syscall_bound_functions,
)


def _decoded(*immediates: ImmediateOperand) -> DecodedFunction:
    return body(immediates=immediates)


def _bodies(*immediates: ImmediateOperand) -> FakeSweptBodies:
    return FakeSweptBodies({"do_syscall_64": _decoded(*immediates)})


def _memory(nr: int) -> FakeReads:
    """The table's last word, then a non-zero next object straight after it."""
    memory = FakeReads()
    memory.put_words(_TABLE + (nr - 1) * 8, 0xFFFF_FFFF_8100_1000, 0x1234, 0, 0, 0)
    return memory


class TestNarrowCandidates:
    def test_a_lone_4_byte_compare_is_a_candidate(self) -> None:
        decoded = _decoded(imm(_NR_612, _COMPARE, 4), imm(1, _COMPARE, 4))
        assert nr_candidates(decoded, 8) == {_NR_612, 1}

    @pytest.mark.parametrize("nr", [_NR_61, _NR_68])
    def test_the_61_and_68_pair_keeps_only_the_wide_nr(self, nr: int) -> None:
        decoded = _decoded(imm(nr, _COMPARE, 8), imm(nr - 1, _COMPARE, 4))
        assert nr_candidates(decoded, 8) == {nr}

    def test_a_narrow_compare_above_a_wide_one_is_refused(self) -> None:
        decoded = _decoded(imm(_NR_68, _COMPARE, 8), imm(_NR_68 + 1, _COMPARE, 4))
        assert nr_candidates(decoded, 8) == {_NR_68}

    def test_two_adjacent_narrow_compares_are_both_refused(self) -> None:
        decoded = _decoded(imm(_NR_612 - 1, _COMPARE, 4), imm(_NR_612, _COMPARE, 4))
        assert nr_candidates(decoded, 8) == frozenset()

    def test_a_compare_wider_than_the_word_is_not_narrow(self) -> None:
        assert nr_candidates(_decoded(imm(_NR_612, _COMPARE, 8)), 4) == frozenset()


class TestRecoveryWithANarrowBound:
    def test_4_byte_only_body_confirms_nr(self) -> None:
        found, reason = _recover(
            nr_content=_NR_612, bodies=_bodies(imm(_NR_612, _COMPARE, 4)), reads=_memory(_NR_612)
        )
        assert (found, reason) == ((PAKUNODA_SYS_CALL_TABLE_END, _TABLE + _NR_612 * 8), "")

    def test_4_byte_only_body_refuses_a_content_walk_one_short(self) -> None:
        found, reason = _recover(
            nr_content=_NR_612 - 1,
            bodies=_bodies(imm(_NR_612, _COMPARE, 4)),
            reads=_memory(_NR_612 - 1),
        )
        assert found is None and "0x1cf" in reason

    def test_68_shape_is_unchanged(self) -> None:
        bodies = _bodies(imm(_NR_68, _COMPARE, 8), imm(_NR_68 - 1, _COMPARE, 4))
        found, reason = _recover(nr_content=_NR_68, bodies=bodies, reads=_memory(_NR_68))
        assert (found, reason) == ((PAKUNODA_SYS_CALL_TABLE_END, _TABLE + _NR_68 * 8), "")

    def test_68_shape_still_refuses_nr_minus_one(self) -> None:
        bodies = _bodies(imm(_NR_68, _COMPARE, 8), imm(_NR_68 - 1, _COMPARE, 4))
        found, _ = _recover(nr_content=_NR_68 - 1, bodies=bodies, reads=_memory(_NR_68 - 1))
        assert found is None

    @pytest.mark.parametrize(
        "immediates",
        [
            (imm(_NR_612 - 1, _COMPARE, 8), imm(_NR_612, _COMPARE, 4)),
            (imm(_NR_612 - 1, _COMPARE, 4), imm(_NR_612, _COMPARE, 4)),
            (imm(_NR_612, _COMPARE, 4), imm(_NR_612 + 1, _COMPARE, 4)),
        ],
    )
    def test_ambiguous_widths_refuse(self, immediates: tuple[ImmediateOperand, ...]) -> None:
        found, reason = _recover(
            nr_content=_NR_612, bodies=_bodies(*immediates), reads=_memory(_NR_612)
        )
        assert found is None and "do_syscall_64" in reason
