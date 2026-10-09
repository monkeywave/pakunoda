"""Regression: reserved SIMD&FP load/store-pair encodings must not crash the decoder.

``opc == 3`` with ``V == 1`` is unallocated (there is no 256-bit register pair).
The decoder indexed its register-prefix table with the computed scale (5) and
raised ``IndexError`` once the base register was known, e.g. after an ``adr``.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.decode_aarch64 import decode_data_references

if TYPE_CHECKING:
    from pakunoda.arch.data_refs import DataReference

#: ``adr x0, .`` then ``0xec000000`` (V=1, opc=3: reserved ``stp``-shaped word).
CRASHING_BYTES = b"\x00\x00\x00\x10\x00\x00\x00\xec"
RET = (0xD65F03C0).to_bytes(4, "little")
VA = 0xFFFF_8000_0815_E500


def _refs_from_reserved_word(refs: tuple[DataReference, ...], va: int) -> list[DataReference]:
    """References attributed to the reserved word (the second instruction)."""
    return [r for r in refs if r.insn_va == (va + 4) & ((1 << 64) - 1)]


@pytest.mark.parametrize("va", [0, 0x1000, 0xFFFF_8000_0815_E500, (1 << 64) - 8])
def test_reserved_vector_pair_does_not_raise(va: int) -> None:
    result = decode_data_references(CRASHING_BYTES, va)
    assert not result.complete
    assert _refs_from_reserved_word(result.refs, va) == []


def test_reserved_vector_pair_is_treated_as_unknown() -> None:
    """Unknown words emit nothing and decoding continues to the ``ret``."""
    result = decode_data_references(CRASHING_BYTES + RET, VA)
    assert result.complete
    assert _refs_from_reserved_word(result.refs, VA) == []


@pytest.mark.parametrize("load_bit", [0, 1])
@pytest.mark.parametrize("mode", [1, 2, 3])
def test_every_reserved_vector_pair_form_is_silent(load_bit: int, mode: int) -> None:
    word = 0xEC000000 | (mode << 23) | (load_bit << 22)
    code = CRASHING_BYTES[:4] + word.to_bytes(4, "little") + RET
    result = decode_data_references(code, VA)
    assert result.complete
    assert _refs_from_reserved_word(result.refs, VA) == []
