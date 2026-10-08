"""Tests for the architecture-neutral data-reference vocabulary and its dispatch."""

from __future__ import annotations

import dataclasses
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch import decode_aarch64, decode_x86_64
from pakunoda.arch.base import DataReference, DataRefKind
from pakunoda.arch.data_refs import DecodedFunction, no_decoder
from pakunoda.arch.registry import get_arch

if TYPE_CHECKING:
    from types import ModuleType

CODE = bytes.fromhex("488b0591 77c601c3".replace(" ", ""))


def test_value_objects_are_frozen() -> None:
    ref = DataReference(1, 2, DataRefKind.LOAD, 8, "rax")
    result = DecodedFunction((ref,), True, "ret")
    with pytest.raises(dataclasses.FrozenInstanceError):
        ref.target = 3  # type: ignore[misc]
    with pytest.raises(dataclasses.FrozenInstanceError):
        result.complete = False  # type: ignore[misc]


def test_no_decoder_names_the_architecture() -> None:
    assert no_decoder("mips32") == DecodedFunction((), False, "no decoder for mips32")


@pytest.mark.parametrize("name", ["x86_32", "arm32", "mips32", "mips64"])
def test_architectures_without_a_decoder_decline_visibly(name: str) -> None:
    arch = get_arch(name)
    assert arch is not None
    result = arch.decode_data_references(CODE, 0xC000_0000)
    assert result == DecodedFunction((), False, f"no decoder for {arch.name}")


@pytest.mark.parametrize(
    ("name", "module"), [("x86_64", decode_x86_64), ("aarch64", decode_aarch64)]
)
def test_decoding_architectures_delegate_to_their_module(name: str, module: ModuleType) -> None:
    arch = get_arch(name)
    assert arch is not None
    va = 0xFFFF_FFFF_B74C_FE50
    assert arch.decode_data_references(CODE, va) == module.decode_data_references(CODE, va)


def test_x86_64_arch_decodes_the_golden_vector() -> None:
    arch = get_arch("x86_64")
    assert arch is not None
    result = arch.decode_data_references(CODE, 0xFFFF_FFFF_B74C_FE50)
    assert [r.target for r in result.refs] == [0xFFFF_FFFF_B913_75E8]
