"""The R242-DEC whole-body sweep contract, independent of either decoder's body.

The value objects, the defaults that keep the 5-field `DecodedFunction`
unchanged, the base class's decline, and the two decoding architectures'
delegation (checked by substituting the module function, so this holds while
the real sweeps are written).
"""

from __future__ import annotations

import dataclasses
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch import decode_aarch64, decode_x86_64
from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.data_refs import (
    DataReference,
    DataRefKind,
    DecodedFunction,
    ImmediateKind,
    ImmediateOperand,
    no_decoder,
)
from pakunoda.arch.mips import MIPS32Arch
from pakunoda.arch.x86_64 import X86_64Arch

if TYPE_CHECKING:
    from types import ModuleType

    from pakunoda.arch.base import ArchDefinition

_VA = 0xFFFF_FFFF_8100_0000


class TestImmediateVocabulary:
    def test_kind_values(self) -> None:
        assert {kind.value for kind in ImmediateKind} == {"compare", "move"}

    def test_operand_is_frozen(self) -> None:
        operand = ImmediateOperand(_VA, 0x1C2, ImmediateKind.COMPARE, "rax", 4)
        with pytest.raises(dataclasses.FrozenInstanceError):
            operand.value = 0  # type: ignore[misc]

    def test_operand_equality_is_by_value(self) -> None:
        fields = (_VA, -1, ImmediateKind.MOVE, None, 8)
        assert ImmediateOperand(*fields) == ImmediateOperand(*fields)


class TestDecodedFunctionDefaults:
    def test_immediates_default_empty(self) -> None:
        assert DecodedFunction(refs=(), complete=True, stop_reason="ret").immediates == ()

    def test_five_field_equality_still_holds(self) -> None:
        ref = DataReference(_VA, _VA + 0x40, DataRefKind.LOAD, 8, "rax")
        five = DecodedFunction((ref,), True, "ret", (_VA + 0x80,), None)
        assert five == DecodedFunction((ref,), True, "ret", (_VA + 0x80,), None, ())

    def test_six_field_equality_defaults_field_accesses_empty(self) -> None:
        ref = DataReference(_VA, _VA + 0x40, DataRefKind.LOAD, 8, "rax")
        six = DecodedFunction((ref,), True, "ret", (_VA + 0x80,), None, ())
        assert six.field_accesses == ()
        assert six == DecodedFunction((ref,), True, "ret", (_VA + 0x80,), None, (), ())

    def test_immediates_distinguish(self) -> None:
        operand = ImmediateOperand(_VA, 7, ImmediateKind.COMPARE, "rdi", 4)
        plain = DecodedFunction((), True, "ret")
        assert plain != dataclasses.replace(plain, immediates=(operand,))


class TestBaseDeclines:
    def test_architecture_without_decoder_answers_no_decoder(self) -> None:
        arch = MIPS32Arch()
        assert arch.sweep_data_references(b"\x00" * 16, 0x8000_0000) == no_decoder(arch.name)
        assert arch.arg_registers == ()

    def test_architecture_without_decoder_declines_field_accesses(self) -> None:
        arch = MIPS32Arch()
        answer = arch.decode_field_accesses(b"\x00" * 16, 0x8000_0000, current_task_vas={1})
        assert answer == no_decoder(arch.name)
        assert arch.current_task_symbols == ()


def _substitute(monkeypatch: pytest.MonkeyPatch, module: ModuleType) -> list[tuple[bytes, int]]:
    calls: list[tuple[bytes, int]] = []
    answer = DecodedFunction((), True, "substituted")

    def fake(code: bytes, va: int) -> DecodedFunction:
        calls.append((code, va))
        return answer

    monkeypatch.setattr(module, "sweep_data_references", fake, raising=False)
    return calls


@pytest.mark.parametrize(
    ("arch", "module"),
    [(X86_64Arch(), decode_x86_64), (AArch64Arch(), decode_aarch64)],
    ids=["x86_64", "aarch64"],
)
def test_decoding_architectures_delegate_to_their_module(
    monkeypatch: pytest.MonkeyPatch,
    arch: ArchDefinition,
    module: ModuleType,
) -> None:
    calls = _substitute(monkeypatch, module)
    result = arch.sweep_data_references(b"\xc3", _VA)
    assert result.stop_reason == "substituted"
    assert calls == [(b"\xc3", _VA)]
