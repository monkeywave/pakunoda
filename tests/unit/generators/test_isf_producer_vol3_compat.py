"""Guard rails where a correct profile provokes a Volatility 3 crash.

A profile is right when it says what the kernel is, not when it makes every
consumer happy. Those two goals part company on ``struct kernel_symbol``, and
this file exists so the parting stays deliberate. Each test below pins a layout
Pakunoda must keep emitting *even though* Volatility mishandles it, and its
docstring records the crash so a future reader does not "fix" the emitter.
"""

from __future__ import annotations

from typing import Any

import pytest

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.generators.isf_generator import ISFGenerator
from pakunoda.parsers.btf.parser import BTFTypeTable

from .test_isf_generator import _BTFBuilder

#: `7290d5809571` ("module: use relative references for __ksymtab entries",
#: 4.19) replaced the ``{unsigned long value; const char *name;}`` pair with
#: two 32-bit self-relative offsets, and `8651ec01daed` (5.4) added the
#: namespace offset. Every kernel this project targets from 5.4 on therefore
#: has three ``int`` members in 12 bytes on x86_64.
_MODERN_MEMBERS = ("value_offset", "name_offset", "namespace_offset")
_MODERN_SIZE = 12


@pytest.fixture(name="kernel_symbol")
def _kernel_symbol_type() -> dict[str, Any]:
    """The ISF `kernel_symbol` a 5.4+ x86_64 BTF blob produces."""
    return _generate(_modern_kernel_symbol_table())["kernel_symbol"]


def _modern_kernel_symbol_table() -> BTFTypeTable:
    """BTF for the post-5.4 relative-offset `struct kernel_symbol`."""
    builder = _BTFBuilder()
    int_id = builder.int_("int", 4)
    builder.aggregate(
        "kernel_symbol",
        [(name, int_id, index * 32) for index, name in enumerate(_MODERN_MEMBERS)],
        _MODERN_SIZE,
    )
    return builder.build()


def _generate(table: BTFTypeTable) -> dict[str, Any]:
    """The ``user_types`` section of a profile built from *table*."""
    store = ISFGenerator(table, X86_64Arch(), kernel_release="6.14.0-37-generic").generate()
    types: dict[str, Any] = store.user_types
    return types


class TestKernelSymbolLayout:
    """`kernel_symbol` is emitted as the kernel declares it, crash or not.

    Volatility 3's ``symbols/linux/kallsyms.py`` reads exported symbols through
    this struct assuming it can take a ``name`` member off it. On a correct 5.4+
    profile there is no such member -- the kernel stores a self-relative
    ``name_offset`` instead -- so Volatility raises rather than returning rows.

    That crash must never be "fixed" here. Emitting the pre-4.19 absolute
    layout (``value`` plus a ``name`` pointer) would make Volatility run by
    declaring a type the kernel does not have: every offset in it is wrong for
    the bytes actually in the dump, so the rows it produced would be fabricated,
    and the profile would stop matching dwarf2json's output for the same kernel.
    The fix belongs in Volatility. The tests below fail loudly if anyone moves
    it into Pakunoda.
    """

    def test_the_struct_is_twelve_bytes(self, kernel_symbol: dict[str, Any]) -> None:
        assert kernel_symbol["size"] == _MODERN_SIZE

    @pytest.mark.parametrize(
        ("member", "offset"),
        [("value_offset", 0), ("name_offset", 4), ("namespace_offset", 8)],
    )
    def test_each_relative_offset_sits_where_the_kernel_puts_it(
        self, kernel_symbol: dict[str, Any], member: str, offset: int
    ) -> None:
        assert kernel_symbol["fields"][member]["offset"] == offset

    @pytest.mark.parametrize("member", _MODERN_MEMBERS)
    def test_every_member_is_a_plain_int(
        self, kernel_symbol: dict[str, Any], member: str
    ) -> None:
        """``int``, not ``pointer`` -- the value is an offset, not an address."""
        assert kernel_symbol["fields"][member]["type"] == {
            "kind": "base",
            "name": "int",
        }

    def test_the_pre_4_19_name_pointer_is_not_reintroduced(
        self, kernel_symbol: dict[str, Any]
    ) -> None:
        """A ``name`` member here would be the false declaration described above."""
        assert "name" not in kernel_symbol["fields"]
        assert sorted(kernel_symbol["fields"]) == sorted(_MODERN_MEMBERS)
