"""Guard rails where a correct profile provokes a Volatility 3 crash.

A profile is right when it says what the kernel is, not when it makes every
consumer happy. Those two goals part company on ``struct kernel_symbol``, and
this file exists so the parting stays deliberate. Each test below pins a layout
Pakunoda must keep emitting *even though* Volatility mishandles it, and its
docstring records the crash so a future reader does not "fix" the emitter.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest

from pakunoda.arch.x86_32 import X86_32Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.generators.isf_generator import ISFGenerator
from pakunoda.generators.isf_validator import validate_isf

from .test_isf_generator import _BTFBuilder

if TYPE_CHECKING:
    from pathlib import Path

    from pakunoda.parsers.btf.parser import BTFTypeTable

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


# ---------------------------------------------------------------------------
# `pkmap_count`: a symbol Volatility reads *before* any plugin runs
# ---------------------------------------------------------------------------

#: Debian 12 `6.1.0-50-686-pae` links `pkmap_count` here, with `high_memory`
#: 2048 bytes above it. Used verbatim so the arithmetic below reads against the
#: System.map it came from.
_PKMAP_ADDRESS = 0xC1EE_0220

#: Where the two-level arm of the branch takes its DTB from -- both arms use
#: this one, so the count decides the layer class and nothing else.
_SWAPPER_PG_DIR = 0xC1E9_8000


def _i386_profile(span: int | None) -> dict[str, Any]:
    """An emitted i386 profile whose next symbol sits *span* bytes above
    `pkmap_count`; ``None`` omits that neighbour entirely."""
    builder = _BTFBuilder()
    builder.int_("int", 4)
    symbols = {"pkmap_count": _PKMAP_ADDRESS, "swapper_pg_dir": _SWAPPER_PG_DIR}
    if span is not None:
        symbols["high_memory"] = _PKMAP_ADDRESS + span
    store = ISFGenerator(builder.build(), X86_32Arch(), symbols=symbols).generate()
    isf: dict[str, Any] = store.to_isf_dict()
    return isf


def _selected_layer(isf: dict[str, Any], tmp_path: Path) -> tuple[str, str]:
    """The ``(layer class, dtb symbol)`` Volatility's Linux stacker picks.

    Runs `automagic/linux.py:73-89` against a real
    `IntermediateSymbolTable` built from *isf* -- which is also a schema check,
    since Volatility validates the ISF while constructing it. The condition is
    copied from that source unchanged but for line wrapping, so the branch this
    reproduces is the branch Volatility takes. The KASLR shift
    and the layer construction either side of that branch need a memory layer
    and a banner, so only the branch is reproduced here; it is the whole of
    what the profile decides.

    The installed `volatility3` is used deliberately. Its
    ``automagic/linux.py:73-86`` is byte-identical to the sanctioned x86_64
    checkout's -- verified while writing this test -- and the project's
    "never the stock ``vol``" rule is about *evaluation runs* -- pslist row
    counts -- not about asking the library which class a five-line branch
    returns.
    """
    contexts = pytest.importorskip("volatility3.framework.contexts")
    intermed_mod = pytest.importorskip("volatility3.framework.symbols.intermed")
    intel = pytest.importorskip("volatility3.framework.layers.intel")

    path = tmp_path / "i386.json"
    path.write_text(json.dumps(isf), encoding="utf-8")
    context = contexts.Context()
    table = intermed_mod.IntermediateSymbolTable(
        context, "temporary.pkmap", name="pkmap", isf_url="file://" + str(path)
    )
    context.symbol_space.append(table)

    if "init_top_pgt" in table.symbols:
        layer_class, dtb_symbol_name = intel.LinuxIntel32e, "init_top_pgt"
    elif "init_level4_pgt" in table.symbols:
        layer_class, dtb_symbol_name = intel.LinuxIntel32e, "init_level4_pgt"
    elif "pkmap_count" in table.symbols and table.get_symbol("pkmap_count").type.count in (
        512,
        2048,
    ):
        layer_class, dtb_symbol_name = intel.LinuxIntelPAE, "swapper_pg_dir"
    else:
        layer_class, dtb_symbol_name = intel.LinuxIntel, "swapper_pg_dir"
    assert table.get_symbol(dtb_symbol_name).address == _SWAPPER_PG_DIR
    return layer_class.__name__, dtb_symbol_name


class TestPkmapCountDrivesTheStacker:
    """Volatility reads this symbol's *type*, not its address.

    `automagic/linux.py:79-86` selects `intel.LinuxIntelPAE` when
    ``get_symbol("pkmap_count").type.count`` is 512 or 2048 and
    `intel.LinuxIntel` otherwise. Unlike every other symbol in a Linux profile
    that read happens inside `stack()`, uncaught, before a single plugin runs
    -- so a `void`-typed or untyped `pkmap_count` is not a degraded profile but
    a dead one. These tests drive the real branch, so they fail if Volatility
    ever stops accepting what the emitter produces.
    """

    def test_a_pae_count_selects_the_pae_layer(self, tmp_path: Path) -> None:
        """2048 bytes to the next symbol is 512 `int`s, which is
        ``LAST_PKMAP`` on a CONFIG_X86_PAE i386 kernel. Debian 12
        `6.1.0-50-686-pae`'s dwarf2json ISF records exactly that count."""
        assert _selected_layer(_i386_profile(2048), tmp_path) == (
            "LinuxIntelPAE",
            "swapper_pg_dir",
        )

    def test_a_two_level_count_selects_the_two_level_layer(self, tmp_path: Path) -> None:
        """4096 bytes is 1024 `int`s -- ``PTRS_PER_PTE`` without PAE, as
        measured on Debian lenny `2.6.26-2-686` and Debian `4.19.0-12-686`."""
        assert _selected_layer(_i386_profile(4096), tmp_path) == (
            "LinuxIntel",
            "swapper_pg_dir",
        )

    def test_an_undeterminable_count_does_not_raise(self, tmp_path: Path) -> None:
        """The tombstone's whole purpose: the stacker reaches a decision. It
        reaches the *two-level* decision, which is omission's answer too --
        that is the residual risk, not a crash."""
        assert _selected_layer(_i386_profile(None), tmp_path) == (
            "LinuxIntel",
            "swapper_pg_dir",
        )

    @pytest.mark.parametrize("span", [None, 2048, 4096, 8192, 5000])
    def test_the_profile_is_schema_valid(self, span: int | None) -> None:
        """Whatever the count, the profile still validates -- ISF 6.2.0's
        ``type_array`` puts no lower bound on ``count``."""
        result = validate_isf(_i386_profile(span), check_schema=True)
        assert result.is_valid, result.errors
