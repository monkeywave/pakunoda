"""Tests for `ArchDefinition.deshift_va` / `deshift_symbols`.

These pin the defect the de-shift methods exist to fix. Three sites used to run
``{name: va - kaslr_shift}`` over a whole kallsyms table with no per-symbol
guard. On an x86_64 kernel built with ``CONFIG_ABSOLUTE_PERCPU``, kallsyms
stores per-CPU symbols as small positive section-relative *offsets* rather than
addresses, so the subtraction turned each of them into a negative integer that
is neither an offset nor an address. Measured on the AlmaLinux 8 profile:
exactly 360 negative addresses out of 105 584, every one off from ground truth
by exactly ``0x1A800000``, which is the KASLR shift itself.

Ground truth carries the raw per-CPU offset, so the identity is not a tolerated
approximation -- it is the correct answer.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.registry import _REGISTRY
from pakunoda.arch.x86_64 import X86_64Arch

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition

#: The real AlmaLinux 8 KASLR shift, so the numbers here match the dump the
#: defect was measured on.
ALMA_8_SHIFT = 0x1A80_0000

#: x86_64 link-time _stext, and the same symbol as it appears in that dump.
X86_LINK_STEXT = 0xFFFF_FFFF_8100_0000
X86_RUNTIME_STEXT = X86_LINK_STEXT + ALMA_8_SHIFT

#: Per-CPU symbols as kallsyms stores them under CONFIG_ABSOLUTE_PERCPU: small
#: positive section-relative offsets. Same shape as the mixed-sign fixture in
#: tests/unit/scanners/test_kallsyms_scanner.py.
PERCPU_OFFSETS = {
    "pcpu_hot": 0x100,
    "cpu_info": 0x200,
    "current_task": 0x300,
    "__per_cpu_start": 0x400,
}

#: One instance per distinct architecture, deduplicated from the registry's
#: many aliases.
DISTINCT_ARCHS: list[ArchDefinition] = sorted(
    {arch.name: arch for arch in _REGISTRY.values()}.values(),
    key=lambda arch: arch.name,
)


def _mixed_symbol_table() -> dict[str, int]:
    """A runtime table holding both kernel VAs and raw per-CPU offsets."""
    table = dict(PERCPU_OFFSETS)
    table["_stext"] = X86_RUNTIME_STEXT
    table.update(
        {f"text_sym_{i}": X86_RUNTIME_STEXT + 0x1000 * i for i in range(1, 61)}
    )
    return table


class TestDeshiftVa:
    def test_kernel_va_is_deshifted(self) -> None:
        arch = X86_64Arch()
        assert arch.deshift_va(X86_RUNTIME_STEXT, ALMA_8_SHIFT) == X86_LINK_STEXT

    def test_percpu_offset_is_returned_unchanged(self) -> None:
        """The defect, in one line: a per-CPU offset is not an address."""
        assert X86_64Arch().deshift_va(0x100, ALMA_8_SHIFT) == 0x100

    def test_zero_shift_is_the_identity(self) -> None:
        arch = X86_64Arch()
        assert arch.deshift_va(X86_LINK_STEXT, 0) == X86_LINK_STEXT

    def test_negative_shift_is_the_identity(self) -> None:
        """A negative shift is a caller error, not a licence to add."""
        arch = X86_64Arch()
        assert arch.deshift_va(X86_LINK_STEXT, -0x1000) == X86_LINK_STEXT

    @pytest.mark.parametrize("arch", DISTINCT_ARCHS, ids=lambda a: a.name)
    @pytest.mark.parametrize(
        "value",
        [0x0, 0x1, 0x100, 0xFFFF, 0x1_0000_0000, 0xFFFF_FFFF_8100_0000],
    )
    def test_result_is_never_negative(
        self, arch: ArchDefinition, value: int
    ) -> None:
        """The postcondition, over every architecture and both value classes."""
        assert arch.deshift_va(value, ALMA_8_SHIFT) >= 0

    def test_tagged_arm64_pointer_is_canonicalised(self) -> None:
        """A KASAN_SW_TAGS / MTE tag must not survive into the ISF."""
        arch = AArch64Arch()
        canonical = 0xFFFF_8000_8001_0000
        tagged = 0x3FFF_8000_8001_0000
        assert arch.deshift_va(tagged, 0x4_0000) == canonical - 0x4_0000


class TestDeshiftSymbols:
    def test_mixed_percpu_and_text_table(self) -> None:
        arch = X86_64Arch()
        out = arch.deshift_symbols(_mixed_symbol_table(), ALMA_8_SHIFT)

        for name, offset in PERCPU_OFFSETS.items():
            assert out[name] == offset, f"{name} is an offset, not an address"
        assert out["_stext"] == X86_LINK_STEXT
        for i in range(1, 61):
            assert out[f"text_sym_{i}"] == X86_LINK_STEXT + 0x1000 * i

    def test_no_symbol_becomes_negative(self) -> None:
        """The assertion no test in the suite made before this one."""
        out = X86_64Arch().deshift_symbols(_mixed_symbol_table(), ALMA_8_SHIFT)

        assert all(value >= 0 for value in out.values())
        assert min(out.values()) == 0x100

    def test_zero_shift_returns_an_equal_copy(self) -> None:
        arch = X86_64Arch()
        source = _mixed_symbol_table()
        out = arch.deshift_symbols(source, 0)

        assert out == source
        assert out is not source

    def test_empty_table_is_handled(self) -> None:
        assert X86_64Arch().deshift_symbols({}, ALMA_8_SHIFT) == {}


class TestReshiftVa:
    """The inverse, which the table fingerprints need.

    Symbols reach a caller de-shifted while the pointers stored in the dump are
    runtime addresses, so a recovery that compares the two has to move one frame
    to meet the other. Doing that addition inline is how a site ends up without
    the per-CPU guard, which is the defect the class above exists to pin.
    """

    def test_link_address_returns_to_runtime(self) -> None:
        arch = X86_64Arch()
        assert arch.reshift_va(X86_LINK_STEXT, ALMA_8_SHIFT) == X86_RUNTIME_STEXT

    def test_percpu_offset_is_left_alone(self) -> None:
        """The guard `deshift_va` needed, needed identically in reverse."""
        assert X86_64Arch().reshift_va(0x100, ALMA_8_SHIFT) == 0x100

    def test_zero_shift_is_the_identity(self) -> None:
        assert X86_64Arch().reshift_va(X86_LINK_STEXT, 0) == X86_LINK_STEXT

    def test_negative_shift_is_the_identity(self) -> None:
        assert X86_64Arch().reshift_va(X86_LINK_STEXT, -0x1000) == X86_LINK_STEXT

    @pytest.mark.parametrize("arch", DISTINCT_ARCHS, ids=lambda a: a.name)
    def test_round_trips_every_symbol_of_a_real_table(
        self, arch: ArchDefinition
    ) -> None:
        """The postcondition stated on the method, checked per architecture.

        Asserted over the mixed table rather than a single address so the
        per-CPU offsets -- the values the round trip must leave untouched
        rather than merely restore -- are inside the sample.
        """
        for name, runtime in _mixed_symbol_table().items():
            link = arch.deshift_va(runtime, ALMA_8_SHIFT)
            assert arch.reshift_va(link, ALMA_8_SHIFT) == runtime, name


class TestPercpuOffsetIsNotAKernelVa:
    """Pin the constants the per-symbol guard silently depends on.

    `deshift_va`'s guard works because a small per-CPU offset fails
    `is_kernel_va`. On AArch64 that holds for a reason worth pinning:
    `mask_pointer` unconditionally ORs in `0xFF00...`, so the masked offset is
    only *below* the VA floor because that floor is `0xFFFF...`. An architecture
    combining a tag-setting `mask_pointer` with a lower floor would break the
    guard, so the invariant is asserted over every registered architecture
    rather than only the two that ship with real dumps.
    """

    def test_aarch64_mask_does_not_lift_an_offset_into_the_kernel_range(
        self,
    ) -> None:
        arch = AArch64Arch()
        masked = arch.mask_pointer(0x100)

        assert masked == 0xFF00_0000_0000_0100
        assert masked < arch.kernel_va_range[0]
        assert arch.is_kernel_va(0x100) is False

    @pytest.mark.parametrize("arch", DISTINCT_ARCHS, ids=lambda a: a.name)
    @pytest.mark.parametrize("offset", [0x0, 0x100, 0x1000, 0xFF_FFFF])
    def test_no_arch_calls_a_percpu_offset_a_kernel_va(
        self, arch: ArchDefinition, offset: int
    ) -> None:
        assert arch.is_kernel_va(offset) is False
