"""R249: `LIST_POISON2` must survive the production pointer reader.

The kernel-VA reader `synthesize_data_symbols` hands the walks drops every
word that is not a kernel address -- and `LIST_POISON2` is chosen not to be
one. So the `_poison_verdict` tolerance never saw the poisoned ``prev`` on a
real dump: the walk refused as unreadable first (aristaeos 5.10, both
captures). `tolerating_list_poison2` lets that one value through raw. These
tests run the recovery through a reader with the production semantics (mask,
then require a kernel VA) on the real x86_64 and AArch64 definitions.
"""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.recovery.list_sentinels import (
    NET_NAMESPACE_LIST_UNREACHABLE_WARNING,
    recover_net_namespace_list,
    tolerating_list_poison2,
)
from tests.unit.recovery.test_list_sentinels import _NET_LIST_OFF, _btf_table

if TYPE_CHECKING:
    from collections.abc import Callable

    from pakunoda.arch.base import ArchDefinition

_POISON2 = 0xDEAD_0000_0000_0122

#: x86_64 and AArch64 kernel addresses: two static nodes and one slab node.
_LAYOUTS: dict[str, tuple[ArchDefinition, int, int, int]] = {
    "x86_64": (X86_64Arch(), 0xFFFF_FFFF_8300_0000, 0xFFFF_FFFF_8310_0000, 0xFFFF_8880_0400_0000),
    "aarch64": (AArch64Arch(), 0xFFFF_8000_0980_0000, 0xFFFF_8000_0970_0000, 0xFFFF_0000_C100_0000),
}


def _words(arch: ArchDefinition, ring: list[int], poisoned: int) -> dict[int, bytes]:
    """The ring's next/prev words as raw bytes, with *poisoned*'s prev set to LIST_POISON2."""
    memory: dict[int, bytes] = {}
    for index, node in enumerate(ring):
        nxt, prev = ring[(index + 1) % len(ring)], ring[index - 1]
        memory[node] = struct.pack(arch.pointer_format, nxt)
        memory[node + arch.pointer_size] = struct.pack(
            arch.pointer_format,
            _POISON2 if node == poisoned else prev,
        )
    return memory


def _kernel_va_reader(
    arch: ArchDefinition,
    memory: dict[int, bytes],
) -> Callable[[int], int | None]:
    """`synthesize_data_symbols._read_ptr`'s rule: mask, then require a kernel VA."""

    def read(phys: int) -> int | None:
        raw = _raw_reader(arch, memory)(phys)
        if not raw:
            return None
        masked = arch.mask_pointer(raw)
        return masked if arch.is_kernel_va(masked) else None

    return read


def _raw_reader(arch: ArchDefinition, memory: dict[int, bytes]) -> Callable[[int], int | None]:
    """The unfiltered word, or None where nothing is mapped."""

    def read(phys: int) -> int | None:
        word = memory.get(phys)
        return None if word is None else int(struct.unpack(arch.pointer_format, word)[0])

    return read


def _recover(arch_key: str, *, tolerant: bool) -> tuple[int | None, str]:
    arch, init_net, sentinel, slab = _LAYOUTS[arch_key]
    memory = _words(arch, [init_net + _NET_LIST_OFF, slab, sentinel], poisoned=slab)
    read_ptr = _kernel_va_reader(arch, memory)
    if tolerant:
        read_ptr = tolerating_list_poison2(read_ptr, _raw_reader(arch, memory))
    return recover_net_namespace_list(
        init_net,
        btf_table=_btf_table(),
        read_ptr=read_ptr,
        va_to_phys=lambda va: va,
        in_image=lambda va: va != slab,
    )


@pytest.mark.parametrize("arch_key", sorted(_LAYOUTS))
class TestThroughTheProductionReaderRule:
    def test_the_kernel_va_reader_alone_refuses(self, arch_key: str) -> None:
        """The defect: the filtered reader turns the poison into an unreadable link."""
        assert _recover(arch_key, tolerant=False) == (None, NET_NAMESPACE_LIST_UNREACHABLE_WARNING)

    def test_the_tolerant_reader_recovers_the_sentinel(self, arch_key: str) -> None:
        sentinel = _LAYOUTS[arch_key][2]
        assert _recover(arch_key, tolerant=True) == (sentinel, "")


class TestToleratingListPoison2:
    def test_a_valid_pointer_passes_unchanged(self) -> None:
        read = tolerating_list_poison2(lambda _: 0xFFFF_8000_0000_1000, lambda _: 1)
        assert read(0) == 0xFFFF_8000_0000_1000

    @pytest.mark.parametrize("raw", [_POISON2, 0x122])
    def test_list_poison2_passes_raw(self, raw: int) -> None:
        assert tolerating_list_poison2(lambda _: None, lambda _: raw)(0) == raw

    @pytest.mark.parametrize("raw", [0, 0x100, 0xDEAD_0000_0000_0100, 0x1234_5678, None])
    def test_any_other_rejected_word_stays_none(self, raw: int | None) -> None:
        assert tolerating_list_poison2(lambda _: None, lambda _: raw)(0) is None
