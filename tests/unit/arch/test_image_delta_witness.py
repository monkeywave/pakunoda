"""`ArchDefinition.image_delta_witness_symbol`: the port-owned delta cross-check name."""

from __future__ import annotations

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.registry import get_arch
from pakunoda.arch.x86_32 import X86_32Arch
from pakunoda.arch.x86_64 import X86_64Arch


def test_aarch64_names_kimage_voffset() -> None:
    assert AArch64Arch().image_delta_witness_symbol == "kimage_voffset"


def test_the_x86_ports_declare_no_witness() -> None:
    assert X86_64Arch().image_delta_witness_symbol is None
    assert X86_32Arch().image_delta_witness_symbol is None


def test_the_registry_default_is_none() -> None:
    arch = get_arch("mips32")
    assert arch is not None
    assert arch.image_delta_witness_symbol is None
