"""`ArchDefinition.init_mm_boundary_aliases`: generic labels by default, x86 appends its own."""

from __future__ import annotations

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.base import GENERIC_INIT_MM_BOUNDARY_ALIASES, ArchDefinition
from pakunoda.arch.registry import get_arch
from pakunoda.arch.x86_32 import X86_32Arch
from pakunoda.arch.x86_64 import X86_64Arch


def test_the_generic_default_holds_only_linker_labels() -> None:
    assert dict(GENERIC_INIT_MM_BOUNDARY_ALIASES) == {
        "start_code": ("_text", "_stext"),
        "brk": ("_end",),
    }


def test_x86_64_appends_startup_64_and_brk_base() -> None:
    """``setup_arch`` stores ``_text`` and ``_brk_end``; the latter reads ``__brk_base``
    when early boot reserved no brk pages, and ``startup_64`` is a label at ``_text``."""
    assert dict(X86_64Arch().init_mm_boundary_aliases) == {
        "start_code": ("_text", "_stext", "startup_64"),
        "brk": ("_end", "__brk_base"),
    }


@pytest.mark.parametrize("arch", [AArch64Arch()])
def test_ports_without_a_declaration_inherit_the_generic_labels(arch: ArchDefinition) -> None:
    assert arch.init_mm_boundary_aliases is GENERIC_INIT_MM_BOUNDARY_ALIASES


def test_x86_32_keeps_brk_base_as_the_shared_setup_c_implies() -> None:
    """i386 shares ``setup.c`` with x86-64, so ``__brk_base`` stays matched there."""
    aliases = X86_32Arch().init_mm_boundary_aliases
    assert aliases["brk"] == ("_end", "__brk_base")
    assert aliases["start_code"] == GENERIC_INIT_MM_BOUNDARY_ALIASES["start_code"]


def test_the_registry_default_is_the_generic_mapping() -> None:
    arch = get_arch("mips32")
    assert arch is not None
    assert arch.init_mm_boundary_aliases == GENERIC_INIT_MM_BOUNDARY_ALIASES


def test_every_port_keeps_the_generic_labels_in_front() -> None:
    """A port may append a spelling; it never drops or reorders the generic ones."""
    for arch in (X86_64Arch(), AArch64Arch(), X86_32Arch()):
        for role, generic in GENERIC_INIT_MM_BOUNDARY_ALIASES.items():
            assert arch.init_mm_boundary_aliases[role][: len(generic)] == generic, arch.name


def test_the_mappings_cannot_be_mutated_by_a_caller() -> None:
    for aliases in (X86_64Arch().init_mm_boundary_aliases, GENERIC_INIT_MM_BOUNDARY_ALIASES):
        with pytest.raises(TypeError):
            aliases["brk"] = ("_end",)  # type: ignore[index]
