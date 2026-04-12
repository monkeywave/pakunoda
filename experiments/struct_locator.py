"""Locate kernel struct instances by pointer chasing from init_task.

Given init_task's physical address and a candidate ISF profile,
dereferences struct pointers to find instances of cred, module, etc.
Each located instance can then be scored against ISF profile layouts.
"""
from __future__ import annotations

import logging
import struct as _struct
from dataclasses import dataclass
from typing import Any

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from pakunoda.core.memory_dump import MemoryDump
from pakunoda.research.structural.direct_mapping import translate_va_to_pa

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class LocatedStruct:
    """A struct instance located in the dump."""

    struct_name: str
    phys_addr: int
    method: str  # how it was found: "symbol", "pointer_chase", "list_walk"


def locate_structs(
    dump: MemoryDump,
    init_task_phys: int,
    isf_data: dict[str, Any],
    symbols: dict[str, int],
    page_offset_base: int,
    phys_base: int = 0,
    arch_name: str = "x86_64",
) -> list[LocatedStruct]:
    """Locate instances of multiple struct types by pointer chasing.

    Starting from init_task, follows typed pointers declared in the ISF
    to find instances of cred, module, and other forensic structs.
    """
    results = [
        LocatedStruct("task_struct", init_task_phys, "symbol"),
    ]

    user_types = isf_data.get("user_types", {})
    task_fields = user_types.get("task_struct", {}).get("fields", {})

    cred = _locate_cred(
        dump, init_task_phys, task_fields,
        page_offset_base, phys_base, arch_name,
    )
    if cred is not None:
        results.append(cred)

    module = _locate_first_module(
        dump, user_types, symbols,
        page_offset_base, phys_base, arch_name,
    )
    if module is not None:
        results.append(module)

    return results


def _locate_cred(
    dump: MemoryDump,
    init_task_phys: int,
    task_fields: dict[str, Any],
    page_offset_base: int,
    phys_base: int,
    arch_name: str,
) -> LocatedStruct | None:
    """Locate cred by dereferencing init_task->cred pointer."""
    cred_field = task_fields.get("cred")
    if cred_field is None:
        return None
    cred_offset = cred_field.get("offset", -1)
    if cred_offset < 0:
        return None

    try:
        ptr_data = dump.read(init_task_phys + cred_offset, 8)
        cred_va = _struct.unpack("<Q", ptr_data)[0]
    except Exception:
        return None

    cred_pa = translate_va_to_pa(
        cred_va, page_offset_base, arch_name, phys_base,
    )
    if cred_pa is None or cred_pa < 0:
        return None

    logger.debug("cred at VA %#x -> PA %#x", cred_va, cred_pa)
    return LocatedStruct("cred", cred_pa, "pointer_chase")


def _locate_first_module(
    dump: MemoryDump,
    user_types: dict[str, Any],
    symbols: dict[str, int],
    page_offset_base: int,
    phys_base: int,
    arch_name: str,
) -> LocatedStruct | None:
    """Locate first loaded module via the 'modules' list_head symbol."""
    modules_va = symbols.get("modules")
    if modules_va is None:
        return None

    modules_pa = translate_va_to_pa(
        modules_va, page_offset_base, arch_name, phys_base,
    )
    if modules_pa is None:
        return None

    # modules is a list_head; read .next pointer
    try:
        next_data = dump.read(modules_pa, 8)
        next_va = _struct.unpack("<Q", next_data)[0]
    except Exception:
        return None

    # Subtract the 'list' field offset within struct module
    module_fields = user_types.get("module", {}).get("fields", {})
    list_field = module_fields.get("list")
    if list_field is None:
        return None
    list_offset = list_field.get("offset", 0)

    module_va = next_va - list_offset
    module_pa = translate_va_to_pa(
        module_va, page_offset_base, arch_name, phys_base,
    )
    if module_pa is None or module_pa < 0:
        return None

    logger.debug("module at VA %#x -> PA %#x", module_va, module_pa)
    return LocatedStruct("module", module_pa, "list_walk")
