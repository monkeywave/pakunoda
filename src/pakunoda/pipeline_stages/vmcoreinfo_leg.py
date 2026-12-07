"""The vmcoreinfo-types leg: a profile synthesized from the kernel's own note.

Tier 1 of the no-BTF type legs. A cross-validated note's ``OFFSET()``/``SIZE()``
lines become a profile through the shared accept tail
(`emit._accept_synthesized_profile`); a note with no kallsyms overlap is
accepted only after a memory-content check against the dump's own
``init_task`` (`_try_vmcoreinfo_types_blind`).
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from pakunoda.core.layout_claims import RUNNING_IDLE_COMM
from pakunoda.core.vmcoreinfo import note_declares_task_layout, select_vmcoreinfo
from pakunoda.errors import MemoryAccessError
from pakunoda.generators.vmcoreinfo_types import build_vmcoreinfo_type_store
from pakunoda.init_task import find_init_task_blind
from pakunoda.pipeline_stages import emit as _emit
from pakunoda.pipeline_stages.keys import (
    VMCOREINFO_TYPES_PROBE_KEY,
    VMCOREINFO_TYPES_PROVENANCE_KEY,
)
from pakunoda.pipeline_stages.vmcoreinfo import _blind_note_usable, _vmcoreinfo_types_provenance

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition
    from pakunoda.config import PakunodaConfig
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.type_store import TypeStore
    from pakunoda.core.vmcoreinfo import VMCoreinfoFacts
    from pakunoda.pipeline_stages.emit import _JudgedProfile
    from pakunoda.pipeline_stages.result import PipelineResult


def _try_vmcoreinfo_types(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    config: PakunodaConfig,
    result: PipelineResult,
    syms: dict[str, int],
    kaslr_shift: int,
) -> bool:
    """Synthesize a profile from a cross-validated vmcoreinfo note; True if used.

    Ordered above the donor `no_btf_fallback`: the note carries this build's own
    ``OFFSET()``/``SIZE()`` lines, a donor a neighbour's. Falls through unless
    the note describes ``task_struct`` (`note_declares_task_layout`; 3.10, 4.15
    and 4.19 notes publish no ``SIZE(task_struct)``), cross-validates against
    kallsyms, and yields a loadable profile the probe does not contradict.
    *syms*/*kaslr_shift* are the caller's live-kallsyms scan. A note that did not
    cross-validate goes to `_try_vmcoreinfo_types_blind`.
    """
    if arch is None or not note_declares_task_layout(result.scan_results):
        return False
    facts, _rejections = select_vmcoreinfo(
        result.scan_results,
        arch=arch,
        kernel_release=result.kernel_version or "",
        kallsyms_symbols=syms,
    )
    if facts is None:
        return False
    if not facts.cross_validated:
        return _try_vmcoreinfo_types_blind(dump, arch, result, facts)
    return _accept_cross_validated_note(dump, arch, result, syms, kaslr_shift, facts)


def _accept_cross_validated_note(
    dump: MemoryDump,
    arch: ArchDefinition,
    result: PipelineResult,
    syms: dict[str, int],
    kaslr_shift: int,
    facts: VMCoreinfoFacts,
) -> bool:
    """Build a cross-validated note's store and accept it through the shared tail."""
    store = build_vmcoreinfo_type_store(facts, arch, symbols=syms, banner_bytes=result.banner_bytes)
    if store is None:
        return False
    return (
        _emit._accept_synthesized_profile(
            dump,
            arch,
            result,
            syms,
            kaslr_shift,
            store,
            probe_key=VMCOREINFO_TYPES_PROBE_KEY,
            provenance_key=VMCOREINFO_TYPES_PROVENANCE_KEY,
            provenance=_vmcoreinfo_types_provenance(facts, "cross_validated"),
        )
        is None
    )


def _try_vmcoreinfo_types_blind(
    dump: MemoryDump,
    arch: ArchDefinition,
    result: PipelineResult,
    facts: VMCoreinfoFacts,
) -> bool:
    """Accept a kallsyms-free note, gated on a memory-content check; True if used.

    With no kallsyms the note's KASLR frame (its own KERNELOFFSET) cannot be
    cross-validated, so acceptance rests on a memory-content check instead:
    locate ``init_task`` by a symbol-free ``swapper/0`` scan, then require the
    idle task's ``comm`` and ``pid`` at the note's own offsets
    (`_blind_init_task_matches`). Anything missing or inconclusive declines and
    leaves the dump to the donor path; an unvalidated profile is never emitted.

    The preconditions are `_blind_note_usable`'s; the profile must then be
    loadable (`_loadable_blind_profile`). The structural probe is recorded,
    not gated on.
    """
    if not _blind_note_usable(result, facts):
        return False
    base = find_init_task_blind(dump, arch)
    if base is None or not _blind_init_task_matches(dump, arch, facts, base):
        return False
    loadable = _loadable_blind_profile(dump, arch, result, facts, base)
    if loadable is None:
        return False
    store, judged = loadable
    result.metadata[VMCOREINFO_TYPES_PROBE_KEY] = judged.verdict.to_metadata()
    _emit._commit_synthesized_profile(
        result,
        store,
        judged,
        VMCOREINFO_TYPES_PROVENANCE_KEY,
        _vmcoreinfo_types_provenance(facts, "blind_probe"),
    )
    return True


def _loadable_blind_profile(
    dump: MemoryDump,
    arch: ArchDefinition,
    result: PipelineResult,
    facts: VMCoreinfoFacts,
    base: int,
) -> tuple[TypeStore, _JudgedProfile] | None:
    """The note's store and its judgement, or None unless Vol3 could load it.

    The probe is anchored at *base*, the physical ``init_task`` the blind scan
    found (a note carries no ``linux_banner`` VA to anchor on), so its record
    holds real checks against the note's offsets, some beyond the
    `_blind_init_task_matches` gate. A refutation is recorded, not gated on.
    """
    note_symbols = dict(facts.symbols)
    store = build_vmcoreinfo_type_store(
        facts, arch, symbols=note_symbols, banner_bytes=result.banner_bytes
    )
    if store is None:
        return None
    judged = _emit._judge_synthesized_profile(
        dump,
        arch,
        result,
        note_symbols,
        0,
        store,
        init_task_phys=base,
    )
    if not judged.loadability.loadable:
        return None
    return store, judged


def _blind_init_task_matches(
    dump: MemoryDump,
    arch: ArchDefinition,
    facts: VMCoreinfoFacts,
    base: int,
) -> bool:
    """Whether the dump's init_task matches the note's offsets at ``base``.

    *base* is the physical address of ``init_task``. At the note's own
    ``OFFSET(task_struct.comm)`` and ``OFFSET(task_struct.pid)``, ``comm`` must
    read `RUNNING_IDLE_COMM` whole, terminator included (``swapper/0``, the idle
    task's name once secondary CPUs are up), and the 4-byte ``pid`` must be
    zero. A missing offset or a read error declines, never passes.
    """
    comm_offset = facts.member_offset("task_struct", "comm")
    pid_offset = facts.member_offset("task_struct", "pid")
    if comm_offset is None or pid_offset is None:
        return False
    try:
        comm = dump.read(base + comm_offset, len(RUNNING_IDLE_COMM))
        pid = dump.read_u32(base + pid_offset, arch.endianness)
    except MemoryAccessError:
        return False
    return comm == RUNNING_IDLE_COMM and pid == 0
