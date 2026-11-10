"""What the synthesis's steps bind from, phase by phase.

`synthesis.synthesize` builds these in order; each step class's ``bind``
reads the one its phase hands it. Step modules import this module only under
``TYPE_CHECKING`` (bar a function-local import in `namespaces._namespace_steps`),
and it imports nothing of theirs at run time, so the binding contexts add no
module-level import edge between the steps and the synthesis.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.translate import VirtualTranslator
    from pakunoda.init_task import InitTaskResult
    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.symbol_synthesis.frames import _KaslrFrame
    from pakunoda.symbol_synthesis.phases import _SharedReads, _WalkerPhase
    from pakunoda.symbol_synthesis.pointer_chains import _ChainAnchors
    from pakunoda.symbol_synthesis.readers import _PhysMemory
    from pakunoda.symbol_synthesis.reporting import _Publication
    from pakunoda.symbol_synthesis.synthesis import SynthesisRequest
    from pakunoda.symbol_synthesis.translation import _ImageTranslation


@dataclass(frozen=True)
class _SynthesisRun:
    """What one synthesis holds fixed from start to finish, handed to every phase.

    The caller's arguments to `synthesize`, bundled once so each phase and
    step binding takes the run plus what the earlier phases built, rather than
    the same six values threaded through every signature.
    """

    dump: MemoryDump
    arch: ArchDefinition
    init_task: InitTaskResult
    btf_table: BTFTypeTable
    frame: _KaslrFrame
    out: _Publication
    request: SynthesisRequest

    @property
    def symbols(self) -> Mapping[str, int] | None:
        """The table's de-shifted (link-frame) addresses, if the caller has a table."""
        return self.request.evidence.symbols


@dataclass(frozen=True)
class _ImageInputs:
    """What ``swapper_pg_dir`` binds from: the image phase's readers and the borrowed mm.

    *borrowed_mm_va* is what `recover_borrowed_init_mm` published (already in
    place in the result), or None; *image*'s translator is the arithmetic one.
    """

    run: _SynthesisRun
    mem: _PhysMemory
    image: _ImageTranslation
    borrowed_mm_va: int | None


@dataclass(frozen=True)
class _NamespaceInputs:
    """What the namespace family binds from, after the walker and before the shared reads.

    `synthesis._anchor_phases` builds it by keyword and binds the namespace
    rows of `synthesis.STEP_SPECS` from it; `namespaces._namespace_steps` is a
    positional compatibility wrapper over the same fields. *translator* is the
    walking one.
    """

    btf_table: BTFTypeTable
    init_task_phys: int
    anchors: _ChainAnchors
    mem: _PhysMemory
    translator: VirtualTranslator
    image_window: tuple[int, int] | None
    symbols: Mapping[str, int] | None
    frame: _KaslrFrame


@dataclass(frozen=True)
class _Phases:
    """What the anchor phases hand the reader phase: each built once, in order."""

    run: _SynthesisRun
    mem: _PhysMemory
    image: _ImageTranslation
    anchors: _ChainAnchors
    walking: _WalkerPhase
    reads: _SharedReads


@dataclass(frozen=True)
class _LateInputs:
    """What ``mod_tree`` and the steps after it bind from: the phases and the ``modules`` answer.

    *modules_head* is the runtime list head the ``modules`` step returned, or
    why there is none.
    """

    phases: _Phases
    modules_head: int | str

    @property
    def run(self) -> _SynthesisRun:
        """The run the phases were built for, which every late step binds part of."""
        return self.phases.run
