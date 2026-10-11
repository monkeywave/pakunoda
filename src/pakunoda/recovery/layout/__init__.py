"""No-BTF type-layout recovery (roadmap N5, Ladder A rung 4).

The solvers in this package pin ``task_struct``/``mm_struct``/``cred`` member
offsets from a kernel image that carries kallsyms but neither BTF nor DWARF.
They all read memory through the two tiers in `reads`: `ImageReads` (Tier A,
kernel-image VAs through the image delta alone) and `WalkerReads` (Tier B, any
kernel VA through a verified page-table walk). Both satisfy the `WordReads`
protocol the module recoveries already take, so a solver is written once
against that protocol and tested against `FakeReads`.
"""

from pakunoda.recovery.layout.merge import BoundedSizeOracle, merge_layout_claims
from pakunoda.recovery.layout.population import recover_population_layout
from pakunoda.recovery.layout.reads import (
    Check,
    ImageReads,
    ImageReadsReport,
    WalkerReads,
    WalkerReadsReport,
    image_reads_for,
    image_window,
    walker_reads_for,
)

__all__ = [
    "BoundedSizeOracle",
    "Check",
    "ImageReads",
    "ImageReadsReport",
    "WalkerReads",
    "WalkerReadsReport",
    "image_reads_for",
    "image_window",
    "merge_layout_claims",
    "recover_population_layout",
    "walker_reads_for",
]
