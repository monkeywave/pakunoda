"""Turn a detector's answer into an `ArchClaim` the cascade can combine.

Detectors say "this is x86_64" or nothing. The cascade needs more: which rung
spoke, how hard its answer is, what it pinned about the ABI, and -- when it
could not speak -- *why*, because that prose is what reaches the operator if
every rung abstains. This module is the adapter between the two.

It lives apart from `arch/detection.py` deliberately. Four modules import
`detection` (`pipeline`, `machine`, `linux_banner_scanner`, `isf_validator`)
and none of them has any business depending on the evidence model, so the
dependency runs one way: claims -> detection, never the reverse.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from pakunoda.arch.detection import detect_arch_from_dump_header
from pakunoda.arch.evidence import ArchClaim, ArchSupport, ClaimStrength
from pakunoda.core.memory_dump import ELFCoreFormat

if TYPE_CHECKING:
    from pakunoda.core.memory_dump import MemoryDump

#: Rung name, used as the claim's identity in conflicts and in `agreeing`.
DUMP_HEADER_RUNG = "elf_header"

_NOT_AN_ELF_CORE = (
    "the capture has no ELF header to read (only an ELF core carries one; a "
    "LiME capture begins with its own header and a raw one with physical zero)"
)

_UNRECOGNISED_MACHINE = (
    "the ELF core's e_machine names no architecture this build recognises"
)


def claim_from_dump_header(dump: MemoryDump) -> ArchClaim:
    """Read the container's own statement of the target architecture.

    `e_machine` is DECISIVE for the same reason `new_utsname.machine` is: it is
    a statement rather than a heuristic over one. It is also the **only** rung
    that can reach a big-endian variant, because `ei_data` distinguishes
    `MIPS32BE` from `MIPS32` where a `uname -m` token cannot -- `UTS_MACHINE`
    carries no endianness component on MIPS at all.

    Gated on the format rather than on whether the bytes happen to parse.
    `detect_arch_from_dump_header` reads *file* offset 0, which is an ELF
    header only for an ELF core; for a LiME capture those bytes are the LiME
    header and for a raw one they are physical zero. Both would fail the magic
    check and yield None today, so the gate changes no answer -- but relying on
    "it happens to return None" is the accidental correctness this cascade
    exists to replace, and the gate is what keeps the rung honest if the
    detector ever grows a non-ELF branch.

    Cheap enough for the unconditional tier: one 64-byte read, no sweep.
    """
    if not isinstance(dump.format, ELFCoreFormat):
        return _abstains(_NOT_AN_ELF_CORE)

    arch = detect_arch_from_dump_header(dump.path)
    if arch is None:
        return _abstains(_UNRECOGNISED_MACHINE)

    return ArchClaim(
        rung=DUMP_HEADER_RUNG,
        strength=ClaimStrength.DECISIVE,
        support=ArchSupport.for_arch(arch),
        arch=arch,
        endianness=arch.endianness,
        pointer_size=arch.pointer_size,
        evidence=("elf_e_machine", f"ei_data={arch.endianness}"),
    )


def _abstains(why: str) -> ArchClaim:
    """This rung with nothing to say, and the reason it has nothing to say."""
    return ArchClaim(
        rung=DUMP_HEADER_RUNG,
        strength=ClaimStrength.DECISIVE,
        abstention=why,
    )
