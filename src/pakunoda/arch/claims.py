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
from pakunoda.arch.kernel_config import read_kernel_config
from pakunoda.core.memory_dump import ELFCoreFormat

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pakunoda.core.memory_dump import MemoryDump

#: Rung name, used as the claim's identity in conflicts and in `agreeing`.
DUMP_HEADER_RUNG = "elf_header"

#: Rung name for the kernel's own embedded ``.config``.
KERNEL_CONFIG_RUNG = "kernel_config"

_NO_CONFIG_FOUND = (
    "the kernel carries no readable embedded configuration (it was built "
    "without CONFIG_IKCONFIG, or the IKCFG_ST blob did not decompress)"
)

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


def claim_from_kernel_config(options: Mapping[str, str] | None) -> ArchClaim:
    """Read the kernel's own ``.config`` as an architecture claim.

    STRONG rather than DECISIVE, and the line is worth stating. ``e_machine``
    and ``new_utsname.machine`` are the kernel or its container naming the
    architecture in a field that exists to name it; a ``.config`` states build
    options from which the architecture is *derived*, one inference step away.
    The practical difference is that the other two rungs can defend their
    uniqueness -- one ELF header per container, many agreeing ``new_utsname``
    copies to vote over -- while a gzipped config blob has no counting argument
    available. STRONG is also exactly the definition this level carries: a
    structural fact only one ABI satisfies.

    It earns its place regardless of rank, because it answers what nothing else
    can. `machine.read_machine` establishes from kernel source that MIPS never
    puts byte order in ``UTS_MACHINE`` and therefore abstains on it; the BTF
    orientation probe answers it only where BTF exists; the ELF rung only where
    the capture is an ELF core. ``CONFIG_CPU_BIG_ENDIAN`` is the one endianness
    oracle left on a big-endian MIPS image with neither -- which is why S4b
    exists and why this claim is worth a rung of its own.

    Takes the parsed options rather than a dump, so this module keeps
    `evidence`'s discipline of never opening one. Locating the blob and
    decompressing it is `scanners.kernel_config_scanner`'s work, and it is not
    free -- an IKCFG_ST sweep is a full pass over the image -- so which tier
    calls this is the caller's decision to justify, not this rung's to assume.
    *options* is None when no blob was found or none decompressed.
    """
    if not options:
        return _config_abstains(_NO_CONFIG_FOUND)

    reading = read_kernel_config(options)
    established_nothing = not any(
        (reading.arch, reading.machine, reading.endianness, reading.pointer_size)
    )
    if established_nothing:
        return _config_abstains(reading.note or _NO_CONFIG_FOUND)

    # An incomplete reading *speaks*. A config naming the MIPS family and its
    # pointer width without stating byte order has established something real,
    # and `ArchClaim` is built for exactly that: a claim pinning half an ABI
    # filters the cascade's winner rather than competing with it. Abstaining
    # here would discard the width and leave the operator with silence.
    return ArchClaim(
        rung=KERNEL_CONFIG_RUNG,
        strength=ClaimStrength.STRONG,
        support=reading.support,
        arch=reading.arch,
        endianness=reading.endianness,
        pointer_size=reading.pointer_size,
        machine=reading.machine,
        # The note joins the evidence rather than being dropped: it is the only
        # place that says *which* half went unstated, and `abstention` is not
        # available on a claim that speaks.
        evidence=reading.evidence + ((reading.note,) if reading.note else ()),
    )


def _abstains(why: str) -> ArchClaim:
    """This rung with nothing to say, and the reason it has nothing to say."""
    return ArchClaim(
        rung=DUMP_HEADER_RUNG,
        strength=ClaimStrength.DECISIVE,
        abstention=why,
    )


def _config_abstains(why: str) -> ArchClaim:
    """The config rung with nothing to say, and why."""
    return ArchClaim(
        rung=KERNEL_CONFIG_RUNG,
        strength=ClaimStrength.STRONG,
        abstention=why,
    )
