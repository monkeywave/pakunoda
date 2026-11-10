"""Turn a detector's answer into an `ArchClaim` the cascade can combine.

Detectors say "this is x86_64" or nothing. The cascade needs more: which rung
spoke, how hard its answer is, what it pinned about the ABI, and -- when it
could not speak -- *why*, because that prose is what reaches the operator if
every rung abstains. This module is the adapter between the two.

It lives apart from `arch/detection.py` so that modules importing `detection`
need not depend on the evidence model: the dependency runs claims -> detection,
never the reverse. For the same layering reason `recovery.utsname` is imported
type-only (`recovery` depends on `arch`, not the other way round).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING

from pakunoda.arch.btf_names import read_btf_name_arch
from pakunoda.arch.detection import (
    detect_arch_from_dump_header,
    extract_release,
    read_banner_arch,
)
from pakunoda.arch.evidence import ArchClaim, ArchSupport, ClaimStrength
from pakunoda.arch.kernel_config import read_kernel_config
from pakunoda.arch.machine import read_machine
from pakunoda.arch.mips import MIPS32Arch, MIPS64Arch
from pakunoda.arch.orientation import (
    combine_orientation,
    read_btf_orientation,
    read_token_index_orientation,
)
from pakunoda.core.memory_dump import ELFCoreFormat

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.arch.detection import BannerReading
    from pakunoda.arch.kernel_config import KernelConfigReading
    from pakunoda.arch.machine import MachineReading
    from pakunoda.arch.orientation import OrientationReading
    from pakunoda.core.memory_dump import MemoryDump

    # Type-only to avoid an import cycle: `recovery.utsname` imports
    # `arch.base`. This rung only reads fields off the facts object at runtime.
    from pakunoda.recovery.utsname import UtsnameFacts

#: Rung name, used as the claim's identity in conflicts and in `agreeing`.
DUMP_HEADER_RUNG = "elf_header"

#: Rung name for the kernel's own embedded ``.config``.
KERNEL_CONFIG_RUNG = "kernel_config"

#: Rung name for the ``Linux version ...`` banner.
BANNER_RUNG = "banner"

#: Rung name for the carved ``new_utsname.machine`` token.
UTSNAME_RUNG = "utsname"

#: Rung name for the BTF-header byte-order probe.
BTF_ORIENTATION_RUNG = "btf_orientation"

#: Rung name for the arch-exclusive type names in a BTF string section.
BTF_NAMES_RUNG = "btf_type_names"

#: Rung name for the kallsyms ``token_index`` byte-order probe.
TOKEN_INDEX_RUNG = "token_index"

_NO_CONFIG_FOUND = (
    "the kernel carries no readable embedded configuration (it was built "
    "without CONFIG_IKCONFIG, or the IKCFG_ST blob did not decompress)"
)

_NOT_AN_ELF_CORE = (
    "the capture has no ELF header to read (only an ELF core carries one; a "
    "LiME capture begins with its own header and a raw one with physical zero)"
)

_UNRECOGNISED_MACHINE = "the ELF core's e_machine names no architecture this build recognises"

_NO_BANNER = (
    "no Linux banner was located (the capture is not a Linux image, the "
    "banner's page is absent from the dump, or the scanner ranked no "
    "candidate high enough to publish)"
)

_BANNER_NAMES_NOTHING = (
    "the banner names no architecture in any position this reader treats as "
    "one (its tokens are a build host or a compiler name, or it carries none)"
)

_NO_UTSNAME_CARVE = (
    "the 'struct new_utsname' carve was not run for this image (the cascade "
    "never escalated to it, or an earlier rung answered first)"
)

_NO_UTSNAME_IDENTITY = (
    "the carve published no kernel identity (no record was found, or the vote "
    "over the carved records ended level)"
)

_UNRECOGNISED_UTS_MACHINE = (
    "the carved 'new_utsname.machine' names no architecture and no Linux port "
    "this build knows of (the field is empty, or its bytes are not a machine "
    "token at all)"
)

_NO_ORIENTATION_WINDOW = (
    "no window was handed to the byte-order probe (the scanner located no "
    "region worth probing, so nothing was read rather than nothing was found)"
)

_NO_BTF_STRING_SECTION = (
    "no BTF string section was handed to this rung (the scanner located no BTF "
    "blob, or the cascade never escalated to one), so nothing was read rather "
    "than nothing was found"
)

#: Last-resort prose for the BTF-names rung, expected to be unreachable because
#: `read_btf_name_arch` and `read_machine` give every abstention a reason; it
#: guarantees the rung still names itself and says something.
_BTF_NAMES_ESTABLISHED_NOTHING = (
    "the BTF type names established no architecture, and the reader gave no reason"
)


@dataclass(frozen=True)
class HintAccounting:
    """How many banner hints a caller acted on, out of how many it had.

    One object rather than two optional integers, so a half-stated count
    (``used`` without ``offered``) cannot be constructed.
    """

    used: int
    offered: int

    def __str__(self) -> str:
        """The fragment's value: ``used/offered``."""
        return f"{self.used}/{self.offered}"


_ORIENTATION_DID_NOT_SEPARATE = (
    "the byte-order probe read its window and neither order separated from the "
    "other (the window holds no structure of the kind this probe tests, or it "
    "holds structures that both orders accept, so nothing was established "
    "rather than nothing was read)"
)

#: The MIPS family, for the one reading `claim_from_banner` declines to publish.
#: Tested by class: `MIPS32BEArch` and `MIPS64BEArch` subclass these two, so the
#: tuple covers every MIPS definition without trusting registry identity or a
#: display-name prefix.
_MIPS_FAMILY: tuple[type[ArchDefinition], ...] = (MIPS32Arch, MIPS64Arch)

_MIPS_BANNER_STATES_NO_BYTE_ORDER = (
    "this banner names the MIPS family and the pointer width but not the byte "
    "order, which no MIPS machine token carries; the reader answers with a "
    "little-endian definition and that half of its answer is withheld here "
    "rather than published as a measurement"
)


def claim_from_dump_header(dump: MemoryDump) -> ArchClaim:
    """Read the container's own statement of the target architecture.

    DECISIVE: ``e_machine`` is a statement, and via ``ei_data`` the only rung that
    reaches a big-endian MIPS variant. Gated on the format because
    `detect_arch_from_dump_header` reads *file* offset 0, an ELF header only for an
    ELF core. Cheap: one 64-byte read.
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


def claim_from_kernel_config(
    options: Mapping[str, str] | None,
    *,
    config_version: str | None = None,
    banner: str | None = None,
) -> ArchClaim:
    """Read the kernel's own ``.config`` as an architecture claim.

    STRONG, not DECISIVE: the architecture is derived from build options, and the
    page cache can hold configs for other kernels.

    Args:
        options: Parsed ``CONFIG_`` options, or None when no blob was found.
        config_version: The blob's header version, if read.
        banner: The running kernel's banner text, if known.

    With both set, a version mismatch (`_config_names_another_kernel`) makes the
    rung abstain; even a WEAK banner can veto, since the failure is abstention.
    """
    if not options:
        return _config_abstains(_NO_CONFIG_FOUND)

    if (
        config_version is not None
        and banner is not None
        and _config_names_another_kernel(config_version, banner)
    ):
        return _config_abstains(_foreign_config(config_version, banner))

    reading = read_kernel_config(options)
    established_nothing = not any(
        (reading.arch, reading.machine, reading.endianness, reading.pointer_size)
    )
    if established_nothing:
        return _config_abstains(reading.note or _NO_CONFIG_FOUND)
    return _kernel_config_claim(reading)


def _kernel_config_claim(reading: KernelConfigReading) -> ArchClaim:
    """A config reading that established something, published as a claim.

    An incomplete reading still speaks (e.g. MIPS width without byte order): a
    claim pinning half an ABI filters the winner rather than competing with it.
    The reading's note is appended to the evidence, and `pae` is carried so
    `ArchVerdict.pae` sees ``CONFIG_X86_PAE`` even when a DECISIVE rung wins.
    """
    return ArchClaim(
        rung=KERNEL_CONFIG_RUNG,
        strength=ClaimStrength.STRONG,
        support=reading.support,
        arch=reading.arch,
        endianness=reading.endianness,
        pointer_size=reading.pointer_size,
        machine=reading.machine,
        evidence=_with_note(reading.evidence, reading.note),
        pae=reading.pae,
    )


def claim_from_banner(banner: str | None) -> ArchClaim:
    """Read the architecture a banner names, at the strength its position earns.

    Anchored rules are MODERATE (a position convention reserves, not a
    structural invariant, and never DECISIVE since the banner describes the
    build rather than stating the architecture). Unanchored rules are WEAK, so
    `needs_escalation` sends such an image -- e.g. a 32-bit kernel cross-built
    on an ``amd64``-named host -- to a rung that opens the dump.

    MIPS readings are filtered by `_mips_banner_claim`: the banner states family
    and width but never byte order, so the little-endian definition
    `read_banner_arch` returns is not published as such.

    Free in the unconditional tier: the banner is already in hand. *banner* is
    None where none was found, which must reach a refusal.
    """
    if not banner:
        return _silent_banner(_NO_BANNER)

    reading = read_banner_arch(banner)
    # The `is None` form (not `not reading.resolved`) narrows `reading.arch` for
    # mypy before the `ArchSupport.for_arch` call below.
    if reading.arch is None:
        # The reading's note distinguishes "an i686 token in no position that
        # makes it an architecture" from "nothing matched at all".
        return _silent_banner(reading.note or _BANNER_NAMES_NOTHING)

    strength = ClaimStrength.MODERATE if reading.anchored else ClaimStrength.WEAK
    evidence = _banner_evidence(reading)
    if isinstance(reading.arch, _MIPS_FAMILY):
        return _mips_banner_claim(reading.arch, strength, evidence)
    return _banner_claim(reading.arch, strength, evidence, reading.pae)


def _silent_banner(why: str) -> ArchClaim:
    """An abstaining banner claim, labelled WEAK.

    WEAK is the floor of this rung's range; with no rule fired there is no
    strength to report, and resolution never reads an abstention's strength.
    """
    return _silent(BANNER_RUNG, ClaimStrength.WEAK, why)


def _banner_evidence(reading: BannerReading) -> tuple[str, ...]:
    """The evidence fragments of a banner reading that named an architecture.

    Includes the rule's note, since `abstention` is unavailable on a claim that
    speaks and an unanchored reading's caveat is the most useful thing it
    carries.
    """
    fragments: tuple[str, ...] = (
        f"banner.rule={reading.rule}",
        f"banner.anchored={reading.anchored}",
    )
    # Recorded only where the flavour stated PAE either way; False (positively
    # non-PAE) is a finding, None (silent) adds no fragment.
    if reading.pae is not None:
        fragments += (f"banner.pae={reading.pae}",)
    return _with_note(fragments, reading.note)


def _banner_claim(
    arch: ArchDefinition,
    strength: ClaimStrength,
    evidence: tuple[str, ...],
    pae: bool | None,
) -> ArchClaim:
    """A non-MIPS banner reading, published as the architecture it names.

    *arch* is `reading.arch`, never `reading.configured_arch`: claims are
    compared by identity (`_contradicts`, `ArchVerdict.agreeing`), so the PAE
    instance would look like a disagreement with every rung that cannot see
    PAE. The fact travels in `pae` instead.
    """
    return ArchClaim(
        rung=BANNER_RUNG,
        strength=strength,
        support=ArchSupport.for_arch(arch),
        arch=arch,
        endianness=arch.endianness,
        pointer_size=arch.pointer_size,
        evidence=evidence,
        pae=pae,
    )


def _mips_banner_claim(
    arch: ArchDefinition, strength: ClaimStrength, evidence: tuple[str, ...]
) -> ArchClaim:
    """A MIPS banner reading, published as the width it read and nothing more.

    No MIPS banner or ``UTS_MACHINE`` token states byte order (`machine._read_byte_order_silent`),
    so publishing `read_banner_arch`'s little-endian definition would put a guessed
    byte order into the verdict. The claim keeps `pointer_size` and leaves `arch`
    and `endianness` None -- a partial claim that filters the winner.
    """
    return ArchClaim(
        rung=BANNER_RUNG,
        strength=strength,
        # UNKNOWN: the claim names no architecture, so the support of the
        # withheld definition would be misleading.
        support=ArchSupport.UNKNOWN,
        arch=None,
        endianness=None,
        pointer_size=arch.pointer_size,
        evidence=evidence + (_MIPS_BANNER_STATES_NO_BYTE_ORDER,),
    )


def claim_from_utsname(facts: UtsnameFacts | None, *, pae: bool | None = None) -> ArchClaim:
    """Read the kernel's own ``uname -m`` token as an architecture claim.

    DECISIVE: ``new_utsname.machine``'s only content is the answer. Gated on
    ``facts.machine``, not ``facts.fired``, since a tied vote withholds the
    identity; counts become floors when ``hits_truncated``. Escalation only.

    Args:
        facts: The carve's result, or None when it was never run.
        pae: A ``CONFIG_X86_PAE`` reading from elsewhere; ``UTS_MACHINE`` never states it.
    """
    if facts is None:
        return _silent(UTSNAME_RUNG, ClaimStrength.DECISIVE, _NO_UTSNAME_CARVE)
    if facts.machine is None:
        return _silent(
            UTSNAME_RUNG,
            ClaimStrength.DECISIVE,
            facts.abstention or _NO_UTSNAME_IDENTITY,
        )

    reading = read_machine(facts.machine, pae=pae)
    if _machine_established_nothing(reading):
        return _silent(
            UTSNAME_RUNG,
            ClaimStrength.DECISIVE,
            reading.note or _UNRECOGNISED_UTS_MACHINE,
        )
    return _utsname_claim(facts, reading)


def _machine_established_nothing(reading: MachineReading) -> bool:
    """Whether a `read_machine` reading established nothing a claim could carry.

    Unlike the config rung's test, `reading.machine` is not consulted: it is
    always the token passed in. An UNIMPLEMENTED port counts as established,
    so it is declined by name.
    """
    return not any(
        (
            reading.arch,
            reading.endianness,
            reading.pointer_size,
            reading.support is ArchSupport.UNIMPLEMENTED,
        )
    )


def _utsname_claim(facts: UtsnameFacts, reading: MachineReading) -> ArchClaim:
    """A ``uname -m`` reading that established something, as a DECISIVE claim."""
    return ArchClaim(
        rung=UTSNAME_RUNG,
        strength=ClaimStrength.DECISIVE,
        support=reading.support,
        arch=reading.arch,
        endianness=reading.endianness,
        pointer_size=reading.pointer_size,
        machine=reading.machine,
        evidence=_with_note(_utsname_evidence(facts, reading.machine), reading.note),
        pae=reading.pae,
    )


def claim_from_btf_type_names(strings: bytes | None) -> ArchClaim:
    """Read the arch-exclusive type names in a BTF string section as a claim.

    STRONG: a vmlinux BTF names only types compiled into that kernel. Not DECISIVE:
    a dump can hold several BTF blobs and this rung cannot prove which is the
    running kernel's. *strings* is the string section (``str_len`` bytes at
    ``hdr_len + str_off``) or None; it usually lies beyond `base.ORIENTATION_RADIUS`
    of the banner, so this rung is escalation-only.

    ``aarch64_be`` compiles the same ``arch/arm64`` sources and reads as
    little-endian AArch64 here; `claim_from_btf_orientation` reads the real order
    and `resolve_architecture` records the conflict.
    """
    if strings is None:
        return _silent(BTF_NAMES_RUNG, ClaimStrength.STRONG, _NO_BTF_STRING_SECTION)

    reading = read_btf_name_arch(strings)
    if reading.machine is None:
        return _silent(
            BTF_NAMES_RUNG, ClaimStrength.STRONG, reading.note or _BTF_NAMES_ESTABLISHED_NOTHING
        )

    machine_reading = read_machine(reading.machine)
    if _machine_established_nothing(machine_reading):
        return _silent(
            BTF_NAMES_RUNG,
            ClaimStrength.STRONG,
            machine_reading.note or _BTF_NAMES_ESTABLISHED_NOTHING,
        )
    return _btf_names_claim(reading.evidence, machine_reading)


def _btf_names_claim(evidence: tuple[str, ...], machine_reading: MachineReading) -> ArchClaim:
    """A BTF type-name reading resolved through `read_machine`, as a STRONG claim.

    `read_machine` decides whether the named port has a definition here or is
    declined by name.
    """
    return ArchClaim(
        rung=BTF_NAMES_RUNG,
        strength=ClaimStrength.STRONG,
        support=machine_reading.support,
        arch=machine_reading.arch,
        endianness=machine_reading.endianness,
        pointer_size=machine_reading.pointer_size,
        machine=machine_reading.machine,
        evidence=_with_note(evidence, machine_reading.note),
    )


def claim_from_btf_orientation(window: bytes | None) -> ArchClaim:
    """Decide a window's byte order from the BTF headers in it, naming no arch.

    Endianness only: a BTF header says nothing about pointer width. STRONG because
    the header's sections tile, so its offsets agree in exactly one byte order; it
    abstains where no BTF exists. *window* is None where none was located, which
    differs from a window holding no BTF.
    """
    return _orientation_claim(
        BTF_ORIENTATION_RUNG,
        ClaimStrength.STRONG,
        None if window is None else read_btf_orientation(window),
    )


def claim_from_token_index_orientation(window: bytes | None) -> ArchClaim:
    """Decide a window's byte order from the kallsyms ``token_index`` in it.

    WEAK: byte-swapped data satisfies the predicate often enough that the wrong
    order can outscore the right one. The probe's exclusivity rule makes such a
    window abstain, but the predicate is known to fire both ways. Covers pre-BTF
    kernels; slow over a whole image, so it is handed a window.
    """
    return _orientation_claim(
        TOKEN_INDEX_RUNG,
        ClaimStrength.WEAK,
        None if window is None else read_token_index_orientation(window),
    )


def claim_from_btf_orientation_windows(
    windows: Sequence[bytes],
    *,
    hints: HintAccounting | None = None,
) -> ArchClaim:
    """`claim_from_btf_orientation` over several banner-local windows at once.

    `base.banner_local_regions` splits at physical-range boundaries, which
    `MemoryDump.read` will not span; `combine_orientation` sums the readings. *hints*
    records hints used/offered; None publishes ``orientation.hints=unstated``.
    """
    return _orientation_windows_claim(
        BTF_ORIENTATION_RUNG,
        ClaimStrength.STRONG,
        windows,
        read_btf_orientation,
        hints,
    )


def claim_from_token_index_orientation_windows(
    windows: Sequence[bytes],
    *,
    hints: HintAccounting | None = None,
) -> ArchClaim:
    """`claim_from_token_index_orientation` over several banner-local windows.

    The token-index probe keeps only offsets even within its buffer, so window
    alignment (`base.banner_local_regions`) and summing rather than splicing
    (`combine_orientation`) matter here. Still WEAK: more windows add evidence
    for both orders alike.
    """
    return _orientation_windows_claim(
        TOKEN_INDEX_RUNG,
        ClaimStrength.WEAK,
        windows,
        read_token_index_orientation,
        hints,
    )


def _utsname_evidence(facts: UtsnameFacts, machine: str) -> tuple[str, ...]:
    """The counting argument behind a utsname claim, in auditable fragments.

    Counts are reported with ``>=`` when the sweep was capped, since a truncated
    enumeration only bounds them from below.
    """
    agreeing = sum(1 for c in facts.candidates if c.identity == facts.identity)
    relation = ">=" if facts.hits_truncated else "="
    fragments = [
        f"utsname.machine={machine!r}",
        f"utsname.agreeing_records{relation}{agreeing}",
        f"utsname.records{relation}{len(facts.candidates)}",
        f"utsname.unanimous={facts.unanimous}",
    ]
    if facts.hits_truncated:
        fragments.append(
            "the record sweep stopped at its 'max_signature_hits' cap, so these "
            "counts are over what was looked at rather than over what is there"
        )
    return tuple(fragments)


def _with_note(evidence: tuple[str, ...], note: str | None) -> tuple[str, ...]:
    """A speaking claim's evidence, with the reading's caveat appended if any.

    A speaking claim has no `abstention`, so the note would otherwise be lost.
    An empty note adds no fragment.
    """
    return evidence + ((note,) if note else ())


def _orientation_claim(
    rung: str, strength: ClaimStrength, reading: OrientationReading | None
) -> ArchClaim:
    """One byte-order probe's reading as a claim, or its silence as one.

    The two silences take different prose because the operator acts on it: "no
    window was handed over" points at the scanner, "the orders did not
    separate" points at another rung.
    """
    if reading is None:
        return _silent(rung, strength, _NO_ORIENTATION_WINDOW)
    if reading.endianness is None:
        return _silent(rung, strength, reading.note or _ORIENTATION_DID_NOT_SEPARATE)

    return ArchClaim(
        rung=rung,
        strength=strength,
        # UNKNOWN: this rung recognises no architecture. `resolve_architecture`
        # recomputes the winner's support, and a claim naming no arch never wins.
        support=ArchSupport.UNKNOWN,
        endianness=reading.endianness,
        evidence=reading.evidence,
    )


def _orientation_windows_claim(
    rung: str,
    strength: ClaimStrength,
    windows: Sequence[bytes],
    probe: Callable[[bytes], OrientationReading],
    hints: HintAccounting | None,
) -> ArchClaim:
    """Probe every window, combine the readings, publish what was read.

    The window accounting is appended after `_orientation_claim` so that it
    survives on an abstention too, where `_silent` carries no evidence.
    """
    reading = combine_orientation([probe(window) for window in windows])
    claim = _orientation_claim(rung, strength, reading)
    accounting = _window_accounting(windows, hints)
    return replace(claim, evidence=claim.evidence + accounting)


def _window_accounting(windows: Sequence[bytes], hints: HintAccounting | None) -> tuple[str, ...]:
    """How much was read and how much was offered, as auditable fragments.

    The window count repeats the reading's ``orientation.windows`` because an
    abstaining claim keeps none of the reading's evidence. The hint fragment is
    ``unstated`` rather than omitted when the caller gave no count.
    """
    return (
        f"orientation.windows_probed={len(windows)}",
        f"orientation.window_bytes={sum(len(window) for window in windows)}",
        f"orientation.hints={hints if hints is not None else 'unstated'}",
    )


def _silent(rung: str, strength: ClaimStrength, why: str) -> ArchClaim:
    """A rung with nothing to say, and the reason it has nothing to say.

    The one place any rung's abstention is built; strength is a parameter
    because the banner rung's varies with the rule that fired.
    """
    return ArchClaim(rung=rung, strength=strength, abstention=why)


def _abstains(why: str) -> ArchClaim:
    """The ELF rung with nothing to say, and the reason it has nothing to say."""
    return _silent(DUMP_HEADER_RUNG, ClaimStrength.DECISIVE, why)


#: The leading dotted-decimal run of a version or release string. Both
#: ``6.19.11`` (a config header's ``$(KERNELVERSION)``) and ``6.19.11-arch1-1``
#: (a banner's ``UTS_RELEASE``) reduce to ``6.19.11`` under it, which is the
#: whole basis on which the two are comparable at all -- see
#: `_config_names_another_kernel`.
_NUMERIC_HEAD_RE = re.compile(r"\d+(?:\.\d+)*")


def _config_names_another_kernel(config_version: str, banner: str) -> bool:
    """Whether a config's header version contradicts the banner's release.

    ``KERNELRELEASE = KERNELVERSION + LOCALVERSION`` (top-level ``Makefile``),
    so the banner's release is the config's version plus a suffix
    (``6.19.11`` against ``6.19.11-arch1-1``) and plain ``!=`` would always
    refuse. Instead the leading dotted-decimal runs are compared component-wise
    as a prefix, so ``-rc`` suffixes reduce alike and a truncated header says
    less rather than disagreeing.

    Residual risk: a same-series sibling (``3.10.0-1160`` vs ``3.10.0-1062``)
    passes, harmlessly for the architecture question, and so does a
    same-version config for another architecture -- the header's ``$(ARCH)``
    token would catch it but cannot be trusted (see
    `kernel_config.read_config_header_version`).

    Returns False when either side cannot be parsed: silence is not a refusal.
    """
    header = _NUMERIC_HEAD_RE.match(config_version.strip())
    release = extract_release(banner)
    running = _NUMERIC_HEAD_RE.match(release.strip()) if release else None
    if header is None or running is None:
        return False
    stated = header.group(0).split(".")
    observed = running.group(0).split(".")
    shared = min(len(stated), len(observed))
    return stated[:shared] != observed[:shared]


def _foreign_config(config_version: str, banner: str) -> str:
    """Why a config blob was refused, naming both versions so it can be checked."""
    return (
        f"the embedded configuration's own header names Linux {config_version}, "
        f"which is not the running kernel ({extract_release(banner)}); it is a "
        "config for some other build -- a /boot/config-* in page cache, or a "
        "kernel source tree on disk -- and says nothing about this image"
    )


def _config_abstains(why: str) -> ArchClaim:
    """The config rung with nothing to say, and why. `_abstains` one rung over."""
    return _silent(KERNEL_CONFIG_RUNG, ClaimStrength.STRONG, why)
