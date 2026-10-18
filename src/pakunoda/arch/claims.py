"""Turn a detector's answer into an `ArchClaim` the cascade can combine.

Detectors say "this is x86_64" or nothing. The cascade needs more: which rung
spoke, how hard its answer is, what it pinned about the ABI, and -- when it
could not speak -- *why*, because that prose is what reaches the operator if
every rung abstains. This module is the adapter between the two.

It lives apart from `arch/detection.py` deliberately. Four modules import
`detection` (`pipeline`, `machine`, `linux_banner_scanner`, `isf_validator`)
and none of them has any business depending on the evidence model, so the
dependency runs one way: claims -> detection, never the reverse.

The same rule crossing a package boundary is why the `utsname` rung's carve is
imported type-only. `recovery` depends on `arch`; `arch` must not depend back on
`recovery`, and this rung needs none of it at runtime -- it reads fields off a
facts object and quotes that module's own abstention prose.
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

    # Type-only, and the import cycle is the reason rather than a preference.
    # `recovery.utsname` imports `arch.base` for `physical_regions`, so a
    # runtime import here would make `arch` depend on `recovery` while
    # `recovery` depends on `arch`. Nothing from that module is needed at
    # runtime: this rung reads fields off the facts object and quotes the
    # carve's own abstention prose rather than re-deriving it, so the
    # `TCH`-selected type-only form costs nothing and keeps the layering
    # one-directional -- the same discipline the module docstring states for
    # `detection`.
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

_UNRECOGNISED_MACHINE = (
    "the ELF core's e_machine names no architecture this build recognises"
)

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

#: The last-resort prose for the BTF-names rung, and it should be unreachable:
#: `read_btf_name_arch` gives every abstention a reason of its own, and
#: `read_machine` gives every unrecognised token one. It exists so that a rung
#: whose reader ever returned a bare None still names itself and says something,
#: which is the one thing `ArchClaim` forbids omitting.
_BTF_NAMES_ESTABLISHED_NOTHING = (
    "the BTF type names established no architecture, and the reader gave no "
    "reason"
)


@dataclass(frozen=True)
class HintAccounting:
    """How many banner hints a caller acted on, out of how many it had.

    One object rather than two optional integers, so the half-stated case is
    unconstructible. A caller that passed only `used` would otherwise publish
    ``orientation.hints=unstated`` and silently drop the number it did state --
    which is the very cap-in-silence the fragment exists to prevent.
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
#: Tested by class rather than by identity against the registry singletons, and
#: the reason is what each test would be trusting. Identity trusts
#: `read_banner_arch` to return *the* singleton and trusts this tuple to have
#: been extended whenever a MIPS definition is; the class hierarchy already
#: states the family relation this rung cares about -- `MIPS32BEArch` subclasses
#: `MIPS32Arch` and `MIPS64BEArch` subclasses `MIPS64Arch` -- so two names cover
#: all four definitions and any variant a later port adds beneath them. A
#: ``name.startswith("mips")`` test would key an ABI decision off a display
#: string, which is the shape of mistake this cascade exists to remove.
_MIPS_FAMILY: tuple[type[ArchDefinition], ...] = (MIPS32Arch, MIPS64Arch)

_MIPS_BANNER_STATES_NO_BYTE_ORDER = (
    "this banner names the MIPS family and the pointer width but not the byte "
    "order, which no MIPS machine token carries; the reader answers with a "
    "little-endian definition and that half of its answer is withheld here "
    "rather than published as a measurement"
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


def claim_from_kernel_config(
    options: Mapping[str, str] | None,
    *,
    config_version: str | None = None,
    banner: str | None = None,
) -> ArchClaim:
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

    **A blob is not evidence until it is attributed to the running kernel**, and
    that is what *config_version* and *banner* are for. A memory image holds
    every ``.config`` its filesystem cache happens to be holding -- a
    ``/boot/config-*`` for the previously installed kernel, a source tree
    someone left configured -- and none of those is a statement about the image.
    Nothing in the option table can tell them apart: every ``CONFIG_`` line
    describes *a* build, and only the header comment above them names *which*.
    So `kernel_config.read_config_header_version` lifts that line, the scanner
    carries it, and this rung declines outright when it contradicts the release
    in the banner. Declining rather than demoting is the right shape: a config
    for another kernel is not weaker evidence about this one, it is none.

    Both are optional and both default to None, because the attribution is a
    *check* and not a precondition. A caller with no banner, and a config whose
    header was truncated away, both leave the rung reading exactly what it read
    before -- see `_config_names_another_kernel` for why silence there may not
    become a refusal.

    **A WEAK banner can veto a STRONG config, and that asymmetry is a choice
    rather than an oversight.** The caller hands over the banner *text*; the
    strength of the banner rung's own claim is never consulted here, so an
    unanchored banner worth no more than WEAK still silences this rung outright
    when the releases disagree. Two things make that the right trade. The
    failure direction is abstention and never a wrong architecture, which is
    the only direction this cascade may fail in. And the only thing read out of
    the banner on this path is `detection.extract_release`, a regex over
    ``Linux version <release>`` that is far more robust than the arch inference
    setting the banner rung's strength -- a low strength there says nothing
    about the release being wrong. The residual cost is real and worth stating:
    a page-cached banner for some other kernel now silences the config that
    would have contradicted it.

    Still no dump is opened. *banner* is a string the caller already scanned;
    this module's discipline is about not reading bytes, not about not being
    told things.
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

    An incomplete reading *speaks*. A config naming the MIPS family and its
    pointer width without stating byte order has established something real,
    and `ArchClaim` is built for exactly that: a claim pinning half an ABI
    filters the cascade's winner rather than competing with it. Abstaining
    here would discard the width and leave the operator with silence.

    The note joins the evidence rather than being dropped: it is the only
    place that says *which* half went unstated, and `abstention` is not
    available on a claim that speaks.

    This rung is the strongest witness to `CONFIG_X86_PAE` there is: it
    reads the option the kernel was built with, where the banner rung can
    only read a Debian flavour token and the utsname rung cannot see the
    fact at all. `ArchVerdict.pae` is what carries it to the bound
    instance even on the images where a DECISIVE rung wins the
    architecture. The option itself is already in `evidence`, because
    `kernel_config.ARCH_CONFIG_KEYS` names it.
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

    The one rung whose strength is not fixed, and the variation is the point.
    ``Linux version %s (%s@%s) (%s) %s`` splices the release, the build user,
    the build *host* and the compiler into a single free-text string, so the
    same token means an architecture in one position and a machine name in
    another. `read_banner_arch` reports which rule fired; this maps that to a
    level, and nothing else about the claim differs between the two.

    **Anchored rules are MODERATE**, which is that level's definition applied
    unchanged: a compiler target triple, a whole dot-delimited release
    component, or a spelling such as ``aarch64`` that occurs nowhere else. Not
    STRONG, because none of it is a structural invariant -- it is a string in a
    position convention reserves, not arithmetic that works out in one ABI. And
    no banner rule can be DECISIVE: the kernel does not *state* its
    architecture here, it describes its build, and the neighbouring level is
    reserved for a field that exists to name the architecture.

    **Unanchored rules are WEAK**, and that is a finding rather than a hedge.
    ``amd64`` is a distro package-arch token that also names Debian and Ubuntu
    build hosts, so a 32-bit kernel cross-built on ``buildd@lcy02-amd64-116``
    carries it while being nothing of the sort. This constructor is therefore
    the first producer for `needs_escalation`'s WEAK-only branch, which exists
    to send exactly that image to a rung that opens the dump. No image in the
    25-image corpus can expose the mistake -- every corpus banner is a native
    x86_64 or aarch64 build, where the anchored and unanchored rules agree --
    so collapsing the two levels would look correct on every dump available and
    be wrong on the ones this cascade was built for.

    **MIPS is the asymmetry in this rung**, and it is deliberate: the reading
    names an architecture that the claim then declines to publish. A banner's
    ``mips64`` token states a family and a pointer width, and it does not state
    a byte order -- no MIPS machine token does, which `machine._read_mips`
    establishes out of ``arch/mips/Makefile``. `read_banner_arch` nonetheless
    answers with `MIPS64`, a little-endian singleton, because that rule predates
    the cascade, has production callers and a differential test pinning its
    behaviour. `_mips_banner_claim` filters it here instead, so a big-endian
    MIPS image reaches a decline carrying its width rather than another
    architecture's byte order.

    Cheap enough for the unconditional tier, in the register
    `claim_from_dump_header` uses: **free**. The banner is already scanned
    unconditionally to obtain ``kernel_version``, so this rung adds one
    ``str.lower`` and a handful of substring tests over a string already in
    hand, and costs no pass over the image at all.

    *banner* is None where none was found. ``mem.raw``, the Windows negative
    control, has no banner and must reach a refusal rather than an architecture.
    """
    if not banner:
        return _silent_banner(_NO_BANNER)

    reading = read_banner_arch(banner)
    # Spelled as the field test rather than as `not reading.resolved`, which
    # says the same thing: only the `is None` form narrows `reading.arch` for
    # the `ArchSupport.for_arch` call below, and mypy runs strict here.
    if reading.arch is None:
        # `read_banner_arch` distinguishes "an i686 token in no position that
        # makes it an architecture" from "nothing matched at all", and its note
        # is the only place that difference survives.
        return _silent_banner(reading.note or _BANNER_NAMES_NOTHING)

    strength = ClaimStrength.MODERATE if reading.anchored else ClaimStrength.WEAK
    evidence = _banner_evidence(reading)
    if isinstance(reading.arch, _MIPS_FAMILY):
        return _mips_banner_claim(reading.arch, strength, evidence)
    return _banner_claim(reading.arch, strength, evidence, reading.pae)


def _silent_banner(why: str) -> ArchClaim:
    """An abstaining banner claim, labelled WEAK.

    WEAK is the floor of the range this rung can produce. `_abstains` and
    `_config_abstains` preserve "the rung's" strength because their rungs have
    one; this rung's strength is a property of the rule that fired, and here no
    rule fired. Resolution never reads it -- `_winners` and `_no_winner_verdict`
    both filter on speaking claims -- so the only consumer is a person reading
    the claim record, and labelling silence with the best level the rung
    *might* have reached would overstate what happened.
    """
    return _silent(BANNER_RUNG, ClaimStrength.WEAK, why)


def _banner_evidence(reading: BannerReading) -> tuple[str, ...]:
    """The evidence fragments of a banner reading that named an architecture.

    The note says how the rule that fired is known to fail, and it joins the
    evidence rather than being dropped: `abstention` is unavailable on a claim
    that speaks, and an unanchored reading's caveat is the most useful thing
    it carries.
    """
    fragments: tuple[str, ...] = (
        f"banner.rule={reading.rule}",
        f"banner.anchored={reading.anchored}",
    )
    # Recorded only where the flavour said something, so the fragment list of
    # every banner that states no PAE reading -- every non-IA-32 release, and
    # every IA-32 one outside Debian's convention -- is exactly what it was.
    # False is such a statement and is recorded: a Debian i386 kernel positively
    # read as non-PAE is a different finding from a banner that was silent.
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

    *arch* is `reading.arch` and never `reading.configured_arch`: the claim's
    architecture is compared between rungs by identity -- `_contradicts`
    and `ArchVerdict.agreeing` both use ``is`` -- so publishing the PAE
    instance here would read as a disagreement with every rung that
    cannot see PAE, and would drop the winning verdict's `agreeing` list
    to nothing on exactly the images this fact matters for. The fact
    travels beside the architecture instead, in `pae`.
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

    `read_banner_arch` maps ``mips64`` to `MIPS64` and a bare ``mips`` substring
    to `MIPS32`, and both are little-endian singletons. That is a guess wearing
    a measurement's clothes, in `machine._read_mips`'s words: ``UTS_MACHINE`` is
    ``mips`` or ``mips64`` and carries no endianness component at all, and
    ``mipsel``/``mips64el`` are cross-compiler tool prefixes rather than machine
    names, so nothing a banner can say about MIPS fixes the byte order.
    Publishing the little-endian definition would put another architecture's
    constant into the verdict as an anchored MODERATE claim, with no conflict to
    record because no other rung would have contradicted it -- and on a
    big-endian image every subsequent read would be byte-swapped while the run
    reported "no BTF found".

    So the claim keeps what the banner did establish and withholds what it did
    not: `pointer_size` from the definition, `arch` and `endianness` None. That
    is the shape `claim_from_kernel_config` publishes for a config naming a
    family without a byte order, and the shape `MachineReading` publishes for
    the same token one rung over. Such a claim *speaks*: it filters the
    cascade's winner rather than competing with it, and abstaining outright
    would trade a wrong answer for a smaller true one by discarding the width.
    """
    return ArchClaim(
        rung=BANNER_RUNG,
        strength=strength,
        # UNKNOWN for `_orientation_claim`'s reason and `_read_mips`'s: this
        # claim recognises no architecture, which is what UNKNOWN means.
        # `ArchSupport.for_arch(arch)` would describe the support of a
        # definition the claim is deliberately not publishing.
        support=ArchSupport.UNKNOWN,
        arch=None,
        endianness=None,
        pointer_size=arch.pointer_size,
        evidence=evidence + (_MIPS_BANNER_STATES_NO_BYTE_ORDER,),
    )


def claim_from_utsname(
    facts: UtsnameFacts | None, *, pae: bool | None = None
) -> ArchClaim:
    """Read the kernel's own ``uname -m`` token as an architecture claim.

    DECISIVE, and `ClaimStrength.DECISIVE` names this very field to define the
    level: the kernel states it in its own words, and this is not a heuristic
    over such a statement but the statement itself. Seen from the neighbouring
    level, it is the argument `claim_from_kernel_config` makes in reverse -- a
    ``.config`` states build options from which the architecture is *derived*,
    one inference step away, while ``new_utsname.machine`` is a fixed-width
    ASCII field whose only writer is the build and whose only content is the
    answer.

    The evidence is a count of agreeing records rather than a score, and it is
    recomputed here because `UtsnameFacts` does not publish one: the carve votes
    over ``(release, version, machine)`` triples and then discards the agreeing
    list, keeping `unanimous` and the full candidate tuple. `image_resident` is
    not that count -- it is the image-resident subset, and it is empty whenever
    the caller passed ``locate_static=False``, which is exactly what a caller
    wanting only the architecture should pass.

    ``hits_truncated`` invalidates that counting argument and is handled rather
    than ignored: unanimity over a capped sweep is unanimity among what was
    looked at, not among what is there, so the count is reported as a floor and
    the evidence says the sweep was capped. The claim still speaks and is still
    DECISIVE, because truncation makes *which* record won uncertain and not
    *what a record says* -- every copy is a ``clone_uts_ns`` memcpy of a field
    no running system can rewrite, so the token reads the same in all of them.

    The gate is ``facts.machine``, never ``facts.fired``. A tied vote publishes
    its records and withholds the identity, so ``fired`` can be True while
    ``identity`` is None, and gating on ``fired`` would read a withheld
    identity as an answer.

    An incomplete reading speaks, for the reason `claim_from_kernel_config`
    gives: a token naming the MIPS family and its pointer width without stating
    byte order has established something real -- `read_machine` proves out of
    ``arch/mips/Makefile`` that ``UTS_MACHINE`` never carries an endianness
    component -- and a claim pinning half an ABI filters the cascade's winner
    rather than competing with it. Abstaining would throw the width away.

    **Escalation only, never the cheap tier.** The carve reads the whole image:
    measured page-cache-warm at 0.21 s on 268 MB, 0.81 s on 1.07 GB, 3.35 s on
    4.0 GB and 5.22 s on 6.0 GB, and cold on that 6.0 GB image the first pass
    costs 14.3 s -- against the 23.7 s end-to-end figure this project's thesis
    sentence pins. Running it unconditionally would spend most of a run's budget
    to answer a question the banner answers for free on 22 of 25 corpus images.

    *facts* is None when the carve was never run, which is a different finding
    from a carve that ran and found nothing.

    *pae* is the one fact this rung is *told* rather than reads, and carrying it
    matters here more than anywhere else precisely because this rung is
    DECISIVE. ``UTS_MACHINE`` is a CPU family and never a paging mode -- Debian
    writes ``-686-pae`` in the release, not in this field -- so on a PAE i386
    image this rung wins the architecture while knowing nothing about which of
    the two `arch.x86_32.X86_32Arch` instances answers for it. A caller that
    read ``CONFIG_X86_PAE`` may say so; a caller that did not leaves it None and
    `evidence.ArchVerdict.pae` still carries a weaker rung's reading across.
    See `machine.read_machine`, which takes it for the same reason.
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

    The config rung's "established nothing" test reads `reading.machine`,
    because `KernelConfigReading.machine` is populated only for a
    named-but-unmodelled port. `MachineReading.machine` is *always* populated
    -- it is the token this reader was handed -- so the same expression here
    would make every unrecognised token speak. The two rungs differ in what
    they have available, not in what the field means; see `ArchClaim.machine`.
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

    STRONG, and the level's own definition nearly fits as written: "a structural
    invariant only one ABI satisfies". A vmlinux BTF describes the types that
    were compiled into *that* kernel, so ``arm64_ftr_reg`` appearing in it is
    the compiler's record that ``arch/arm64/kernel/cpufeature.c`` was built, and
    no x86-64 kernel can produce it. Measured on the two images
    `btf_names` names: 656 aarch64-exclusive identifiers against 0 x86-64 ones
    on the Pixel 7 capture, and 435 against 0 the other way on Ubuntu 6.5.0-41
    x86_64. That is the same register as its sibling `claim_from_btf_orientation`,
    which is STRONG on 108-against-0, and it sits at the same level for the same
    reason: both read an invariant out of bytes the kernel emitted for another
    purpose.

    **Not DECISIVE, and the gap is provenance rather than confidence.** The two
    DECISIVE rungs read a field whose only content is the answer -- an ELF
    ``e_machine`` belongs to the container that was written, and
    ``new_utsname.machine`` is written once by the build and cannot be rewritten
    by a running system. A BTF blob has no such uniqueness argument. A dump can
    hold more than one: a per-module ``.BTF`` split out of an out-of-tree
    driver, an eBPF program's BTF loaded by userspace, a page-cache copy of a
    ``vmlinux`` that is not the running kernel -- a container image's, or a
    cross-built one on a developer's machine. This rung reads whichever section
    it is handed and cannot prove the blob is the kernel it is booted into, and
    the measured x86_64 image makes that concrete: its banner-local window holds
    a 530-byte eBPF program BTF whose string section names no architecture at
    all, next to the vmlinux BTF that names 435. So it ranks with
    `claim_from_kernel_config`, which carries exactly the same exposure -- a
    ``.config`` in the page cache need not be the running kernel's -- and below
    the two rungs that can defend their uniqueness.

    The conflict case is `btf_names`' to decide and not this constructor's: two
    architectures both clearing the threshold publish nothing, so a mixture
    reaches here as an abstention carrying both counts rather than as a claim.

    *strings* is the BTF string section -- the ``str_len`` bytes at ``hdr_len +
    str_off`` -- and None when no blob was located. Takes bytes rather than a
    dump, the discipline `claim_from_kernel_config` states: locating and carving
    the blob is a scanner's job.

    **Escalation, not the cheap tier**, and that is measured rather than
    assumed. On both corpus images the vmlinux BTF *header* falls inside the
    8 MiB `base.ORIENTATION_RADIUS` window around the top-ranked banner, but its
    string section does not: the section starts roughly 1.3 MB past the window's
    far edge and covering it would need a radius of 11.46 MiB on the Pixel 7 and
    11.39 MiB on ``memory.vmem``. The cheap tier therefore cannot feed this rung
    today, and the only BTF strings inside that window on the x86_64 image
    belong to the 530-byte eBPF blob, which names nothing. The section has to
    come from the BTF scanner's own located blob.

    One caveat the strength does not cover, stated because the reading cannot:
    ``aarch64_be`` compiles the identical ``arch/arm64`` sources, so its BTF
    names are indistinguishable from little-endian arm64's and
    `machine.read_machine` resolves the token to the little-endian definition.
    `machine.KNOWN_UNMODELLED_MACHINES` lists that port for exactly this reason.
    The byte order published here is the definition's rather than a measurement,
    and `claim_from_btf_orientation` reads the real one from header arithmetic
    at the same strength -- so on such an image the two disagree and
    `resolve_architecture` records the conflict instead of one quietly winning.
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


def _btf_names_claim(
    evidence: tuple[str, ...], machine_reading: MachineReading
) -> ArchClaim:
    """A BTF type-name reading resolved through `read_machine`, as a STRONG claim.

    `read_machine` makes the one decision this module deliberately does not:
    whether the named port has an `ArchDefinition` in this build, or must be
    declined *by name*. Every token `btf_names` can publish is either in the registry or in
    `KNOWN_UNMODELLED_MACHINES`, so the reading always establishes something --
    but the test in `claim_from_btf_type_names` is written out rather than
    assumed, for `claim_from_utsname`'s reason: a sixth architecture added to
    the token table with no machine entry must abstain there, not publish an
    empty claim.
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

    The canonical partial claim, and `ArchClaim`'s own docstring names this
    probe as such: a rung may pin endianness without naming an architecture, and
    such a claim filters the winner rather than competing with it. `arch` and
    `pointer_size` stay None deliberately. A BTF header says nothing about
    pointer width, and reading one out of "BTF is present, so this is probably a
    modern 64-bit kernel" is precisely the fall-through this cascade exists to
    remove.

    STRONG is the level's own definition read literally -- "a structural
    invariant only one ABI satisfies -- a BTF header that is self-consistent in
    exactly one byte order". Its sections tile: each begins where the last
    ended, so a header states its own arithmetic twice -- three times once a
    kind-layout section is present -- and the statements agree in exactly one
    interpretation.
    Measured on the 4.0 GB Ubuntu 6.5.0-41 image: **108 self-consistent headers
    little-endian against 0 big-endian**, and that count is unchanged across
    four searches whose raw magic-hit totals vary fiftyfold, so the arithmetic
    is doing all of the discriminating.

    Not DECISIVE: nothing here is the kernel stating its byte order, it is an
    invariant this code checks over bytes the kernel emitted for another
    purpose. Two levels above `claim_from_token_index_orientation`, and the gap
    is what the counts buy -- where no BTF exists this probe scores 0/0 and
    abstains, so it is never wrong, only silent, which is what lets it run
    first and unconditionally rather than being gated on a prior belief.

    Takes a window rather than a dump, the discipline `claim_from_kernel_config`
    states: locating a region worth probing needs a `MemoryDump` and is a
    scanner's job, while deciding a window's byte order needs only the bytes.
    Cost is two `bytes.find` sweeps of the window plus a 24-byte arithmetic test
    per magic hit -- eleven seconds over a whole 4.0 GB image, so a
    ``.rodata``-sized window is free. *window* is None where none was located,
    which is a different finding from a window holding no BTF.
    """
    return _orientation_claim(
        BTF_ORIENTATION_RUNG,
        ClaimStrength.STRONG,
        None if window is None else read_btf_orientation(window),
    )


def claim_from_token_index_orientation(window: bytes | None) -> ArchClaim:
    """Decide a window's byte order from the kallsyms ``token_index`` in it.

    The same partial shape as `claim_from_btf_orientation` -- endianness only,
    `arch` and `pointer_size` None -- two levels down, and the distance is a
    measurement rather than a reputation. This predicate is not an equality but
    a chain of 256 bounded differences, which byte-swapped data satisfies often
    enough that on the CentOS 7 image the **wrong** byte order scores 50 valid
    tables against the right order's 9. The probe's exclusivity rule -- an order
    is established only when the other counts exactly zero -- makes that window
    abstain rather than answer backwards, so this rung cannot in fact publish a
    wrong order. WEAK is nonetheless right, because strength asks how hard the
    answer is and a predicate that came 50-against-9 from firing in the wrong
    direction is the definition of "known to fire both ways".

    Not MODERATE: that level is for an *anchored* reading, a position that can
    only mean one thing, and 50-against-9 is the opposite of anchored. WEAK also
    places it in `needs_escalation`'s WEAK-only branch, which is where a byte
    order established this way belongs -- though, naming no architecture, such a
    claim can never be the winner that branch tests, so it escalates by leaving
    the verdict unresolved rather than by being weak.

    It earns a rung by covering exactly the images the decisive probe cannot: a
    pre-BTF kernel has a ``token_index`` and no BTF at all, and on the Debian
    i386 image this probe answers 9 against 0 where `read_btf_orientation` is
    silent. Cost is two regex sweeps, one per order, plus a two-byte prefilter
    per hit -- 5.5 s over the whole 268 MB Debian i386 image, so roughly 20 s
    per gigabyte, which is why the cascade hands it a window and not a dump.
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

    The same rung at the same strength, reading more than one neighbourhood.
    Several windows exist because `base.banner_local_regions` splits a
    +/-radius span at every physical-range boundary rather than clipping to the
    union. Bytes read across such a join were never physically contiguous, so a
    single buffer spanning one would carry a structure the kernel never wrote.
    `MemoryDump.read` now refuses that span outright instead of serving it, so
    the split is no longer the difference between an honest window and a
    spliced one -- it is what keeps the legitimate bytes on both sides of the
    join readable at all.

    The windows are **summed, never concatenated**; `combine_orientation`
    carries the measurement behind that and is the one place it is stated. The
    same discipline applies here even though the BTF probe imposes no parity of
    its own, since a rung whose combination rule depended on which probe it
    wrapped would be a rule in two places.

    *hints* is accounting, not policy. A later graduated escalation -- top-1
    hint, then top-3, then all -- belongs to the caller that owns the hints;
    this rung only records what it was actually given, because the project's
    rule is that a cap is never silent. It defaults to None, which publishes
    ``orientation.hints=unstated`` rather than a number nobody measured.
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

    The rung this multi-window shape matters most for, because its probe is the
    one with a parity assumption: ``token_index`` is a ``u16[256]`` and
    ``orientation._token_index_candidates`` keeps only offsets that are even
    *within the buffer it is handed*. Two consequences follow, and both are
    somebody else's job rather than this rung's. `base.banner_local_regions`
    aligns every window start, and `combine_orientation` sums the readings
    rather than splicing them; each states the measurement that forced it.

    Still WEAK, and combining does not raise it. Summing more windows raises
    both counts, and this predicate's failure mode is that the wrong order also
    counts -- see `claim_from_token_index_orientation` for that measurement.
    More evidence for a predicate known to fire both ways is more of the same
    evidence.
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

    The agreeing count is recomputed from the candidates because the carve keeps
    no such field, and it is reported as ``>=`` when the sweep was capped: a
    truncated enumeration bounds the count from below and says nothing about the
    records it never reached.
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
    """A speaking claim's evidence, with the reading's caveat appended.

    Three rungs need this and each needs it for the same reason: `abstention`
    is unavailable on a claim that speaks, so a reading's `note` -- the only
    place that says which half of an ABI went unstated, or how the rule that
    fired is known to fail -- would otherwise be dropped at exactly the moment
    it is worth most. One helper rather than three copies of the conditional,
    so a rung cannot silently start testing `is not None` where its neighbours
    test truthiness and keep an empty note as a blank evidence fragment.
    """
    return evidence + ((note,) if note else ())


def _orientation_claim(
    rung: str, strength: ClaimStrength, reading: OrientationReading | None
) -> ArchClaim:
    """One byte-order probe's reading as a claim, or its silence as one.

    Shared by both orientation rungs because they differ in exactly two things
    -- the rung name and the strength -- and every argument for why they differ
    is in their docstrings, where a reader looking for it will be. Duplicating
    the four-line construction would put the two probes' *shape* in two places
    while their reasoning stayed in one, which is the wrong half to duplicate.

    The two silences take **different** prose, and that is not a nicety: this
    text is what reaches an operator when the whole cascade declines, so it is
    the text they act on. "No window was handed over" sends them to the scanner
    that failed to locate one; "the window was read and the orders did not
    separate" sends them to another rung. Falling back to the first on a branch
    where a window *was* read and *was* probed would send them to fix a scanner
    that had run correctly.
    """
    if reading is None:
        return _silent(rung, strength, _NO_ORIENTATION_WINDOW)
    if reading.endianness is None:
        return _silent(rung, strength, reading.note or _ORIENTATION_DID_NOT_SEPARATE)

    return ArchClaim(
        rung=rung,
        strength=strength,
        # UNKNOWN rather than a computed support, and correctly so: this rung
        # recognised no architecture, which is what UNKNOWN means. Nothing is
        # lost by it -- `resolve_architecture` recomputes the winner's support
        # from the winner's own gaps, and a claim naming no arch can never be
        # the winner.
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

    `_orientation_claim` is reused unchanged, so the two multi-window rungs and
    the two single-window ones build their claims through one constructor and
    take one decision about what silence means. The only thing added here is the
    accounting, appended after that call rather than folded into the reading's
    evidence -- deliberately, because `_silent` carries no evidence at all, and
    the accounting is worth *most* on the branch where the probe established
    nothing. "Three windows, 25 MB, one hint of four" is what tells an operator
    whether to escalate; dropping it exactly when the rung fell silent would
    hide the cap this project's rules forbid hiding.
    """
    reading = combine_orientation([probe(window) for window in windows])
    claim = _orientation_claim(rung, strength, reading)
    accounting = _window_accounting(windows, hints)
    return replace(claim, evidence=claim.evidence + accounting)


def _window_accounting(
    windows: Sequence[bytes], hints: HintAccounting | None
) -> tuple[str, ...]:
    """How much was read and how much was offered, as auditable fragments.

    The window count restates what `combine_orientation` already publishes as
    ``orientation.windows``, and the redundancy is the point: that fragment
    lives on the *reading*, and an abstaining claim keeps none of the reading's
    evidence.

    The hint fragment is emitted even when nothing was stated, spelled
    ``unstated`` rather than omitted. An absent fragment reads as "no hints were
    involved"; this one says "the rung was not told", which is the difference
    between a caller that offered one hint and a caller that never counted.
    """
    return (
        f"orientation.windows_probed={len(windows)}",
        f"orientation.window_bytes={sum(len(window) for window in windows)}",
        f"orientation.hints={hints if hints is not None else 'unstated'}",
    )


def _silent(rung: str, strength: ClaimStrength, why: str) -> ArchClaim:
    """A rung with nothing to say, and the reason it has nothing to say.

    Parametrised, and the banner rung is what forces it: that rung's strength
    is a property of the rule that fired rather than of the rung, so no
    fixed-strength helper can serve it. Once strength is an argument the rung
    may as well be one too -- further five-line functions differing in two
    constants would be more places for an abstention to lose its rung name, and
    a decline that cannot say which rung stayed silent is the one thing
    `ArchClaim` forbids.

    The one place any rung's silence is built, `_abstains` and
    `_config_abstains` included: those two bind this function's first two
    arguments rather than constructing an `ArchClaim` of their own.
    """
    return ArchClaim(rung=rung, strength=strength, abstention=why)


def _abstains(why: str) -> ArchClaim:
    """The ELF rung with nothing to say, and the reason it has nothing to say.

    Its rung and strength are both fixed, so it is `_silent` with two arguments
    bound. Kept as a name because the call sites read better for it, but it
    builds nothing itself: one constructor means an abstention cannot acquire a
    different shape depending on which rung produced it.
    """
    return _silent(DUMP_HEADER_RUNG, ClaimStrength.DECISIVE, why)


#: The leading dotted-decimal run of a version or release string. Both
#: ``6.19.11`` (a config header's ``$(KERNELVERSION)``) and ``6.19.11-arch1-1``
#: (a banner's ``UTS_RELEASE``) reduce to ``6.19.11`` under it, which is the
#: whole basis on which the two are comparable at all -- see
#: `_config_names_another_kernel`.
_NUMERIC_HEAD_RE = re.compile(r"\d+(?:\.\d+)*")


def _config_names_another_kernel(config_version: str, banner: str) -> bool:
    """Whether a config's header version contradicts the banner's release.

    ``KERNELRELEASE = KERNELVERSION + LOCALVERSION`` in the top-level
    ``Makefile``, so the release a running kernel puts in its banner is the
    version a ``.config`` header carries with a distro suffix appended:
    ``6.19.11`` against ``6.19.11-arch1-1``, ``5.15.0`` against
    ``5.15.0-173-generic``, ``3.10.0`` against ``3.10.0-1062.el7.x86_64``.
    **A plain ``!=`` between the two is therefore always false-positive**, and
    that is the trap this rung has to avoid rather than the bug it has to fix:
    measured over the 8,756 release strings in the donor manifest, exact
    inequality would refuse 8,756 of them -- every single one.

    What survives the suffix is the leading dotted-decimal run. On the same
    8,756 releases it parses on every row and is always exactly three
    components, and the ``-rc`` builds are no exception: an ``EXTRAVERSION`` of
    ``-rc4`` is alphabetic from its hyphen onward, so ``6.19.0-rc4`` and
    ``6.19.0-rc4-foo`` reduce alike. Comparison is **component-wise prefix**
    rather than equality, which costs nothing measurable -- both rules refuse 0
    of 8,756 matching pairs -- and buys the one asymmetry worth having: a
    header truncated to fewer components is read as saying less, not as
    disagreeing.

    **What this gate catches is bounded, and the 187,520 figure measures the
    easy half.** Refusing 100 % of 187,520 *randomly drawn* cross-kernel pairs
    from the same manifest shows chiefly that two kernels picked at random
    differ somewhere in their numeric head; it is not a measurement against the
    blob this rung actually meets. Two cases pass the gate by construction:

    * **A same-series distro build.** ``3.10.0-1160`` and ``3.10.0-1062`` both
      reduce to ``3.10.0``, as does every other el7 kernel; every jammy kernel
      reduces to ``5.15.0``. apt and yum each retain two or three same-series
      kernels on a system, so a ``/boot/config-*`` for a *sibling* of the
      running kernel is the likeliest page-cache blob there is, and this gate
      admits every one of them. For the architecture question specifically the
      residual harm is small -- a same-series sibling agrees about the
      architecture by construction -- but the gate is not what makes it safe.
    * **A same-version config for another architecture.** An ``arch/arm64``
      tree configured at ``6.5.0``, carved out of an x86-64 ``6.5.0`` image,
      has an agreeing head, passes here, and speaks STRONG aarch64 about an x86
      machine. The preamble's ``$(ARCH)`` token is the one thing that would
      catch it, and `kernel_config.read_config_header_version` documents why
      that token cannot be read as an architecture claim. **The tension is
      inherent rather than a defect**: the only field that would close this
      hole is the only field that cannot be trusted, so this remains a version
      filter and claims nothing more.

    Returns False whenever the comparison cannot be made: an unparseable header,
    a banner with no release. Silence in the header is the *unstated* third
    state this package keeps insisting on, and a rung must not convert it into
    a refusal.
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
