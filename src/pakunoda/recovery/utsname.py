"""Carve ``struct new_utsname`` out of raw memory, profile-free and delta-free.

Every running Linux kernel keeps its own identity in one statically allocated
object: ``init_uts_ns.name``, a ``struct new_utsname`` of six fixed
``char[__NEW_UTS_LEN + 1]`` fields -- ``sysname``, ``nodename``, ``release``,
``version``, ``machine``, ``domainname`` -- laid out back to back with no
padding, no integers and no pointers. That shape has not changed since 2.6, and
it is identical on every architecture, so the carve below takes no
``ArchDefinition``, makes no pointer-width assumption and has no endianness to
get wrong. It is the cheapest true statement a dump can make about the kernel
that produced it: the release the profile must match, the build the donor must
share, and -- once a caller supplies a translation -- the address of
``init_uts_ns`` itself, a symbol Volatility requires and neither BTF nor a
``CONFIG_KALLSYMS_ALL=n`` kallsyms table will name.

The signature is the record's own literal content. ``sysname`` is the constant
``"Linux"``, ``release`` is version-shaped, ``version`` begins with the build
counter's ``#``, and ``machine`` is a bare architecture token. ``nodename`` and
``domainname` are left unconstrained beyond being printable: they are the only
two fields a running system can edit, ``domainname`` is normally the literal
``"(none)"`` rather than anything word-shaped, and demanding a shape of either
would refuse the very hosts most worth identifying. ``machine`` is matched as an
open token rather than an allowlist, so ``x86_64``, ``i686``, ``aarch64``,
``armv7l``, ``riscv64``, ``ppc64le``, ``mips64el``, ``s390x`` and whatever the
next port calls itself all pass without this file learning their names.

A dump holds more than one such record. ``clone_uts_ns`` ``memcpy``s the whole
struct into a slab object for every ``CLONE_NEWUTS`` namespace, and a page cache
may hold further copies, so the carve reports every hit and then *votes*. Of the
six fields only ``nodename`` and ``domainname`` are mutable -- ``sethostname``
and ``setdomainname`` are the only writers -- while ``release``, ``version`` and
``machine`` are copied and never edited. So the copies agree on those three by
construction, not by luck, and a majority over them is decided by how the kernel
allocates rather than by a threshold this module picked. A torn or stale copy
loses that vote instead of poisoning the answer, and so does a second record
the corpus turns up inside the image itself: a companion whose ``version``
carries no build number (``"# SMP ..."`` where the live one reads
``"#1 SMP ..."``), which is outvoted before it can be mistaken for the
kernel's own. A vote that ends level elects nobody: the copies that would have
broken it were not in what the sweep read, and the alternative -- taking
whichever tied record the sweep happened to meet first -- publishes the dump's
address order as if it were the kernel's identity.

Which hit is ``init_uts_ns`` is the separate question, and it is answered the
way ``list_sentinels`` answers it for ``struct net``: by where the object lives.
``init_uts_ns`` is statically allocated inside the kernel image; every other
instance came from the slab. The image is one physically contiguous span in a
dump, so "in the image" is expressible in physical offsets alone, with no
virtual-to-physical delta -- the same discipline ``kernel_tables`` keeps for the
bug table. A caller that already knows the image's physical span injects it as
*in_kernel_image*; a caller that knows nothing gets the delta-free fallback
below.

That fallback anchors on ``linux_proc_banner``, the format string
``"%s version %s (...) %s\\n"`` that ``fs/proc/version.c`` prints through. It is
the right anchor precisely because it is a *format* string: a page-cache copy of
``/proc/version`` holds the rendered text, never the ``%s`` placeholders, so
unlike ``linux_banner`` it cannot be mistaken for its own output and it occurs
once per kernel image. ``init_uts_ns`` sits in ``.data`` and the anchor in
``.rodata``, which every architecture's linker script places first, so the
record is a bounded distance *forward* of the anchor -- what
``_IMAGE_SPAN_ABOVE`` bounds.

The fallback abstains often, and deliberately. A dump that holds two kernel
images -- a kexec capture kernel loaded beside the running one, the common case
on a distribution with kdump enabled -- offers two windows and two static
records of the same build, and no content this carve can read says which image
the page tables are actually running. A slab copy that happens to land inside
the window is the same situation with a different cause. Both end in the same
refusal, and both are resolved by a caller that has already fixed the image's
physical span. Measured over the twenty-dump corpus the fallback published nine
addresses and declined eleven; of the nine, the eight with a ``dwarf2json``
profile to check against were byte-exact, and none was wrong.

What is located is ``&init_uts_ns.name``, not ``init_uts_ns``. The
``uts_namespace`` prologue drifted -- ``kref`` alone before 4.0, ``kref`` plus
``ns_common`` after -- so the struct base is not a fixed distance from the
``new_utsname`` this carve finds, and only BTF's ``offsetof(uts_namespace,
name)`` closes that gap. Naming the returned quantity for the field rather than
the struct is not pedantry: publishing it as ``init_uts_ns`` would be wrong by a
version-dependent handful of bytes, and this package would rather abstain than
publish a well-known symbol at a wrong address.

Whatever it is asked for, this carve reads the whole image, and that is what
makes it a *lazy* step rather than a routine one. Measured page-cache-warm, a
full carve costs 0.21 s on a 268 MB dump, 0.81 s on 1.07 GB and 3.35 s on
4.0 GB, against 0.25 / 1.05 / 4.30 s for the chunked sweep these replaced.
Cold is the number that matters, and it is much worse: on a 6.0 GB image the
first pass costs 14.3 s where the second costs 6.3 s, and of that 8 s gap only
about 1 s is the disk -- the rest is kernel page-in for 6 GB of mapping. No
arrangement of the sweeps removes it. The cost is the read and the byte search,
not any copy in between, so the only way to make this cheap is to look at fewer
bytes. A caller that needs only the kernel's identity passes
``locate_static=False`` and skips the second sweep; a caller that needs an
address at all should already have exhausted the cheaper oracles first.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING

from pakunoda.arch.base import physical_regions
from pakunoda.recovery._reads import read_validated_ascii

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator, Mapping, Sequence

    from pakunoda.core.memory_dump import MemoryDump

__all__ = [
    "PROVENANCE",
    "UtsnameCandidate",
    "UtsnameFacts",
    "carve_utsname",
    "find_image_anchors",
    "resolve_name_va",
]

#: Provenance tag for what this module resolves, carried to the caller so a
#: reader can tell a ``new_utsname`` carve apart from kallsyms, BTF or any other
#: no-metadata recovery.
PROVENANCE = "new_utsname carve"

#: ``__NEW_UTS_LEN + 1``. Unchanged since 2.6 and identical on every
#: architecture, which is what makes this carve ABI-independent.
FIELD_LEN = 65

#: Field names in declaration order. The tuple is the layout: field *i* starts
#: at ``i * FIELD_LEN`` from the record's base.
FIELD_NAMES = ("sysname", "nodename", "release", "version", "machine", "domainname")

#: Bytes spanned by a whole ``struct new_utsname``.
FRAME_LEN = FIELD_LEN * len(FIELD_NAMES)

#: The constant first field, and the byte signature the sweep searches for. The
#: trailing NUL is part of the signature: it pins the hit to a field boundary
#: rather than to the word "Linux" inside a longer string.
_SYSNAME = "Linux"
_SIGNATURE = _SYSNAME.encode("ascii") + b"\x00"

#: ``release`` must open with a dotted version pair. Every ``UTS_RELEASE`` since
#: 2.6 does; no plausible run of slab garbage that also satisfies the other five
#: fields does.
_RELEASE_SHAPE = re.compile(r"^[0-9]+\.[0-9]+")

#: ``machine`` as an open token rather than an allowlist -- a letter followed by
#: alphanumerics and underscores. Deliberately admits ports this file has never
#: heard of; the discrimination is done by the other five fields.
_MACHINE_SHAPE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")

#: ``linux_proc_banner``'s opening literal, the delta-free kernel-image anchor.
#: The ``%s`` placeholders are why this cannot match a rendered
#: ``/proc/version`` sitting in the page cache.
_ANCHOR_SIGNATURE = b"%s version %s ("

#: Hits either sweep will hold before it stops looking.
#:
#: A bound rather than a tuning knob, and it exists because the in-place search
#: returns a *list* where the chunked sweep it replaced streamed: only decoded
#: records used to be retained, and now every match is, at about 47 bytes each.
#: Measured on a 268 MB image of nothing but repeated ``"Linux\0"`` -- 44.7 M
#: matches -- the streaming carve peaked at 298 MB and the in-place one at
#: 2,087 MB, and that grows linearly, so an unbounded sweep over a hostile
#: 4 GB image is an OOM rather than a slow answer. A memory dump is untrusted
#: input; this is the same reasoning ``ksymtab`` and ``system_map`` already
#: cap their anchor sweeps under.
#:
#: One million is three orders of magnitude clear of anything real: the corpus
#: yields 39, 66 and 349 matches on 268 MB, 1.07 GB and 4.0 GB, and the largest
#: image measured holds one ``linux_proc_banner``. So the bound costs nothing on
#: a genuine dump, caps each hit list at roughly 47 MB on any other, and either
#: sweep binding it refuses the address -- the record sweep through
#: ``hits_truncated``, the anchor sweep through the overflow check in
#: ``_static_instance``. Pass ``UNCAPPED`` as *max_signature_hits* to lift it on
#: the record sweep deliberately; the anchor sweep's bound is not overridable,
#: because a caller wanting a million kernel images wants a different function.
_MAX_SWEEP_HITS = 1_000_000

#: How far past the anchor the image window reaches.
#:
#: The window is forward-only, and that is a linker fact rather than a fitted
#: constant: ``linux_proc_banner`` is in ``.rodata`` and ``init_uts_ns`` in
#: ``.data``, and every architecture's ``vmlinux.lds.h`` emits ``.rodata``
#: before ``.data``, so the record is always at a positive distance from the
#: anchor. The reach is calibrated: across the twenty-dump corpus plus the two
#: ground-truth images the measured distance runs from 0.56 MiB on a 2.6.26
#: i386 kernel to 32.7 MiB on a 6.8 arm64 one, so 48 MiB clears the largest
#: observed image with room to spare while staying small enough that a slab
#: copy rarely lands inside it.
_IMAGE_SPAN_ABOVE = 48 * 1024 * 1024

#: Recorded when no record was found at all.
NO_CANDIDATE_ABSTENTION = (
    "no 'struct new_utsname' was carved: nothing in the dump matched a "
    "'Linux' sysname followed by a version-shaped release, a '#'-prefixed "
    "version and an architecture token. The image is not a Linux memory dump, "
    "or the record is outside the ranges the dump format can serve."
)

#: Recorded when two or more distinct identities are carved the same number of
#: times, so the vote has no single winner.
TIED_VOTE_ABSTENTION = (
    "no kernel identity was published: two or more distinct "
    "'(release, version, machine)' triples were carved the same number of "
    "times, so no majority says which kernel produced this dump. The image "
    "holds a second kernel beside the running one, or the slab copies that "
    "would have outvoted a decoy fell outside the ranges searched or past the "
    "'max_signature_hits' cap. Naming one of the tied triples would name "
    "whichever the sweep reached first, which is a fact about where the "
    "records sit rather than about the kernel."
)

#: Recorded when records were found but none could be attributed to the image.
NO_IMAGE_CANDIDATE_ABSTENTION = (
    "'&init_uts_ns.name' was not published: 'struct new_utsname' records were "
    "carved, but none of the ones agreeing with the vote fell inside the "
    "kernel image. Every hit reads as a slab copy, so the static instance is "
    "outside the ranges searched and no address is published for it."
)

#: Recorded when more than one surviving record sits in the image window.
AMBIGUOUS_IMAGE_CANDIDATE_ABSTENTION = (
    "'&init_uts_ns.name' was not published: more than one carved "
    "'struct new_utsname' agreeing with the vote falls inside the kernel "
    "image window, so which one is the static instance is undecided. A wrong "
    "address under a well-known symbol's name is worse than an absent one."
)

#: Recorded when the caller asked for the identity and nothing else.
STATIC_NOT_SOUGHT_ABSTENTION = (
    "'&init_uts_ns.name' was not published: the caller passed "
    "locate_static=False, so the 'linux_proc_banner' sweep that separates the "
    "static instance from its slab copies never ran. This is a request rather "
    "than a failure -- the carve declines to publish an address it did not "
    "look for."
)

#: Recorded when the record sweep stopped at its cap, so the residence argument
#: has nothing complete to run over.
TRUNCATED_SWEEP_ABSTENTION = (
    "'&init_uts_ns.name' was not published: the record sweep stopped at its "
    "'max_signature_hits' cap, so the carve read some of the dump's records "
    "rather than all of them. Which one is the static instance is decided by "
    "it being the only survivor inside the kernel image, and that argument "
    "needs a complete enumeration: a cap can hide a second resident and so "
    "turn the refusal this carve owes into a confident wrong address."
)

#: Recorded when the delta-free anchor could not be located.
NO_ANCHOR_ABSTENTION = (
    "'&init_uts_ns.name' was not published: 'linux_proc_banner' was not found, "
    "so the kernel image's physical span is unknown and the carved records "
    "cannot be separated into the static instance and its slab copies."
)


@dataclass(frozen=True)
class UtsnameCandidate:
    """One decoded ``struct new_utsname`` and the physical offset it sits at.

    *name_phys* addresses the record itself -- what a profile calls
    ``&init_uts_ns.name`` for the winning candidate -- never the enclosing
    ``uts_namespace``, whose base is a version-dependent distance earlier.
    """

    name_phys: int
    sysname: str
    nodename: str
    release: str
    version: str
    machine: str
    domainname: str

    @property
    def identity(self) -> tuple[str, str, str]:
        """The three immutable fields, the tuple the vote is taken over."""
        return (self.release, self.version, self.machine)


@dataclass(frozen=True)
class UtsnameFacts:
    """Everything the carve concluded, including why it declined what it did."""

    candidates: tuple[UtsnameCandidate, ...]
    image_resident: tuple[UtsnameCandidate, ...]
    release: str | None
    version: str | None
    machine: str | None
    unanimous: bool
    image_anchors: tuple[int, ...]
    init_uts_ns_name_phys: int | None
    abstention: str | None
    #: Whether the record sweep stopped at its ``max_signature_hits`` cap. A
    #: capped sweep saw part of the dump's records, so an unanimous vote over
    #: them is unanimity among what was looked at -- not among what is there.
    hits_truncated: bool = False
    provenance: str = PROVENANCE

    @property
    def fired(self) -> bool:
        """Whether any record was carved at all."""
        return bool(self.candidates)

    @property
    def identity(self) -> tuple[str, str, str] | None:
        """The voted ``(release, version, machine)``, or None if nothing fired."""
        if self.release is None or self.version is None or self.machine is None:
            return None
        return (self.release, self.version, self.machine)


def carve_utsname(
    dump: MemoryDump,
    *,
    in_kernel_image: Callable[[int], bool] | None = None,
    locate_static: bool = True,
    max_signature_hits: int = _MAX_SWEEP_HITS,
) -> UtsnameFacts:
    """Carve every ``struct new_utsname`` in *dump* and name the static one.

    *in_kernel_image* decides whether a physical offset lies in the kernel
    image. Supply it when the caller already knows that span; leave it out and
    the ``linux_proc_banner`` window stands in, which costs one extra sweep and
    keeps the whole carve free of any virtual-to-physical delta.

    *locate_static* is the caller's answer to "do I need the address, or only
    the identity?", and it answers that question rather than a question about
    cost. Usually the two agree: the anchor sweep is 1.1 s of a 3.3 s carve on
    a 4.0 GB image, and a caller reading ``machine`` to resolve an architecture
    needs none of it. Where they part -- False alongside an *in_kernel_image*,
    which makes residence a predicate call over records already carved and so
    free -- the request still wins, because a carve that answers a question it
    was told not to ask has published a symbol nobody vouched for.

    *max_signature_hits* bounds how many ``"Linux\\0"`` matches are held, so an
    adversarial image cannot turn this into unbounded memory -- see
    ``_MAX_SWEEP_HITS`` for why the default is finite and why it costs a real
    dump nothing. It is not a speed-up: the sweep costs one pass over the image
    whatever it finds, and the corpus yields 1 to 8 records out of 39 to 349
    matches. When the cap binds ``hits_truncated`` says so, because a truncated
    sweep must not read as a dump that held fewer records, and **no address is
    published at all** -- residence decides the static instance by uniqueness,
    which a partial enumeration cannot establish. That makes the rule blunter
    than the arithmetic suggests: on ``memory.vmem`` the published record is the
    331st of 349 matches, but a cap of 331 still refuses the address, because
    truncation is what disqualifies the residence argument rather than the
    winner falling outside the window. Any cap below the dump's total match
    count loses the address and keeps the identity. Pass ``_scan.UNCAPPED`` to
    lift the bound deliberately.

    Firing is not the same as answering. A carve that found records whose vote
    ends level publishes them and no identity -- see ``_vote`` and
    ``_tied_facts`` -- so ``fired`` can be True while ``identity`` is None, and
    a caller reading ``release`` must read the abstention beside it.

    The returned ``init_uts_ns_name_phys`` is a *physical* offset. Turning it
    into the virtual address a profile publishes is the caller's translation to
    make -- see ``resolve_name_va`` -- and reaching ``init_uts_ns`` itself
    additionally costs ``offsetof(uts_namespace, name)`` from BTF.
    """
    candidates, truncated = _carve_candidates(dump, max_signature_hits)
    if not candidates:
        return _empty_facts(truncated)
    voted = _vote(candidates)
    if voted is None:
        return _tied_facts(candidates, truncated)
    return _voted_facts(dump, candidates, voted, in_kernel_image, locate_static, truncated)


def _voted_facts(
    dump: MemoryDump,
    candidates: tuple[UtsnameCandidate, ...],
    voted: tuple[str, str, str],
    in_kernel_image: Callable[[int], bool] | None,
    locate_static: bool,
    truncated: bool,
) -> UtsnameFacts:
    """The facts of a carve whose vote produced the identity *voted*."""
    release, version, machine = voted
    agreeing = [c for c in candidates if c.identity == (release, version, machine)]
    anchors, resident, abstention = _static_instance(
        dump, agreeing, in_kernel_image, locate_static, truncated
    )
    return UtsnameFacts(
        candidates=candidates,
        image_resident=resident,
        release=release,
        version=version,
        machine=machine,
        unanimous=len(agreeing) == len(candidates),
        image_anchors=anchors,
        init_uts_ns_name_phys=resident[0].name_phys if len(resident) == 1 else None,
        abstention=abstention,
        hits_truncated=truncated,
    )


def find_image_anchors(dump: MemoryDump) -> tuple[int, ...]:
    """Physical offsets of ``linux_proc_banner`` in *dump*.

    Normally exactly one, because the string is compiled into the kernel image
    and nothing renders it back into memory. More than one means more than one
    kernel image is present -- a kdump capture kernel beside the crashed one,
    say -- and every one of them bounds a window the caller must consider.

    Searched with ``scan_pattern`` where the record sweep below uses
    ``scan_patterns``, and that split is measured rather than stylistic.
    ``scan_pattern`` calls ``mmap.find``, whose cost falls as the literal grows;
    ``scan_patterns`` compiles a regex, which runs at a flat rate whatever it is
    given. Over 4.0 GB this 15-byte anchor takes 1.10 s by ``find`` against the
    regex's 2.19 s, and on the 6-byte record signature the ranking reverses.
    Folding both into one regex alternation is worse than either sweep alone --
    22.2 s over the same image, ten times a single pass, because an alternation
    forfeits CPython's literal-prefix fast path.

    Bounded by ``_MAX_SWEEP_HITS`` for the memory reason recorded there, and
    asked for one hit beyond it so the caller can tell the bound apart from a
    dump that really held that many. Every image measured holds exactly one
    anchor, so a dump reporting a million has already broken the premise that an
    anchor bounds one image -- and ``_static_instance`` refuses on that overflow
    rather than proceeding, which also keeps ``_anchor_window`` from being asked
    a million questions per candidate.
    """
    regions = physical_regions(dump, "linux_proc_banner")
    hits = dump.scan_pattern(_ANCHOR_SIGNATURE, regions, max_results=_MAX_SWEEP_HITS + 1)
    return tuple(hits)


def resolve_name_va(
    facts: UtsnameFacts, phys_to_va: Callable[[int], int | None]
) -> int | None:
    """The virtual address of ``&init_uts_ns.name``, or None.

    The conversion is deliberately not made inside the carve. *phys_to_va* is
    the caller's kernel-image delta -- ``PAGE_OFFSET`` on a 32-bit kernel,
    ``__START_KERNEL_map + phys_base`` shifted by KASLR on x86-64, the linear
    map's offset on arm64 -- and it is exactly the knowledge this module refuses
    to assume. With no such translation the physical offset stands on its own
    and no virtual address is invented for it.
    """
    if facts.init_uts_ns_name_phys is None:
        return None
    return phys_to_va(facts.init_uts_ns_name_phys)


def _empty_facts(hits_truncated: bool) -> UtsnameFacts:
    """The all-declined result for a dump holding no ``new_utsname``."""
    return UtsnameFacts(
        candidates=(),
        image_resident=(),
        release=None,
        version=None,
        machine=None,
        unanimous=False,
        image_anchors=(),
        init_uts_ns_name_phys=None,
        abstention=NO_CANDIDATE_ABSTENTION,
        hits_truncated=hits_truncated,
    )


def _tied_facts(
    candidates: tuple[UtsnameCandidate, ...], hits_truncated: bool
) -> UtsnameFacts:
    """The result for a dump whose vote ended level.

    The records are published and the identity is withheld, because those are
    two different claims: the records were genuinely carved and a caller can
    read the tie itself off them, while the identity would be a choice this
    carve has no grounds to make. ``image_resident`` and ``image_anchors`` stay
    empty because residence is only ever computed over the records agreeing
    with the vote and there is no vote to agree with -- the anchor sweep is
    skipped for that reason rather than to save the pass. ``unanimous`` is
    False by construction: a tie needs two distinct identities, which is the
    opposite of the copies agreeing.

    The tie replaces whatever the address would have declined for, since
    ``UtsnameFacts`` carries one ``abstention``. That ordering is right: no
    identity is the larger refusal, and the reasons ``_static_instance`` gives
    are all about which record is the static one, a question that only arises
    once there is a triple to be static about.
    """
    return UtsnameFacts(
        candidates=candidates,
        image_resident=(),
        release=None,
        version=None,
        machine=None,
        unanimous=False,
        image_anchors=(),
        init_uts_ns_name_phys=None,
        abstention=TIED_VOTE_ABSTENTION,
        hits_truncated=hits_truncated,
    )


def _carve_candidates(
    dump: MemoryDump, max_signature_hits: int
) -> tuple[tuple[UtsnameCandidate, ...], bool]:
    """The records *dump* holds, and whether the sweep stopped at its cap.

    A match too close to the end of its segment to hold a whole frame needs no
    special case here: ``_decode`` reads through ``read_validated_ascii``, which
    answers None for a read running past the segment exactly as it does for
    bytes that are not a ``new_utsname``.

    The sweep asks for one hit more than the cap and then drops it. Asking for
    exactly the cap cannot distinguish "the dump held this many" from "the dump
    held more and the sweep stopped": ``scan_patterns`` returns on
    ``len(results) >= max_results`` and does not say which happened, so a dump
    holding exactly *max_signature_hits* records would report itself truncated
    when nothing was lost. The extra hit costs one more match and makes the
    answer exact.

    A cap below 1 is refused rather than honoured, for the same reason read the
    other way: ``scan_patterns`` tests its budget after appending, so a cap of 0
    comes back holding one hit. ``ScanRegion`` refuses a nonsensical alignment
    the same way.
    """
    if max_signature_hits < 1:
        raise ValueError(f"max_signature_hits must be >= 1, got {max_signature_hits}")
    regions = physical_regions(dump, "new_utsname")
    hits = dump.scan_patterns([_SIGNATURE], regions, max_results=max_signature_hits + 1)
    truncated = len(hits) > max_signature_hits
    if truncated:
        del hits[max_signature_hits:]
    decoded = (_decode(dump, hit) for hit in hits)
    return tuple(c for c in decoded if c is not None), truncated


def _find_all(chunk: bytes, signature: bytes, frame_len: int) -> Iterator[int]:
    """Offsets of *signature* in *chunk* with *frame_len* bytes still to spare.

    Hits too close to the end are skipped rather than truncated: the next chunk
    overlaps by ``frame_len - 1`` bytes, so the sweep sees them again with a
    whole frame available.
    """
    offset = chunk.find(signature)
    while offset >= 0:
        if offset + frame_len <= len(chunk):
            yield offset
        offset = chunk.find(signature, offset + 1)


def _decode(dump: MemoryDump, name_phys: int) -> UtsnameCandidate | None:
    """Decode the six fields at *name_phys*, or None if any one is not itself."""
    values: list[str] = []
    for index, field in enumerate(FIELD_NAMES):
        text = read_validated_ascii(
            dump, name_phys + index * FIELD_LEN, FIELD_LEN, _VALIDATORS[field]
        )
        if text is None:
            return None
        values.append(text)
    return UtsnameCandidate(name_phys, *values)


def _shaped(field: str, text: str) -> bool:
    """Whether *text* has the shape *field* is required to carry.

    ``nodename`` and ``domainname`` fall through to True: they are the two
    fields a running system can rewrite, so any printable content is a shape
    they are allowed to have.
    """
    match field:
        case "sysname":
            return text == _SYSNAME
        case "release":
            return _RELEASE_SHAPE.match(text) is not None
        case "version":
            return text.startswith("#")
        case "machine":
            return _MACHINE_SHAPE.match(text) is not None
        case _:
            return True


def _validator(field: str) -> Callable[[str], bool]:
    """The predicate `read_validated_ascii` applies to *field*'s bytes.

    A field longer than 64 characters never terminated inside its own 65 bytes
    -- ``read_cstring`` hands back the whole window when it finds no NUL -- so
    the length test is what refuses a record whose fields have run together.
    That is the ordinary case, and the one this predicate is written for: the
    utsname blob sits mid-segment, so its 65 bytes are served whole and the
    over-long text arrives here to be measured.

    A record straddling the end of a physical range or of the dump never gets
    that far. ``read_cstring`` will not answer a terminator-less window it had
    to cut short, because a prefix cannot be told from a complete short string;
    it raises, and `read_validated_ascii` turns the `OutOfBoundsError` into
    None before any predicate runs. Both paths refuse the same record for the
    same reason -- the field did not end where a field must end -- and which
    one does it is a fact about where the record sits, not about the record.
    """
    def accepts(text: str) -> bool:
        return len(text) < FIELD_LEN and text.isprintable() and _shaped(field, text)

    return accepts


#: One validator per field, built once rather than per candidate read.
_VALIDATORS: Mapping[str, Callable[[str], bool]] = MappingProxyType(
    {field: _validator(field) for field in FIELD_NAMES}
)


def _vote(candidates: Sequence[UtsnameCandidate]) -> tuple[str, str, str] | None:
    """The most common ``(release, version, machine)``, or None if it is tied.

    Voted as one tuple rather than field by field, so the answer is always a
    triple some record actually carried; three independent majorities could
    assemble a combination that never existed in the dump.

    A tie at the top count elects nobody, and that is this module's own ethos
    applied to the vote. ``Counter.most_common`` answers a one-all split as
    readily as a landslide, and what it answers is insertion order -- the order
    the sweep met the records in, which is the dump's layout and not a
    statement the kernel made. Elsewhere this package would rather abstain than
    publish a well-known symbol at a wrong address; an identity taken out of a
    tie is that same mistake three fields wide, and it is the one a caller is
    least able to check.

    Only *distinct* identities can tie. Many records carrying one triple are
    the ``clone_uts_ns`` copies agreeing by construction, which is the vote
    working rather than failing, so the test below counts triples at the top
    count and never candidates.
    """
    tally = Counter(c.identity for c in candidates).most_common()
    top_votes = tally[0][1]
    if sum(1 for _, votes in tally if votes == top_votes) > 1:
        return None
    return tally[0][0]


def _anchor_window(anchors: Sequence[int]) -> Callable[[int], bool]:
    """A membership test for the image span implied by *anchors*."""

    def contains(phys: int) -> bool:
        return any(anchor < phys <= anchor + _IMAGE_SPAN_ABOVE for anchor in anchors)

    return contains


def _static_instance(
    dump: MemoryDump,
    agreeing: Sequence[UtsnameCandidate],
    in_kernel_image: Callable[[int], bool] | None,
    locate_static: bool,
    truncated: bool,
) -> tuple[tuple[int, ...], tuple[UtsnameCandidate, ...], str | None]:
    """The anchors, the image-resident records, and why that is not one record.

    Kept apart from the carve so the two ways of not having an address are one
    branch each in one place: a caller that wants only the identity pays
    neither the anchor sweep nor an address it did not ask for, and a *capped*
    sweep publishes none either. That second refusal is the load-bearing one.
    Residence decides the static instance by uniqueness -- exactly one of the
    agreeing records lies inside the image -- and uniqueness over a partial
    enumeration is not uniqueness. Measured: a dump whose two agreeing records
    both sit in the window abstains with ``AMBIGUOUS_IMAGE_CANDIDATE_ABSTENTION``
    uncapped, and at ``max_signature_hits=1`` would publish the first of them
    instead. A cap is a budget for work, never a licence to answer.
    """
    if not locate_static:
        return (), (), STATIC_NOT_SOUGHT_ABSTENTION
    if truncated:
        return (), (), TRUNCATED_SWEEP_ABSTENTION
    anchors = () if in_kernel_image else find_image_anchors(dump)
    if len(anchors) > _MAX_SWEEP_HITS:
        return (), (), TRUNCATED_SWEEP_ABSTENTION
    resident, abstention = _image_resident(agreeing, in_kernel_image, anchors)
    return anchors, resident, abstention


def _image_resident(
    agreeing: Sequence[UtsnameCandidate],
    in_kernel_image: Callable[[int], bool] | None,
    anchors: Sequence[int],
) -> tuple[tuple[UtsnameCandidate, ...], str | None]:
    """The records inside the kernel image, and why that is not one record.

    Returned as a set rather than a single pick so a caller holding knowledge
    this carve does not -- which of two loaded images the page tables run, say
    -- can decide among them; ``init_uts_ns_name_phys`` stays empty unless the
    set has exactly one member. With no caller-supplied *in_kernel_image* the
    anchor windows stand in, and an empty *anchors* then means the image was
    never located, which is a different refusal from "located, and nothing of
    ours is in it".
    """
    if in_kernel_image is None:
        if not anchors:
            return (), NO_ANCHOR_ABSTENTION
        in_kernel_image = _anchor_window(anchors)
    resident = tuple(c for c in agreeing if in_kernel_image(c.name_phys))
    if not resident:
        return (), NO_IMAGE_CANDIDATE_ABSTENTION
    if len(resident) > 1:
        return resident, AMBIGUOUS_IMAGE_CANDIDATE_ABSTENTION
    return resident, None
