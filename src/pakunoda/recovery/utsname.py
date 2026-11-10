"""Carve ``struct new_utsname`` out of raw memory, profile-free and delta-free.

``init_uts_ns.name`` is six back-to-back ``char[__NEW_UTS_LEN + 1]`` fields,
unchanged since 2.6 and identical on every architecture, so the carve needs no
``ArchDefinition``. It yields the kernel's identity and the record's address,
which neither BTF nor a ``CONFIG_KALLSYMS_ALL=n`` table names. The signature is
the content: ``sysname`` ``"Linux"``, a version-shaped ``release``, a
``#``-prefixed ``version`` and an open ``machine`` token; the two editable fields
(``nodename``, ``domainname``) need only be printable.

``clone_uts_ns`` copies the struct per ``CLONE_NEWUTS`` namespace, and the carve
*votes* over ``(release, version, machine)``, which no syscall edits, so genuine
copies agree by construction. Torn copies and decoys lose the vote; a tie elects
nobody rather than letting dump order pick.

The static instance is the one agreeing record inside the kernel image; every
other copy came from the slab. A caller that knows the image's physical span
passes *in_kernel_image*; otherwise the span is a window forward of
``linux_proc_banner`` (``fs/proc/version.c``), a *format* string that a rendered
``/proc/version`` cannot imitate. Two kernel images (a kdump capture kernel) or a
slab copy inside the window make the fallback abstain.

What is located is ``&init_uts_ns.name``, not ``init_uts_ns``: the
``uts_namespace`` prologue differs across versions, so only BTF's
``offsetof(uts_namespace, name)`` reaches the struct base. The carve reads the
whole image, so it is a lazy step.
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
    from collections.abc import Callable, Mapping, Sequence

    from pakunoda.core.memory_dump import MemoryDump

__all__ = [
    "PROVENANCE",
    "UtsnameCandidate",
    "UtsnameFacts",
    "carve_utsname",
    "find_image_anchors",
    "resolve_name_va",
]

#: Provenance tag for what this module resolves.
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

#: Hits either sweep will hold, bounding memory on hostile input (every match is
#: held in a list). Three orders of magnitude above the validation corpus; when
#: either sweep binds it, no address is published. ``UNCAPPED`` lifts it for the
#: record sweep only.
_MAX_SWEEP_HITS = 1_000_000

#: How far past the anchor the image window reaches. Forward-only because
#: ``vmlinux.lds.h`` emits ``.rodata`` (the anchor) before ``.data``
#: (``init_uts_ns``); 48 MiB clears the largest distance seen across the
#: validation corpus while keeping slab copies mostly outside.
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

    *in_kernel_image* tests whether a physical offset is in the kernel image;
    without it the ``linux_proc_banner`` window stands in (one extra sweep).
    *locate_static* False asks for the identity only: no address is published.
    *max_signature_hits* bounds the ``"Linux\\0"`` matches held
    (``_scan.UNCAPPED`` lifts it); when it binds, ``hits_truncated`` is set and
    no address is published, since uniqueness needs a complete enumeration.
    ``fired`` can be True with ``identity`` None (a tie), so read the abstention.
    ``init_uts_ns_name_phys`` is *physical*; see ``resolve_name_va``.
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

    Normally exactly one; more means several kernel images (a kdump capture
    kernel), each bounding a window. ``scan_pattern`` (``mmap.find``) beats the
    regex sweep on a literal this long. One hit beyond ``_MAX_SWEEP_HITS`` is
    requested so ``_static_instance`` can detect and refuse an overflow.
    """
    regions = physical_regions(dump, "linux_proc_banner")
    hits = dump.scan_pattern(_ANCHOR_SIGNATURE, regions, max_results=_MAX_SWEEP_HITS + 1)
    return tuple(hits)


def resolve_name_va(facts: UtsnameFacts, phys_to_va: Callable[[int], int | None]) -> int | None:
    """The virtual address of ``&init_uts_ns.name``, or None.

    *phys_to_va* is the caller's kernel-image translation (``PAGE_OFFSET`` on a
    32-bit kernel, the KASLR-shifted ``__START_KERNEL_map`` on x86-64, the linear
    map on arm64), which this module never assumes.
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


def _tied_facts(candidates: tuple[UtsnameCandidate, ...], hits_truncated: bool) -> UtsnameFacts:
    """The result for a dump whose vote ended level.

    The records are published and the identity withheld. Residence is computed
    only over records agreeing with a vote, so ``image_resident`` and
    ``image_anchors`` stay empty and the anchor sweep is skipped.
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

    The sweep asks for one hit beyond the cap so a dump holding exactly the cap
    is not reported truncated. A cap below 1 raises ``ValueError``, because
    ``scan_patterns`` checks its budget after appending and would return a hit.
    A match too near a segment end decodes to None like any non-record.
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

    ``read_cstring`` returns the whole 65-byte window when it finds no NUL, so
    the length test refuses a field that did not terminate where it must.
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

    Voted as one tuple so the answer is a triple some record actually carried.
    A tie between distinct triples elects nobody: ``Counter.most_common`` would
    break it by insertion order, which is dump layout, not a kernel statement.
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

    No address when the caller did not ask (*locate_static* False) or when
    either sweep was capped: residence decides the static instance by
    uniqueness, and uniqueness over a partial enumeration is not uniqueness.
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

    Returned as a set so a caller that knows which image is running can choose;
    ``init_uts_ns_name_phys`` is set only for exactly one member. Without
    *in_kernel_image* the anchor windows stand in, and no anchors is its own
    refusal (``NO_ANCHOR_ABSTENTION``).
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
