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
kernel's own.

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
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING

from pakunoda.recovery._reads import read_validated_ascii
from pakunoda.recovery._scan import iter_scan_chunks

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
) -> UtsnameFacts:
    """Carve every ``struct new_utsname`` in *dump* and name the static one.

    *in_kernel_image* decides whether a physical offset lies in the kernel
    image. Supply it when the caller already knows that span; leave it out and
    the ``linux_proc_banner`` window stands in, which costs one extra sweep and
    keeps the whole carve free of any virtual-to-physical delta.

    The returned ``init_uts_ns_name_phys`` is a *physical* offset. Turning it
    into the virtual address a profile publishes is the caller's translation to
    make -- see ``resolve_name_va`` -- and reaching ``init_uts_ns`` itself
    additionally costs ``offsetof(uts_namespace, name)`` from BTF.
    """
    candidates = tuple(_iter_candidates(dump))
    if not candidates:
        return _empty_facts()
    release, version, machine = _vote(candidates)
    agreeing = [c for c in candidates if c.identity == (release, version, machine)]
    anchors = () if in_kernel_image else find_image_anchors(dump)
    resident, abstention = _image_resident(agreeing, in_kernel_image, anchors)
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
    )


def find_image_anchors(dump: MemoryDump) -> tuple[int, ...]:
    """Physical offsets of ``linux_proc_banner`` in *dump*.

    Normally exactly one, because the string is compiled into the kernel image
    and nothing renders it back into memory. More than one means more than one
    kernel image is present -- a kdump capture kernel beside the crashed one,
    say -- and every one of them bounds a window the caller must consider.
    """
    return tuple(
        base + offset
        for base, chunk in iter_scan_chunks(dump, len(_ANCHOR_SIGNATURE), 1)
        for offset in _find_all(chunk, _ANCHOR_SIGNATURE, len(_ANCHOR_SIGNATURE))
    )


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


def _empty_facts() -> UtsnameFacts:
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
    )


def _iter_candidates(dump: MemoryDump) -> Iterator[UtsnameCandidate]:
    """Every physical offset in *dump* whose bytes decode as a ``new_utsname``."""
    for base, chunk in iter_scan_chunks(dump, FRAME_LEN, 1):
        for offset in _find_all(chunk, _SIGNATURE, FRAME_LEN):
            candidate = _decode(dump, base + offset)
            if candidate is not None:
                yield candidate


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
    """
    def accepts(text: str) -> bool:
        return len(text) < FIELD_LEN and text.isprintable() and _shaped(field, text)

    return accepts


#: One validator per field, built once rather than per candidate read.
_VALIDATORS: Mapping[str, Callable[[str], bool]] = MappingProxyType(
    {field: _validator(field) for field in FIELD_NAMES}
)


def _vote(candidates: Sequence[UtsnameCandidate]) -> tuple[str, str, str]:
    """The most common ``(release, version, machine)`` across *candidates*.

    Voted as one tuple rather than field by field, so the answer is always a
    triple some record actually carried; three independent majorities could
    assemble a combination that never existed in the dump.
    """
    winner, _ = Counter(c.identity for c in candidates).most_common(1)[0]
    return winner


def _anchor_window(anchors: Sequence[int]) -> Callable[[int], bool]:
    """A membership test for the image span implied by *anchors*."""

    def contains(phys: int) -> bool:
        return any(anchor < phys <= anchor + _IMAGE_SPAN_ABOVE for anchor in anchors)

    return contains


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
