"""Deriving a donor profile's static data symbols, and proving each one.

``CONFIG_KALLSYMS_ALL=n`` publishes functions only, so the globals Volatility's
stacker dereferences by name are missing from the live table, and donor-only names
are dropped while the runtime displacement is unknown. Once it is measured, a donor
link VA is a derived address. Every address goes through the banner-anchored
*displacement device*: the static image is contiguous in both frames, so
``phys(X) = banner_phys + (X_link - banner_link)`` and the KASLR slide cancels.

Three transfer mechanisms, under three proof regimes:

1. *Per-symbol value witness* (`derive_donor_data_symbols`): ``linux_banner``'s
   bytes read back; ``init_task.comm`` names the idle task; ``init_mm.mmlist`` is
   an empty list head; ``init_files.fdt`` points at its own ``fdtab``;
   ``init_mm.pgd`` names ``swapper_pg_dir``. The two self-references also measure
   the slide, and must agree with each other and with any de-shift slide.
2. *Build flavour* (`carry_donor_pkmap_count`): one element count Volatility reads
   but never dereferences, carried when the donor shares ``CONFIG_X86_PAE``.
3. *Build identity* (`carry_donor_symbols`): the donor's remaining table, carried
   when its banner compares equal to the dump's (`profile_selector.normalise_banner`)
   and a displacement was measured. No entry has a witness of its own.

Only regime 1 proves a symbol; regimes 2 and 3 prove a pairing. Names regime 1
refused are passed to regime 3 as *exclude*, never to be gap-filled back.
"""

from __future__ import annotations

import copy
import logging
from collections import Counter
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from pakunoda.core.deshift import donor_link_addresses_are_safe
from pakunoda.core.isf_descriptors import SECTION_NAMES, descriptor_resolves
from pakunoda.core.isf_flatten import flatten_isf_fields, member_offset
from pakunoda.core.layout_claims import IDLE_TASK_COMMS
from pakunoda.core.memory_dump import read_pointer_bits
from pakunoda.core.translate import image_displaced_phys, read_image_displaced
from pakunoda.generators.isf_generator import (
    PKMAP_COUNT_SYMBOL,
    is_plausible_pkmap_count,
)

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump

logger = logging.getLogger(__name__)

#: The symbol whose physical location anchors the displacement device; a run that
#: never located a banner derives nothing.
BANNER_SYMBOL = "linux_banner"

#: The C string terminator, named because three reads here cut on it.
NUL = b"\x00"

#: Accepted ``init_task.comm`` spellings: ``swapper/0``, or bare ``swapper`` on
#: kernels such as 2.6.26. Matched whole against the NUL-cut ``comm``, never as a
#: prefix, which would admit every per-CPU ``swapper/N``.
SWAPPER_COMM = tuple(c.encode() for c in IDLE_TASK_COMMS)

#: The DTB symbol this module can derive. Only this spelling: ``init_mm.pgd`` names
#: ``swapper_pg_dir`` on x86-64 too, so ``init_top_pgt``/``init_level4_pgt`` have no
#: witness.
DTB_SYMBOL = "swapper_pg_dir"

#: Every symbol this module can derive, in report order; the caller decides whether
#: to run the derivation from what it is missing out of this set.
DERIVABLE_DATA_SYMBOLS: tuple[str, ...] = (
    BANNER_SYMBOL,
    DTB_SYMBOL,
    "init_task",
    "init_mm",
    "init_files",
)


@dataclass(frozen=True)
class SelfReference:
    """A member the kernel initialises to point back into its own object.

    *member* is a pointer-width field of *struct_name*; *target* is the member
    whose address it holds (equal to *member* for an empty ``list_head``). The
    expected value depends on the derived address itself, so a match confirms
    this exact address, not merely an object of the right kind.
    """

    struct_name: str
    member: str
    target: str

    def displacement(self, stored: int, link_va: int, fields: Mapping[str, Any]) -> int | None:
        """The slide *stored* implies, or ``None`` when the offsets are unusable.

        *stored* is the runtime pointer read from *member*; its target's link
        address is ``link_va + target_offset``.
        """
        target_offset = member_offset(fields, self.target)
        if target_offset is None:
            return None
        return stored - (link_va + target_offset)


#: The self-referential witness for each symbol that has one. ``init_mm.mmlist``
#: is an empty list head (nothing links to ``init_mm``); ``init_files.fdt`` is
#: initialised to its own ``fdtab`` and never moved (``include/linux/fdtable.h``).
_SELF_REFERENCES: dict[str, SelfReference] = {
    "init_mm": SelfReference("mm_struct", "mmlist", "mmlist"),
    "init_files": SelfReference("files_struct", "fdt", "fdtab"),
}


@dataclass(frozen=True)
class DerivedSymbol:
    """One donor symbol this module was able to prove.

    *address* is the donor's **link** address, unchanged: Volatility measures and
    adds the slide itself, so a runtime address would be relocated twice.
    """

    name: str
    address: int
    evidence: str


@dataclass(frozen=True)
class Derivation:
    """What a derivation attempt proved, and what it declined to prove."""

    #: Proven symbols, keyed by name, in `DERIVABLE_DATA_SYMBOLS` order.
    adopted: Mapping[str, DerivedSymbol] = field(default_factory=dict)
    #: The displacement the witnesses agreed on, or ``None`` when there is none
    #: (disagreement, contradiction of the de-shift, or no candidate). ``0`` is a
    #: measurement: a kernel at its link address.
    slide: int | None = None
    #: One line per symbol not adopted, and per witness that failed. Reported
    #: rather than logged so the caller can put them in the run's warnings.
    refusals: tuple[str, ...] = ()

    def summary(self) -> str:
        """One line naming what was derived and on what displacement.

        Tolerates ``slide=None`` with adoptions, since any caller can build one.
        """
        if not self.adopted:
            return "no donor data symbol could be verified"
        where = "an unmeasured displacement" if self.slide is None else f"slide {self.slide:#x}"
        return f"{len(self.adopted)} donor data symbol(s) verified at {where}: " + ", ".join(
            sorted(self.adopted)
        )


@dataclass(frozen=True)
class _ImageWindow:
    """The displacement device, bound to one dump and one donor.

    Maps a static-image link address to a physical one from the banner's measured
    physical address and the donor's link address for it.
    """

    dump: MemoryDump
    arch: ArchDefinition
    banner_phys: int
    banner_link: int
    max_phys: int

    def physical(self, link_va: int) -> int | None:
        """*link_va*'s physical address, or ``None`` when it is not in the dump.

        `core.translate.image_displaced_phys`, with the half-open ``max_phys``
        bound `profile_probe.resolve_init_task_phys` also uses.
        """
        return image_displaced_phys(
            self.banner_phys, self.banner_link, link_va, max_phys=self.max_phys
        )

    def read(self, link_va: int, offset: int, size: int) -> bytes | None:
        """*size* bytes at *link_va* + *offset*, or ``None`` when unreadable."""
        return read_image_displaced(
            self.dump,
            self.banner_phys,
            self.banner_link,
            link_va,
            size,
            max_phys=self.max_phys,
            offset=offset,
        )

    def read_pointer(self, link_va: int, offset: int) -> int | None:
        """One pointer's stored bits at *link_va* + *offset*, or ``None`` if unreadable.

        Unmasked (`core.memory_dump.read_pointer_bits`): sign extension would turn
        a stored zero into a plausible kernel VA, and every consumer compares
        against an address it computed itself.
        """
        phys = self.physical(link_va)
        if phys is None:
            return None
        try:
            return read_pointer_bits(self.dump, self.arch, phys + offset)
        except Exception as exc:  # noqa: BLE001 - any read failure is a refusal
            logger.debug("Donor pointer read at %#x failed: %s", phys + offset, exc)
            return None


def _witness_displacement(
    window: _ImageWindow,
    reference: SelfReference,
    link_va: int,
    user_types: Mapping[str, Any],
) -> tuple[int | None, str]:
    """The slide one self-reference measures, and why if it measured none."""
    fields = flatten_isf_fields(user_types, reference.struct_name)
    offset = member_offset(fields, reference.member)
    if offset is None:
        return None, f"donor defines no {reference.struct_name}.{reference.member}"
    stored = window.read_pointer(link_va, offset)
    if stored is None:
        return None, f"{reference.struct_name}.{reference.member} is not readable"
    slide = reference.displacement(stored, link_va, fields)
    if slide is None:
        return None, f"donor defines no {reference.struct_name}.{reference.target}"
    return slide, f"{reference.member} names &{reference.target} at slide {slide:#x}"


def _agreed_slide(
    candidates: Mapping[str, int],
    arch: ArchDefinition,
    measured_slide: int | None,
) -> tuple[int | None, tuple[str, ...]]:
    """The one displacement every witness supports, and why if there is none.

    The witnesses must be unanimous; the value must be non-negative and page
    aligned, as Volatility's stacker also requires of a KASLR shift; and it must
    match *measured_slide* when the kallsyms de-shift measured one, since that is
    an independent reading and a contradiction is evidence against the donor.
    """
    distinct = set(candidates.values())
    if len(distinct) != 1:
        return None, (
            "donor data symbols disagree about the runtime displacement: "
            + ", ".join(f"{name}={slide:#x}" for name, slide in sorted(candidates.items())),
        )
    slide = distinct.pop()
    if slide < 0 or slide % arch.page_size != 0:
        return None, (f"donor-derived displacement {slide:#x} is negative or not page aligned",)
    if measured_slide is not None and measured_slide != slide:
        return None, (
            f"donor-derived displacement {slide:#x} contradicts the "
            f"{measured_slide:#x} the kallsyms de-shift measured",
        )
    return slide, ()


@dataclass(frozen=True)
class _Evidence:
    """Everything a confirmation needs about one dump/donor pairing."""

    window: _ImageWindow
    user_types: Mapping[str, Any]
    donor_addresses: Mapping[str, int]
    banner_bytes: bytes
    slide: int
    #: The displacement each self-referential witness measured, keyed by the
    #: symbol it witnesses.
    witnessed: Mapping[str, int]


def _confirm_banner(evidence: _Evidence, link_va: int) -> str | None:
    """Confirm the dump's banner is where the donor says ``linux_banner`` is.

    A tautology when the anchor was paired with this same symbol, but kept so a
    caller anchored on another symbol or the wrong banner copy fails here rather
    than shipping a ``constant_data`` Volatility matches at the wrong address.
    """
    text = evidence.banner_bytes.split(NUL)[0]
    if not text or evidence.window.read(link_va, 0, len(text)) != text:
        return None
    return f"the dump's {len(text)}-byte banner reads back at this address"


def _confirm_init_task(evidence: _Evidence, link_va: int) -> str | None:
    """Confirm ``comm`` at the derived ``init_task`` names the idle task."""
    offset = member_offset(flatten_isf_fields(evidence.user_types, "task_struct"), "comm")
    if offset is None:
        return None
    width = max(len(name) for name in SWAPPER_COMM)
    read = evidence.window.read(link_va, offset, width)
    if read is None:
        return None
    return _idle_comm_evidence(read)


def _idle_comm_evidence(read: bytes) -> str | None:
    """The evidence line when the ``comm`` bytes *read* name the idle task, else None.

    Cut at the terminator and matched whole: a prefix test would accept a per-CPU
    ``swapper/N``, and this is the only content check on ``init_task`` here.
    """
    comm = read.split(NUL)[0]
    if comm not in SWAPPER_COMM:
        return None
    return f"comm reads {comm.decode('ascii', 'replace')!r}"


def _confirm_dtb(evidence: _Evidence, link_va: int) -> str | None:
    """Confirm ``init_mm.pgd``, de-shifted by the agreed slide, names *link_va*.

    The DTB symbol's own bytes (PGD entries) identify nothing, so the kernel's
    own pointer to it is the witness.
    """
    init_mm = evidence.donor_addresses.get("init_mm")
    offset = member_offset(flatten_isf_fields(evidence.user_types, "mm_struct"), "pgd")
    if init_mm is None or offset is None:
        return None
    stored = evidence.window.read_pointer(init_mm, offset)
    if stored is None or stored - evidence.slide != link_va:
        return None
    return f"init_mm.pgd reads {stored:#x}, which de-shifts to this address"


def _confirm_self_reference(evidence: _Evidence, name: str) -> str | None:
    """Confirm a self-witnessed symbol against the displacement all agreed on.

    No read: the witness pass already measured it. A disagreeing witness refuses
    only its own symbol.
    """
    measured = evidence.witnessed.get(name)
    if measured is None or measured != evidence.slide:
        return None
    reference = _SELF_REFERENCES[name]
    return (
        f"{reference.struct_name}.{reference.member} names "
        f"&{reference.target} at slide {evidence.slide:#x}"
    )


def _confirm(evidence: _Evidence, name: str, link_va: int) -> str | None:
    """The evidence for one derived symbol, or ``None`` when there is none."""
    if name in _SELF_REFERENCES:
        return _confirm_self_reference(evidence, name)
    if name == BANNER_SYMBOL:
        return _confirm_banner(evidence, link_va)
    if name == "init_task":
        return _confirm_init_task(evidence, link_va)
    if name == DTB_SYMBOL:
        return _confirm_dtb(evidence, link_va)
    return None


def _donor_addresses(donor_symbols: Mapping[str, Any]) -> dict[str, int]:
    """The donor's link addresses for the derivable set, malformed ones dropped."""
    addresses: dict[str, int] = {}
    for name in DERIVABLE_DATA_SYMBOLS:
        entry = donor_symbols.get(name)
        if not isinstance(entry, dict):
            continue
        address = entry.get("address")
        # Exclude ``bool``, an ``int`` subclass: ``"address": true`` would link at 1.
        if isinstance(address, int) and not isinstance(address, bool):
            addresses[name] = address
    return addresses


def _measure_slide(
    window: _ImageWindow,
    donor_addresses: Mapping[str, int],
    user_types: Mapping[str, Any],
    measured_slide: int | None,
) -> tuple[int | None, dict[str, int], tuple[str, ...]]:
    """Read every self-referential witness and reduce them to one displacement.

    Returns the agreed displacement (or None), what each witness measured, and
    one refusal line per witness that failed or disagreed.
    """
    witnessed, refusals = _read_witnesses(window, donor_addresses, user_types)
    if not witnessed:
        refusals.append(
            "no donor data symbol carries a self-referential witness, so no "
            "runtime displacement could be measured"
        )
        return None, witnessed, tuple(refusals)
    slide, disagreement = _agreed_slide(witnessed, window.arch, measured_slide)
    return slide, witnessed, (*refusals, *disagreement)


def _read_witnesses(
    window: _ImageWindow,
    donor_addresses: Mapping[str, int],
    user_types: Mapping[str, Any],
) -> tuple[dict[str, int], list[str]]:
    """What each self-referential witness measured, and why the others failed."""
    witnessed: dict[str, int] = {}
    refusals: list[str] = []
    for name, reference in _SELF_REFERENCES.items():
        link_va = donor_addresses.get(name)
        if link_va is None:
            refusals.append(f"donor states no address for {name}")
            continue
        slide, why = _witness_displacement(window, reference, link_va, user_types)
        if slide is None:
            refusals.append(f"{name}: {why}")
            continue
        witnessed[name] = slide
    return witnessed, refusals


def _anchor_window(
    dump: MemoryDump,
    arch: ArchDefinition,
    donor_addresses: Mapping[str, int],
    banner_phys: int | None,
    max_phys: int,
) -> tuple[_ImageWindow | None, tuple[str, ...]]:
    """Bind the displacement device to this dump and donor, or refuse.

    Needs both the dump banner's physical address and the donor's
    ``linux_banner`` link address.
    """
    banner_link = donor_addresses.get(BANNER_SYMBOL)
    if banner_phys is None or banner_link is None:
        return None, (
            "donor data symbols not derived: no banner anchor "
            f"(dump banner {'located' if banner_phys is not None else 'not located'}, "
            f"donor {BANNER_SYMBOL} "
            f"{'stated' if banner_link is not None else 'absent'})",
        )
    window = _ImageWindow(
        dump=dump,
        arch=arch,
        banner_phys=banner_phys,
        banner_link=banner_link,
        max_phys=max_phys,
    )
    return window, ()


def _adopt_confirmed(
    evidence: _Evidence,
    donor_symbols: Mapping[str, Any],
    symbols: dict[str, Any],
) -> tuple[dict[str, DerivedSymbol], tuple[str, ...]]:
    """Gap-fill every derivable symbol the dump confirms into *symbols*, in place.

    Returns what was adopted and one refusal line per symbol not confirmed.
    """
    adopted: dict[str, DerivedSymbol] = {}
    refusals: list[str] = []
    for name in DERIVABLE_DATA_SYMBOLS:
        if name in symbols:
            continue
        outcome = _prove_one(evidence, name)
        if isinstance(outcome, str):
            refusals.append(outcome)
            continue
        symbols[name] = _without_constant_data(donor_symbols[name])
        adopted[name] = outcome
    return adopted, tuple(refusals)


def _prove_one(evidence: _Evidence, name: str) -> DerivedSymbol | str:
    """One derivable symbol proven against the dump, or the refusal line."""
    link_va = evidence.donor_addresses.get(name)
    if link_va is None:
        return f"donor states no address for {name}"
    why = _confirm(evidence, name, link_va)
    if why is None:
        return (
            f"{name} at donor address {link_va:#x} could not be verified "
            f"at slide {evidence.slide:#x}"
        )
    return DerivedSymbol(name=name, address=link_va, evidence=why)


def _without_constant_data(entry: Mapping[str, Any]) -> dict[str, Any]:
    """A copy of a donor entry without ``constant_data``, the donor kernel's banner.

    `profile_selector.stamp_banner_constant_data` stamps the dump's own banner.
    """
    return {key: value for key, value in entry.items() if key != "constant_data"}


def _derivable_gaps(symbols: Mapping[str, Any]) -> tuple[str, ...]:
    """The `DERIVABLE_DATA_SYMBOLS` names *symbols* does not already answer.

    Lets the frame gate stay silent when there is nothing to withhold.
    `_adopt_confirmed` keeps its own skip, which is what protects live answers.
    """
    return tuple(name for name in DERIVABLE_DATA_SYMBOLS if name not in symbols)


def _frame_refusal(slide: int, gaps: tuple[str, ...]) -> str:
    """The one line saying why a measured displacement was not spent.

    Names the withheld symbols and the slide, so it is not mistaken for "no
    displacement measured". It states the property ("not proven to be in the link
    frame"), not a cause, because the gate fires both when the de-shift left the
    live symbols in the runtime frame and when no de-shift ran.
    """
    return (
        f"{len(gaps)} donor data symbol(s) not derived ({_elide(gaps)}): "
        "the self-referential witnesses measured a runtime displacement of "
        f"{slide:#x}, but this run's live kallsyms symbols are not proven to "
        "be in the link frame -- Volatility applies one displacement to the "
        "whole table, so a donor link address written beside them would be "
        "displaced a second time. The displacement was measured and "
        "deliberately not spent"
    )


def derive_donor_data_symbols(
    dump: MemoryDump,
    arch: ArchDefinition,
    isf_dict: dict[str, Any],
    donor_symbols: Mapping[str, Any],
    *,
    banner_phys: int | None,
    banner_bytes: bytes | None,
    max_phys: int,
    measured_slide: int | None = None,
    live_frame: str | None = None,
) -> Derivation:
    """Prove and adopt the donor's static data symbols into *isf_dict*.

    Gap-fill only: a live kallsyms answer stands. Adopted entries carry the
    donor's own link address and type (`DerivedSymbol`). Declines wholesale when
    there is no banner anchor or the witnesses agree on no displacement.

    *banner_phys* is the dump banner's physical address and *max_phys* a half-open
    physical bound. *measured_slide* is the kallsyms de-shift's slide, or None when
    `arch.resolve_kimage` declined; it is a cross-check, not a requirement.
    *live_frame* (`core.deshift.FRAME_LINK`, `FRAME_RUNTIME`, or None when no
    de-shift ran) is a requirement: adopting link addresses beside runtime-frame
    live symbols would make Volatility displace one half twice
    (`donor_link_addresses_are_safe`; refusal text from `_frame_refusal`). The
    default None refuses.
    """
    donor_addresses = _donor_addresses(donor_symbols)
    window, no_anchor = _anchor_window(dump, arch, donor_addresses, banner_phys, max_phys)
    if window is None:
        return Derivation(refusals=no_anchor)

    evidence, unmeasured = _measured_evidence(
        window, donor_addresses, isf_dict, banner_bytes, measured_slide
    )
    if evidence is None:
        return Derivation(refusals=unmeasured)

    symbols = isf_dict.setdefault("symbols", {})
    withheld = _frame_withheld(symbols, live_frame, evidence.slide, unmeasured)
    if withheld is not None:
        return withheld
    return _adopt_and_report(evidence, donor_symbols, symbols, unmeasured)


def _measured_evidence(
    window: _ImageWindow,
    donor_addresses: Mapping[str, int],
    isf_dict: Mapping[str, Any],
    banner_bytes: bytes | None,
    measured_slide: int | None,
) -> tuple[_Evidence | None, tuple[str, ...]]:
    """Measure the slide and bundle everything the confirmers read.

    Returns ``None`` with the witness refusals when no displacement was agreed,
    else the `_Evidence` and those same refusals.
    """
    user_types = isf_dict.get("user_types") or {}
    slide, witnessed, unmeasured = _measure_slide(
        window, donor_addresses, user_types, measured_slide
    )
    if slide is None:
        return None, unmeasured
    evidence = _Evidence(
        window=window,
        user_types=user_types,
        donor_addresses=donor_addresses,
        banner_bytes=banner_bytes or b"",
        slide=slide,
        witnessed=witnessed,
    )
    return evidence, unmeasured


def _frame_withheld(
    symbols: Mapping[str, Any],
    live_frame: str | None,
    slide: int,
    unmeasured: tuple[str, ...],
) -> Derivation | None:
    """The refusal `derive_donor_data_symbols` returns when the frame gate closes.

    ``None`` when there is nothing to withhold or the live frame is safe. The
    refusal keeps the slide, so `_carry_refusal` does not then claim that no
    displacement was measured.
    """
    gaps = _derivable_gaps(symbols)
    if gaps and not donor_link_addresses_are_safe(live_frame, slide):
        return Derivation(
            slide=slide,
            refusals=(*unmeasured, _frame_refusal(slide, gaps)),
        )
    return None


def _adopt_and_report(
    evidence: _Evidence,
    donor_symbols: Mapping[str, Any],
    symbols: dict[str, Any],
    unmeasured: tuple[str, ...],
) -> Derivation:
    """Adopt every confirmed symbol, then log and return the `Derivation`."""
    adopted, unconfirmed = _adopt_confirmed(evidence, donor_symbols, symbols)
    derivation = Derivation(
        adopted=adopted,
        slide=evidence.slide,
        refusals=(*unmeasured, *unconfirmed),
    )
    logger.info("Donor data symbols: %s", derivation.summary())
    return derivation


# --- pkmap_count: a layout fact, not an address fact -------------------------


def carry_donor_pkmap_count(
    isf_dict: dict[str, Any],
    donor_symbols: Mapping[str, Any],
    *,
    flavour_certain: bool,
    refusals: list[str],
) -> str | None:
    """Carry the donor's `pkmap_count` descriptor; its evidence line, or ``None``.

    Appends one line to *refusals* per declined entry. Volatility reads only
    ``get_symbol("pkmap_count").type.count`` (``automagic/linux.py``) to choose
    ``intel.LinuxIntelPAE`` over two-level ``intel.LinuxIntel``, so no in-image
    witness exists, and omitting it mistranslates every address on a PAE kernel.
    *flavour_certain* says donor and dump share ``CONFIG_X86_PAE``, which decides
    ``LAST_PKMAP`` (512 with PAE, 1024 without); Debian spells the flavour into the
    release token. `generators.isf_generator.is_plausible_pkmap_count` refuses any
    other count, including the donor's ``count: 0`` tombstone. Gap-fill only; the
    donor's link address is carried unchanged (`DerivedSymbol`).
    """
    symbols = isf_dict.setdefault("symbols", {})
    if PKMAP_COUNT_SYMBOL in symbols:
        return None

    entry = donor_symbols.get(PKMAP_COUNT_SYMBOL)
    if not isinstance(entry, dict):
        # Not reported: 64-bit donors have no highmem and never state it.
        return None

    refusal = _pkmap_refusal(entry, flavour_certain)
    if refusal is not None:
        refusals.append(refusal)
        return None
    return _adopt_pkmap_count(symbols, entry)


def _pkmap_refusal(entry: Mapping[str, Any], flavour_certain: bool) -> str | None:
    """The first reason `carry_donor_pkmap_count` declines *entry*, if any.

    Checks descriptor, flavour gate, then address, yielding at most one line.
    """
    refusal = _pkmap_descriptor_refusal(entry.get("type"))
    if refusal is not None:
        return refusal
    if not flavour_certain:
        return (
            f"{PKMAP_COUNT_SYMBOL} not carried: the donor states count "
            f"{entry['type']['count']}, but it was not matched closely enough to "
            f"share this kernel's CONFIG_X86_PAE setting, and LAST_PKMAP is "
            f"decided by it"
        )
    address = entry.get("address")
    if not isinstance(address, int) or isinstance(address, bool):
        return f"{PKMAP_COUNT_SYMBOL} not carried: the donor states address {address!r}"
    return None


def _pkmap_descriptor_refusal(descriptor: Any) -> str | None:
    """Why the donor's ``pkmap_count`` type cannot answer ``.type.count``."""
    if not isinstance(descriptor, dict) or descriptor.get("kind") != "array":
        return (
            f"{PKMAP_COUNT_SYMBOL} not carried: the donor types it "
            f"{descriptor!r}, and only an array answers Volatility's "
            f".type.count read"
        )
    count = descriptor.get("count")
    if not is_plausible_pkmap_count(count):
        return (
            f"{PKMAP_COUNT_SYMBOL} not carried: the donor states count "
            f"{count!r}, which is no LAST_PKMAP this project recognises"
        )
    return None


def _adopt_pkmap_count(symbols: dict[str, Any], entry: Mapping[str, Any]) -> str:
    """Write the vetted ``pkmap_count`` descriptor and return its evidence line."""
    descriptor = entry["type"]
    count = descriptor["count"]
    symbols[PKMAP_COUNT_SYMBOL] = {
        "address": entry["address"],
        "type": copy.deepcopy(descriptor),
    }
    logger.info(
        "Carried the donor's %s descriptor (count %d), so Volatility's 32-bit "
        "stacker can choose between its PAE and two-level paging layers",
        PKMAP_COUNT_SYMBOL,
        count,
    )
    return (
        f"the donor states count {count} and was matched closely enough to "
        f"share this kernel's CONFIG_X86_PAE setting"
    )


# --- the donor's remaining symbols: carried under a build-identity proof -----


#: Names `carry_donor_symbols` never touches. ``pkmap_count`` belongs to
#: `carry_donor_pkmap_count`, which refuses a ``void``-typed entry (as dwarf2json
#: emits on i386 donors) that Volatility's 32-bit stacker would raise on when it
#: reads ``.type.count``. Excluded by name, so the call order cannot matter.
CARRY_EXCLUDED_SYMBOLS: frozenset[str] = frozenset({PKMAP_COUNT_SYMBOL})

#: Names allowed to hold a donor **link** address beside runtime-frame live
#: symbols. Volatility spends the addresses of ``init_task``/``init_files`` to
#: derive its displacement (``automagic/linux.py``) and adds it to every symbol,
#: but reads only ``pkmap_count``'s declared element count, so its address is
#: never used. Withholding it instead would be worse (`carry_donor_pkmap_count`).
#: Public for the homogeneity check over the emitted table.
FRAME_EXEMPT_SYMBOLS: frozenset[str] = frozenset({PKMAP_COUNT_SYMBOL})

#: The only keys a carried entry keeps. The 6.2.0 schema's ``element_symbol`` has
#: ``additionalProperties: false``, so one unmodelled key fails the whole document;
#: a whitelist is safe over an unaudited table where a blacklist is not.
#: ``constant_data`` (the donor's banner bytes) is excluded by construction. Values
#: are checked too: `_carried_entry` for ``type``/``linkage_name``,
#: `_usable_address` for ``address``.
_CARRIED_KEYS: tuple[str, ...] = ("address", "type", "linkage_name")

#: How many names any one report line may spell before eliding, matching
#: `generators.isf_validator._DANGLING_WARNING_LIMIT`. `CarriedSymbols` caps its
#: samples at construction and carries the full counts beside them, which `_elide`
#: uses to decide the ``...`` marker.
_CARRY_NAME_LIMIT = 10

#: Why a donor entry was rejected, counted per reason rather than per name: a bulk
#: carry sees tens of thousands of entries.
_REJECTED_NOT_A_MAPPING = "not a mapping"
_REJECTED_NO_USABLE_ADDRESS = "no usable address"


def _usable_address(value: Any) -> int | None:
    """*value* as a donor link address, or ``None`` when it is not one.

    Rejects ``bool``, an ``int`` subclass, so ``"address": true`` never links at 1.
    `_donor_addresses` and `_pkmap_refusal` spell the same test inline.
    """
    if not isinstance(value, int) or isinstance(value, bool):
        return None
    return value


def capped(names: Iterable[str], limit: int = _CARRY_NAME_LIMIT) -> list[str]:
    """*names*, at most *limit* of them, as a list a JSON record can hold.

    Public so `profile_selector` re-applies the cap when writing samples into
    ``PipelineResult.metadata``.
    """
    return list(names)[:limit]


def _elide(
    names: tuple[str, ...],
    total: int | None = None,
    limit: int = _CARRY_NAME_LIMIT,
) -> str:
    """*names*, at most *limit* of them, with ``...`` when there were more.

    *total* is the population size before `CarriedSymbols` capped its sample, and
    decides the marker; it defaults to ``len(names)``. Returns ``"none"`` if empty.
    """
    if total is None:
        total = len(names)
    shown = ", ".join(capped(names, limit))
    if total > limit:
        shown += ", ..."
    return shown or "none"


@dataclass(frozen=True)
class CarriedSymbols:
    """What a bulk carry of the donor's remaining names did, in counts.

    Populations are counted, with samples capped at `_CARRY_NAME_LIMIT`.
    """

    #: How many donor-only names were written into the profile.
    carried: int = 0
    #: Up to `_CARRY_NAME_LIMIT` of them, so the record is checkable.
    examples: tuple[str, ...] = ()
    #: How many names the live kallsyms table had already answered (left alone).
    already_live: int = 0
    #: Of those, how many the donor states at a *different* address. Counted, never
    #: acted on (choosing between duplicate donor names is undecided), and not
    #: part of `carried`.
    conflicts: int = 0
    #: Up to `_CARRY_NAME_LIMIT` conflicting names, so the number is followable.
    conflict_examples: tuple[str, ...] = ()
    #: Rejection reason to how many donor entries hit it. Never per-name.
    rejected: Mapping[str, int] = field(default_factory=dict)
    #: Carried entries that lost their ``type`` (the donor typed them against
    #: something this profile does not define, or malformed); see `_carried_entry`.
    types_withheld: int = 0
    #: Up to `_CARRY_NAME_LIMIT` of them, so the number is checkable.
    withheld_examples: tuple[str, ...] = ()
    #: Carried entries that lost a non-string ``linkage_name``. Counted apart from
    #: `types_withheld`: a bad type costs a plugin its field offsets, a bad
    #: linkage name only the name.
    linkage_names_withheld: int = 0
    #: Donor-only names withheld because `derive_donor_data_symbols` refused them,
    #: in donor-table order. Named in full: bounded by *exclude* (at most the five
    #: `DERIVABLE_DATA_SYMBOLS`), and an operator must be able to read them.
    witness_refused: tuple[str, ...] = ()
    #: Why nothing was carried, naming every closed part of the gate; ``None`` when
    #: the gate opened, or when it closed over a donor that stated no symbol.
    refusal: str | None = None
    #: The displacement that proved the carried addresses.
    slide: int | None = None

    def summary(self) -> str:
        """One line naming what was carried and on what displacement.

        Tolerates ``slide=None`` with carried entries, since any caller can build one.
        """
        if self.refusal is not None:
            return self.refusal
        if not self.carried and not self.witness_refused:
            return "no donor-only symbol remained to carry"
        where = "an unmeasured displacement" if self.slide is None else f"slide {self.slide:#x}"
        line = (
            f"{self.carried} donor symbol(s) carried at their link addresses, "
            f"the donor's build identity proven and the runtime displacement "
            f"measured at {where}; {self.already_live} left to the live table"
        )
        return line + self._rejection_clauses() + self._withholding_clauses()

    def _rejection_clauses(self) -> str:
        """`summary`'s clauses for rejected entries and withheld types."""
        clauses = ""
        if self.rejected:
            clauses += "; rejected " + ", ".join(
                f"{count} {reason}" for reason, count in sorted(self.rejected.items())
            )
        if self.types_withheld:
            clauses += (
                f"; {self.types_withheld} carried untyped, the donor's type "
                f"naming something this profile does not define"
            )
        return clauses

    def _withholding_clauses(self) -> str:
        """`summary`'s clauses for withheld linkage names and refused names."""
        clauses = ""
        if self.linkage_names_withheld:
            clauses += (
                f"; {self.linkage_names_withheld} carried without the donor's "
                f"linkage_name, which was not a string"
            )
        if self.witness_refused:
            clauses += (
                f"; {len(self.witness_refused)} withheld because an individual "
                f"witness refused them: " + ", ".join(self.witness_refused)
            )
        return clauses

    def conflict_summary(self) -> str | None:
        """The line naming how many names the two tables answer differently, or None.

        Kept out of `summary`: nothing was changed on account of it.
        """
        if not self.conflicts:
            return None
        return (
            f"{self.conflicts} name(s) are stated at one address by the live "
            f"kallsyms table and at another by the donor; the live answer "
            f"stands and no address was changed (e.g. "
            f"{_elide(self.conflict_examples, self.conflicts)})"
        )


def _resolvable_sections(isf_dict: dict[str, Any]) -> dict[str, Any] | None:
    """The profile's type sections, or ``None`` when it declares none at all.

    ``None`` means *unjudgeable*: without it `descriptor_resolves` would strip the
    type off every carried entry of a bare symbol block.
    """
    sections = {name: isf_dict.get(name) or {} for name in SECTION_NAMES}
    if not any(sections.values()):
        return None
    return sections


def _carried_type_holds(descriptor: Any, sections: Mapping[str, Any] | None) -> bool:
    """Whether a donor's ``type`` value may be written into this profile.

    It must be a dict: `descriptor_resolves` answers True for any non-dict by
    design (forward compatibility), though ``element_symbol`` admits only objects.
    Then it must resolve in *sections*, unless that is ``None``
    (`_resolvable_sections`).
    """
    if not isinstance(descriptor, dict):
        return False
    return sections is None or descriptor_resolves(descriptor, sections)


def _carried_entry(
    entry: Mapping[str, Any], sections: Mapping[str, Any] | None
) -> tuple[dict[str, Any], tuple[str, ...]]:
    """One donor entry cut to `_CARRIED_KEYS`, and which keys were then dropped.

    The address is always kept. A ``type`` that is not an object, or that names
    something this profile does not define, is dropped: a dangling reference loads
    in Volatility and raises inside the plugin, and `isf_validator` may misreport
    it as an authored ERROR. Untyped is the honest answer
    (`profile_selector._curated_type_for_donor` decides likewise). A non-string
    ``linkage_name`` is dropped because it fails the whole document's schema.
    """
    carried = {key: entry[key] for key in _CARRIED_KEYS if key in entry}
    withheld: list[str] = []
    if "linkage_name" in carried and not isinstance(carried["linkage_name"], str):
        del carried["linkage_name"]
        withheld.append("linkage_name")
    if "type" in carried and not _carried_type_holds(carried["type"], sections):
        del carried["type"]
        withheld.append("type")
    return carried, tuple(withheld)


def carry_donor_symbols(
    isf_dict: dict[str, Any],
    donor_symbols: Mapping[str, Any],
    *,
    identity_certain: bool,
    frame_corrected: bool,
    slide: int | None,
    exclude: frozenset[str] = frozenset(),
) -> CarriedSymbols:
    """Carry every remaining donor-stated symbol, once identity is proven.

    The proof is per-build: the donor's banner equals the dump's
    (*identity_certain*, the exact-banner tier, stricter than
    `carry_donor_pkmap_count`'s because a respin relinks under the same release)
    and a displacement was measured (*slide*). *frame_corrected* says the live
    symbols are in the link frame (`core.deshift.donor_link_addresses_are_safe`).
    *exclude* names `derive_donor_data_symbols` refused; they and
    `CARRY_EXCLUDED_SYMBOLS` are withheld by name. Addresses stay the donor's link
    addresses (`DerivedSymbol`); gap-fill only, and disagreements are only
    counted. *donor_symbols* must not be ``isf_dict["symbols"]`` itself.
    """
    if not identity_certain or not frame_corrected or slide is None:
        return _closed_gate(donor_symbols, identity_certain, frame_corrected, slide)
    tally = _CarryTally(
        symbols=isf_dict.setdefault("symbols", {}),
        sections=_resolvable_sections(isf_dict),
        exclude=exclude,
    )
    for name, entry in donor_symbols.items():
        tally.take(name, entry)
    report = tally.report(slide)
    logger.info(
        "Donor symbols carried: %s (e.g. %s)",
        report.summary(),
        _elide(report.examples, report.carried),
    )
    return report


def _closed_gate(
    donor_symbols: Mapping[str, Any],
    identity_certain: bool,
    frame_corrected: bool,
    slide: int | None,
) -> CarriedSymbols:
    """`carry_donor_symbols`' answer when any part of its gate is closed.

    The refusal is ``None`` over a donor that states no symbol. *slide* is kept
    so a run that measured it still records it.
    """
    return CarriedSymbols(
        refusal=(
            _carry_refusal(donor_symbols, identity_certain, frame_corrected, slide)
            if donor_symbols
            else None
        ),
        slide=slide,
    )


def _carry_rejection(entry: Any) -> str | None:
    """The `CarriedSymbols.rejected` reason a donor entry hits, if any."""
    if not isinstance(entry, dict):
        return _REJECTED_NOT_A_MAPPING
    if _usable_address(entry.get("address")) is None:
        return _REJECTED_NO_USABLE_ADDRESS
    return None


@dataclass
class _CarryTally:
    """The running counts behind one `carry_donor_symbols` call.

    Mutable accumulator; `report` freezes it. *symbols* is the profile's symbol
    block, written in place.
    """

    symbols: dict[str, Any]
    sections: Mapping[str, Any] | None
    exclude: frozenset[str]
    carried: list[str] = field(default_factory=list)
    conflicting: list[str] = field(default_factory=list)
    withheld: list[str] = field(default_factory=list)
    refused: list[str] = field(default_factory=list)
    already_live: int = 0
    linkage_withheld: int = 0
    rejected: Counter[str] = field(default_factory=Counter)

    def take(self, name: str, entry: Any) -> None:
        """Count one donor entry, and carry it when nothing withholds it.

        *exclude* is tested after the live table so live-answered derivable names
        count as `already_live`, not as refusals; either way nothing is written.
        """
        if name in CARRY_EXCLUDED_SYMBOLS:
            return
        if name in self.symbols:
            self._count_live(name, entry)
            return
        if name in self.exclude:
            self.refused.append(name)
            return
        rejection = _carry_rejection(entry)
        if rejection is not None:
            self.rejected[rejection] += 1
            return
        self._carry(name, entry)

    def _count_live(self, name: str, entry: Any) -> None:
        """Count a name the live table already answered, and any conflict."""
        self.already_live += 1
        if _states_another_address(self.symbols[name], entry):
            self.conflicting.append(name)

    def _carry(self, name: str, entry: Mapping[str, Any]) -> None:
        """Write one donor entry into the profile and count what was cut.

        The descriptor is aliased, not deep-copied: each run parses a fresh donor
        dict, and copying tens of thousands of descriptors would be costly. An
        entry with no or a ``void`` type is still carried; the schema requires only
        ``address``.
        """
        self.symbols[name], cut = _carried_entry(entry, self.sections)
        self.carried.append(name)
        if "type" in cut:
            self.withheld.append(name)
        if "linkage_name" in cut:
            self.linkage_withheld += 1

    def report(self, slide: int) -> CarriedSymbols:
        """The frozen record of this tally, on the displacement that proved it."""
        return CarriedSymbols(
            carried=len(self.carried),
            examples=tuple(capped(self.carried)),
            already_live=self.already_live,
            conflicts=len(self.conflicting),
            conflict_examples=tuple(capped(self.conflicting)),
            rejected=self.rejected,
            types_withheld=len(self.withheld),
            withheld_examples=tuple(capped(self.withheld)),
            linkage_names_withheld=self.linkage_withheld,
            witness_refused=tuple(self.refused),
            slide=slide,
        )


def _states_another_address(live: Any, donor: Any) -> bool:
    """Whether both entries state usable addresses and they differ."""
    if not isinstance(live, dict) or not isinstance(donor, dict):
        return False
    here = _usable_address(live.get("address"))
    there = _usable_address(donor.get("address"))
    if here is None or there is None:
        return False
    return here != there


def _carry_refusal(
    donor_symbols: Mapping[str, Any],
    identity_certain: bool,
    frame_corrected: bool,
    slide: int | None,
) -> str:
    """The one line naming every closed part of the gate, each with its own fix."""
    missing = []
    if not identity_certain:
        missing.append(_GATE_IDENTITY_UNPROVEN)
    if slide is None:
        missing.append(_GATE_SLIDE_UNMEASURED)
    if not frame_corrected:
        missing.append(_GATE_FRAME_UNCORRECTED)
    return f"{len(donor_symbols)} donor-stated symbol(s) not carried: " + "; ".join(missing)


#: `_carry_refusal`'s clause for a closed *identity_certain* gate.
_GATE_IDENTITY_UNPROVEN = (
    "the donor's banner does not compare equal to the dump's, so it "
    "is not proven to be this build and its addresses are another "
    "image's"
)
#: `_carry_refusal`'s clause for a missing *slide*.
_GATE_SLIDE_UNMEASURED = (
    "no runtime displacement was measured, so no donor address could "
    "be related to this dump's frame"
)
#: `_carry_refusal`'s clause for a closed *frame_corrected* gate.
_GATE_FRAME_UNCORRECTED = (
    "the running kernel's own displacement was never measured, so the "
    "live symbols are still in the runtime frame while the donor's are "
    "in the link frame -- Volatility applies one shift to both, so "
    "mixing them would displace half the table"
)
