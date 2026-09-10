"""Deriving a donor profile's static data symbols, and proving each one.

``CONFIG_KALLSYMS_ALL=n`` publishes function symbols and nothing else, so the
five globals Volatility's Linux stacker dereferences by name -- ``linux_banner``,
the DTB symbol, ``init_task``, ``init_mm``, ``init_files`` -- are simply not in
the running kernel's symbol table. Measured on ``debian32-memdump3.raw``: 36,069
kallsyms entries, not one of those five among them, so the emitted profile is
refused by ``automagic.LinuxStacker`` before any plugin runs.

``profile_selector._apply_live_kallsyms`` emits exactly the live table's keys,
by design, so a donor-only name is dropped rather than carried at the donor's
address. That rule is right while the runtime displacement is unknown: the
donor's link address is a different kernel image's, and writing it into a
profile that Volatility then relocates by its own measured slide would place
every one of those five somewhere plausible and wrong.

**The premise changes once the displacement is measured.** A donor's link VA
plus a verified slide is a *derived* address, not a stale one. This module
derives the five, and it does not derive them on arithmetic alone -- each is
confirmed by reading the dump at the derived location and checking a value the
donor's own types predict:

- ``linux_banner``: the dump's banner bytes are at the derived address.
- ``init_task``: ``comm`` reads ``swapper/0``.
- ``init_mm``: ``mmlist`` is an empty list head, i.e. both pointers name the
  member's own runtime address.
- ``init_files``: ``fdt`` points at this object's own embedded ``fdtab``.
- ``swapper_pg_dir``: ``init_mm.pgd`` names it.

The two self-referential checks -- ``mmlist`` and ``fdt`` -- do more than
confirm: each *measures* the slide, because the pointer it reads is the derived
object's own runtime address and the donor states that object's link address.
Two independent witnesses agreeing on one displacement, and agreeing with the
slide the kallsyms de-shift measured where it measured one, is what "verified"
means here. Measured on both i386 images in the corpus: ``debian32`` yields
``0x4000000`` from both witnesses and from `X86_32Arch.resolve_kimage`, and
``victoria-v8`` yields ``0`` from both witnesses on a kernel whose ``_stext``
``resolve_kimage`` cannot read a base out of at all.

Nothing here needs a page-table walker or an architecture VA/PA constant. Every
address is reached through the *displacement device* `resolve_init_task_phys`
already uses on this leg: the whole static kernel image is contiguous in both
virtual and physical space, so ``phys(X) = banner_phys + (X_link -
banner_link)`` for any two symbols in it, and the KASLR slide cancels. That is
also what makes the witnesses load-bearing rather than decorative -- anchor the
device on the wrong copy of the banner and no self-reference resolves.
"""

from __future__ import annotations

import copy
import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from pakunoda.core.isf_flatten import flatten_isf_fields, member_offset
from pakunoda.core.memory_dump import read_pointer_bits
from pakunoda.core.translate import image_displaced_phys
from pakunoda.generators.isf_generator import (
    PKMAP_COUNT_SYMBOL,
    is_plausible_pkmap_count,
)

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump

logger = logging.getLogger(__name__)

#: The symbol whose physical location anchors the displacement device. Every
#: derived address is expressed relative to this one, so a run that never
#: located a banner derives nothing.
BANNER_SYMBOL = "linux_banner"

#: The C string terminator, named because three reads here cut on it.
NUL = b"\x00"

#: ``init_task.comm`` post-boot. The bare ``swapper`` spelling is accepted too:
#: kernels before ``CONFIG_SMP`` numbering -- Debian lenny's 2.6.26 among them --
#: name the boot idle task ``swapper`` with no suffix. Matched whole against the
#: NUL-cut ``comm``, never as a prefix: as a prefix the bare spelling admits
#: every per-CPU ``swapper/N``, which is a different task at a different address.
SWAPPER_COMM = (b"swapper/0", b"swapper")

#: The DTB symbol this module can derive. Only the 32-bit spelling: the
#: ``init_top_pgt``/``init_level4_pgt`` alternatives Volatility prefers on
#: x86-64 have no ``init_mm.pgd`` witness pointing at them -- ``init_mm.pgd``
#: names ``swapper_pg_dir`` there too, which is a *different* object -- so
#: deriving them would be arithmetic with no confirmation behind it.
DTB_SYMBOL = "swapper_pg_dir"

#: Every symbol this module is able to derive, in the order it reports them.
#: Kept as one tuple because the caller decides whether to run the derivation
#: from what it is missing out of this set, and a second list at the call site
#: is how the two come to disagree.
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

    *struct_name* and *member* locate a pointer-width field; *target* names the
    member that pointer is expected to hold the address of, or is the same as
    *member* when the field points at itself (an empty ``list_head``, whose
    ``next`` holds the address of the ``list_head`` itself).

    A self-reference is the strongest witness available on this leg because it
    is the only one whose *expected value depends on the derived address*. A
    string or a magic number confirms that some object of the right kind is
    here; a self-reference confirms that this exact address is the object's.
    """

    struct_name: str
    member: str
    target: str

    def displacement(
        self, stored: int, link_va: int, fields: Mapping[str, Any]
    ) -> int | None:
        """The slide *stored* implies, or ``None`` when the offsets are unusable.

        ``stored`` is what the dump holds in *member*; the object it points at
        sits at ``link_va + target_offset`` in the link frame, so the
        difference is the displacement between the two frames.
        """
        target_offset = member_offset(fields, self.target)
        if target_offset is None:
            return None
        return stored - (link_va + target_offset)


#: The self-referential witness for each symbol that has one. ``mm_struct``
#: publishes ``mmlist``, which is empty on every corpus image (``init_mm`` is
#: the anonymous-memory list head and nothing links to it), and
#: ``files_struct`` publishes ``fdt``, whose initial value is the address of the
#: ``fdtab`` embedded in the same object -- ``files_init`` in
#: ``include/linux/fdtable.h`` sets it that way and nothing moves it for
#: ``init_files``. Both hold on 2.6.26 and 4.19 as measured.
_SELF_REFERENCES: dict[str, SelfReference] = {
    "init_mm": SelfReference("mm_struct", "mmlist", "mmlist"),
    "init_files": SelfReference("files_struct", "fdt", "fdtab"),
}


@dataclass(frozen=True)
class DerivedSymbol:
    """One donor symbol this module was able to prove.

    *address* is the donor's own **link** address, unchanged. That is what the
    ISF has to carry: Volatility measures the slide itself and adds it, so a
    profile stating runtime addresses would be relocated a second time. The
    slide is spent here on proving the address, not on moving it.
    """

    name: str
    address: int
    evidence: str


@dataclass(frozen=True)
class Derivation:
    """What a derivation attempt proved, and what it declined to prove.

    Frozen, and with a `Mapping` and a tuple rather than a dict and a list,
    like every other value object in this module. It is the module's only
    return type, so the alternative is handing a caller three containers it
    can append to after the derivation has finished reasoning about them --
    and `refusals` in particular was previously threaded into four helpers as
    an out-parameter, which made "who may still add a refusal" a question
    about call order rather than about the type.
    """

    #: Proven symbols, keyed by name, in `DERIVABLE_DATA_SYMBOLS` order.
    adopted: Mapping[str, DerivedSymbol] = field(default_factory=dict)
    #: The displacement the witnesses agreed on, or ``None`` when they did not
    #: agree, disagreed with the de-shift, or produced no candidate at all.
    #: ``0`` is a measurement -- a kernel at its link address -- and not the
    #: absence of one.
    slide: int | None = None
    #: One line per symbol not adopted, and per witness that failed. Reported
    #: rather than logged so the caller can put them in the run's warnings.
    refusals: tuple[str, ...] = ()

    def summary(self) -> str:
        """One line naming what was derived and on what displacement.

        ``slide`` is spelled out rather than formatted straight into the
        string. `derive_donor_data_symbols` cannot reach an adoption without
        one -- it returns early when the witnesses agree on nothing -- but this
        is a public value object any caller can construct, and ``f"{None:#x}"``
        raises `TypeError` at the point of *reporting* a result, which is the
        worst place to discover it. mypy cannot see the fault either: format
        specs inside an f-string are not type-checked.
        """
        if not self.adopted:
            return "no donor data symbol could be verified"
        where = (
            "an unmeasured displacement"
            if self.slide is None
            else f"slide {self.slide:#x}"
        )
        return (
            f"{len(self.adopted)} donor data symbol(s) verified at {where}: "
            + ", ".join(sorted(self.adopted))
        )


@dataclass(frozen=True)
class _ImageWindow:
    """The displacement device, bound to one dump and one donor.

    Holds the banner's measured physical address and the donor's link address
    for the same symbol; together they map any static-image link address to a
    physical one without a page table, an architecture constant, or a slide.
    """

    dump: MemoryDump
    arch: ArchDefinition
    banner_phys: int
    banner_link: int
    max_phys: int

    def physical(self, link_va: int) -> int | None:
        """*link_va*'s physical address, or ``None`` when it is not in the dump.

        `core.translate.image_displaced_phys` anchored on the banner -- the
        same device, and the same half-open ``max_phys`` bound, that
        `profile_probe.resolve_init_task_phys` derives ``init_task`` with. The
        module docstring's claim to use it is this line.
        """
        return image_displaced_phys(
            self.banner_phys, self.banner_link, link_va, max_phys=self.max_phys
        )

    def read(self, link_va: int, offset: int, size: int) -> bytes | None:
        """*size* bytes at *link_va* + *offset*, or ``None`` when unreadable."""
        phys = self.physical(link_va)
        if phys is None:
            return None
        try:
            return self.dump.read(phys + offset, size)
        except Exception as exc:  # noqa: BLE001 - any read failure is a refusal
            logger.debug("Donor data symbol read at %#x failed: %s", phys + offset, exc)
            return None

    def read_pointer(self, link_va: int, offset: int) -> int | None:
        """One pointer's stored bits at *link_va* + *offset*, sized by the arch.

        Unmasked. `ArchDefinition.mask_pointer` re-applies the kernel sign
        extension, which would turn a stored zero into a plausible-looking
        kernel VA; every consumer here compares against an address it computed
        itself, so the raw bits are what must match. The sizing and that rule
        are `core.memory_dump.read_pointer_bits`, shared with
        `profile_probe._Probe.read_pointer_bits`; what this method adds is the
        displacement device in front of it and a refusal instead of a raise.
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

    Three conditions, and each rejects a different failure. The candidates must
    be unanimous, because two self-references disagreeing means at least one
    object is not where it was derived. The value must be non-negative and page
    aligned, because a KASLR slide is -- Volatility's own stacker rejects
    ``shift & 0xFFF`` and so does this. And it must match the slide the
    kallsyms de-shift measured, when one was measured: that is an independent
    reading off the architecture's link bases, and a donor-derived displacement
    contradicting it is evidence against the donor, not against the de-shift.
    """
    distinct = set(candidates.values())
    if len(distinct) != 1:
        return None, (
            "donor data symbols disagree about the runtime displacement: "
            + ", ".join(
                f"{name}={slide:#x}" for name, slide in sorted(candidates.items())
            ),
        )
    slide = distinct.pop()
    if slide < 0 or slide % arch.page_size != 0:
        return None, (
            f"donor-derived displacement {slide:#x} is negative or not page aligned",
        )
    if measured_slide is not None and measured_slide != slide:
        return None, (
            f"donor-derived displacement {slide:#x} contradicts the "
            f"{measured_slide:#x} the kallsyms de-shift measured",
        )
    return slide, ()


@dataclass(frozen=True)
class _Evidence:
    """Everything a confirmation needs about one dump/donor pairing.

    One object rather than five parameters threaded through five predicates,
    because every predicate needs the window and the donor's types and only
    some need the rest -- and a signature that differs per predicate cannot be
    put in a table.
    """

    window: _ImageWindow
    user_types: Mapping[str, Any]
    donor_addresses: Mapping[str, int]
    banner_bytes: bytes
    slide: int
    #: The displacement each self-referential witness measured, keyed by the
    #: symbol it witnesses. A symbol whose witness is in here has already been
    #: confirmed by the same read that produced `slide`.
    witnessed: Mapping[str, int]


def _confirm_banner(evidence: _Evidence, link_va: int) -> str | None:
    """Confirm the dump's banner is where the donor says ``linux_banner`` is.

    The banner's physical address is the device's own anchor, so on a donor
    whose ``linux_banner`` link address is the one the anchor was paired with
    this read is a tautology. It is kept because that pairing is an assumption
    of the caller's, not of this module's: a caller that anchors on a different
    symbol, or on the wrong copy of the banner, fails here rather than emitting
    a ``constant_data`` block Volatility will match to the wrong address.
    """
    text = evidence.banner_bytes.split(NUL)[0]
    if not text or evidence.window.read(link_va, 0, len(text)) != text:
        return None
    return f"the dump's {len(text)}-byte banner reads back at this address"


def _confirm_init_task(evidence: _Evidence, link_va: int) -> str | None:
    """Confirm ``comm`` at the derived ``init_task`` names the idle task."""
    offset = member_offset(
        flatten_isf_fields(evidence.user_types, "task_struct"), "comm"
    )
    if offset is None:
        return None
    width = max(len(name) for name in SWAPPER_COMM)
    read = evidence.window.read(link_va, offset, width)
    if read is None:
        return None
    # Cut at the terminator and match whole, rather than testing a prefix.
    # ``comm`` is a fixed-width NUL-padded array, so the bare ``swapper``
    # spelling reads back terminated -- while ``startswith`` would have taken
    # that same alternative as a prefix of ``swapper/1`` and up, confirming a
    # per-CPU idle task as ``init_task``. This is the only content check on
    # ``init_task`` on this leg (`_confirm_banner` is a tautology here by its
    # own admission), so it has to be exact.
    comm = read.split(NUL)[0]
    if comm not in SWAPPER_COMM:
        return None
    return f"comm reads {comm.decode('ascii', 'replace')!r}"


def _confirm_dtb(evidence: _Evidence, link_va: int) -> str | None:
    """Confirm ``init_mm.pgd`` names the derived ``swapper_pg_dir``.

    The DTB symbol is a bare ``long unsigned int`` in the profile and an array
    of PGD entries in memory, so nothing in its own bytes identifies it -- a
    swapper PGD's low half is zero on every image measured. ``init_mm.pgd`` is
    the kernel's own statement of where it is, and de-shifting that pointer by
    the agreed slide is what turns it into a check on *this* address.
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

    No read: the witness pass already read the pointer and turned it into a
    displacement. Confirming is therefore just asking whether this symbol's own
    witness is the one the run settled on, which is what makes a *disagreeing*
    witness a refusal of that symbol rather than of the whole derivation.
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
        # ``bool`` is a subclass of ``int``, so a donor stating ``"address":
        # true`` would otherwise link at 1 and be carried through the
        # displacement device into the emitted symbol. Spelled the same way
        # `carry_donor_pkmap_count` spells it, because two readers of donor
        # addresses in one module disagreeing about what an address is, is how
        # one of them ends up wrong.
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

    Returns the agreed displacement, what each witness measured, and one
    refusal line per witness that could not be read -- returned rather than
    appended to a caller's list, so a witness failure cannot be recorded by a
    helper the caller has already stopped consulting.
    """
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
    if not witnessed:
        refusals.append(
            "no donor data symbol carries a self-referential witness, so no "
            "runtime displacement could be measured"
        )
        return None, witnessed, tuple(refusals)
    slide, disagreement = _agreed_slide(witnessed, window.arch, measured_slide)
    return slide, witnessed, (*refusals, *disagreement)


def _anchor_window(
    dump: MemoryDump,
    arch: ArchDefinition,
    donor_addresses: Mapping[str, int],
    banner_phys: int | None,
    max_phys: int,
) -> tuple[_ImageWindow | None, tuple[str, ...]]:
    """Bind the displacement device to this dump and donor, or refuse.

    Both halves of the anchor have to be in hand: where the banner physically
    is, which the run measured, and where the donor says it links, which the
    donor stated. Either missing and there is no device, so nothing downstream
    can be derived -- which is why this refuses rather than defaulting.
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
    """Write every derivable symbol the dump confirms into *symbols*.

    Gap-fill only, and one refusal per symbol that could not be confirmed --
    so a run where four of five prove out reports the fifth by name rather
    than as a silent hole.

    Returns what it adopted and why it declined the rest. *symbols* is still
    written in place, because that dict is the profile under construction and
    is the point of the call; the report is returned so the caller can build
    one immutable `Derivation` from it.
    """
    adopted: dict[str, DerivedSymbol] = {}
    refusals: list[str] = []
    for name in DERIVABLE_DATA_SYMBOLS:
        if name in symbols:
            continue
        link_va = evidence.donor_addresses.get(name)
        if link_va is None:
            refusals.append(f"donor states no address for {name}")
            continue
        why = _confirm(evidence, name, link_va)
        if why is None:
            refusals.append(
                f"{name} at donor address {link_va:#x} could not be verified "
                f"at slide {evidence.slide:#x}"
            )
            continue
        # A copy, and without the donor's own ``constant_data``: that field
        # holds the *donor kernel's* banner bytes, and shipping them under this
        # dump's ``linux_banner`` is what Volatility matches profiles on.
        # `profile_selector.stamp_banner_constant_data` re-stamps the dump's
        # own banner afterwards.
        symbols[name] = {
            key: value
            for key, value in donor_symbols[name].items()
            if key != "constant_data"
        }
        adopted[name] = DerivedSymbol(name=name, address=link_va, evidence=why)
    return adopted, tuple(refusals)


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
) -> Derivation:
    """Prove and adopt the donor's static data symbols into *isf_dict*.

    Gap-fill only: a name the live kallsyms table already answered keeps that
    answer, because a symbol read out of the running kernel beats one derived
    from a neighbouring build. Every adopted entry carries the **donor's own**
    address and type -- see `DerivedSymbol` -- so this widens the emitted key
    set and changes no address the live table supplied.

    Declines wholesale, returning an empty `Derivation`, when there is no
    anchor for the displacement device (no banner in the dump, or no
    ``linux_banner`` in the donor) and when the witnesses cannot agree on a
    displacement. That refusal is the pre-existing behaviour: without a
    verified slide the right thing to do with a donor-only name is still to
    drop it.

    *measured_slide* is the slide the kallsyms de-shift measured, or ``None``
    when `arch.resolve_kimage` declined. It is a cross-check and not a
    requirement: it is absent on exactly the ``CONFIG_KALLSYMS_ALL=n`` kernels
    this function exists for, and the self-referential witnesses measure the
    displacement without it. When it *is* present it must agree.
    """
    donor_addresses = _donor_addresses(donor_symbols)
    window, no_anchor = _anchor_window(
        dump, arch, donor_addresses, banner_phys, max_phys
    )
    if window is None:
        return Derivation(refusals=no_anchor)

    user_types = isf_dict.get("user_types") or {}
    slide, witnessed, unmeasured = _measure_slide(
        window, donor_addresses, user_types, measured_slide
    )
    if slide is None:
        return Derivation(refusals=unmeasured)

    adopted, unconfirmed = _adopt_confirmed(
        _Evidence(
            window=window,
            user_types=user_types,
            donor_addresses=donor_addresses,
            banner_bytes=banner_bytes or b"",
            slide=slide,
            witnessed=witnessed,
        ),
        donor_symbols,
        isf_dict.setdefault("symbols", {}),
    )
    derivation = Derivation(
        adopted=adopted,
        slide=slide,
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
    """Carry the donor's `pkmap_count` descriptor across the replacement.

    Returns the evidence line for an adopted descriptor, or ``None``, appending
    one refusal per declined reason.

    **Why this is not one of `DERIVABLE_DATA_SYMBOLS`.** Everything above
    proves an *address*, against the displacement device, and Volatility then
    reads that address. ``pkmap_count`` is the opposite: Volatility never
    dereferences it. ``automagic/linux.py:79-86`` reads
    ``get_symbol("pkmap_count").type.count`` -- the declared *element count*,
    not one byte of the dump -- to choose between ``intel.LinuxIntelPAE`` and
    the two-level ``intel.LinuxIntel``. So there is nothing in the image to
    confirm it against, and a self-referential witness cannot exist. What has
    to be established instead is that the donor's count is the *dump's kernel's*
    count, which is a question about builds and not about memory.

    **Why it must survive at all.** ``_apply_live_kallsyms`` emits exactly the
    live table's keys, and ``CONFIG_KALLSYMS_ALL=n`` publishes functions only,
    so a static ``int`` array is dropped -- measured on
    ``debian32-memdump3.raw``: the donor states ``count: 1024`` and the
    extracted profile omitted the symbol. On that non-PAE 4.19 kernel the
    omission is harmless, because Volatility guards its branch on
    ``"pkmap_count" in table.symbols`` and falls through to ``LinuxIntel``,
    which is the right layer. On a **PAE** kernel the same fall-through picks
    the two-level layer and translates every address wrongly, silently -- and
    the paired ground truth for the corpus's PAE image states ``count: 512``.
    Omission is therefore not a neutral default; it is a wrong answer that
    happens to be right on half the corpus.

    **The two gates.** *flavour_certain* is the caller's statement that the
    donor and the dump are the same *build flavour*, which is what decides
    ``LAST_PKMAP``: it is ``PTRS_PER_PTE``, 512 with ``CONFIG_X86_PAE`` and
    1024 without, and PAE is a build option rather than an architecture, so a
    donor picked by scored proximity may differ in it. `profile_selector`
    derives that from the selection tier -- Debian spells the flavour into the
    release token itself (``4.19.0-12-686`` against ``4.19.0-12-686-pae``), so
    an exact banner or exact release match settles it and a nearest-build match
    does not.

    The second gate is `generators.isf_generator.is_plausible_pkmap_count`,
    which refuses anything that is not a real ``LAST_PKMAP`` -- including the
    ``count: 0`` tombstone the donor's own emission leaves when it could derive
    nothing. Adopting that would turn "we do not know" into "we looked it up"
    while reaching the same two-level branch, which is the fail-open in
    miniature.

    Gap-fill, like everything else here: a live table that answered
    ``pkmap_count`` keeps its answer, because a symbol read out of the running
    kernel beats one carried from a neighbouring build. The donor's own
    **link** address is carried unchanged, for `DerivedSymbol`'s reason --
    Volatility adds the slide itself.
    """
    symbols = isf_dict.setdefault("symbols", {})
    if PKMAP_COUNT_SYMBOL in symbols:
        return None

    entry = donor_symbols.get(PKMAP_COUNT_SYMBOL)
    if not isinstance(entry, dict):
        # Not a refusal worth reporting: a donor that never stated the symbol
        # is the ordinary case on every 64-bit donor, where highmem does not
        # exist at all.
        return None

    descriptor = entry.get("type")
    if not isinstance(descriptor, dict) or descriptor.get("kind") != "array":
        refusals.append(
            f"{PKMAP_COUNT_SYMBOL} not carried: the donor types it "
            f"{descriptor!r}, and only an array answers Volatility's "
            f".type.count read"
        )
        return None

    count = descriptor.get("count")
    if not is_plausible_pkmap_count(count):
        refusals.append(
            f"{PKMAP_COUNT_SYMBOL} not carried: the donor states count "
            f"{count!r}, which is no LAST_PKMAP this project recognises"
        )
        return None

    if not flavour_certain:
        refusals.append(
            f"{PKMAP_COUNT_SYMBOL} not carried: the donor states count "
            f"{count}, but it was not matched closely enough to share this "
            f"kernel's CONFIG_X86_PAE setting, and LAST_PKMAP is decided by it"
        )
        return None

    address = entry.get("address")
    if not isinstance(address, int) or isinstance(address, bool):
        refusals.append(
            f"{PKMAP_COUNT_SYMBOL} not carried: the donor states address "
            f"{address!r}"
        )
        return None

    symbols[PKMAP_COUNT_SYMBOL] = {
        "address": address,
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
