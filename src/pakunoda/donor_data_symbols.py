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

**Three transfer mechanisms live here, under three different proof regimes.**
The title above names only the first, and a reader who takes it for the whole
module will assume every symbol it emits carries an individual witness -- which
is precisely the fail-open misreading the gates below exist to prevent.

1. *Per-symbol value witness.* `derive_donor_data_symbols` and the five names
   in `DERIVABLE_DATA_SYMBOLS`, proven one at a time against a value the dump
   itself holds, exactly as the bullets above describe.
2. *Build flavour.* `carry_donor_pkmap_count` carries one declared element
   count. Nothing in the image can confirm it, because Volatility never
   dereferences ``pkmap_count`` -- it reads the count to pick a paging layer.
   What is established instead is that the donor shares this kernel's
   ``CONFIG_X86_PAE`` setting, which is a question about builds.
3. *Build identity.* `carry_donor_symbols` carries the donor's whole remaining
   table -- 39,331 entries on the measured 4.19 i386 pairing -- on the strength
   of a banner that compares equal to the dump's plus a measured displacement.
   "Compares equal" is `profile_selector.normalise_banner`'s comparison, not a
   byte comparison: the two strings are decoded as ASCII with
   ``errors="replace"``, stripped of NULs and stripped of surrounding
   whitespace before they are matched. No entry has a witness of its own; the
   claim is that one linker run emitted all of them.

Only regime 1 proves a symbol. Regimes 2 and 3 prove a *pairing*, and every
address they carry is only as good as that pairing.

A name that regime 1 *refused* is not eligible for regime 3. The two run one
after the other over the same symbol block, so a symbol whose witness failed
would otherwise reappear a moment later as an ordinary donor-only name and be
gap-filled at the very address the witness just declined -- which is how a
measured refusal turns into an adoption. `carry_donor_symbols` takes the
refused names as *exclude* and withholds them by name; see its own docstring.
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
SWAPPER_COMM = tuple(c.encode() for c in IDLE_TASK_COMMS)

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
        """*size* bytes at *link_va* + *offset*, or ``None`` when unreadable.

        `core.translate.read_image_displaced` over the same anchor and bound
        as `physical`.
        """
        return read_image_displaced(
            self.dump, self.banner_phys, self.banner_link, link_va, size,
            max_phys=self.max_phys, offset=offset,
        )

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
    return _idle_comm_evidence(read)


def _idle_comm_evidence(read: bytes) -> str | None:
    """The evidence line when the ``comm`` bytes *read* name the idle task.

    Cut at the terminator and match whole, rather than testing a prefix.
    ``comm`` is a fixed-width NUL-padded array, so the bare ``swapper``
    spelling reads back terminated -- while ``startswith`` would have taken
    that same alternative as a prefix of ``swapper/1`` and up, confirming a
    per-CPU idle task as ``init_task``. This is the only content check on
    ``init_task`` on this leg (`_confirm_banner` is a tautology here by its
    own admission), so it has to be exact.
    """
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
    """A copy of a donor entry, without the donor's own ``constant_data``.

    That field holds the *donor kernel's* banner bytes, and shipping them under
    this dump's ``linux_banner`` is what Volatility matches profiles on.
    `profile_selector.stamp_banner_constant_data` re-stamps the dump's own
    banner afterwards.
    """
    return {key: value for key, value in entry.items() if key != "constant_data"}


def _derivable_gaps(symbols: Mapping[str, Any]) -> tuple[str, ...]:
    """The `DERIVABLE_DATA_SYMBOLS` names *symbols* does not already answer.

    The same skip `_adopt_confirmed` makes at its ``if name in symbols:
    continue``, hoisted so the frame gate below can ask the prior question:
    *is there anything here to withhold at all?* Without it the gate fires on
    a run where the live table already carried all five -- `_apply_live_kallsyms`
    returns early over an empty live table and leaves the donor's whole symbol
    block standing, so the table is homogeneously donor-link-frame, nothing
    would be adopted, and there is no frame to mix. Publishing a refusal there
    claims a withholding that never happened and breaks
    `profile_selector._derive_donor_data_symbols`' documented convention:
    silent when it adopts nothing *and* has nothing to refuse.

    **`_adopt_confirmed` still makes the skip itself, and the two must not
    drift.** This is a question asked ahead of the loop, not a filter handed
    to it: the loop's own skip is what keeps a live answer from being
    overwritten, and deleting it on the strength of this function would make
    that guarantee depend on the caller.
    """
    return tuple(name for name in DERIVABLE_DATA_SYMBOLS if name not in symbols)


def _frame_refusal(slide: int, gaps: tuple[str, ...]) -> str:
    """The one line saying why a measured displacement was not spent.

    Modelled on `_carry_refusal`'s frame clause, which states the same hazard
    for the bulk carry -- one displacement applied to a two-frame table moves
    half of it twice; `core.deshift.donor_link_addresses_are_safe` carries the
    argument. The wording differs in what it can name. `_carry_refusal` speaks
    for tens of thousands of entries and names none of them; this speaks for at
    most the five `DERIVABLE_DATA_SYMBOLS`, so it names them and says how many.

    The displacement is spelled out because omitting it invites the wrong
    repair. "No displacement was measured" is `_carry_refusal`'s *separate*
    cause and has a different fix; here the witnesses did measure one, and the
    finding is that it was deliberately not spent. The `Derivation` returned
    alongside this line keeps that number for the same reason.

    **The line states the property, never a cause.** "Not proven to be in the
    link frame" is true in both states this gate fires in: a de-shift that ran
    and left the live symbols in the runtime frame, and *no de-shift at all*
    (``live_frame is None``). An earlier wording asserted the first outright,
    which is simply false on the second -- exactly the collapse of "absent"
    into `core.deshift.FRAME_RUNTIME` that
    `core.deshift.LIVE_SYMBOL_FRAME_KEY` names as the trap.

    Rendered through `_elide`, the module's one spelling for a name list.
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

    *live_frame* is the frame this run's live kallsyms symbols ended up in --
    `core.deshift.FRAME_LINK`, `FRAME_RUNTIME`, or ``None`` when no de-shift
    ran at all. Unlike *measured_slide* it is a **requirement**, not a
    cross-check, and the two must not be read as one fact: the witnesses here
    can measure a displacement on a kernel whose own de-shift measured
    nothing, which is exactly the run where the live half is still in the
    runtime frame while every address adopted below is a link address. Adopting
    into that table hands Volatility one shift to apply to both halves and
    displaces one of them twice, silently -- `donor_link_addresses_are_safe`
    is the shared statement of when that is safe, and `_frame_refusal` is what
    is reported when it is not.

    The default is ``None``, which is the conservative answer rather than a
    convenient one: a caller that forgets the parameter refuses and says so,
    instead of adopting five addresses into a frame nobody checked.
    """
    donor_addresses = _donor_addresses(donor_symbols)
    window, no_anchor = _anchor_window(
        dump, arch, donor_addresses, banner_phys, max_phys
    )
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

    Returns ``None`` with the witness refusals when no displacement was
    agreed, else the `_Evidence` and those same refusals.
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

    ``None`` when there is nothing to withhold or the live frame is safe.

    The slide stays on the refusal: returning ``slide=None`` would make
    `carry_donor_symbols` short-circuit and `_carry_refusal` report "no
    runtime displacement was measured", which the witnesses just
    disproved.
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

    refusal = _pkmap_refusal(entry, flavour_certain)
    if refusal is not None:
        refusals.append(refusal)
        return None
    return _adopt_pkmap_count(symbols, entry)


def _pkmap_refusal(entry: Mapping[str, Any], flavour_certain: bool) -> str | None:
    """The first reason `carry_donor_pkmap_count` declines *entry*, if any.

    Checked in the order the descriptor, the flavour gate and the address are
    reported in, so exactly one refusal line is produced per declined entry.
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


#: Names this carry never touches, whatever the donor states. ``pkmap_count``
#: is owned by `carry_donor_pkmap_count`, which refuses a donor that types it
#: ``void`` -- and dwarf2json types it ``void`` on both i386 donors in the
#: corpus. Carrying that entry here would put back, unguarded, the exact
#: descriptor Volatility's 32-bit stacker raises on: ``automagic/linux.py:79-86``
#: reads ``get_symbol("pkmap_count").type.count`` before any plugin runs. By
#: name rather than by call order, so reordering the two steps cannot
#: reintroduce the crash.
CARRY_EXCLUDED_SYMBOLS: frozenset[str] = frozenset({PKMAP_COUNT_SYMBOL})

#: Names allowed to hold a donor **link** address in a table whose live half is
#: in the runtime frame. The one member is ``pkmap_count``, and the exemption is
#: a measured consequence of how Volatility uses it rather than a relaxation.
#:
#: Every other link address this module writes is dereferenced:
#: ``automagic/linux.py:173-184`` subtracts the ISF's ``init_files`` and
#: ``init_task`` addresses from values read out of the dump to derive one
#: displacement, and adds it to every symbol. ``pkmap_count`` is read at
#: ``:79-86`` as ``get_symbol("pkmap_count").type.count`` -- the declared
#: element count, not one byte at the address -- so its address is never spent
#: and a link address there is unobservable.
#:
#: **Do not close that gap by withholding the symbol.** An absent
#: ``pkmap_count`` is a worse answer than an unobservable address, not a safer
#: one. See `carry_donor_pkmap_count` for the full argument.
#:
#: Consumed by a homogeneity check over the emitted table, which must exempt
#: these names or report a mixed table on every 32-bit donor run. Public for
#: that reason. Whether the address itself ought to be corrected rather than
#: exempted is opened separately on the roadmap; it is not decided here.
FRAME_EXEMPT_SYMBOLS: frozenset[str] = frozenset({PKMAP_COUNT_SYMBOL})

#: The only keys an ISF symbol entry may carry. ``element_symbol`` in
#: `vendor/isf_schema_6_2_0.json` sets ``additionalProperties: false`` over
#: ``address``/``linkage_name``/``type``/``constant_data``, so one donor entry
#: with an unmodelled key fails the *whole* document at
#: `generators.isf_validator`. A whitelist rather than "everything except
#: ``constant_data``": that blacklist is safe over `_adopt_confirmed`'s five
#: hand-checked names and is not safe over tens of thousands of unaudited
#: ones. ``constant_data`` is excluded by construction, which is also what
#: keeps the donor kernel's banner bytes out of this dump's profile.
#:
#: A whitelist of *key names* is only half the schema, though: the same
#: ``element_symbol`` definition constrains each key's *value*, so a donor that
#: states ``"type": "void"`` or ``"linkage_name": 7`` fails the whole document
#: just as surely as one that states an unmodelled key. `_carried_entry` checks
#: both values it carries; ``address`` is already checked by `_usable_address`.
_CARRIED_KEYS: tuple[str, ...] = ("address", "type", "linkage_name")

#: How many names any one report line may spell before eliding, matching
#: `generators.isf_validator._DANGLING_WARNING_LIMIT`. Both the warnings and
#: the metadata record are read by a person, and 39,331 names is not a record.
#:
#: **Who owns the cap.** `CarriedSymbols` applies it at construction, so the
#: value object never holds more than this many names and neither report
#: boundary can leak the whole table by forgetting to slice. The untruncated
#: population size travels *alongside* the sample, in the plain counts
#: (`CarriedSymbols.carried` and its siblings), and `_elide` takes that total
#: so its truncation marker is decided by how many names there were rather
#: than by how many survived the first cut. Without the total the marker was
#: unreachable from production: a run with 964 address conflicts printed ten
#: names and no ellipsis, which reads as a complete list.
_CARRY_NAME_LIMIT = 10

#: Why a donor entry was rejected, grouped rather than named. A bulk carry
#: looks at tens of thousands of entries -- 75,209 on the 4.19 i386 donor -- so
#: a per-name refusal list would be a report nobody can read, and the two
#: shapes below are the only ones the carry declines on.
_REJECTED_NOT_A_MAPPING = "not a mapping"
_REJECTED_NO_USABLE_ADDRESS = "no usable address"


def _usable_address(value: Any) -> int | None:
    """*value* as a donor link address, or ``None`` when it is not one.

    ``bool`` is a subclass of ``int``, so a donor stating ``"address": true``
    would otherwise link the symbol at 1. That exclusion is the whole content
    of this function and the reason it has a name: the bulk carry below reads
    donor addresses at two points, and two readers of donor addresses in one
    module disagreeing about what an address is, is how one of them ends up
    wrong. `_donor_addresses` and `carry_donor_pkmap_count` still spell the
    same test inline over their own single entries; this is the spelling to
    reach for when they are next touched.
    """
    if not isinstance(value, int) or isinstance(value, bool):
        return None
    return value


def capped(names: Iterable[str], limit: int = _CARRY_NAME_LIMIT) -> list[str]:
    """*names*, at most *limit* of them, as a list a JSON record can hold.

    Public, and the only place the cap is applied to a *sequence*, because the
    cap has to hold at both ends: at construction, where `CarriedSymbols` fills
    its sample tuples, and again at the point `profile_selector` writes them
    into ``PipelineResult.metadata``. A cap that lives only at construction is
    one lost slice away from putting all 39,331 conflicting names in the JSON,
    which is the report `_CARRY_NAME_LIMIT` exists to prevent.
    """
    return list(names)[:limit]


def _elide(
    names: tuple[str, ...],
    total: int | None = None,
    limit: int = _CARRY_NAME_LIMIT,
) -> str:
    """*names*, at most *limit* of them, with ``...`` when there were more.

    Spelled once because the warning line, the log line and the metadata
    record all need the same cap, and a second spelling is how one of them
    ends up printing the whole donor table.

    *total* is how many names the population held before `CarriedSymbols`
    capped its sample, and it is what decides the truncation marker. Passing
    only *names* -- which then stands for its own total -- was why the marker
    could not be reached from production: every caller hands in a sample that
    was already cut to *limit* at construction, so ``len(names) > limit`` was
    false however large the population had been. See `_CARRY_NAME_LIMIT`.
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

    Frozen, and a return value rather than a ``refusals`` out-parameter, for
    `Derivation`'s reason: an out-parameter makes "who may still add a
    refusal" a question about call order rather than about the type.
    `carry_donor_pkmap_count` still takes one; that part of it is not the
    precedent being followed here.

    Counts rather than names throughout, with capped samples. The population
    is the donor's whole symbol table, and one line per name is 39,331 lines
    on the measured i386 pairing.
    """

    #: How many donor-only names were written into the profile.
    carried: int = 0
    #: Up to `_CARRY_NAME_LIMIT` of them, so the record is checkable.
    examples: tuple[str, ...] = ()
    #: How many names the live kallsyms table had already answered, and which
    #: were therefore left alone. A gap-fill's most common outcome, and worth
    #: a number: it is the overlap between the two tables.
    already_live: int = 0
    #: Of those, how many the donor states at a *different* address. Counted
    #: and never acted on: this is R128's unfixed remainder, the duplicate-name
    #: tie-break, and it must not be folded into `carried`.
    conflicts: int = 0
    #: Up to `_CARRY_NAME_LIMIT` conflicting names, so the number is followable.
    conflict_examples: tuple[str, ...] = ()
    #: Rejection reason to how many donor entries hit it. Never per-name.
    rejected: Mapping[str, int] = field(default_factory=dict)
    #: How many carried entries kept their address and lost their ``type``,
    #: because the donor typed them against something this profile does not
    #: define. Counted apart from `rejected`: these are not rejections, the
    #: symbol *is* carried -- only untyped. See `_carried_entry`.
    types_withheld: int = 0
    #: Up to `_CARRY_NAME_LIMIT` of them, so the number is checkable.
    withheld_examples: tuple[str, ...] = ()
    #: How many carried entries kept their address and lost their
    #: ``linkage_name``, because the donor stated one that is not a string.
    #: Counted apart from `types_withheld` because it is a different fault
    #: with a different consequence -- a bad ``linkage_name`` costs nothing but
    #: the name, while a bad ``type`` costs a plugin its field offsets -- and
    #: one number covering both would hide which happened.
    linkage_names_withheld: int = 0
    #: The donor-only names this carry withheld because `derive_donor_data_symbols`
    #: had *refused* them, in the donor table's own order. Named in full
    #: rather than counted-and-sampled like every other population here: it is
    #: bounded by whatever *exclude* the caller passes, and the one production
    #: caller passes `DERIVABLE_DATA_SYMBOLS` minus what it adopted -- at most
    #: five names -- while a measured refusal is exactly the thing an operator
    #: has to be able to read by name. Empty is the ordinary outcome: either
    #: every derivable name was proven, or the live table had answered it.
    witness_refused: tuple[str, ...] = ()
    #: The one line explaining why nothing was carried at all, or ``None``
    #: when the gate opened -- and also ``None`` when the gate closed over a
    #: donor that stated no symbol at all, because there is then nothing to
    #: refuse and a refusal line would be noise on every best-effort run. The
    #: two cases are still distinguishable in the record, which carries all
    #: three parts of the gate -- the selection tier, the slide and whether the
    #: live frame was corrected -- see `profile_selector._carry_donor_symbols`.
    #: When it is set it names *which parts* failed, because "the donor was not
    #: matched closely enough", "no displacement could be measured" and "the
    #: live symbols are still in the runtime frame" are different findings with
    #: different fixes.
    refusal: str | None = None
    #: The displacement that proved the carried addresses, echoed back so the
    #: summary can name it.
    slide: int | None = None

    def summary(self) -> str:
        """One line naming what was carried and on what displacement.

        ``slide`` is spelled out rather than formatted straight into the
        string, for `Derivation.summary`'s reason: ``f"{None:#x}"`` raises
        `TypeError` at the point of *reporting* a result, and mypy cannot see
        it because format specs inside an f-string are not type-checked. This
        is a public value object, so a caller can construct one with no slide
        and a non-zero ``carried``.
        """
        if self.refusal is not None:
            return self.refusal
        if not self.carried and not self.witness_refused:
            return "no donor-only symbol remained to carry"
        where = (
            "an unmeasured displacement"
            if self.slide is None
            else f"slide {self.slide:#x}"
        )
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
        """The line naming how many names the two tables answer differently.

        ``None`` when there are none. Reported separately from `summary`
        because it is not an outcome of this step: nothing was changed on
        account of it, and folding it into the carried count would read as a
        fix.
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

    ``None`` means *unjudgeable*, not *empty*. `descriptor_resolves` against a
    profile with no ``base_types``, no ``user_types`` and no ``enums`` would
    reject every non-void descriptor in the donor's table -- 39,331 of them --
    and strip the type off all of them at once. That is not the narrow
    withholding `_carried_entry` is for; it is a mass type-strip nobody asked
    for, and it can only arise from a caller that supplied a symbol block
    without a profile around it. Every real caller passes a whole donor ISF.
    """
    sections = {name: isf_dict.get(name) or {} for name in SECTION_NAMES}
    if not any(sections.values()):
        return None
    return sections


def _carried_type_holds(
    descriptor: Any, sections: Mapping[str, Any] | None
) -> bool:
    """Whether a donor's ``type`` value may be written into this profile.

    Two questions, and the shape one comes first because the other cannot
    answer it. ``descriptor_resolves`` walks `core.isf_descriptors`, whose
    ``descriptor_targets`` returns ``()`` for any non-dict *by design*, so that
    an ISF revision adding a descriptor kind degrades to "not checked" rather
    than to a false finding. That is right for a reference walk and wrong as a
    validity test: it answers ``True`` for ``"void"``, ``["void"]``, ``None``
    and ``7`` alike, none of which ``element_symbol`` admits. The shape is
    therefore tested here rather than there -- changing the walk would break
    the forward compatibility the emitter and the validator both rely on.
    `profile_selector._donor_stated_type` already spells the same
    ``isinstance(..., dict)`` test over a single donor entry.

    *sections* of ``None`` means the caller supplied no profile to judge
    resolution against, so only the shape is judged -- see
    `_resolvable_sections`.
    """
    if not isinstance(descriptor, dict):
        return False
    return sections is None or descriptor_resolves(descriptor, sections)


def _carried_entry(
    entry: Mapping[str, Any], sections: Mapping[str, Any] | None
) -> tuple[dict[str, Any], tuple[str, ...]]:
    """One donor entry cut to the schema's keys, and which of them were cut.

    A donor may type a symbol against a struct this profile does not define --
    the concrete case is an ``init_pid_ns`` typed ``struct pid_namespace``
    carried into a profile that has no ``pid_namespace``. Writing that
    descriptor produces a dangling reference, and one such entry is worse than
    an untyped one for two reasons. `generators.isf_validator._is_authored`
    classifies a symbol as *ours* whenever its descriptor is byte-identical to
    ``KNOWN_SYMBOL_TYPES[name]``, regardless of profile mode, so a carried
    entry that happens to match the curated spelling is reported as an ERROR
    with ``is_valid=False`` rather than as an inherited warning -- that
    misattribution once produced 14 errors and ``is_valid=False`` on the CentOS
    leg. And Volatility itself loads the dangling reference fine and raises
    inside the plugin that reads it.

    So the address is carried and the type is dropped, which is
    `profile_selector._curated_type_for_donor`'s decision for the same reason:
    "Void is the honest answer and Volatility tolerates it -- a plugin reading
    the symbol gets an untyped address, which is what we actually know. A
    dangling struct reference instead loads fine and raises inside the plugin."
    The key is omitted rather than set to void because the ISF schema requires
    only ``address``, and an absent type and a ``void`` one mean the same thing
    to Volatility while the absent one cannot be mistaken for an assertion.

    The second reason applies to a *malformed* descriptor too, and that is the
    other half of what is dropped here. `_CARRIED_KEYS` whitelists three of the
    four key names ``element_symbol`` admits -- ``constant_data`` is the fourth
    and is excluded by construction -- but that definition constrains the
    values as well: ``type`` must be a type descriptor object and ``linkage_name`` a
    string. A donor stating ``"type": "void"`` or a non-string
    ``linkage_name`` therefore fails the *whole* ISF document at
    `generators.isf_validator`, not merely its own entry -- so both are
    dropped, the address is kept, and each is counted under its own name.

    *sections* of ``None`` means the caller supplied no profile to judge
    *resolution* against, and nothing is withheld on those grounds -- see
    `_resolvable_sections`. The shape checks still apply: a ``type`` that is
    not an object is inadmissible whatever the profile declares.

    Returns the cut entry and the keys that were cut, rather than one boolean
    per key: the caller counts them separately and a second boolean is how a
    third one comes to be squeezed into the first.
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

    This is the module docstring's argument taken to its end. That text states
    that emitting exactly the live table's keys "is right while the runtime
    displacement is unknown", and that "the premise changes once the
    displacement is measured -- a donor's link VA plus a verified slide is a
    *derived* address, not a stale one". Everything above proves five such
    addresses one at a time, each against its own value-based witness. There
    is no witness for the other 39,331, and there cannot be one for most of
    them: a plain ``int`` global holds whatever the kernel last put in it.

    So the proof this function requires is not per-symbol but per-*build*:
    that the donor **is** the dump's kernel -- its banner string compares equal
    to the dump's, after both are decoded and trimmed -- and that the
    displacement between the two frames has been measured. Given both, every
    donor-stated link address is as derived as the five -- they were all
    emitted by the same linker run.

    **Three gates, not two, and each declines for its own reason.**
    *identity_certain* is the build-identity half above. *slide* is the
    measured displacement. *frame_corrected* is the caller's statement that
    the live kallsyms symbols already in *isf_dict* were **de-shifted into the
    link frame**, which is what makes it safe to write link addresses into the
    same block: ``core.deshift`` runs an identity de-shift when
    ``arch.resolve_kimage`` declines, leaving the live half in the *runtime*
    frame, and Volatility applies its one derived displacement to every symbol
    it loads, so mixing the two frames displaces half the table silently. See
    `core.deshift.donor_link_addresses_are_safe` for where that displacement
    actually comes from -- ``init_task``/``init_files``, not ``linux_banner``.
    After R128 the link-frame half is the majority. `_carry_refusal` names
    whichever halves closed.

    *exclude* is the set of names this carry must not gap-fill because
    `derive_donor_data_symbols` **refused** them: it read the dump at the
    derived address and the value the donor's own types predict was not there.
    Without it those names come straight back as ordinary donor-only entries
    and are written at the very address just refused -- measured, on the 4.19
    i386 fixtures: ``init_task`` refused because ``comm`` read
    ``kworker/0:1``, then carried at ``0xc1889380``; ``swapper_pg_dir``
    refused because ``init_mm.pgd`` read ``0xdead0000``, then carried at
    ``0xc1a0f000``, which is the address Volatility's 32-bit stacker takes as
    the page directory base. Withheld **by name**, on
    `CARRY_EXCLUDED_SYMBOLS`' principle: a refusal that can be undone by
    reordering two call sites is not a refusal.

    **Why `SELECTION_TIER_EXACT_BANNER` and not `FLAVOUR_CERTAIN_TIERS`.**
    `carry_donor_pkmap_count` accepts the exact-*release* tier too, and is
    right to: it carries a *count*, a layout fact, and Debian spells the only
    build option that decides it -- ``CONFIG_X86_PAE`` -- into the release
    token itself. Addresses are a higher bar. A Debian security respin keeps
    the token ``4.19.0-12-686`` and relinks the image, so every address moves
    while the token does not. The exact-banner tier is the only one that
    compares the build string the linker actually produced. Do not DRY the two
    gates together: they answer different questions.

    **The address is the donor's link address, unchanged**, per `DerivedSymbol`
    -- Volatility measures the slide itself and adds it, so a profile stating
    runtime addresses would be relocated twice. *slide* is spent proving that
    the donor's frame and the dump's frame are related at all, not on moving
    anything.

    **Gap-fill only.** A name the live kallsyms table answered keeps that
    answer: a symbol read out of the running kernel beats one carried from a
    profile. That rule also keeps the donor's duplicate names out of scope.
    The 4.19 i386 donor's ``System.map`` has 964 duplicated names, and the
    emitted profile already resolves one of them the wrong way --
    ``event_function`` is emitted at the ``T`` function's address while the
    donor states the ``D`` object's. Because that name *is* in the live table,
    the gap-fill below skips it and cannot change the outcome either way. Such
    disagreements are counted, so the defect has a number for the first time,
    and nothing is done about them: choosing between two donor entries of one
    name is tracked as roadmap R135 and is deliberately not decided here.

    No name-pattern filtering: a dwarf2json profile states ``__kstrtab_*`` and
    ``__ksymtab_*`` names too, and a skip list would be a second place the
    truth can drift out of sync with the donor. The one exclusion is
    `CARRY_EXCLUDED_SYMBOLS`, which is not a pattern and is not about
    plausibility -- it is a name another carrier owns.

    A carried entry keeps its address and may lose its ``type``: a donor may
    name a struct this profile does not define, and `_carried_entry` has that
    argument. Those are counted apart from the rejections, because the symbol
    is carried either way.

    **Precondition: *donor_symbols* must not be ``isf_dict["symbols"]``
    itself.** This iterates the former while writing into the latter, so
    passing one object as both raises ``RuntimeError: dictionary changed size
    during iteration`` on the first carried name. The sole call site,
    `profile_selector._install_dump_symbols`, captures a shallow copy of the
    donor's entries before `_apply_live_kallsyms` replaces the block -- it has
    to, for its own reason -- so the two are already distinct objects there.
    A shallow copy is enough: nothing here mutates an entry, and the
    descriptors are deliberately aliased.

    Refuses in one line when any part of the gate is closed -- except over a
    donor that states no symbol at all, where there is nothing to refuse and
    saying so on every best-effort run is noise rather than a finding. That is
    `profile_selector._derive_donor_data_symbols`' convention: silent when it
    adopts nothing *and* has nothing to refuse.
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

    The refusal is ``None`` over a donor that states no symbol at all -- see
    `carry_donor_symbols` for that convention.

    The measured part of the gate survives the refusal. Letting it
    default to ``None`` here would erase the very distinction
    `_carry_refusal` is written to preserve: a run that measured the
    displacement and failed only the identity part would record no
    slide, and read afterwards as if it had measured nothing.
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

    Mutable on purpose: it is the accumulator the loop writes into, and
    `report` freezes it into the `CarriedSymbols` value object the caller sees.
    *symbols* is the profile's symbol block under construction and is written
    in place, which is the point of the carry.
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

        The `exclude` test sits *after* the live-table test rather than beside
        `CARRY_EXCLUDED_SYMBOLS`, and only for counting: `exclude` holds every
        derivable name the derivation did not adopt, and on a
        ``CONFIG_KALLSYMS_ALL=y`` kernel that is all five *because the live
        table already answered them*. Testing it first would report five
        refusals where there were none and take five off `already_live`. Both
        branches skip the name, so which one wins decides only what the report
        says, never what is written.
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

        The descriptor is *aliased*, not deep-copied, exactly as
        `profile_selector._apply_live_kallsyms` aliases the donor's type on
        the same leg. `load_profile_isf` is uncached and parses a fresh dict
        per run, so there is no shared donor object to corrupt, and deep
        copying tens of thousands of descriptors would cost more than the
        rest of this step together. `carry_donor_pkmap_count` copies because
        its one descriptor is read back for ``.count``; these are not.

        An entry with no ``type`` at all is still carried, and so is a
        ``void``-typed one: the schema requires only ``address``, and a known
        address with an unknown type is what dwarf2json emits for most names
        and is strictly more than the nothing this leg emits today.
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
    """Whether the donor disagrees with the live table about one name's address.

    Both entries have to state a usable address before they can disagree; a
    malformed donor entry is not a conflict, it is a donor this leg exists to
    survive.
    """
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
    """The one line saying which parts of the gate closed, and what it cost.

    Every closed part is named, rather than only the first: "the donor was not
    matched closely enough", "no displacement could be measured" and "the live
    symbols are in the other frame" are three different findings with three
    different fixes, and an operator who repairs one only to meet the next has
    been told a third of the truth three times.
    """
    missing = []
    if not identity_certain:
        missing.append(_GATE_IDENTITY_UNPROVEN)
    if slide is None:
        missing.append(_GATE_SLIDE_UNMEASURED)
    if not frame_corrected:
        missing.append(_GATE_FRAME_UNCORRECTED)
    return f"{len(donor_symbols)} donor-stated symbol(s) not carried: " + "; ".join(
        missing
    )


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
