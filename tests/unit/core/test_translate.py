"""One VA-to-PA translation for every architecture.

The case that matters most here is `test_x86_64_direct_map_does_not_take_the_image_delta`:
it fails against the implementation this module replaces, and it is the reason
the module exists. `data_symbols._va_to_phys` branched on
`va < 0xFFFF_8000_0000_0000` under a `pointer_size == 8` guard. Every x86_64
kernel VA is above that literal, so the linear branch never fired and a
direct-map pointer silently took the kernel-image delta.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import replace
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock

import pytest

from pakunoda.arch.registry import AARCH64, MIPS32, X86_32, X86_64
from pakunoda.core.layout_claims import IDLE_TASK_COMMS
from pakunoda.core.translate import (
    AGREEMENT_INIT_TASK_COMM,
    AGREEMENT_INIT_TASK_WINDOW,
    NO_AGREEMENT,
    RUNNING_IDLE_COMM,
    X86_64_LA57_DIRECT_MAP_LO,
    X86_64_START_KERNEL_MAP,
    DeltaAgreement,
    MapRegime,
    VirtualTranslator,
    _published_va_bits,
    banner_image_delta,
    image_delta_agreements,
    published_image_delta,
    read_or_empty,
    translate_va_to_pa,
)
from tests.conftest import ARM64_DEBIAN_12_END, ARM64_LOWEST_MODULE_ALLOCATION
from tests.unit.synthetic_banner_copies import (
    BANNER_VA,
    COMM_OFFSET,
    DUMP_SIZE,
    RELEASE,
    RUNNING,
    SYMBOLS,
    WINDOW_COMM_OFF,
    comm_at,
    releases_at,
)

if TYPE_CHECKING:
    from pakunoda.core.memory_dump import MemoryDump
    from tests.conftest import RawFactory

#: Measured on `debian-12_6.1.0-28-arm64.lime`.
ARM64_KIMAGE_VOFFSET = 0xFFFF_7FFE_3440_0000
ARM64_PHYS_OFFSET = 0x4000_0000
ARM64_INIT_TASK_VA = 0xFFFF_8000_0985_8C80
ARM64_INIT_TASK_PHYS = 0x1D5458C80

# `ARM64_LOWEST_MODULE_ALLOCATION`, imported above, is a real
# `struct module.list` entry from this same dump: vmalloc, and so unreachable
# without a page-table walk. `ARM64_DEBIAN_12_END` is that dump's `_end`.

#: Measured on `alma-8_4.18.0-553.16.1.el8_10.lime`, an x86_64 kernel with
#: `CONFIG_RANDOMIZE_MEMORY`, whose real `page_offset_base` is
#: `0xffff893580000000` -- 726 GiB above the architecture's link-time default.
#: `ALMA8_LINEAR_VA` is a real linear-map VA seen during the `module_kset`
#: recovery and `ALMA8_LINEAR_PHYS` is where the page-table walk places it.
#: What makes the formula's answer *provably* wrong needs no walk: alma-8 has
#: 8 GiB of RAM, and the formula puts this object at physical 736 GiB.
ALMA8_LINEAR_VA = 0xFFFF_8937_0000_0000
ALMA8_LINEAR_PHYS = 0x1_8000_0000
ALMA8_LINEAR_MAP_DISPLACEMENT = 726 * 1024**3

#: `__PAGE_OFFSET_BASE_L5`, the floor of the 5-level direct map. Imported
#: rather than restated because every use below is a *seed* address -- a place
#: to start from inside the window -- and never a pinned expected value, so
#: importing pins nothing tautologically. (`tests/unit/arch/test_arch.py` keeps
#: its own literal for the opposite reason: there it is the assertion.)
LA57_DIRECT_MAP_LO = X86_64_LA57_DIRECT_MAP_LO
#: The real `page_offset_base` of every LA57 dump in this corpus: alma-9,
#: debian-12 amd64, fedora-40 x86_64, opensuse-leap, opensuse-tumbleweed and
#: rocky-9 -- six of the sixteen x86_64 dumps. Measured, not synthesised, which
#: is what makes them evidence that the 5-level window is drawn in the right
#: place. All six are 1 GiB aligned and none is the link-time default.
LA57_MEASURED_PAGE_OFFSET_BASES = (
    0xFF1C_AC00_4000_0000,
    0xFF1D_B3E2_0000_0000,
    0xFF1E_ABBA_4000_0000,
    0xFF1E_B3FC_C000_0000,
    0xFF42_4DB5_C000_0000,
    0xFF4A_5BAD_4000_0000,
)


def _arm64() -> VirtualTranslator:
    return VirtualTranslator(
        arch=AARCH64,
        image_delta=ARM64_KIMAGE_VOFFSET,
        linear_map_base=AARCH64.default_linear_map_base(),
        phys_offset=ARM64_PHYS_OFFSET,
    )


def _x86_64(phys_base: int = 0) -> VirtualTranslator:
    return VirtualTranslator(
        arch=X86_64,
        image_delta=X86_64_START_KERNEL_MAP - phys_base,
        linear_map_base=X86_64.default_linear_map_base(),
        phys_offset=0,
    )


def _la57() -> VirtualTranslator:
    """An x86_64 translator for a 5-level kernel, base included on the arch's terms.

    Built directly rather than as `replace(_x86_64(), va_bits=57)` so the base
    comes from the architecture at the *stated* width -- which is `None` -- and
    not from the 4-level helper. A translator carrying a 4-level base and a
    57-bit width is exactly the inconsistency this change removes.
    """
    return VirtualTranslator(
        arch=X86_64,
        image_delta=X86_64_START_KERNEL_MAP,
        linear_map_base=X86_64.default_linear_map_base(va_bits=57),
        va_bits=57,
    )


class TestTheDefect:
    def test_x86_64_direct_map_does_not_take_the_image_delta(self) -> None:
        """The regression this module was written for.

        `0xffff8880_00001000` is a direct-map address. Under the old branch it
        took `va - image_delta`, giving a number ~120 TB out; the correct
        answer is `va - page_offset_base`.
        """
        translator = _x86_64()
        va = X86_64.default_linear_map_base() + 0x1000

        assert translator.regime(va) is MapRegime.LINEAR
        assert translator.translate(va) == 0x1000

    def test_x86_64_image_still_takes_the_image_delta(self) -> None:
        translator = _x86_64(phys_base=0x0100_0000)
        va = 0xFFFF_FFFF_8100_0000

        assert translator.regime(va) is MapRegime.IMAGE
        assert translator.translate(va) == 0x0100_0000 + 0x0100_0000


class TestTheLA57Defect:
    """The second regime-by-elimination defect, and the width that closes it.

    An LA57 direct-map address such as `0xff11000000000000` passes
    `is_kernel_va` -- x86_64's range starts at `0xff00...` -- but sits *below*
    the 4-level direct map, is not in the image, and finds no published vmalloc
    bounds (no x86_64 note publishes both). It therefore reached
    `MapRegime.VMALLOC` by elimination, the same shape of mistake as the
    original direct-map-takes-the-image-delta bug.
    """

    def test_a_five_level_direct_map_address_is_linear(self) -> None:
        """Fails before the width reaches `linear_map_va_range`: it read VMALLOC."""
        assert _la57().regime(LA57_DIRECT_MAP_LO + 0x1000) is MapRegime.LINEAR

    def test_the_four_level_floor_stays_vmalloc_on_a_five_level_kernel(self) -> None:
        """The switch must be a switch, not a union.

        `0xffff888000000000` is the 4-level direct map, but on a 5-level kernel
        it is KASAN shadow. A "fix" that accepted both windows at once would
        hand this address the linear formula and a confidently wrong answer.
        """
        assert _la57().regime(0xFFFF_8880_0000_0000) is MapRegime.VMALLOC

    def test_every_measured_la57_base_classifies_linear(self) -> None:
        """The corpus evidence for where the 5-level window is drawn.

        Six real `page_offset_base` values, not a synthetic constant. Their
        1 GiB alignment is asserted alongside because it is the granularity
        `CONFIG_RANDOMIZE_MEMORY` moves the base at, and their inequality with
        the link-time default is why `default_linear_map_base` declines at 57.
        """
        translator = _la57()
        for base in LA57_MEASURED_PAGE_OFFSET_BASES:
            assert translator.regime(base) is MapRegime.LINEAR
            assert base % (1024**3) == 0
            assert base != LA57_DIRECT_MAP_LO

    def test_a_five_level_kernel_gets_no_number_it_has_not_earned(self) -> None:
        """Relabelling adds no wrong answer: LINEAR with no base still declines.

        This is what licenses the relabel as answer-identical. The address is
        now LINEAR rather than VMALLOC, and both routes return None -- VMALLOC
        because no walker is attached, LINEAR because the base is unknown.
        """
        translator = _la57()
        assert translator.linear_map_base is None
        assert translator.translate(LA57_MEASURED_PAGE_OFFSET_BASES[0] + 0x1000) is None

    def test_a_five_level_kernel_with_a_walker_answers_from_the_mmu(self) -> None:
        """Reach is added where it is earned: the walk is the MMU's own answer."""
        va = LA57_MEASURED_PAGE_OFFSET_BASES[0] + 0x1000
        walker = _StubWalker({va: 0x1000})
        translator = replace(_la57(), walker=walker)

        assert translator.regime(va) is MapRegime.LINEAR
        assert translator.translate(va) == 0x1000

    def test_a_width_the_architecture_cannot_state_leaves_no_window(self) -> None:
        """39-bit x86_64 does not exist, so there is nothing to classify against."""
        assert replace(_la57(), va_bits=39).linear_map_window is None


#: Measured addresses from `X86_32Arch`'s own docstrings, which record where the
#: two i386 corpus images actually put things. `DEBIAN32_IMAGE_VA` is inside
#: `debian32-memdump3.raw`'s image, which runs 0xc5000000--0xc5ba3000 after a
#: 64 MiB KASLR slide. The two module addresses are the `modules` list head on
#: `victoria-v8` and a `struct module` on `debian32`; both are vmalloc, and both
#: are the addresses that would take the image delta and come back wrong if an
#: image window admitted them.
DEBIAN32_IMAGE_VA = 0xC500_0000
VICTORIA_MODULE_VA = 0xD0A4_74C4
DEBIAN32_MODULE_VA = 0xF8C5_D0C4


def _x86_32() -> VirtualTranslator:
    """An i386 translator with no measured window, as every i386 dump builds."""
    return VirtualTranslator(
        arch=X86_32,
        image_delta=0,
        linear_map_base=X86_32.default_linear_map_base(),
    )


class TestTheImageWindowPredicate:
    """`in_image_window` asks what "is this in the kernel image?" really means.

    Four call sites used to spell that question `regime(va) is
    MapRegime.IMAGE`, which is the same question only where the linear and
    image windows are disjoint. x86-32 is the one architecture in this tree
    where they are not, so it is the one where the spelling was wrong.
    """

    def test_the_i386_linear_window_contains_its_image_window(self) -> None:
        """The premise of everything below, asked of the architecture itself."""
        linear = X86_32.linear_map_va_range()
        image = X86_32.kernel_image_va_range()

        assert linear is not None
        assert image is not None
        assert linear[0] <= image[0] and image[1] <= linear[1]

    def test_the_64_bit_windows_stay_disjoint(self) -> None:
        """Why the old spelling worked everywhere else, stated as the contrast."""
        for arch in (X86_64, AARCH64):
            linear = arch.linear_map_va_range()
            image = arch.kernel_image_va_range()

            assert linear is not None
            assert image is not None
            assert linear[1] < image[0] or image[1] < linear[0]

    def test_regime_still_calls_an_i386_image_address_linear(self) -> None:
        """Left alone deliberately: LINEAR is the right answer on i386.

        The image genuinely lives in lowmem there, so the linear formula gives
        the correct physical address and reordering `regime`'s tests would
        change translation on every architecture to fix a predicate on one.
        """
        translator = _x86_32()
        image = X86_32.kernel_image_va_range()
        assert image is not None
        low, high = image

        for va in (low, (low + high) // 2, high):
            assert translator.regime(va) is MapRegime.LINEAR

    def test_the_predicate_places_those_same_addresses_in_the_image(self) -> None:
        """The classification is right; only its use as a membership test was not."""
        translator = _x86_32()
        image = X86_32.kernel_image_va_range()
        assert image is not None
        low, high = image

        for va in (low, DEBIAN32_IMAGE_VA, high):
            assert translator.in_image_window(va)

    def test_an_i386_module_address_is_outside_the_image(self) -> None:
        """The predicate is not merely "is this a kernel address"."""
        translator = _x86_32()

        assert not translator.in_image_window(VICTORIA_MODULE_VA)
        assert not translator.in_image_window(DEBIAN32_MODULE_VA)

    def test_lowmem_below_and_above_the_image_is_outside_it(self) -> None:
        """Both edges, since the whole window sits inside the linear one."""
        translator = _x86_32()
        image = X86_32.kernel_image_va_range()
        assert image is not None
        low, high = image

        assert translator.regime(low - 0x1000) is MapRegime.LINEAR
        assert not translator.in_image_window(low - 0x1000)
        assert not translator.in_image_window(high + 1)

    def test_a_derived_window_is_accepted(self) -> None:
        """The design choice: no measurement is needed for the predicate to fire.

        Requiring one would answer False everywhere on a translator built
        without vmcoreinfo or kallsyms, which turns each caller's test into a
        no-op -- fail-open for `_walk_module_ring`, whose IMAGE branch rejects.
        """
        translator = _x86_32()

        assert not translator.image_va_measured
        assert translator.in_image_window(DEBIAN32_IMAGE_VA)

    def test_a_measured_window_overrides_the_derived_one(self) -> None:
        """Measured still beats derived, exactly as `_image_range` orders them.

        `debian32`'s real image is 11.6 MiB wide; the derived window is 192 MiB
        and starts 80 MiB lower. An address in the derived window but outside
        the measured one is in the image only by approximation, and a
        translator that measured the window says so.
        """
        measured = replace(
            _x86_32(),
            image_va_range=(0xC500_0000, 0xC5BA_2FFF),
        )

        assert measured.image_va_measured
        assert measured.in_image_window(DEBIAN32_IMAGE_VA)
        assert not measured.in_image_window(0xC020_0000)
        assert _x86_32().in_image_window(0xC020_0000)

    def test_an_architecture_that_states_no_window_answers_false(self) -> None:
        """`Capability.KERNEL_IMAGE_WINDOW` absent means no membership claim.

        52-bit AArch64 matches no candidate link base, so the architecture
        declines and the predicate has nothing to test against. False rather
        than an exception, matching `regime`'s own fall-through.
        """
        translator = replace(_arm64(), va_bits=52)

        assert translator.derived_image_window is None
        assert not translator.in_image_window(ARM64_INIT_TASK_VA)

    def test_an_address_that_is_not_a_kernel_address_answers_false(self) -> None:
        """So no caller has to pre-filter, as `regime` does not make them."""
        assert not _x86_32().in_image_window(0x1000)
        assert not _x86_64().in_image_window(0x7FFF_0000_0000)

    def test_it_agrees_with_regime_where_the_windows_are_disjoint(self) -> None:
        """The 64-bit behaviour is unchanged, which is what makes this safe."""
        x86 = _x86_64()
        arm = _arm64()

        assert x86.in_image_window(0xFFFF_FFFF_8100_0000)
        assert not x86.in_image_window(X86_64.default_linear_map_base() + 0x1000)
        assert arm.in_image_window(ARM64_INIT_TASK_VA)
        assert not arm.in_image_window(ARM64_LOWEST_MODULE_ALLOCATION)


class TestAArch64:
    def test_image_address_uses_kimage_voffset(self) -> None:
        """init_task, measured: VA and physical both from the real dump."""
        assert _arm64().translate(ARM64_INIT_TASK_VA) == ARM64_INIT_TASK_PHYS

    def test_linear_map_address_uses_page_offset_and_phys_offset(self) -> None:
        """`phys = (va - PAGE_OFFSET) + PHYS_OFFSET`, and PHYS_OFFSET is not zero here."""
        va = AARCH64.default_linear_map_base() + 0x1234_5000
        assert _arm64().translate(va) == 0x1234_5000 + ARM64_PHYS_OFFSET

    def test_a_vmalloc_address_is_named_and_declined(self) -> None:
        """Declining is the answer, not a fallback.

        A plausible-looking wrong address for a `struct module` is what made
        Volatility walk `ftrace_events` and report 1293 trace events as loaded
        modules. The regime is still reported so a caller can tell "needs a
        page-table walk" from "not a kernel address".
        """
        translator = _arm64()
        assert translator.regime(ARM64_LOWEST_MODULE_ALLOCATION) is MapRegime.VMALLOC
        assert translator.translate(ARM64_LOWEST_MODULE_ALLOCATION) is None

    def test_published_vmalloc_bounds_narrow_the_verdict(self) -> None:
        """With VMALLOC_START/END from vmcoreinfo, out-of-range is not vmalloc."""
        translator = VirtualTranslator(
            arch=AARCH64,
            image_delta=ARM64_KIMAGE_VOFFSET,
            linear_map_base=AARCH64.default_linear_map_base(),
            phys_offset=ARM64_PHYS_OFFSET,
            vmalloc_va_range=(0xFFFF_8000_0800_0000, 0xFFFF_FBFF_F000_0000),
        )
        assert translator.regime(ARM64_LOWEST_MODULE_ALLOCATION) is MapRegime.VMALLOC
        assert translator.regime(0xFFFF_FE00_0000_0000) is None

    def test_the_image_window_separates_image_from_vmalloc(self) -> None:
        """Inverted deliberately: 16 MiB above `MODULES_VADDR` is module space.

        This used to assert IMAGE for `kernel_image_va_floor + 0x0100_0000`
        while that floor was `MODULES_VADDR`. Sixteen MiB above `MODULES_VADDR`
        is sixteen MiB *into module space* -- the image is linked
        `MODULES_VSIZE` higher -- and `translate` records exactly what naming
        such an address IMAGE costs: it takes the image delta and comes back a
        confidently wrong physical address rather than declining. With the floor
        raised to `KIMAGE_VADDR` the same address is VMALLOC, which has no
        formula and therefore declines.

        The other half of the original claim is kept, because it is still true
        and still the only thing that holds at the top:
        `KIMAGE_VADDR == MODULES_END == VMALLOC_START`, so above the base
        nothing but the reach divides the image from vmalloc.
        """
        translator = _arm64()
        window = AARCH64.kernel_image_va_range()
        assert window is not None
        low, high = window
        modules_vaddr = low - 128 * 1024 * 1024

        assert translator.regime(modules_vaddr + 0x0100_0000) is MapRegime.VMALLOC
        assert translator.regime(low) is MapRegime.IMAGE
        assert translator.regime(high + 1) is MapRegime.VMALLOC

    def test_the_reach_sits_between_the_measured_end_and_the_measured_module(
        self,
    ) -> None:
        """The two numbers the reach has to sit between, both from the real dump.

        Stated as distances in MiB and as an arithmetic bracket on the reach
        itself, which is what distinguishes it from
        `tests/unit/arch/test_arch.py`'s
        `test_the_window_admits_every_measured_end_and_no_module_allocation`:
        that one asks the `is_kernel_image_va` predicate about three kernels'
        addresses, this one pins the single width the translator divides IMAGE
        from VMALLOC at.

        Restated against `KIMAGE_VADDR` rather than `MODULES_VADDR`: the frame
        moved with the window, the measurements did not. On
        `debian-12_6.1.0-28-arm64` the base is 0xffff800008000000, `_end` sits
        26.6 MiB above it, and the lowest real `struct module` allocation sits
        385.5 MiB above it. A reach outside that bracket either stops
        translating image addresses or hands a vmalloc address the image delta.
        """
        window = AARCH64.kernel_image_va_range()
        assert window is not None
        base, top = window
        reach = top - base + 1

        assert round((ARM64_DEBIAN_12_END - base) / 1024**2, 1) == 26.6
        assert round((ARM64_LOWEST_MODULE_ALLOCATION - base) / 1024**2, 1) == 385.5
        assert ARM64_DEBIAN_12_END - base < reach < ARM64_LOWEST_MODULE_ALLOCATION - base

    def test_published_module_bounds_move_the_image_start_up(self) -> None:
        """`MODULES_END` is `KIMAGE_VADDR`, which is 128 MB above the floor here.

        Taking it narrows the window from both ends, so a note can only make
        classification stricter -- never looser.
        """
        translator = VirtualTranslator.for_dump(
            AARCH64,
            image_delta=ARM64_KIMAGE_VOFFSET,
            vmcoreinfo=TestFromVmcoreinfo._Facts(),
        )
        assert translator.image_va_range is not None
        assert translator.image_va_range[0] == 0xFFFF_8000_0800_0000
        assert translator.regime(0xFFFF_8000_0400_0000) is MapRegime.VMALLOC
        assert translator.regime(0xFFFF_8000_0985_8C80) is MapRegime.IMAGE


class TestDeclining:
    def test_a_user_address_is_not_a_kernel_address(self) -> None:
        assert _arm64().regime(0x4000_0000) is None
        assert _arm64().translate(0x4000_0000) is None

    def test_an_unknown_linear_base_declines_rather_than_guessing(self) -> None:
        """The fall-through to the image delta is the defect, so there is none."""
        translator = VirtualTranslator(
            arch=X86_64, image_delta=X86_64_START_KERNEL_MAP, linear_map_base=None
        )
        va = X86_64.default_linear_map_base() + 0x1000
        assert translator.regime(va) is MapRegime.LINEAR
        assert translator.translate(va) is None

    def test_an_unknown_image_delta_declines(self) -> None:
        translator = VirtualTranslator(arch=X86_64, image_delta=None)
        assert translator.translate(0xFFFF_FFFF_8100_0000) is None

    def test_a_negative_physical_address_is_not_an_answer(self) -> None:
        translator = VirtualTranslator(
            arch=X86_64,
            image_delta=X86_64_START_KERNEL_MAP + 0x1_0000_0000,
        )
        assert translator.translate(0xFFFF_FFFF_8000_1000) is None

    def test_an_architecture_without_a_linear_map_declines(self) -> None:
        assert MIPS32.linear_map_va_range() is None


class TestTaggedPointers:
    def test_a_kasan_tagged_arm64_pointer_translates(self) -> None:
        """`mask_pointer` runs before classification, not after."""
        translator = _arm64()
        tagged = (ARM64_INIT_TASK_VA & ~(0xFF << 56)) | (0xAB << 56)
        assert translator.translate(tagged) == ARM64_INIT_TASK_PHYS


class TestFromVmcoreinfo:
    class _Facts:
        """The AArch64 note's constants, verbatim from the real dump.

        ``numbers`` carries the same raw ``NUMBER()`` map a real
        `VMCoreinfoFacts` derives ``kimage_voffset`` from, because the image
        delta is now read through `ArchDefinition.image_delta_from_vmcoreinfo`
        rather than off a convenience attribute -- the same reason `_Note`
        below carries one for the address width.
        """

        kimage_voffset = ARM64_KIMAGE_VOFFSET
        phys_offset = ARM64_PHYS_OFFSET
        phys_base = None
        modules_range = (0xFFFF_8000_0000_0000, 0xFFFF_8000_0800_0000)
        vmalloc_range = (0xFFFF_8000_0800_0000, 0xFFFF_FBFF_F000_0000)
        numbers = {"kimage_voffset": ARM64_KIMAGE_VOFFSET}

    def test_published_constants_beat_inferred_ones(self) -> None:
        translator = VirtualTranslator.for_dump(
            AARCH64,
            image_delta=0xDEAD_0000_0000_0000,
            phys_offset=0,
            vmcoreinfo=self._Facts(),
        )
        assert translator.image_delta == ARM64_KIMAGE_VOFFSET
        assert translator.phys_offset == ARM64_PHYS_OFFSET
        assert translator.translate(ARM64_INIT_TASK_VA) == ARM64_INIT_TASK_PHYS

    def test_x86_64_phys_base_becomes_the_image_delta(self) -> None:
        """The expectation is the hand-written result, not the recipe.

        ``__START_KERNEL_map - phys_base`` is the body of
        `X86_64Arch.image_delta_from_vmcoreinfo`, so writing it out here would
        re-derive the answer from the code under test and follow any
        redefinition of `X86_64_START_KERNEL_MAP` without complaint.
        ``0xffffffff80000000 - 0x100000000`` is the literal below.
        """

        class Facts:
            kimage_voffset = None
            phys_base = 0x1_0000_0000
            phys_offset = None
            vmalloc_range = None
            numbers = {"phys_base": 0x1_0000_0000}

        translator = VirtualTranslator.for_dump(X86_64, vmcoreinfo=Facts())
        assert translator.image_delta == 0xFFFF_FFFE_8000_0000

    def test_a_note_without_a_numbers_map_states_no_delta(self) -> None:
        """The fetcher reads the raw ``NUMBER()`` map and nothing else.

        A convenience attribute is not a substitute: `published_image_delta`
        hands the numbers to the architecture precisely so that the key names
        stay out of this module, so an object carrying only ``phys_base``
        answers None rather than being read behind the architecture's back.
        """

        class NoNumbers:
            phys_base = 5305794560
            kimage_voffset = 0xFFFF_7DFE_0000_0000

        assert published_image_delta(X86_64, NoNumbers()) is None
        assert published_image_delta(AARCH64, NoNumbers()) is None

    def test_a_note_without_a_numbers_map_states_no_width_either(self) -> None:
        """The address-width fetcher shares the same guard, and needs it.

        AArch64 answers ``numbers.get("VA_BITS")``, so reaching the
        architecture with no map at all raises rather than returning None. The
        two fetchers are pinned separately because one object can satisfy the
        other: every stand-in in this class carries ``numbers`` now, and that
        alone left this early return unexercised.
        """

        class NoNumbers:
            va_bits = 48

        assert _published_va_bits(AARCH64, NoNumbers()) is None
        assert _published_va_bits(X86_64, NoNumbers()) is None

    def test_a_published_width_is_read_off_the_numbers_map(self) -> None:
        """The control: with a map present the architecture does answer."""

        class WithNumbers:
            numbers = {"VA_BITS": 48}

        assert _published_va_bits(AARCH64, WithNumbers()) == 48

    def test_a_non_mapping_numbers_attribute_is_refused(self) -> None:
        class BadNumbers:
            numbers = [("phys_base", 5305794560)]

        assert published_image_delta(X86_64, BadNumbers()) is None

    def test_an_empty_numbers_map_states_no_delta(self) -> None:
        class Empty:
            numbers: dict[str, int] = {}

        assert published_image_delta(X86_64, Empty()) is None
        assert published_image_delta(AARCH64, Empty()) is None

    def test_the_measured_centos_note_yields_its_measured_delta(self) -> None:
        """The same path, pinned to a literal measured on a real capture.

        ``phys_base`` 5305794560 was read out of the vmcoreinfo note of the
        ``CONFIG_KALLSYMS=n`` dump this delta exists for, and the answer below
        is written out rather than recomputed -- an expectation derived from
        the subtraction under test would agree with a flipped sign.
        """

        class Facts:
            numbers = {"phys_base": 5305794560}

        translator = VirtualTranslator.for_dump(X86_64, vmcoreinfo=Facts())
        assert translator.image_delta == 0xFFFF_FFFE_43C0_0000

    def test_inferred_values_are_used_when_nothing_is_published(self) -> None:
        translator = VirtualTranslator.for_dump(
            AARCH64, image_delta=0x1234, phys_offset=0x5678, vmcoreinfo=None
        )
        assert translator.image_delta == 0x1234
        assert translator.phys_offset == 0x5678

    def test_for_dump_never_claims_a_measured_linear_base(self) -> None:
        """vmcoreinfo publishes the *address* of `page_offset_base`, never its value.

        Nothing on this path dereferences that address, so `for_dump` cannot
        prove `linear_map_base` no matter what the note contains -- absent,
        or present with unrelated facts.
        """
        with_note = VirtualTranslator.for_dump(AARCH64, vmcoreinfo=self._Facts())
        without = VirtualTranslator.for_dump(X86_64, vmcoreinfo=None)

        assert with_note.linear_map_measured is False
        assert without.linear_map_measured is False


class _StubWalker:
    """A walker that answers one address, so the wiring is what is under test."""

    def __init__(self, answers: dict[int, int]) -> None:
        self._answers = answers
        self.calls: list[int] = []

    def walk(self, va: int) -> int | None:
        self.calls.append(va)
        return self._answers.get(va)


class TestWalkerMakesVmallocAnswerable:
    """The one regime with no formula, and the only thing that changes it."""

    def test_vmalloc_declines_without_a_walker(self) -> None:
        assert _arm64().translate(ARM64_LOWEST_MODULE_ALLOCATION) is None

    def test_vmalloc_resolves_through_an_attached_walker(self) -> None:
        walker = _StubWalker({ARM64_LOWEST_MODULE_ALLOCATION: 0x1_0382_E0C8})
        translator = _arm64().with_walker(walker)

        assert translator.translate(ARM64_LOWEST_MODULE_ALLOCATION) == 0x1_0382_E0C8
        assert walker.calls == [ARM64_LOWEST_MODULE_ALLOCATION]

    def test_an_unmapped_vmalloc_address_still_declines(self) -> None:
        translator = _arm64().with_walker(_StubWalker({}))
        assert translator.translate(ARM64_LOWEST_MODULE_ALLOCATION) is None

    def test_the_image_regime_never_consults_the_walker(self) -> None:
        """Arithmetic where arithmetic works -- once the range is measured.

        This is the zero-blast-radius guarantee for the three sibling AArch64
        dumps whose vmcoreinfo publishes `MODULES_VADDR`/`MODULES_END`: a
        measured `image_va_range` makes the IMAGE label trustworthy, so a walk
        would be slower, not safer, and must not even be attempted.
        """
        walker = _StubWalker({})
        # A hand-written measured window, set directly so this test does not
        # have to reach into another test class for a vmcoreinfo double just to
        # get a measured `image_va_range`. It shares its base with the window
        # `for_dump` computes from `TestFromVmcoreinfo._Facts` -- `MODULES_END`
        # -- but no longer its top: that window now ends one reach above the
        # base, at 0xFFFF_8000_0FFF_FFFF, where this literal ends 128 MiB
        # higher. Deliberately left divergent, because what is under test here
        # is the provenance and not the bounds, and pinning the reach here would
        # duplicate `test_the_reach_sits_between_the_measured_end_and_the_measured_module`,
        # which owns it.
        translator = replace(
            _arm64(), image_va_range=(0xFFFF_8000_0800_0000, 0xFFFF_8000_1800_0000)
        ).with_walker(walker)

        assert translator.image_va_measured is True  # the provenance under test
        assert translator.translate(ARM64_INIT_TASK_VA) == ARM64_INIT_TASK_PHYS
        assert walker.calls == []

    def test_a_non_kernel_address_never_consults_the_walker(self) -> None:
        walker = _StubWalker({})
        assert _arm64().with_walker(walker).translate(0x1000) is None
        assert walker.calls == []

    def test_with_walker_keeps_every_other_field(self) -> None:
        """Including provenance: the only translators that can walk come from here.

        `linear_map_measured` riding along matters as much as the numbers do: a
        copy that dropped it would silently re-enable the walk preference for a
        caller that had proven its base. `replace` makes that structurally
        impossible today, so this asserts the property rather than catching a
        live bug -- it exists to fail if anyone reinstates the hand-written copy
        the sibling test below describes.
        """
        translator = replace(_arm64(), linear_map_measured=True).with_walker(_StubWalker({}))

        assert translator.image_delta == ARM64_KIMAGE_VOFFSET
        assert translator.phys_offset == ARM64_PHYS_OFFSET
        assert translator.linear_map_measured is True

    def test_with_image_delta_keeps_the_walker(self) -> None:
        """The hand-written copy used to drop any field added after it."""
        walker = _StubWalker({})
        translator = (
            replace(_arm64(), linear_map_measured=True).with_walker(walker).with_image_delta(0x1234)
        )

        assert translator.walker is walker
        assert translator.image_delta == 0x1234
        assert translator.linear_map_measured is True


class TestInferredImageDefersToTheWalker:
    """The AArch64 defect this fix closes.

    `_arm64()` never sets `image_va_range`, so its IMAGE window is the one
    derived from `arch.kernel_image_va_range()` -- and derived with neither a
    width nor a release, so it is the narrowest modelled window rather than a
    measurement. On a post-6.6 arm64 kernel that window sits 1.875 GiB below
    the true base and lies wholly inside module space, which is exactly the
    window that can swallow a real module address. `regime()` still calls such
    an address IMAGE, but `translate` no longer trusts the label at face value
    when a verified walker can check it.
    """

    def test_a_walked_answer_overrides_the_image_arithmetic(self) -> None:
        """The walk wins: it is the MMU's own answer, the arithmetic a guess."""
        walker = _StubWalker({ARM64_INIT_TASK_VA: 0x1_0382_E0C8})
        translator = _arm64().with_walker(walker)
        assert translator.image_va_measured is False  # the provenance under test

        walked = translator.translate(ARM64_INIT_TASK_VA)
        assert walked == 0x1_0382_E0C8
        assert walked != ARM64_INIT_TASK_PHYS  # the image arithmetic's answer

    def test_a_walk_that_declines_falls_back_to_the_arithmetic(self) -> None:
        """Reach is never removed: an unmapped walk still yields the old answer."""
        walker = _StubWalker({})
        translator = _arm64().with_walker(walker)
        assert translator.image_va_measured is False  # the provenance under test

        assert translator.translate(ARM64_INIT_TASK_VA) == ARM64_INIT_TASK_PHYS

    def test_no_walker_still_uses_the_arithmetic(self) -> None:
        """Unchanged for every dump that has not attached a walker at all."""
        assert _arm64().translate(ARM64_INIT_TASK_VA) == ARM64_INIT_TASK_PHYS


class TestUnprovenLinearDefersToTheWalker:
    """The x86_64 mirror of the IMAGE fix, now for LINEAR.

    `translate` already declined to trust an inferred `image_va_range` at face
    value. `linear_map_base` has the same problem and needed its own flag
    rather than reusing `None`, because `None` there already means "this
    architecture has no linear map at all", and `default_linear_map_base`
    returns a concrete int wherever it has one to offer -- 4-level x86_64 here
    -- so a translator built with no provenance information looks identical to
    one whose base was actually measured, unless something says otherwise. LA57
    is the exception that proves the flag is still needed: there the base is
    `None` because no default is trustworthy, and `None` cannot also say
    "defaulted but present", which is the case every test below exercises.

    The no-walker baseline for this regime is
    `TestTheDefect.test_x86_64_direct_map_does_not_take_the_image_delta`, and
    the propagation guard is `test_with_walker_keeps_every_other_field`.
    """

    def test_a_walked_answer_overrides_the_linear_arithmetic(self) -> None:
        """The walk wins, and by exactly the amount `CONFIG_RANDOMIZE_MEMORY` moved."""
        walker = _StubWalker({ALMA8_LINEAR_VA: ALMA8_LINEAR_PHYS})
        translator = _x86_64().with_walker(walker)
        assert translator.linear_map_measured is False  # the provenance under test

        assert translator.regime(ALMA8_LINEAR_VA) is MapRegime.LINEAR
        assert translator.translate(ALMA8_LINEAR_VA) == ALMA8_LINEAR_PHYS

        formula_answer = ALMA8_LINEAR_VA - X86_64.default_linear_map_base()
        assert formula_answer - ALMA8_LINEAR_PHYS == ALMA8_LINEAR_MAP_DISPLACEMENT

    def test_a_walk_that_declines_falls_back_to_the_linear_arithmetic(self) -> None:
        """Reach is never removed: an unmapped walk still yields the old answer.

        The `walker.calls` assertion is what makes this about the fallback
        rather than about the arithmetic. Without it the test would pass just as
        happily if the LINEAR walk preference were deleted outright, because the
        arithmetic answer is the same either way.
        """
        walker = _StubWalker({})
        translator = _x86_64().with_walker(walker)

        va = X86_64.default_linear_map_base() + 0x1000
        assert translator.translate(va) == 0x1000
        assert walker.calls == [va]  # attempted and declined, not skipped

    def test_no_walker_still_uses_the_linear_arithmetic(self) -> None:
        """Unchanged for every dump that has not attached a walker at all."""
        va = X86_64.default_linear_map_base() + 0x1000
        assert _x86_64().translate(va) == 0x1000

    def test_a_measured_linear_base_never_consults_the_walker(self) -> None:
        """Arithmetic where arithmetic works: a proven base needs no MMU check.

        This is the narrowed form of a test that used to assert the no-walk
        guarantee for LINEAR unconditionally, before an unproven base gained its
        own walk preference. AArch64 rather than x86_64 because its
        `phys_offset` is non-zero, so the arithmetic being preserved here is the
        full `(va - base) + phys_offset`, not the x86_64 special case where the
        offset term vanishes.
        """
        walker = _StubWalker({})
        translator = replace(_arm64(), linear_map_measured=True).with_walker(walker)
        va = AARCH64.default_linear_map_base() + 0x1234_5000

        assert translator.translate(va) == 0x1234_5000 + ARM64_PHYS_OFFSET
        assert walker.calls == []

    def test_an_unknown_base_with_a_walker_now_answers_instead_of_declining(
        self,
    ) -> None:
        """The reordering's one behavioural side effect, pinned deliberately.

        The walk is attempted *before* the `linear_map_base is None` decline, so
        a translator that has no base at all but does have a verified walker now
        returns the walked address where it used to return None. That is added
        reach rather than a guess -- a walk is the MMU's own answer, not an
        arithmetic fallback -- and it mirrors what the IMAGE branch has done
        since it gained the same ordering. Unreachable from the pipeline, which
        only ever builds translators through `for_dump`, but the dataclass is
        public and `replace` can produce it.
        """
        va = X86_64.default_linear_map_base() + 0x1000
        walker = _StubWalker({va: 0xDEAD_000})
        translator = replace(_x86_64(), linear_map_base=None).with_walker(walker)

        assert translator.regime(va) is MapRegime.LINEAR
        assert translator.translate(va) == 0xDEAD_000

    def test_an_unknown_base_still_declines_when_the_walk_declines(self) -> None:
        """Reach is added, never removed -- and never invented."""
        va = X86_64.default_linear_map_base() + 0x1000
        walker = _StubWalker({})
        translator = replace(_x86_64(), linear_map_base=None).with_walker(walker)

        assert translator.translate(va) is None
        assert walker.calls == [va]


class _Note:
    """A vmcoreinfo stand-in carrying only the raw `NUMBER()` map.

    Deliberately not a stub with `va_bits`/`la57_enabled` attributes: which key
    names state the address width is an architectural fact that
    `ArchDefinition.va_bits_from_vmcoreinfo` owns, so the test has to hand over
    the same raw numbers a real note would.
    """

    kimage_voffset = None
    phys_base = None
    phys_offset = None
    modules_range = None
    vmalloc_range = None

    def __init__(self, **numbers: int) -> None:
        self.numbers = numbers


class TestVaBitsSelectsTheLevelCount:
    def test_aarch64_va_bits_is_read_from_the_note(self) -> None:
        translator = VirtualTranslator.for_dump(AARCH64, vmcoreinfo=_Note(VA_BITS=48))
        assert translator.va_bits == 48
        fmt = translator.walk_anchor_format()
        assert fmt is not None
        assert fmt.levels == 4

    def test_la57_arrives_as_a_57_bit_address(self) -> None:
        """x86_64 publishes a flag; the level count needs a width."""
        translator = VirtualTranslator.for_dump(X86_64, vmcoreinfo=_Note(pgtable_l5_enabled=1))
        assert translator.va_bits == 57
        fmt = translator.walk_anchor_format()
        assert fmt is not None
        assert fmt.levels == 5

    def test_la57_off_is_four_level_and_not_the_same_as_unstated(self) -> None:
        note = _Note(pgtable_l5_enabled=0)
        assert VirtualTranslator.for_dump(X86_64, vmcoreinfo=note).va_bits == 48
        assert VirtualTranslator.for_dump(X86_64, vmcoreinfo=None).va_bits is None

    def test_a_note_that_says_nothing_about_the_width_yields_none(self) -> None:
        """Silence is not 4-level: guessing would read every index misaligned."""
        assert VirtualTranslator.for_dump(X86_64, vmcoreinfo=_Note()).va_bits is None

    def test_each_architecture_reads_only_its_own_key(self) -> None:
        """AArch64 must not read the x86_64 flag, nor the reverse."""
        assert AARCH64.va_bits_from_vmcoreinfo({"pgtable_l5_enabled": 1}) is None
        assert X86_64.va_bits_from_vmcoreinfo({"VA_BITS": 48}) is None

    def test_a_declined_granule_yields_no_format(self) -> None:
        translator = VirtualTranslator.for_dump(AARCH64, vmcoreinfo=None)
        assert translator.walk_anchor_format(page_size=65536) is None


class TestForDumpResolvesTheWidthFirst:
    """The width has to be read before the linear-map default is asked for.

    `for_dump` used to assign `linear_base = arch.default_linear_map_base`
    before computing `va_bits`, so the base could not depend on the width even
    once the architecture was able to answer per width.
    """

    def test_a_five_level_note_yields_the_width_the_window_and_no_base(self) -> None:
        translator = VirtualTranslator.for_dump(X86_64, vmcoreinfo=_Note(pgtable_l5_enabled=1))

        assert translator.va_bits == 57
        assert translator.linear_map_base is None
        assert translator.regime(LA57_DIRECT_MAP_LO + 0x1000) is MapRegime.LINEAR

    def test_a_four_level_note_is_unchanged(self) -> None:
        """The 10 non-LA57 x86_64 dumps must see exactly what they saw before."""
        translator = VirtualTranslator.for_dump(X86_64, vmcoreinfo=_Note(pgtable_l5_enabled=0))

        assert translator.va_bits == 48
        assert translator.linear_map_base == 0xFFFF_8880_0000_0000
        assert translator.regime(0xFFFF_8880_0000_1000) is MapRegime.LINEAR

    def test_a_silent_note_keeps_the_width_none_and_the_default_base(self) -> None:
        """`va_bits` stays None on the no-vmcoreinfo path, and None means 4-level."""
        without = VirtualTranslator.for_dump(X86_64, vmcoreinfo=None)
        silent = VirtualTranslator.for_dump(X86_64, vmcoreinfo=_Note())

        for translator in (without, silent):
            assert translator.va_bits is None
            assert translator.linear_map_base == 0xFFFF_8880_0000_0000

    def test_aarch64_at_39_bits_takes_the_39_bit_layout(self) -> None:
        """A published 39 is now answered, and answered from *its own* constants.

        The 48-bit `PAGE_OFFSET` is not merely a different number here, it is
        outside the 39-bit linear map entirely: `0xffff000012345000` is not a
        39-bit linear address at all, so it must not be translated as one.
        """
        translator = VirtualTranslator.for_dump(
            AARCH64,
            image_delta=ARM64_KIMAGE_VOFFSET,
            phys_offset=ARM64_PHYS_OFFSET,
            vmcoreinfo=_Note(VA_BITS=39),
        )

        assert translator.va_bits == 39
        assert translator.linear_map_base == 0xFFFF_FF80_0000_0000
        assert translator.linear_map_window == (
            0xFFFF_FF80_0000_0000,
            0xFFFF_FFBF_FFFF_FFFF,
        )
        assert translator.regime(0xFFFF_FF80_1234_5000) is MapRegime.LINEAR
        assert translator.translate(0xFFFF_FF80_1234_5000) == 0x1234_5000 + ARM64_PHYS_OFFSET
        assert translator.regime(0xFFFF_0000_1234_5000) is not MapRegime.LINEAR

    def test_aarch64_at_an_unmodelled_width_still_declines(self) -> None:
        """The table stays partial: 42 is a 64 KiB-granule layout, unmeasured."""
        translator = VirtualTranslator.for_dump(
            AARCH64,
            image_delta=ARM64_KIMAGE_VOFFSET,
            phys_offset=ARM64_PHYS_OFFSET,
            vmcoreinfo=_Note(VA_BITS=42),
        )

        assert translator.va_bits == 42
        assert translator.linear_map_base is None
        assert translator.linear_map_window is None
        assert translator.translate(0xFFFF_0000_1234_5000) is None


class TestTheInferredWidthFillsInForAMissingNote:
    """Android GKI writes no vmcoreinfo, so the KASLR link base is the only source.

    `CONFIG_KEXEC` and `CONFIG_CRASH_DUMP` are unset on a GKI build, so there is
    no note to publish `NUMBER(VA_BITS)` -- the width is not merely missing on
    such a dump, it is structurally absent. `DeshiftReport.va_bits` carries the
    width the winning link base implied, and this is where it lands.
    """

    def test_an_inferred_width_is_used_when_the_note_says_nothing(self) -> None:
        translator = VirtualTranslator.for_dump(AARCH64, vmcoreinfo=None, inferred_va_bits=39)

        assert translator.va_bits == 39
        assert translator.va_bits_conflict is None
        assert translator.linear_map_base == 0xFFFF_FF80_0000_0000

    def test_a_note_present_but_silent_still_leaves_room_for_the_inference(
        self,
    ) -> None:
        """Silence in a note is not a statement, so it does not outrank anything."""
        translator = VirtualTranslator.for_dump(AARCH64, vmcoreinfo=_Note(), inferred_va_bits=39)
        assert translator.va_bits == 39

    def test_vmcoreinfo_wins_when_both_agree(self) -> None:
        translator = VirtualTranslator.for_dump(
            AARCH64, vmcoreinfo=_Note(VA_BITS=48), inferred_va_bits=48
        )
        assert translator.va_bits == 48
        assert translator.va_bits_conflict is None

    def test_vmcoreinfo_wins_a_disagreement_and_the_disagreement_is_reported(
        self,
    ) -> None:
        """The kernel's own statement beats a deduction -- but not silently.

        On arm64 the inferred width is `VA_BITS_MIN`, which equals `VA_BITS` at
        39 but not necessarily at 48, where a 52-bit kernel also answers 48. So
        the deduction must never overrule the measurement. It must also not
        vanish: one of the two readings is wrong, and which one changes the
        level count and the whole linear map.
        """
        translator = VirtualTranslator.for_dump(
            AARCH64, vmcoreinfo=_Note(VA_BITS=48), inferred_va_bits=39
        )

        assert translator.va_bits == 48
        assert translator.va_bits_conflict == (48, 39)
        warning = translator.va_bits_conflict_warning
        assert warning is not None
        assert "48" in warning and "39" in warning
        assert translator.linear_map_base == 0xFFFF_0000_0000_0000

    def test_no_conflict_means_no_warning(self) -> None:
        assert VirtualTranslator(arch=AARCH64).va_bits_conflict_warning is None

    def test_the_three_arm64_corpus_rows_are_untouched_by_the_inference(
        self,
    ) -> None:
        """All three publish `NUMBER(VA_BITS)=48`, so the note decides regardless.

        Parametrised over what the de-shift might have inferred *including*
        None, because an inference that could move a corpus row's answer is the
        regression this whole change has to avoid.
        """
        for inferred in (None, 48):
            translator = VirtualTranslator.for_dump(
                AARCH64,
                image_delta=ARM64_KIMAGE_VOFFSET,
                phys_offset=ARM64_PHYS_OFFSET,
                vmcoreinfo=_Note(VA_BITS=48),
                inferred_va_bits=inferred,
            )
            assert translator.va_bits == 48
            assert translator.va_bits_conflict is None
            assert translator.linear_map_base == 0xFFFF_0000_0000_0000
            assert translator.translate(ARM64_INIT_TASK_VA) == ARM64_INIT_TASK_PHYS

    def test_x86_64_infers_no_width_so_nothing_changes_there(self) -> None:
        """`KimageReading.va_bits` is None on an architecture with one link base."""
        assert AARCH64.resolve_kimage({"_text": 0xFFFF_8000_0800_0000}) is not None
        reading = X86_64.resolve_kimage({"_stext": X86_64.default_stext})
        assert reading is not None
        assert reading.va_bits is None


class TestTheReleaseReachesTheImageWindow:
    """The arm64 link base moved with `MODULES_VSIZE`, so a width alone is not enough.

    `KIMAGE_VADDR == MODULES_END`, and `MODULES_VSIZE` grew from SZ_128M to
    SZ_2G in the 6.5-6.6 era, so one width names two disjoint windows 0x78000000
    apart and only the release chooses between them. `POST_6_6_TEXT` below is
    the measured `_text` of both post-6.6 ARM64 corpus images -- fedora-40
    aarch64 and ubuntu-24.04 arm64 -- so an address that must classify as IMAGE
    on those two dumps and did not before the release reached the window.
    """

    #: `symbols._text.address` in both post-6.6 ARM64 ground-truth profiles.
    POST_6_6_TEXT = 0xFFFF_8000_8000_0000

    def _translator(self, kernel_version: str | None) -> VirtualTranslator:
        return VirtualTranslator.for_dump(
            AARCH64,
            image_delta=ARM64_KIMAGE_VOFFSET,
            phys_offset=ARM64_PHYS_OFFSET,
            kernel_version=kernel_version,
        )

    def test_a_post_6_6_release_puts_the_measured_text_in_the_image(self) -> None:
        """The regression test for the defect: without the release this read VMALLOC."""
        translator = self._translator("6.8.0-106-generic")

        assert translator.kernel_version == "6.8.0-106-generic"
        assert translator.regime(self.POST_6_6_TEXT) is MapRegime.IMAGE

    def test_without_a_release_the_same_address_is_not_image(self) -> None:
        """Silence takes the narrowest window, which is the pre-6.6 one.

        Not a defect left in place but the fail-closed answer: the narrow window
        is a subset of what the old 256 MiB one admitted, so nothing that used
        to be rejected is newly accepted, and a caller with no release gets a
        decline rather than a guess at the wrong generation.
        """
        translator = self._translator(None)

        assert translator.kernel_version is None
        assert translator.regime(self.POST_6_6_TEXT) is MapRegime.VMALLOC

    def test_a_pre_6_6_release_keeps_the_pre_6_6_dump_where_it_was(self) -> None:
        """The other generation is unmoved: debian-12's init_task is still IMAGE."""
        translator = self._translator("6.1.0-28-arm64")

        assert translator.regime(ARM64_INIT_TASK_VA) is MapRegime.IMAGE
        assert translator.translate(ARM64_INIT_TASK_VA) == ARM64_INIT_TASK_PHYS
        assert translator.regime(self.POST_6_6_TEXT) is MapRegime.VMALLOC

    def test_the_release_is_carried_rather_than_re_derived_per_address(self) -> None:
        """`regime` runs millions of times per scan, so the release is settled once."""
        translator = replace(self._translator(None), kernel_version="6.8.0-106-generic")
        assert translator.regime(self.POST_6_6_TEXT) is MapRegime.IMAGE


class TestAnUnmodelledWidthDeclinesRatherThanGuessing:
    """A width whose window cannot be stated must not be answered from another one."""

    def test_the_architecture_states_no_window_at_52_bits(self) -> None:
        assert AARCH64.kernel_image_va_range(va_bits=52) is None

    def test_regime_does_not_name_image_where_the_window_is_absent(self) -> None:
        """The 48-bit answer is the one being withheld, so it is asserted alongside.

        Without the baseline this would pass just as happily if the address were
        outside every window for an unrelated reason.
        """
        modelled = _arm64()
        unmodelled = replace(modelled, va_bits=52)

        assert modelled.regime(ARM64_INIT_TASK_VA) is MapRegime.IMAGE
        assert unmodelled.regime(ARM64_INIT_TASK_VA) is not MapRegime.IMAGE
        assert unmodelled.regime(ARM64_INIT_TASK_VA) is MapRegime.VMALLOC

    def test_the_decline_costs_the_answer_rather_than_producing_a_wrong_one(
        self,
    ) -> None:
        """VMALLOC has no formula and no walker here, so translation declines."""
        unmodelled = replace(_arm64(), va_bits=52)
        assert unmodelled.translate(ARM64_INIT_TASK_VA) is None


class TestTheImageWindowIsInclusiveAtBothEnds:
    """The convention change: `kernel_image_va_range` publishes the last address.

    The two properties this replaced implied a half-open `floor <= x < floor +
    span`, so the top address of the image was outside its own window. Both
    provenances are pinned here because both go through the same comparison in
    `regime`, and a half-open comparison surviving in either would lose exactly
    one page at the top of the image.
    """

    def test_the_derived_window_includes_its_last_address(self) -> None:
        translator = _arm64()
        window = AARCH64.kernel_image_va_range()
        assert window is not None

        assert translator.regime(window[1]) is MapRegime.IMAGE
        assert translator.regime(window[1] + 1) is MapRegime.VMALLOC

    def test_the_anchored_window_includes_its_last_address(self) -> None:
        translator = VirtualTranslator.for_dump(
            AARCH64,
            image_delta=ARM64_KIMAGE_VOFFSET,
            vmcoreinfo=TestFromVmcoreinfo._Facts(),
        )
        assert translator.image_va_range is not None
        high = translator.image_va_range[1]

        assert translator.regime(high) is MapRegime.IMAGE
        assert translator.regime(high + 1) is MapRegime.VMALLOC


class TestPublishedModuleBoundsAnchorTheWindow:
    """A measured base and a derived one go through one function, and stay apart.

    On arm64 `KIMAGE_VADDR == MODULES_END`, so the upper bound of vmcoreinfo's
    `modules_range` *is* the image base. `for_dump` hands it to the architecture
    as `image_base` rather than doing the arithmetic itself, which is what keeps
    the anchored window the same shape as the derived one -- the reach is
    applied once, by the code that owns it.
    """

    def test_a_published_modules_end_becomes_the_base_and_gets_the_reach(self) -> None:
        translator = VirtualTranslator.for_dump(
            AARCH64,
            image_delta=ARM64_KIMAGE_VOFFSET,
            vmcoreinfo=TestFromVmcoreinfo._Facts(),
        )

        assert translator.image_va_range == (0xFFFF_8000_0800_0000, 0xFFFF_8000_0FFF_FFFF)
        assert translator.image_va_range == AARCH64.kernel_image_va_range(
            image_base=0xFFFF_8000_0800_0000
        )
        assert translator.image_va_measured is True

    def test_a_derived_window_is_never_written_into_the_field(self) -> None:
        """Provenance is what decides whether `translate` walks first.

        Populating `image_va_range` from the architecture would make a
        reconstruction indistinguishable from a measurement, and `translate`
        would stop preferring the walker on exactly the dumps whose window is a
        guess. The derived window is still in force -- the last assertion proves
        it classifies -- it is simply not stored.
        """
        derived = (
            VirtualTranslator.for_dump(AARCH64, image_delta=ARM64_KIMAGE_VOFFSET),
            VirtualTranslator.for_dump(
                AARCH64, image_delta=ARM64_KIMAGE_VOFFSET, vmcoreinfo=_Note(VA_BITS=48)
            ),
            VirtualTranslator.for_dump(
                AARCH64,
                image_delta=ARM64_KIMAGE_VOFFSET,
                kernel_version="6.1.0-28-arm64",
            ),
        )
        for translator in derived:
            assert translator.image_va_range is None
            assert translator.image_va_measured is False
            assert translator.regime(ARM64_INIT_TASK_VA) is MapRegime.IMAGE

    def test_measured_is_exactly_the_presence_of_a_range(self) -> None:
        """The provenance question has one answer, asked in one place."""
        anchored = VirtualTranslator.for_dump(
            AARCH64,
            image_delta=ARM64_KIMAGE_VOFFSET,
            vmcoreinfo=TestFromVmcoreinfo._Facts(),
        )
        derived = VirtualTranslator.for_dump(AARCH64, image_delta=ARM64_KIMAGE_VOFFSET)

        for translator in (anchored, derived):
            assert translator.image_va_measured is (translator.image_va_range is not None)


class TestThirtyNineBitLayoutEndToEnd:
    """Android GKI's width, which the image window could not previously state.

    `kernel_image_va_floor` was a bare property returning the 48-bit literal, so
    at 39 bits the window sat 127.75 TiB away from the real one and every image
    address on such a kernel classified VMALLOC. The linear map was already
    per-width and must stay exactly where it was.
    """

    def _translator(self, va_bits: int) -> VirtualTranslator:
        return VirtualTranslator.for_dump(
            AARCH64,
            image_delta=ARM64_KIMAGE_VOFFSET,
            phys_offset=ARM64_PHYS_OFFSET,
            vmcoreinfo=_Note(VA_BITS=va_bits),
        )

    def test_a_39_bit_image_address_is_image(self) -> None:
        """It answered VMALLOC before the width reached `kernel_image_va_range`."""
        assert self._translator(39).regime(0xFFFF_FFC0_0800_0000) is MapRegime.IMAGE

    def test_a_48_bit_translator_still_declines_the_same_address(self) -> None:
        """The switch is a switch, not a union: 39-bit bases are not 48-bit ones."""
        assert self._translator(48).regime(0xFFFF_FFC0_0800_0000) is MapRegime.VMALLOC

    def test_the_39_bit_linear_map_is_unchanged(self) -> None:
        assert self._translator(39).linear_map_window == (
            0xFFFF_FF80_0000_0000,
            0xFFFF_FFBF_FFFF_FFFF,
        )


class TestTheResolvedWindowCannotGoStale:
    """`linear_map_window` is derived at construction, and `init=False` keeps it so.

    Resolving once is a performance saving worth keeping, though a modest one:
    `regime` runs inside the `module_kset` window scan's 2.6 million iterations,
    and costs 295 ns calling the architecture against 248 ns reading the cached
    field -- 16 %, or about 0.12 s over the scan. The bare call is 2.8x the bare
    attribute read (62.7 ns against 22.7 ns); `regime`'s other work dilutes it
    to 16 %. Neither figure is the order of magnitude an earlier draft claimed.
    `init=False` is what makes the cache safe -- `dataclasses.replace` does not
    forward the field and does re-run `__post_init__`, so every copy recomputes.
    """

    def test_the_window_matches_the_architecture_at_the_translators_width(self) -> None:
        assert _x86_64().linear_map_window == X86_64.linear_map_va_range()
        assert _la57().linear_map_window == X86_64.linear_map_va_range(va_bits=57)

    def test_with_walker_keeps_the_window(self) -> None:
        translator = _la57().with_walker(_StubWalker({}))
        assert translator.linear_map_window == X86_64.linear_map_va_range(va_bits=57)

    def test_with_image_delta_keeps_the_window(self) -> None:
        translator = _la57().with_image_delta(0x1234)
        assert translator.linear_map_window == X86_64.linear_map_va_range(va_bits=57)

    def test_changing_the_width_moves_the_window(self) -> None:
        """The test that pins `init=False`: a stale cache would fail here."""
        four_level = _x86_64()
        five_level = replace(four_level, va_bits=57)

        assert five_level.linear_map_window == X86_64.linear_map_va_range(va_bits=57)
        assert five_level.linear_map_window != four_level.linear_map_window
        assert five_level.regime(LA57_DIRECT_MAP_LO + 0x1000) is MapRegime.LINEAR

    def test_the_derived_window_is_not_a_constructor_argument(self) -> None:
        """A caller must not be able to state a window the width contradicts."""
        with pytest.raises(TypeError):
            VirtualTranslator(arch=X86_64, linear_map_window=(0, 1))  # type: ignore[call-arg]


class TestLegacyWrapper:
    """`translate_va_to_pa` keeps its non-test call sites working.

    Six of them, in four files: `src/pakunoda/research/cross_discipline/
    compressed_sensing.py`, `src/pakunoda/research/cross_discipline/
    bayesian_em.py`, `experiments/calibrate_thresholds.py`, and three sites in
    `experiments/struct_locator.py`. Naming the files rather than a count: the
    count already drifted once, from five to six, and a name cannot.

    This signature attaches no walker, so `linear_map_measured` is defaulted
    unproven at that construction site and provably cannot matter -- the walk
    preference needs a walker. Unproven is nonetheless the honest default,
    because provenance there belongs to the caller and the callers disagree:
    the two research sites pass a value `DirectMappingCalibrator` voted on from
    sampled dump pointers, while `calibrate_thresholds.py` falls back to a
    hardcoded link-time default. The cases below therefore also serve as the
    proof that the linear walk preference left this path alone.
    """

    POB = 0xFFFF_8880_0000_0000
    PHYS_BASE = 0x100_0000

    @pytest.mark.parametrize(
        ("va", "expected"),
        [
            (POB + 0x1000, 0x1000),
            (0xFFFF_FFFF_8100_0000, 0x0100_0000 + PHYS_BASE),
            (0x0000_0000_0040_0000, None),
        ],
    )
    def test_x86_64_behaviour_is_unchanged(self, va: int, expected: int | None) -> None:
        assert translate_va_to_pa(va, self.POB, "x86_64", self.PHYS_BASE) == expected

    def test_aarch64_linear_map_still_works(self) -> None:
        pob = 0xFFFF_0000_0000_0000
        assert translate_va_to_pa(pob + 0x8000_0000, pob, "aarch64") == 0x8000_0000

    def test_aarch64_above_the_linear_map_now_declines(self) -> None:
        """The mirror-image defect: no upper bound and no image regime.

        An image address used to be translated by subtracting the *linear* base,
        producing a number with no meaning. This signature carries no
        `kimage_voffset`, so the honest answer is None.
        """
        pob = 0xFFFF_0000_0000_0000
        assert translate_va_to_pa(0xFFFF_8000_0985_8C80, pob, "aarch64") is None

    def test_an_unknown_architecture_declines(self) -> None:
        assert translate_va_to_pa(0xFFFF_0000, 0xFFFF_0000, "vax") is None

    def test_an_architecture_with_no_linear_map_returns_early(self) -> None:
        """MIPS32 models no linear map, so this signature cannot answer at all.

        `page_offset_base` would have nothing to be the base of, and the guard
        fires before any translator is built. Unchanged by the image-delta
        rework, and here so that a regression in the guard shows up as a
        failure rather than as a plausible number.
        """
        assert translate_va_to_pa(0x8000_1000, 0x8000_0000, "mips32") is None
        assert translate_va_to_pa(0x8000_1000, 0x8000_0000, "mips32", 0x1000) is None

    @pytest.mark.parametrize(
        ("va", "expected"),
        [
            (POB + 0x1000, 0x1000),
            (0xFFFF_FFFF_8100_0000, 0x0100_0000 + PHYS_BASE),
            (0x0000_0000_0040_0000, None),
        ],
    )
    def test_the_amd64_spelling_translates_identically_to_x86_64(
        self, va: int, expected: int | None
    ) -> None:
        """`get_arch` accepts both spellings, so both must translate the same.

        This failed before the image delta became the architecture's answer.
        The old body tested ``arch_name == "x86_64"`` literally, so an
        ``"amd64"`` caller got a full x86_64 translator with no image delta and
        silently declined every kernel-image address -- the second case below,
        which returned None.
        """
        assert translate_va_to_pa(va, self.POB, "amd64", self.PHYS_BASE) == expected
        assert translate_va_to_pa(va, self.POB, "amd64", self.PHYS_BASE) == (
            translate_va_to_pa(va, self.POB, "x86_64", self.PHYS_BASE)
        )

    def test_the_uppercase_spelling_translates_identically_too(self) -> None:
        """`get_arch` lowercases, and the delta now follows the object it found."""
        image_va = 0xFFFF_FFFF_8100_0000
        assert (
            translate_va_to_pa(image_va, self.POB, "AMD64", self.PHYS_BASE)
            == 0x0100_0000 + self.PHYS_BASE
        )


class TestBannerImageDelta:
    """The one named producer of `VirtualTranslator.image_delta` from a banner.

    Four spellings of this subtraction existed before `translate` collected
    them, so the value of naming it is that the next caller finds it rather
    than writing a fifth.
    """

    BANNER_PHYS = 0x0100_0000
    BANNER_VA = X86_64_START_KERNEL_MAP + 0x0100_0000

    def test_the_delta_inverts_into_the_banner_physical_address(self) -> None:
        delta = banner_image_delta({"linux_banner": self.BANNER_VA}, self.BANNER_PHYS)
        assert delta == X86_64_START_KERNEL_MAP
        translator = VirtualTranslator(arch=X86_64, image_delta=delta)
        assert translator.translate(self.BANNER_VA) == self.BANNER_PHYS

    def test_a_missing_banner_symbol_declines(self) -> None:
        assert banner_image_delta({}, self.BANNER_PHYS) is None

    def test_a_missing_physical_address_declines(self) -> None:
        assert banner_image_delta({"linux_banner": self.BANNER_VA}, None) is None

    def test_a_synthesized_zero_address_declines(self) -> None:
        """`compute_banner_va` leaves 0 behind when it finds no image copy."""
        assert banner_image_delta({"linux_banner": 0}, self.BANNER_PHYS) is None


class TestImageDisplacedPhys:
    """`image_displaced_phys`: the displacement device, and its half-open bound.

    Two modules derive addresses this way -- `profile_probe` for ``init_task``
    and `donor_data_symbols` for the donor's five static globals -- so the
    arithmetic and the bounds rule are pinned here rather than twice over.
    """

    #: Debian 12 ``6.1.0-50-686-pae`` link addresses and a plausible anchor.
    BANNER_VA = 0xC1A2_C180
    BANNER_PHYS = 0x00A2_C180
    MODULES_VA = 0xC1CE_38C4

    def test_the_displacement_carries_across_two_symbols(self) -> None:
        from pakunoda.core.translate import image_displaced_phys

        assert image_displaced_phys(
            self.BANNER_PHYS, self.BANNER_VA, self.MODULES_VA
        ) == self.BANNER_PHYS + (self.MODULES_VA - self.BANNER_VA)

    def test_the_anchor_maps_to_itself(self) -> None:
        from pakunoda.core.translate import image_displaced_phys

        assert (
            image_displaced_phys(self.BANNER_PHYS, self.BANNER_VA, self.BANNER_VA)
            == self.BANNER_PHYS
        )

    def test_a_negative_result_is_refused(self) -> None:
        """Below the anchor by more than its physical address: not in the dump."""
        from pakunoda.core.translate import image_displaced_phys

        assert (
            image_displaced_phys(self.BANNER_PHYS, self.BANNER_VA, self.BANNER_VA - 0x0100_0000)
            is None
        )

    def test_max_phys_is_half_open(self) -> None:
        """Exactly at the bound is out; one byte below is in."""
        from pakunoda.core.translate import image_displaced_phys

        expected = self.BANNER_PHYS + (self.MODULES_VA - self.BANNER_VA)
        assert (
            image_displaced_phys(
                self.BANNER_PHYS,
                self.BANNER_VA,
                self.MODULES_VA,
                max_phys=expected,
            )
            is None
        )
        assert (
            image_displaced_phys(
                self.BANNER_PHYS,
                self.BANNER_VA,
                self.MODULES_VA,
                max_phys=expected + 1,
            )
            == expected
        )

    def test_no_bound_means_no_ceiling(self) -> None:
        """Omitting ``max_phys`` is the unbounded spelling `banner_image_delta` uses."""
        from pakunoda.core.translate import image_displaced_phys

        far = self.BANNER_VA + (1 << 40)
        assert image_displaced_phys(self.BANNER_PHYS, self.BANNER_VA, far) is not None

    def test_the_slide_cancels(self) -> None:
        """Two anchors from differently slid images agree on the displacement.

        This is the property the device rests on: the derived *distance* is a
        link-frame quantity, so any KASLR slide common to both symbols drops
        out. Measured slide on ``debian-12_6.1.0-50-686-pae``: ``0x8000000``.
        """
        from pakunoda.core.translate import image_displaced_phys

        slide = 0x0800_0000
        unslid = image_displaced_phys(self.BANNER_PHYS, self.BANNER_VA, self.MODULES_VA)
        slid = image_displaced_phys(
            self.BANNER_PHYS, self.BANNER_VA + slide, self.MODULES_VA + slide
        )
        assert unslid == slid


class TestReadImageDisplaced:
    """`read_image_displaced`: the device plus a read that refuses, never raises."""

    class _Dump:
        def __init__(self, data: bytes) -> None:
            self._data = data

        def read(self, phys: int, size: int) -> bytes:
            if phys < 0 or phys + size > len(self._data):
                raise ValueError("out of bounds")
            return self._data[phys : phys + size]

    ANCHOR_VA = 0xC100_0000
    DATA = bytes(range(256)) * 16

    def _read(self, va: int, size: int, **kw: object) -> bytes | None:
        from pakunoda.core.translate import read_image_displaced

        return read_image_displaced(
            self._Dump(self.DATA),
            0x100,
            self.ANCHOR_VA,
            va,
            size,
            **kw,  # type: ignore[arg-type]
        )

    def test_reads_at_the_displacement(self) -> None:
        assert self._read(self.ANCHOR_VA + 0x10, 4, max_phys=None) == self.DATA[0x110:0x114]

    def test_offset_is_added_after_the_bound(self) -> None:
        """The bound applies to the target, not target + offset."""
        got = self._read(self.ANCHOR_VA, 2, max_phys=0x101, offset=0x20)
        assert got == self.DATA[0x120:0x122]

    def test_a_refused_translation_is_none(self) -> None:
        assert self._read(self.ANCHOR_VA, 4, max_phys=0x100) is None
        assert self._read(self.ANCHOR_VA - 0x200, 4, max_phys=None) is None

    def test_a_raising_read_is_none(self) -> None:
        assert self._read(self.ANCHOR_VA + 0xFFE, 16, max_phys=None) is None


class TestWalkerAnswersOutsideEveryWindow:
    """A kernel VA past the published vmalloc bounds -- the CPU entry area."""

    _CEA = 0xFFFF_FE00_0000_1000
    _VMALLOC = (0xFFFF_C900_0000_0000, 0xFFFF_E900_0000_0000)

    def _translator(self) -> VirtualTranslator:
        return replace(_x86_64(), vmalloc_va_range=self._VMALLOC)

    def test_unclassified_kernel_va_declines_without_a_walker(self) -> None:
        translator = self._translator()
        assert translator.regime(self._CEA) is None
        assert translator.translate(self._CEA) is None

    def test_unclassified_kernel_va_is_walked(self) -> None:
        walker = _StubWalker({self._CEA: 0x2_3000})
        translator = self._translator().with_walker(walker)
        assert translator.translate(self._CEA) == 0x2_3000
        assert walker.calls == [self._CEA]

    def test_a_user_address_is_never_walked(self) -> None:
        walker = _StubWalker({0x1000: 0x2000})
        assert self._translator().with_walker(walker).translate(0x1000) is None
        assert walker.calls == []


# ---------------------------------------------------------------------------
# image_delta_agreements: what one image delta reads back at other symbols
# ---------------------------------------------------------------------------

#: The delta that places every symbol past the running copy.
_AGREE_DELTA = BANNER_VA - RUNNING
_WINDOW = comm_at(RUNNING, b"swapper/1\x00", WINDOW_COMM_OFF)


def _agreements(dump: MemoryDump, delta: int = _AGREE_DELTA, **kwargs: Any) -> DeltaAgreement:
    options: dict[str, Any] = {"release": RELEASE, **kwargs}
    return image_delta_agreements(dump, delta, SYMBOLS, **options)


class TestImageDeltaAgreements:
    def test_window_swapper_and_both_releases_agree(self, raw_dump: RawFactory) -> None:
        dump = raw_dump(DUMP_SIZE, {**_WINDOW, **releases_at(RUNNING)})
        assert _agreements(dump) == DeltaAgreement(
            places_running_init_task=True,
            labels=(AGREEMENT_INIT_TASK_WINDOW, "init_uts_ns:release", "linux_proc_banner:release"),
        )

    def test_release_read_backs_alone_do_not_place_init_task(self, raw_dump: RawFactory) -> None:
        agreement = _agreements(raw_dump(DUMP_SIZE, releases_at(RUNNING)))
        assert not agreement.places_running_init_task
        assert agreement.labels == ("init_uts_ns:release", "linux_proc_banner:release")

    @pytest.mark.parametrize(
        ("writes", "comm_offset", "places"),
        [
            pytest.param(comm_at(RUNNING), COMM_OFFSET, True, id="exact-comm"),
            pytest.param(comm_at(RUNNING), COMM_OFFSET + 8, False, id="exact-comm-elsewhere"),
            pytest.param(_WINDOW, None, True, id="window"),
            pytest.param(_WINDOW, COMM_OFFSET, False, id="comm-offset-never-falls-back"),
            pytest.param(comm_at(RUNNING, b"swapper\x00\x00"), None, False, id="bare-window"),
            pytest.param(comm_at(RUNNING, b"swapper\x00\x00"), COMM_OFFSET, False, id="bare-comm"),
        ],
    )
    def test_the_init_task_check(
        self, raw_dump: RawFactory, writes: dict[int, bytes], comm_offset: int | None, places: bool
    ) -> None:
        agreement = _agreements(raw_dump(DUMP_SIZE, writes), comm_offset=comm_offset)
        label = AGREEMENT_INIT_TASK_COMM if comm_offset is not None else AGREEMENT_INIT_TASK_WINDOW
        assert agreement == DeltaAgreement(places, (label,) if places else ())

    def test_empty_release_and_unreachable_addresses_agree_with_nothing(
        self, raw_dump: RawFactory
    ) -> None:
        dump = raw_dump(DUMP_SIZE, {**_WINDOW, **releases_at(RUNNING)})
        assert _agreements(dump, release="").labels == (AGREEMENT_INIT_TASK_WINDOW,)
        assert _agreements(dump, _AGREE_DELTA + 0x10_0000) == NO_AGREEMENT  # negative phys
        assert _agreements(dump, _AGREE_DELTA - 0x10_0000) == NO_AGREEMENT  # past the end


class _RecordingSymbols(Mapping[str, int]):
    """A symbol map that remembers every name `.get` was asked for."""

    def __init__(self, symbols: Mapping[str, int]) -> None:
        self._symbols = dict(symbols)
        self.asked: set[str] = set()

    def __getitem__(self, name: str) -> int:
        return self._symbols[name]

    def __iter__(self) -> Iterator[str]:
        return iter(self._symbols)

    def __len__(self) -> int:
        return len(self._symbols)

    def get(self, name: str, default: Any = None) -> Any:
        self.asked.add(name)
        return self._symbols.get(name, default)


class TestImageDeltaAgreementOracleNames:
    """Drift guard: `kernel_tables._delta_vet_symbols` offers exactly these names."""

    def test_the_oracle_reads_exactly_three_names(self, raw_dump: RawFactory) -> None:
        recording = _RecordingSymbols(SYMBOLS)
        image_delta_agreements(raw_dump(DUMP_SIZE, {}), _AGREE_DELTA, recording, release=RELEASE)
        assert recording.asked == {"init_task", "init_uts_ns", "linux_proc_banner"}


class TestReadOrEmpty:
    def test_reads_clamps_and_refuses(self, raw_dump: RawFactory) -> None:
        dump = raw_dump(0x2000, {0x1FF8: b"tailbyte"})
        assert read_or_empty(dump, 0x1FF8, 8) == b"tailbyte"
        assert read_or_empty(dump, 0x1FFC, 16) == b"byte"  # clamped at the end
        assert read_or_empty(dump, -1, 8) == b""
        assert read_or_empty(dump, 0x10_0000, 8) == b""

    def test_a_raising_reader_is_empty(self) -> None:
        failing = MagicMock()
        failing.read_chunk.side_effect = OSError("gone")
        assert read_or_empty(failing, 0x1000, 8) == b""


def test_running_idle_comm_is_the_first_idle_task_comm() -> None:
    assert IDLE_TASK_COMMS[0].encode() + b"\x00" == RUNNING_IDLE_COMM
