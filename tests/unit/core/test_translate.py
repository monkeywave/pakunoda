"""One VA-to-PA translation for every architecture.

The case that matters most here is `test_x86_64_direct_map_does_not_take_the_image_delta`:
it fails against the implementation this module replaces, and it is the reason
the module exists. `data_symbols._va_to_phys` branched on
`va < 0xFFFF_8000_0000_0000` under a `pointer_size == 8` guard. Every x86_64
kernel VA is above that literal, so the linear branch never fired and a
direct-map pointer silently took the kernel-image delta.
"""

from __future__ import annotations

from dataclasses import replace

import pytest

from pakunoda.arch.registry import AARCH64, MIPS32, X86_64
from pakunoda.core.translate import (
    X86_64_START_KERNEL_MAP,
    MapRegime,
    VirtualTranslator,
    translate_va_to_pa,
)

#: Measured on `debian-12_6.1.0-28-arm64.lime`.
ARM64_KIMAGE_VOFFSET = 0xFFFF_7FFE_3440_0000
ARM64_PHYS_OFFSET = 0x4000_0000
ARM64_INIT_TASK_VA = 0xFFFF_8000_0985_8C80
ARM64_INIT_TASK_PHYS = 0x1D5458C80
#: A real `struct module.list` entry from the same dump: vmalloc, unreachable
#: without a page-table walk.
ARM64_MODULE_ENTRY_VA = 0xFFFF_8000_2018_00C8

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


def _arm64() -> VirtualTranslator:
    return VirtualTranslator(
        arch=AARCH64,
        image_delta=ARM64_KIMAGE_VOFFSET,
        linear_map_base=AARCH64.default_linear_map_base,
        phys_offset=ARM64_PHYS_OFFSET,
    )


def _x86_64(phys_base: int = 0) -> VirtualTranslator:
    return VirtualTranslator(
        arch=X86_64,
        image_delta=X86_64_START_KERNEL_MAP - phys_base,
        linear_map_base=X86_64.default_linear_map_base,
        phys_offset=0,
    )


class TestTheDefect:
    def test_x86_64_direct_map_does_not_take_the_image_delta(self) -> None:
        """The regression this module was written for.

        `0xffff8880_00001000` is a direct-map address. Under the old branch it
        took `va - image_delta`, giving a number ~120 TB out; the correct
        answer is `va - page_offset_base`.
        """
        translator = _x86_64()
        va = X86_64.default_linear_map_base + 0x1000

        assert translator.regime(va) is MapRegime.LINEAR
        assert translator.translate(va) == 0x1000

    def test_x86_64_image_still_takes_the_image_delta(self) -> None:
        translator = _x86_64(phys_base=0x0100_0000)
        va = 0xFFFF_FFFF_8100_0000

        assert translator.regime(va) is MapRegime.IMAGE
        assert translator.translate(va) == 0x0100_0000 + 0x0100_0000


class TestAArch64:
    def test_image_address_uses_kimage_voffset(self) -> None:
        """init_task, measured: VA and physical both from the real dump."""
        assert _arm64().translate(ARM64_INIT_TASK_VA) == ARM64_INIT_TASK_PHYS

    def test_linear_map_address_uses_page_offset_and_phys_offset(self) -> None:
        """`phys = (va - PAGE_OFFSET) + PHYS_OFFSET`, and PHYS_OFFSET is not zero here."""
        va = AARCH64.default_linear_map_base + 0x1234_5000
        assert _arm64().translate(va) == 0x1234_5000 + ARM64_PHYS_OFFSET

    def test_a_vmalloc_address_is_named_and_declined(self) -> None:
        """Declining is the answer, not a fallback.

        A plausible-looking wrong address for a `struct module` is what made
        Volatility walk `ftrace_events` and report 1293 trace events as loaded
        modules. The regime is still reported so a caller can tell "needs a
        page-table walk" from "not a kernel address".
        """
        translator = _arm64()
        assert translator.regime(ARM64_MODULE_ENTRY_VA) is MapRegime.VMALLOC
        assert translator.translate(ARM64_MODULE_ENTRY_VA) is None

    def test_published_vmalloc_bounds_narrow_the_verdict(self) -> None:
        """With VMALLOC_START/END from vmcoreinfo, out-of-range is not vmalloc."""
        translator = VirtualTranslator(
            arch=AARCH64,
            image_delta=ARM64_KIMAGE_VOFFSET,
            linear_map_base=AARCH64.default_linear_map_base,
            phys_offset=ARM64_PHYS_OFFSET,
            vmalloc_va_range=(0xFFFF_8000_0800_0000, 0xFFFF_FBFF_F000_0000),
        )
        assert translator.regime(ARM64_MODULE_ENTRY_VA) is MapRegime.VMALLOC
        assert translator.regime(0xFFFF_FE00_0000_0000) is None

    def test_the_image_span_separates_image_from_vmalloc(self) -> None:
        """KIMAGE_VADDR == MODULES_END == VMALLOC_START, so only the span divides them."""
        translator = _arm64()
        floor = AARCH64.kernel_image_va_floor
        assert translator.regime(floor + 0x0100_0000) is MapRegime.IMAGE
        assert translator.regime(floor + AARCH64.kernel_image_va_span) is MapRegime.VMALLOC

    def test_the_span_brackets_the_measured_image_and_the_measured_module(self) -> None:
        """The two numbers the span has to sit between, both from the real dump.

        `_end` is 155 MB above the floor and the lowest real `struct module`
        allocation is 538 MB above it. A span outside that window either stops
        translating image addresses or hands a vmalloc address the image delta.
        """
        span = AARCH64.kernel_image_va_span
        floor = AARCH64.kernel_image_va_floor
        measured_end = 0xFFFF_8000_09AA_0000
        assert measured_end - floor < span < ARM64_MODULE_ENTRY_VA - floor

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
        va = X86_64.default_linear_map_base + 0x1000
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
        assert MIPS32.linear_map_va_range is None


class TestTaggedPointers:
    def test_a_kasan_tagged_arm64_pointer_translates(self) -> None:
        """`mask_pointer` runs before classification, not after."""
        translator = _arm64()
        tagged = (ARM64_INIT_TASK_VA & ~(0xFF << 56)) | (0xAB << 56)
        assert translator.translate(tagged) == ARM64_INIT_TASK_PHYS


class TestFromVmcoreinfo:
    class _Facts:
        """The AArch64 note's constants, verbatim from the real dump."""

        kimage_voffset = ARM64_KIMAGE_VOFFSET
        phys_offset = ARM64_PHYS_OFFSET
        phys_base = None
        modules_range = (0xFFFF_8000_0000_0000, 0xFFFF_8000_0800_0000)
        vmalloc_range = (0xFFFF_8000_0800_0000, 0xFFFF_FBFF_F000_0000)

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
        class Facts:
            kimage_voffset = None
            phys_base = 0x1_0000_0000
            phys_offset = None
            vmalloc_range = None

        translator = VirtualTranslator.for_dump(X86_64, vmcoreinfo=Facts())
        assert translator.image_delta == X86_64_START_KERNEL_MAP - 0x1_0000_0000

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
        assert _arm64().translate(ARM64_MODULE_ENTRY_VA) is None

    def test_vmalloc_resolves_through_an_attached_walker(self) -> None:
        walker = _StubWalker({ARM64_MODULE_ENTRY_VA: 0x1_0382_E0C8})
        translator = _arm64().with_walker(walker)

        assert translator.translate(ARM64_MODULE_ENTRY_VA) == 0x1_0382_E0C8
        assert walker.calls == [ARM64_MODULE_ENTRY_VA]

    def test_an_unmapped_vmalloc_address_still_declines(self) -> None:
        translator = _arm64().with_walker(_StubWalker({}))
        assert translator.translate(ARM64_MODULE_ENTRY_VA) is None

    def test_the_image_regime_never_consults_the_walker(self) -> None:
        """Arithmetic where arithmetic works -- once the range is measured.

        This is the zero-blast-radius guarantee for the three sibling AArch64
        dumps whose vmcoreinfo publishes `MODULES_VADDR`/`MODULES_END`: a
        measured `image_va_range` makes the IMAGE label trustworthy, so a walk
        would be slower, not safer, and must not even be attempted.
        """
        walker = _StubWalker({})
        # Same window `for_dump` would compute from `TestFromVmcoreinfo._Facts`
        # (`MODULES_END`, `MODULES_END + kernel_image_va_span`), set directly
        # so this test does not have to reach into another test class for a
        # vmcoreinfo double just to get a measured `image_va_range`.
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
        translator = replace(_arm64(), linear_map_measured=True).with_walker(
            _StubWalker({})
        )

        assert translator.image_delta == ARM64_KIMAGE_VOFFSET
        assert translator.phys_offset == ARM64_PHYS_OFFSET
        assert translator.linear_map_measured is True

    def test_with_image_delta_keeps_the_walker(self) -> None:
        """The hand-written copy used to drop any field added after it."""
        walker = _StubWalker({})
        translator = (
            replace(_arm64(), linear_map_measured=True)
            .with_walker(walker)
            .with_image_delta(0x1234)
        )

        assert translator.walker is walker
        assert translator.image_delta == 0x1234
        assert translator.linear_map_measured is True


class TestInferredImageDefersToTheWalker:
    """The AArch64 defect this fix closes.

    `_arm64()` never sets `image_va_range`, so its IMAGE window is the one
    inferred from `arch.kernel_image_va_floor` -- `MODULES_VADDR` on AArch64,
    below `KIMAGE_VADDR` -- which is exactly the window that can swallow a real
    module address. `regime()` still calls that IMAGE, but `translate` no
    longer trusts the label at face value when a verified walker can check it.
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
    returns a concrete int wherever `linear_map_va_range` does -- so a
    translator built with no provenance information looks identical to one
    whose base was actually measured, unless something says otherwise.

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

        formula_answer = ALMA8_LINEAR_VA - X86_64.default_linear_map_base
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

        va = X86_64.default_linear_map_base + 0x1000
        assert translator.translate(va) == 0x1000
        assert walker.calls == [va]  # attempted and declined, not skipped

    def test_no_walker_still_uses_the_linear_arithmetic(self) -> None:
        """Unchanged for every dump that has not attached a walker at all."""
        va = X86_64.default_linear_map_base + 0x1000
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
        va = AARCH64.default_linear_map_base + 0x1234_5000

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
        va = X86_64.default_linear_map_base + 0x1000
        walker = _StubWalker({va: 0xDEAD_000})
        translator = replace(_x86_64(), linear_map_base=None).with_walker(walker)

        assert translator.regime(va) is MapRegime.LINEAR
        assert translator.translate(va) == 0xDEAD_000

    def test_an_unknown_base_still_declines_when_the_walk_declines(self) -> None:
        """Reach is added, never removed -- and never invented."""
        va = X86_64.default_linear_map_base + 0x1000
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
        translator = VirtualTranslator.for_dump(
            AARCH64, vmcoreinfo=_Note(VA_BITS=48)
        )
        assert translator.va_bits == 48
        fmt = translator.walk_anchor_format()
        assert fmt is not None
        assert fmt.levels == 4

    def test_la57_arrives_as_a_57_bit_address(self) -> None:
        """x86_64 publishes a flag; the level count needs a width."""
        translator = VirtualTranslator.for_dump(
            X86_64, vmcoreinfo=_Note(pgtable_l5_enabled=1)
        )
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
        assert (
            VirtualTranslator.for_dump(X86_64, vmcoreinfo=_Note()).va_bits is None
        )

    def test_each_architecture_reads_only_its_own_key(self) -> None:
        """AArch64 must not read the x86_64 flag, nor the reverse."""
        assert AARCH64.va_bits_from_vmcoreinfo({"pgtable_l5_enabled": 1}) is None
        assert X86_64.va_bits_from_vmcoreinfo({"VA_BITS": 48}) is None

    def test_a_declined_granule_yields_no_format(self) -> None:
        translator = VirtualTranslator.for_dump(AARCH64, vmcoreinfo=None)
        assert translator.walk_anchor_format(page_size=65536) is None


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
