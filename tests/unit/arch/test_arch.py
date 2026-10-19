"""Tests for architecture definitions and detection."""

from __future__ import annotations

import struct

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.base import (
    ArchDefinition,
    Capability,
    Endianness,
    ScannerWave,
    ScanRegion,
)
from pakunoda.arch.detection import detect_android_gki, detect_arch_from_banner
from pakunoda.arch.registry import _REGISTRY, get_arch, list_archs
from pakunoda.arch.x86_64 import X86_64Arch
from tests.conftest import (
    ARM64_DEBIAN_12_END,
    ARM64_FEDORA_40_MODULES_HEAD,
    ARM64_LOWEST_MODULE_ALLOCATION,
    image_va_floor,
)

#: One instance per distinct architecture, deduplicated from the registry's
#: many aliases -- the same set `tests/unit/arch/test_deshift.py` sweeps.
DISTINCT_ARCHS: list[ArchDefinition] = sorted(
    {arch.name: arch for arch in _REGISTRY.values()}.values(),
    key=lambda arch: arch.name,
)


class TestScanRegion:
    def test_valid(self) -> None:
        region = ScanRegion(start=0x1000, end=0x2000, alignment=4)
        assert region.start == 0x1000
        assert region.end == 0x2000

    def test_invalid_range(self) -> None:
        with pytest.raises(ValueError, match="start.*must be < end"):
            ScanRegion(start=0x2000, end=0x1000)

    def test_invalid_alignment(self) -> None:
        with pytest.raises(ValueError):
            ScanRegion(start=0, end=0x1000, alignment=0)


class TestScannerWave:
    def test_ordering(self) -> None:
        assert ScannerWave.DISCOVERY < ScannerWave.PRIMARY
        assert ScannerWave.PRIMARY < ScannerWave.SUPPLEMENTAL
        assert ScannerWave.SUPPLEMENTAL < ScannerWave.VALIDATION


class TestEndianness:
    def test_little(self) -> None:
        assert Endianness.LITTLE.value == "<"

    def test_big(self) -> None:
        assert Endianness.BIG.value == ">"


class TestX86_64Arch:  # noqa: N801 - mirrors the production class name X86_64Arch
    def test_properties(self) -> None:
        arch = X86_64Arch()
        assert arch.name == "x86_64"
        assert arch.pointer_size == 8
        assert arch.endianness == Endianness.LITTLE
        assert arch.page_size == 4096

    def test_btf_magic_bytes(self) -> None:
        arch = X86_64Arch()
        assert arch.btf_magic_bytes() == b"\x9f\xeb"

    def test_scan_regions_not_empty(self) -> None:
        arch = X86_64Arch()
        assert len(arch.btf_scan_regions) > 0
        assert len(arch.kallsyms_scan_regions) > 0

    def test_struct_format(self) -> None:
        arch = X86_64Arch()
        assert arch.struct_format("HBBI") == "<HBBI"

    def test_pointer_format(self) -> None:
        assert X86_64Arch().pointer_format == "<Q"

    @pytest.mark.parametrize(
        "arch", DISTINCT_ARCHS, ids=lambda a: f"{a.name}-{a.endianness.name}",
    )
    def test_pointer_format_matches_the_width_and_order(
        self, arch: ArchDefinition
    ) -> None:
        """Both branches, across every registered architecture.

        The 4-byte branch had no coverage at all while the property's only
        callers ran on x86-64 and AArch64, which is how a 32-bit port would
        have found it broken rather than a test doing so. Asserted against
        `struct.calcsize` rather than a literal, so it checks the meaning
        instead of restating the expression.
        """
        assert struct.calcsize(arch.pointer_format) == arch.pointer_size
        assert arch.pointer_format[0] == arch.endianness.value

    def test_kernel_text_range(self) -> None:
        arch = X86_64Arch()
        start, end = arch.kernel_text_vaddr_range
        assert start < end
        assert start > 0xFFFF_0000_0000_0000


class TestIsKernelImageVa:
    """The narrow image-window predicate, distinct from `is_kernel_va`.

    Shared by the ksymtab and module-list carves, which use it to tell a
    statically-linked image address from a vmalloc/heap pointer -- a
    distinction `is_kernel_va` (the full kernel range) does not draw.
    """

    @pytest.mark.parametrize(
        "arch", DISTINCT_ARCHS, ids=lambda a: f"{a.name}-{a.endianness.name}",
    )
    def test_floor_is_inside_and_below_it_is_out(self, arch: ArchDefinition) -> None:
        low = image_va_floor(arch)
        assert arch.is_kernel_image_va(low)
        assert not arch.is_kernel_image_va(low - 1)

    @pytest.mark.parametrize(
        "arch", DISTINCT_ARCHS, ids=lambda a: f"{a.name}-{a.endianness.name}",
    )
    def test_the_upper_bound_is_inclusive(self, arch: ArchDefinition) -> None:
        """The window's top address is *in* the window, one past it is not.

        `kernel_image_va_range` replaced a floor and a half-open span with an
        inclusive pair, matching `linear_map_va_range`. That convention change
        is invisible to every caller except at exactly this one address, so it
        is the address the test names: reverting the bound to a half-open one
        makes `high` fall outside and this assertion fail.
        """
        window = arch.kernel_image_va_range()
        assert window is not None
        _low, high = window
        assert arch.is_kernel_image_va(high)
        assert not arch.is_kernel_image_va(high + 1)

    @pytest.mark.parametrize(
        "arch", DISTINCT_ARCHS, ids=lambda a: f"{a.name}-{a.endianness.name}",
    )
    def test_masks_a_tagged_pointer_before_the_range_check(
        self, arch: ArchDefinition
    ) -> None:
        """A pointer carrying a tag whose canonical form is the image floor.

        Built by planting a tag byte the arch does not use for addressing. On a
        tagging arch (AArch64 KASAN_SW_TAGS/MTE) `mask_pointer` strips it back to
        the floor, so the predicate must accept it -- and the raw, un-masked
        value is out of range, which is what would make a dropped mask step fail
        this test rather than pass it silently. On a non-tagging arch the mask is
        the identity, so the planted value stays genuinely out of range.
        """
        window = arch.kernel_image_va_range()
        assert window is not None
        low, high = window
        tagged = (low & 0x00FF_FFFF_FFFF_FFFF) | (0x0F << 56)
        raw_in_range = low <= tagged <= high
        assert not raw_in_range  # the planted tag byte puts the raw value out of range
        if arch.mask_pointer(tagged) == low:
            # tagging arch: the mask is load-bearing -- it recovers the floor
            assert arch.is_kernel_image_va(tagged)
        else:
            # non-tagging arch: identity mask, so the tagged value is truly outside
            assert not arch.is_kernel_image_va(tagged)

    @pytest.mark.parametrize(
        "arch", DISTINCT_ARCHS, ids=lambda a: f"{a.name}-{a.endianness.name}",
    )
    def test_is_narrower_than_is_kernel_va(self, arch: ArchDefinition) -> None:
        """Everything in the image window is a kernel VA, but not the reverse.

        Both halves are asserted. The window's midpoint proves the inclusion;
        the top of `kernel_va_range` proves the inclusion is *strict*, and it
        has to, because a window that had silently widened to the whole kernel
        VA range would satisfy the first half on every architecture. That top
        address is outside the image window on all nine of them -- the image is
        a bounded region inside a kernel address space that also holds the
        linear map, vmalloc and module space.
        """
        window = arch.kernel_image_va_range()
        assert window is not None
        low, high = window
        sample = (low + high) // 2
        assert arch.is_kernel_image_va(sample)
        assert arch.is_kernel_va(sample)

        outside = arch.kernel_va_range[1]
        assert arch.is_kernel_va(outside)
        assert not arch.is_kernel_image_va(outside)


class TestKernelImageVaRange:
    """The image window as a `(va_bits, kernel_release)`-keyed pair of bounds.

    The window used to be published as a bare floor and a bare span, neither of
    which took a width or a release, so on arm64 it named the 48-bit pre-6.6
    layout on every dump. This class pins what the replacement answers, and the
    ground-truth cases below are what tie the numbers to measurement rather
    than to the source agreeing with itself.
    """

    #: `_text`, `_end` and `modules` as `dwarf2json` recorded them in the three
    #: ARM64 ground-truth profiles under `experiments/dumps/acquired/`. Two
    #: cells are named rather than written out because sibling suites pin the
    #: same two measurements; `tests/conftest` is where they are defined. The
    #: release is the one the acquisition metadata detected in the guest, which
    #: is not always the one the image id carries: debian-12's directory says
    #: `6.1.0-28-arm64` while the running kernel was `6.1.0-44-cloud-arm64`.
    #:
    #: `modules` is the global `struct list_head` in `.data` -- a statically
    #: linked address, and the one address `recovery.module_list`'s image-window
    #: test has to admit while rejecting every ring member, which lives in a
    #: module's own vmalloc allocation.
    ARM64_GROUND_TRUTH = (
        (
            "debian-12_6.1.0-28-arm64",
            "6.1.0-44-cloud-arm64",
            0xFFFF_8000_0800_0000,  # _text
            ARM64_DEBIAN_12_END,  # _end
            0xFFFF_8000_098A_C610,  # modules
        ),
        (
            "fedora-40_6.8.5-301.fc40.aarch64",
            "6.8.5-301.fc40.aarch64",
            0xFFFF_8000_8000_0000,
            0xFFFF_8000_83B6_0000,
            ARM64_FEDORA_40_MODULES_HEAD,
        ),
        (
            "ubuntu-24.04-arm64_6.8.0-106-generic",
            "6.8.0-106-generic",
            0xFFFF_8000_8000_0000,
            0xFFFF_8000_8398_0000,
            0xFFFF_8000_8345_D530,
        ),
    )

    #: The two post-6.6 rows above, whose `KIMAGE_VADDR` moved 0x78000000 up
    #: when `MODULES_VSIZE` grew from SZ_128M to SZ_2G. Named separately
    #: because they are the ones the release has to be supplied for.
    ARM64_POST_6_6_GROUND_TRUTH = ARM64_GROUND_TRUTH[1:]

    #: A release inside `_MODULES_VSIZE_GROWTH_WINDOW` -- the corpus dates the
    #: growth only to the 6.5-6.6 era, so 6.5 admits both generations and
    #: decides nothing.
    AMBIGUOUS_ARM64_RELEASE = "6.5.0-41-generic"

    #: The 48-bit post-6.6 link base, and therefore the lowest address the
    #: *union* of the two ambiguous candidate windows would contain that the
    #: narrower answer must not.
    ARM64_POST_6_6_BASE = 0xFFFF_8000_8000_0000

    @pytest.mark.parametrize(
        ("arch", "kwargs", "expected"),
        [
            (
                AArch64Arch(),
                {},
                (0xFFFF_8000_0800_0000, 0xFFFF_8000_0FFF_FFFF),
            ),
            (
                AArch64Arch(),
                {"va_bits": 48, "kernel_version": "6.1.0-44-cloud-arm64"},
                (0xFFFF_8000_0800_0000, 0xFFFF_8000_0FFF_FFFF),
            ),
            (
                AArch64Arch(),
                {"va_bits": 48, "kernel_version": "6.8.0-106-generic"},
                (0xFFFF_8000_8000_0000, 0xFFFF_8000_87FF_FFFF),
            ),
            (
                AArch64Arch(),
                {"va_bits": 48, "kernel_version": "6.5.0-41-generic"},
                (0xFFFF_8000_0800_0000, 0xFFFF_8000_0FFF_FFFF),
            ),
            (
                AArch64Arch(),
                {"va_bits": 39},
                (0xFFFF_FFC0_0800_0000, 0xFFFF_FFC0_0FFF_FFFF),
            ),
            (
                AArch64Arch(),
                {
                    "va_bits": 39,
                    "kernel_version": (
                        "6.1.134-android14-11-g66e758f7d0c0-ab13748739"
                    ),
                },
                (0xFFFF_FFC0_0800_0000, 0xFFFF_FFC0_0FFF_FFFF),
            ),
            (
                AArch64Arch(),
                {"va_bits": 39, "kernel_version": "6.8.0"},
                (0xFFFF_FFC0_8000_0000, 0xFFFF_FFC0_87FF_FFFF),
            ),
            (AArch64Arch(), {"va_bits": 52}, None),
            (
                AArch64Arch(),
                {"image_base": 0xFFFF_8000_0800_0000},
                (0xFFFF_8000_0800_0000, 0xFFFF_8000_0FFF_FFFF),
            ),
            (
                X86_64Arch(),
                {},
                (0xFFFF_FFFF_8000_0000, 0xFFFF_FFFF_BFFF_FFFF),
            ),
            (
                X86_64Arch(),
                {"va_bits": 48},
                (0xFFFF_FFFF_8000_0000, 0xFFFF_FFFF_BFFF_FFFF),
            ),
            (
                X86_64Arch(),
                {"va_bits": 57},
                (0xFFFF_FFFF_8000_0000, 0xFFFF_FFFF_BFFF_FFFF),
            ),
        ],
        ids=[
            "aarch64-silent",
            "aarch64-48-pre-6.6",
            "aarch64-48-post-6.6",
            "aarch64-48-ambiguous",
            "aarch64-39-silent",
            "aarch64-39-android-gki",
            "aarch64-39-post-6.6",
            "aarch64-52-unmodelled",
            "aarch64-measured-image-base",
            "x86_64-silent",
            "x86_64-48",
            "x86_64-57-la57",
        ],
    )
    def test_the_window_each_key_answers_with(
        self,
        arch: ArchDefinition,
        kwargs: dict[str, object],
        expected: tuple[int, int] | None,
    ) -> None:
        """Every `(width, release)` combination this codebase models, as literals.

        Written out rather than re-derived from `_KIMAGE_CANDIDATES` and
        `_AARCH64_IMAGE_REACH`, so a change to either constant is a visible
        diff here instead of a table that silently agrees with itself. Both
        bounds are pinned: the reach is what separates the kernel image from
        the vmalloc region it is embedded in, and it has no other statement.

        x86_64 is here to pin that it did *not* move. LA57 relocates
        `PAGE_OFFSET`, the vmalloc base and `vmemmap`, but not
        `__START_KERNEL_map`, so the x86_64 window is correct at every width
        and answering it from the inherited default must stay byte-identical.
        """
        assert arch.kernel_image_va_range(**kwargs) == expected  # type: ignore[arg-type]

    def test_the_derived_window_equals_the_measured_one(self) -> None:
        """A decisive release derives exactly the base a dump would publish.

        On arm64 `KIMAGE_VADDR == MODULES_END`, so the upper bound of
        vmcoreinfo's `modules_range` *is* the image base, and `image_base`
        carries it. These are the two paths a caller can reach the window
        through -- one measured out of the dump, one derived from the release
        -- and they must not drift apart: if they did, whether an address
        classifies as image would depend on which note the dump happened to
        carry rather than on where the kernel was linked.
        """
        arch = AArch64Arch()
        derived = arch.kernel_image_va_range(
            va_bits=48, kernel_version="6.1.0-44-cloud-arm64"
        )
        measured = arch.kernel_image_va_range(image_base=0xFFFF_8000_0800_0000)
        assert derived == measured

        derived_post_6_6 = arch.kernel_image_va_range(
            va_bits=48, kernel_version="6.8.0-106-generic"
        )
        measured_post_6_6 = arch.kernel_image_va_range(
            image_base=self.ARM64_POST_6_6_BASE
        )
        assert derived_post_6_6 == measured_post_6_6

    @pytest.mark.parametrize(
        ("release", "text", "end", "modules"),
        [row[1:] for row in ARM64_GROUND_TRUTH],
        ids=[row[0] for row in ARM64_GROUND_TRUTH],
    )
    def test_the_window_admits_every_measured_static_arm64_address(
        self, release: str, text: int, end: int, modules: int
    ) -> None:
        """`_text`, `_end` and `modules` from three ground-truth ARM64 profiles.

        These are the addresses `dwarf2json` recorded, not addresses this
        codebase computed, which is what makes the assertion evidence rather
        than a restatement. All three are statically linked and all three must
        be inside the window; `modules` matters most, because
        `recovery.module_list` uses membership of this window as its only
        discriminator between the global list head in `.data` and the ring
        members that live in module vmalloc allocations. It sits 24.7, 46.1 and
        52.4 MiB above `KIMAGE_VADDR` on the three kernels, which is what pins
        the reach to a measurement instead of to a round number.

        `_text` is additionally the window's own low bound: arm64 links the
        image at `KIMAGE_VADDR`, and these are the link-time addresses
        `dwarf2json` read out of the vmlinux, so they carry no KASLR offset by
        construction. The guests themselves were randomised -- they boot
        through EDK2 UEFI pflash, which supplies an RNG -- but none of that
        reaches a profile built from the image on disk.
        """
        arch = AArch64Arch()
        window = arch.kernel_image_va_range(va_bits=48, kernel_version=release)
        assert window is not None
        assert window[0] == text
        for address in (text, end, modules):
            assert arch.is_kernel_image_va(
                address, va_bits=48, kernel_version=release
            )

    @pytest.mark.parametrize(
        ("release", "modules"),
        [(row[1], row[4]) for row in ARM64_POST_6_6_GROUND_TRUTH],
        ids=[row[0] for row in ARM64_POST_6_6_GROUND_TRUTH],
    )
    def test_a_post_6_6_module_head_is_lost_without_the_release(
        self, release: str, modules: int
    ) -> None:
        """The defect the release parameter exists to fix, stated as an address.

        Asked without a release the window is the pre-6.6 one, and both
        post-6.6 `modules` heads sit roughly 2 GiB above it -- so the predicate
        that is supposed to single out the global list head rejected it, on two
        of the four ARM64 corpus rows. The same address with the release
        supplied is admitted. A window that answered the same way either way
        would fail the second half of this test.
        """
        arch = AArch64Arch()
        assert not arch.is_kernel_image_va(modules, va_bits=48)
        assert arch.is_kernel_image_va(modules, va_bits=48, kernel_version=release)

    def test_the_window_admits_every_measured_end_and_no_module_allocation(
        self,
    ) -> None:
        """The window clears every measured `_end` and no measured module.

        Two-sided, because being wrong in either direction costs something
        real: too short and a genuine image address stops translating, too long
        and a vmalloc address takes the image delta and gets a confidently
        wrong physical answer. The highest measured `_end` is 59.4 MiB above
        its `KIMAGE_VADDR` (fedora-40), and the lowest real `struct module`
        allocation measured on debian-12 is 385.5 MiB above its own. Any reach
        strictly between those two is defensible; 128 MiB is the one chosen,
        and this asserts it stays inside the bracket rather than restating it.
        """
        arch = AArch64Arch()
        for _image_id, release, _text, end, _modules in self.ARM64_GROUND_TRUTH:
            assert arch.is_kernel_image_va(
                end, va_bits=48, kernel_version=release
            )
        assert not arch.is_kernel_image_va(
            ARM64_LOWEST_MODULE_ALLOCATION,
            va_bits=48,
            kernel_version="6.1.0-44-cloud-arm64",
        )

    def test_an_ambiguous_release_takes_the_narrowest_window_not_the_union(
        self,
    ) -> None:
        """6.5 admits both generations, and the answer is the lower one alone.

        Checking only the returned tuple cannot tell "narrowest" from "union",
        because the union's low bound *is* the narrow window's low bound. So
        this asks about an address the two answers disagree on: the post-6.6
        link base, which the union would contain and the narrow window must
        not. That address is a real base rather than a contrived one -- the
        decisive post-6.6 release places its own window's floor exactly there
        -- so rejecting it is a deliberate narrowing and not an accident of
        arithmetic.
        """
        arch = AArch64Arch()
        ambiguous = arch.kernel_image_va_range(
            va_bits=48, kernel_version=self.AMBIGUOUS_ARM64_RELEASE
        )
        decisive = arch.kernel_image_va_range(
            va_bits=48, kernel_version="6.8.0-106-generic"
        )
        assert ambiguous is not None and decisive is not None
        assert decisive[0] == self.ARM64_POST_6_6_BASE
        assert ambiguous[1] < self.ARM64_POST_6_6_BASE
        assert not arch.is_kernel_image_va(
            self.ARM64_POST_6_6_BASE,
            va_bits=48,
            kernel_version=self.AMBIGUOUS_ARM64_RELEASE,
        )

    @pytest.mark.parametrize("va_bits", [36, 42, 47, 52])
    def test_an_unstateable_window_refuses_rather_than_falling_through(
        self, va_bits: int
    ) -> None:
        """No window means no image address, not "the default window".

        A width with no `KIMAGE_VADDR` candidate answers None, and
        `is_kernel_image_va` must turn that into False for *every* address --
        including ones a modelled width would accept. Returning True there
        would be the fall-through `Capability.KERNEL_IMAGE_WINDOW` exists to
        prevent: an address the architecture cannot place would be accepted and
        then handed the image delta.
        """
        arch = AArch64Arch()
        assert arch.kernel_image_va_range(va_bits=va_bits) is None
        for address in (0xFFFF_8000_0800_0000, self.ARM64_POST_6_6_BASE, 0):
            assert not arch.is_kernel_image_va(address, va_bits=va_bits)

    @pytest.mark.parametrize("va_bits", [36, 42, 47, 52])
    def test_an_unstateable_window_is_reported_as_a_capability_gap(
        self, va_bits: int
    ) -> None:
        """A decline the operator can read, rather than a silent False."""
        assert (
            Capability.KERNEL_IMAGE_WINDOW
            in AArch64Arch().capability_gaps(va_bits=va_bits)
        )

    @pytest.mark.parametrize("va_bits", [None, 39, 48])
    def test_a_modelled_aarch64_width_reports_no_image_window_gap(
        self, va_bits: int | None
    ) -> None:
        """Both modelled widths state a window, and silence takes the default.

        An unstated *release* is deliberately not a gap either: it is answered
        with the narrowest window the candidates admit, which is a real window
        and a usable one, and `capability_gaps` accordingly has nowhere to put
        a release.
        """
        assert (
            Capability.KERNEL_IMAGE_WINDOW
            not in AArch64Arch().capability_gaps(va_bits=va_bits)
        )

    @pytest.mark.parametrize("va_bits", [None, 48, 57])
    def test_x86_64_never_reports_an_image_window_gap(
        self, va_bits: int | None
    ) -> None:
        """x86_64 inherits the window and its text range is the image exactly.

        Deliberately including 57: LA57 costs x86_64 its
        `default_linear_map_base`, and it would be easy to assume it costs the
        image window too. It does not -- `__START_KERNEL_map` is the same
        address under both paging modes -- so a `KERNEL_IMAGE_WINDOW` gap
        appearing here would be an over-report, not a stricter answer.
        """
        assert (
            Capability.KERNEL_IMAGE_WINDOW
            not in X86_64Arch().capability_gaps(va_bits=va_bits)
        )

    def test_the_new_gap_renders_as_operator_prose(self) -> None:
        """`describe_capability_gaps` subscripts `CAPABILITY_GAP_PROSE` unguarded.

        A capability added to the enum without a prose entry is a `KeyError` on
        the verdict path, and mypy cannot see it because the mapping is typed by
        the enum rather than by its members. This is the tripwire.
        """
        from pakunoda.arch.base import describe_capability_gaps

        rendered = describe_capability_gaps({Capability.KERNEL_IMAGE_WINDOW})
        assert len(rendered) == 1
        assert "kernel-image window" in rendered[0]


class TestAArch64Arch:
    def test_properties(self) -> None:
        arch = AArch64Arch()
        assert arch.name == "aarch64"
        assert arch.pointer_size == 8
        assert arch.endianness == Endianness.LITTLE

    def test_btf_magic_bytes(self) -> None:
        arch = AArch64Arch()
        assert arch.btf_magic_bytes() == b"\x9f\xeb"

    def test_multiple_scan_regions(self) -> None:
        arch = AArch64Arch()
        assert len(arch.btf_scan_regions) >= 3

    def test_btf_regions_span_all_mapped_memory(self) -> None:
        """The SoC DRAM windows order the BTF sweep; they no longer bound it.

        Measured on `ubuntu-24.04-arm64_6.8.0-106-generic_lime`, whose DRAM is
        [0x40000000, 0xc0000000), the three windows covered 25.07 % of the
        readable bytes -- half of the 49.86 % the naive `ScanRegion(0,
        len(dump))` fallback they displaced managed. 0xb10ede38 is that image's
        live kernel image, above every window.
        """
        regions = AArch64Arch().btf_scan_regions
        assert any(r.start <= 0xB10E_DE38 < r.end for r in regions)

    def test_btf_regions_keep_the_narrow_windows_ahead_of_the_catch_all(
        self,
    ) -> None:
        """Knowledge retained as ordering: `scan_pattern` visits regions in order.

        A vmlinux BTF at a conventional DRAM base must still be reached in the
        first 512 MB scanned, not after a terabyte-wide region has been walked.
        Stated as a property rather than as the window table, so adding an SoC
        base -- Apple's 0x800000000, say -- is not an ordering regression.
        Containment rather than mere width: a last region that were only *large*
        would satisfy a size comparison while still leaving one of the windows
        outside it, which is the shape of the defect this replaced.
        """
        *windows, catch_all = AArch64Arch().btf_scan_regions
        assert windows, "the SoC DRAM knowledge must not be dropped"
        assert all(
            catch_all.start <= window.start and window.end <= catch_all.end
            for window in windows
        )
        assert all(
            window.end - window.start < catch_all.end - catch_all.start
            for window in windows
        )

    def test_kallsyms_regions_span_all_mapped_memory(self) -> None:
        """The scan loop intersects with the dump's own physical ranges.

        Reusing the three 256 MB btf_scan_regions covered 512 MB of
        ubuntu-24.04-arm64's 1989 MB of DRAM and missed the live table at
        physical ~0xb10ede38.
        """
        regions = AArch64Arch().kallsyms_scan_regions
        assert any(r.start <= 0xB10E_DE38 < r.end for r in regions)

    def test_inapplicable_required_symbols_is_a_subset_of_the_required_tuple(
        self,
    ) -> None:
        """A name excused but never required would be a silent typo.

        `inapplicable_required_symbols` only means something in relation to
        `VOL3_REQUIRED_SYMBOLS`: every name in it must also be a name Vol3
        actually asks for, or the exclusion is excusing nothing and hiding a
        misspelling.
        """
        from pakunoda.core.constants import VOL3_REQUIRED_SYMBOLS

        assert AArch64Arch().inapplicable_required_symbols <= set(
            VOL3_REQUIRED_SYMBOLS
        )

    def test_inapplicable_required_symbols_is_exactly_these_six(self) -> None:
        """A hardcoded literal, deliberately not derived from the property.

        Every sibling test in this class reads `inapplicable_required_symbols`
        back from itself -- the subset test above, and
        `_ARM64_COMPLETE_PRESENT` in `test_constants.py` -- so none of them
        would notice if the property silently swapped one excused name for
        another `VOL3_REQUIRED_SYMBOLS` name: the subset relation and the
        self-referential consistency would both still hold. This test's only
        job is to make that swap a deliberate, visible diff instead of a
        silent one, so it pins the literal set rather than re-deriving it.

        The six were measured on the three ARM64 corpus dumps with complete
        kallsyms (fedora-40-aarch64, ubuntu-22.04-arm64, ubuntu-24.04-arm64).
        `swapper_pg_dir` is deliberately absent: ARM64 answers the DTB
        question with `swapper_pg_dir` itself (roadmap R31), so excusing the
        x86 top-level-page-table pair here must not also excuse it.
        """
        assert AArch64Arch().inapplicable_required_symbols == frozenset(
            {
                "idt_table",
                "page_offset_base",
                "vmalloc_base",
                "vmemmap_base",
                "init_top_pgt",
                "init_level4_pgt",
            }
        )

    def test_x86_64_arch_declares_no_exclusions(self) -> None:
        """X86_64Arch relies on the base class default: it genuinely needs all six.

        The base default (empty frozenset) is what makes an architecture
        that has not declared exclusions require everything, so this pins
        that X86_64Arch was deliberately left un-overridden rather than
        accidentally so.
        """
        assert X86_64Arch().inapplicable_required_symbols == frozenset()


class TestRequiredSymbolAliases:
    """The complement of `inapplicable_required_symbols`, and not a variant of it.

    That set *excuses* a gap. This mapping *closes* one: the target is a
    genuine requirement whose value is another symbol's value because the
    kernel defines it that way. Confusing the two is the failure these tests
    exist to make visible, in both directions -- x86_64 must supply
    `swapper_pg_dir` rather than excuse it, and ARM64 must do neither.
    """

    def test_x86_64_aliases_swapper_pg_dir_to_both_spellings_in_order(self) -> None:
        """`#define swapper_pg_dir init_top_pgt`, with the 4.13 rename behind it.

        A hardcoded literal rather than a re-read of the property, for the
        reason the sibling `inapplicable_required_symbols` test states: a
        silent reordering of the tuple changes which kernel release the
        profile describes, and nothing self-referential would notice.

        The tuple equality pins the order too, which is the load-bearing half:
        `init_top_pgt` first because it is the modern spelling, and the two
        never coexist, so "first present wins" selects a version rather than
        breaking a tie.
        """
        assert X86_64Arch().required_symbol_aliases == {
            "swapper_pg_dir": ("init_top_pgt", "init_level4_pgt")
        }

    def test_aarch64_declares_none(self) -> None:
        """ARM64's `swapper_pg_dir` is a real, separately linked symbol: all
        four ARM64 corpus profiles carry it and the ARM64 Vol3 fork reads it
        directly for TTBR1, so aliasing it would publish a value under a name
        that already has a different one."""
        assert AArch64Arch().required_symbol_aliases == {}

    def test_the_base_default_is_empty(self) -> None:
        """An architecture that has declared nothing aliases nothing -- which
        is the absence of a declaration, never a measurement that no such
        symbol exists."""
        arch = get_arch("mips32")
        assert arch is not None
        assert arch.required_symbol_aliases == {}

    def test_the_default_cannot_be_mutated_by_a_caller(self) -> None:
        """A property that handed out a plain dict would acquire an entry from
        one caller and surprise the next, since every stage of the pipeline
        reads these declarations."""
        aliases = AArch64Arch().required_symbol_aliases
        with pytest.raises(TypeError):
            aliases["swapper_pg_dir"] = ("init_top_pgt",)  # type: ignore[index]

    def test_every_alias_source_and_target_is_a_required_symbol(self) -> None:
        """An alias whose target Vol3 never asks for closes no gap, and one
        whose source is not in the required tuple can never be recovered to
        fill it -- either way the entry is a typo dressed as a declaration."""
        from pakunoda.core.constants import VOL3_REQUIRED_SYMBOLS

        required = set(VOL3_REQUIRED_SYMBOLS)
        for arch in DISTINCT_ARCHS:
            for target, sources in arch.required_symbol_aliases.items():
                assert target in required, (arch.name, target)
                assert set(sources) <= required, (arch.name, target)

    def test_no_architecture_both_excuses_and_aliases_the_same_name(self) -> None:
        """Excusing says "there is no such symbol"; aliasing says "here is its
        value". A name in both would assert both at once."""
        for arch in DISTINCT_ARCHS:
            overlap = arch.inapplicable_required_symbols & set(
                arch.required_symbol_aliases
            )
            assert overlap == frozenset(), (arch.name, overlap)


class TestAArch64KaslrShift:
    """Pins the ARM64 KASLR-shift defect that mis-based four profiles.

    Every value here is measured from the corpus: all twelve x86_64 dumps agreed
    with dwarf2json exactly, while all four ARM64 dumps did not, in three
    distinct ways.
    """

    #: KIMAGE_VADDR moved between releases; the two candidates are this far apart,
    #: which is what made the old first-match-wins candidate order decisive.
    CANDIDATE_GAP = 0x7800_0000

    def test_candidate_gap_is_the_observed_error(self) -> None:
        lo, hi = AArch64Arch._KIMAGE_VADDR_CANDIDATES
        assert hi - lo == self.CANDIDATE_GAP

    def test_zero_kaslr_post_6_6_kernel_is_not_read_as_a_shifted_pre_6_6_one(
        self,
    ) -> None:
        """fedora-40 6.8.5 and ubuntu-24.04 6.8.0, both aarch64.

        `_text` is exactly the post-6.6 KIMAGE_VADDR, so the true shift is zero.
        Against the pre-6.6 candidate the same address yields 0x78000000, which
        is positive and 2 MiB-aligned; accepting that first shifted every symbol
        in both profiles down by 0x78000000, putting swapper_pg_dir outside the
        kernel image window entirely.
        """
        arch = AArch64Arch()
        assert arch.compute_kaslr_shift({"_text": 0xFFFF_8000_8000_0000}) == 0

    def test_64k_aligned_shift_is_accepted(self) -> None:
        """ubuntu-22.04 5.15 arm64, real KASLR offset 0x180000.

        Rejected by the base class's 2 MiB alignment test, which fell through to
        a shift of zero and left the whole profile at its runtime addresses.
        """
        arch = AArch64Arch()
        assert arch.compute_kaslr_shift({"_text": 0xFFFF_8000_0818_0000}) == 0x18_0000

    def test_segment_align_granularity_only_narrows_arm64(self) -> None:
        """64 KiB on arm64; x86_64 keeps the 2 MiB default."""
        assert AArch64Arch().kaslr_alignment == 0x1_0000
        assert X86_64Arch().kaslr_alignment == 2 * 1024 * 1024

    def test_smallest_shift_wins_when_both_candidates_are_plausible(self) -> None:
        """A KASLRed post-6.6 kernel is plausible under both link bases.

        The pre-6.6 reading implies a ~1.9 GB displacement, the post-6.6 reading
        0x180000. Measured ARM64 offsets are three orders of magnitude below the
        candidate gap, so the smaller reading is the right one.
        """
        arch = AArch64Arch()
        assert arch.compute_kaslr_shift({"_text": 0xFFFF_8000_8018_0000}) == 0x18_0000

    def test_pre_6_6_kernel_with_real_kaslr(self) -> None:
        """debian-12 6.1 arm64's true offset, 0x40000 — also not 2 MiB-aligned."""
        arch = AArch64Arch()
        assert arch.compute_kaslr_shift({"_text": 0xFFFF_8000_0804_0000}) == 0x4_0000

    def test_stext_fallback_when_text_is_absent(self) -> None:
        """CONFIG_KALLSYMS_ALL=n omits `_text`; `_stext` is still present."""
        arch = AArch64Arch()
        shift = arch.compute_kaslr_shift({"_stext": 0xFFFF_8000_0801_0000})
        assert shift == 0

    def test_text_is_preferred_over_stext(self) -> None:
        arch = AArch64Arch()
        shift = arch.compute_kaslr_shift(
            {"_text": 0xFFFF_8000_0804_0000, "_stext": 0xFFFF_8000_9999_0000}
        )
        assert shift == 0x4_0000

    def test_unaligned_address_yields_no_shift(self) -> None:
        arch = AArch64Arch()
        assert arch.compute_kaslr_shift({"_text": 0xFFFF_8000_0800_1234}) == 0

    def test_address_below_every_candidate_yields_no_shift(self) -> None:
        """A negative shift is not a KASLR offset; never return one."""
        arch = AArch64Arch()
        assert arch.compute_kaslr_shift({"_text": 0xFFFF_8000_0000_0000}) == 0

    def test_no_text_symbols_yields_no_shift(self) -> None:
        arch = AArch64Arch()
        assert arch.compute_kaslr_shift({"init_task": 0xFFFF_8000_8100_0000}) == 0

    def test_shift_is_never_negative(self) -> None:
        arch = AArch64Arch()
        for text in (0x0, 0xFFFF_0000_0000_0000, 0xFFFF_8000_07FF_0000):
            assert arch.compute_kaslr_shift({"_text": text}) >= 0


class TestAArch64KaslrReading:
    """`resolve_kaslr` must separate the four outcomes a bare 0 conflated.

    `_smallest_plausible_shift` used to return 0 for a genuine no-KASLR kernel,
    for an address below both candidates, and for a misaligned address, while
    `compute_kaslr_shift` returned 0 for a fourth reason -- neither `_text` nor
    `_stext` present. Nothing downstream could tell "no shift" from "no answer".
    """

    PRE_6_6_BASE = 0xFFFF_8000_0800_0000
    POST_6_6_BASE = 0xFFFF_8000_8000_0000

    def test_no_kaslr_reports_zero_shift_and_its_base(self) -> None:
        arch = AArch64Arch()
        assert arch._smallest_plausible_shift(self.POST_6_6_BASE) == (
            0, self.POST_6_6_BASE
        )

    def test_real_shift_reports_shift_and_base(self) -> None:
        """ubuntu-22.04 5.15 arm64, measured offset 0x180000."""
        arch = AArch64Arch()
        assert arch._smallest_plausible_shift(0xFFFF_8000_0818_0000) == (
            0x18_0000, self.PRE_6_6_BASE
        )

    def test_address_below_every_candidate_is_no_answer_not_zero(self) -> None:
        arch = AArch64Arch()
        assert arch._smallest_plausible_shift(0xFFFF_8000_0000_0000) is None

    def test_misaligned_address_is_no_answer_not_zero(self) -> None:
        arch = AArch64Arch()
        assert arch._smallest_plausible_shift(0xFFFF_8000_0800_1234) is None

    def test_missing_text_symbols_is_no_answer(self) -> None:
        arch = AArch64Arch()
        assert arch.resolve_kaslr({"init_task": 0xFFFF_8000_8100_0000}) is None

    def test_compute_kaslr_shift_still_returns_an_int(self) -> None:
        """Callers and test doubles depend on the int contract."""
        arch = AArch64Arch()
        for symbols in (
            {"_text": self.POST_6_6_BASE},
            {"_text": 0xFFFF_8000_0000_0000},
            {"init_task": 0xFFFF_8000_8100_0000},
        ):
            assert isinstance(arch.compute_kaslr_shift(symbols), int)

    def test_x86_64_no_kaslr_is_distinguishable_from_no_answer(self) -> None:
        arch = X86_64Arch()
        assert arch.resolve_kaslr({"_stext": arch.default_stext}) == (
            0, arch.default_stext
        )
        assert arch.resolve_kaslr({"init_task": 0xFFFF_FFFF_8100_0000}) is None


class TestAArch64KimageVaddrSelection:
    """The release, not declaration order, must pick the ARM64 link base.

    Both candidates are valid kernel VAs 0x78000000 apart, so every test over
    the address bits accepts both and the first-declared one always won. The
    corpus dates the `MODULES_VSIZE` growth that moves the base only to the
    6.5-6.6 era, so the gate is deliberately undecided across [6.2, 6.7].
    """

    PRE_6_6_BASE = 0xFFFF_8000_0800_0000
    POST_6_6_BASE = 0xFFFF_8000_8000_0000

    def test_debian_12_kernel_6_1_selects_the_low_base(self) -> None:
        """Measured GT `_text` on debian-12 arm64 is 0xffff800008000000."""
        arch = AArch64Arch()
        assert arch.select_kimage_vaddr_candidates("6.1.0-28-arm64") == (
            self.PRE_6_6_BASE,
        )

    def test_ubuntu_24_04_kernel_6_8_selects_the_high_base(self) -> None:
        """Measured GT `_text` on ubuntu-24.04 arm64 is 0xffff800080000000."""
        arch = AArch64Arch()
        assert arch.select_kimage_vaddr_candidates("6.8.0-106-generic") == (
            self.POST_6_6_BASE,
        )

    def test_fedora_40_kernel_6_8_5_selects_the_high_base(self) -> None:
        arch = AArch64Arch()
        assert arch.select_kimage_vaddr_candidates("6.8.5-301.fc40.aarch64") == (
            self.POST_6_6_BASE,
        )

    @pytest.mark.parametrize("version", ["6.2", "6.4.1", "6.7", "6.7.12-generic"])
    def test_ambiguous_window_fails_closed(self, version: str) -> None:
        arch = AArch64Arch()
        assert arch.select_kimage_vaddr_candidates(version) == ()

    def test_last_version_before_the_window_is_decided(self) -> None:
        arch = AArch64Arch()
        assert arch.select_kimage_vaddr_candidates("6.1.99") == (self.PRE_6_6_BASE,)

    def test_first_version_after_the_window_is_decided(self) -> None:
        arch = AArch64Arch()
        assert arch.select_kimage_vaddr_candidates("6.8") == (self.POST_6_6_BASE,)

    def test_empty_version_fails_closed(self) -> None:
        """The banner scanner writes "" -- not None -- when it finds no version."""
        arch = AArch64Arch()
        assert arch.select_kimage_vaddr_candidates("") == ()

    def test_unparseable_version_fails_closed(self) -> None:
        arch = AArch64Arch()
        assert arch.select_kimage_vaddr_candidates("not-a-version") == ()

    def test_much_older_kernel_selects_the_low_base(self) -> None:
        arch = AArch64Arch()
        assert arch.select_kimage_vaddr_candidates("5.15.0-173-generic") == (
            self.PRE_6_6_BASE,
        )

    def test_x86_64_models_no_candidates_and_selects_none(self) -> None:
        arch = X86_64Arch()
        assert arch.kimage_vaddr_candidates == ()
        assert arch.select_kimage_vaddr_candidates("6.8.0-106-generic") == ()

    def test_public_candidates_match_the_private_tuple(self) -> None:
        arch = AArch64Arch()
        assert arch.kimage_vaddr_candidates == AArch64Arch._KIMAGE_VADDR_CANDIDATES


class TestLinearMapIsWidthAware:
    """`linear_map_va_range` and `default_linear_map_base` answer per address width.

    Both used to be constants, and both were 4-level x86_64 / VA_BITS=48
    AArch64 constants. On an LA57 dump that made a genuine direct-map address
    -- one below the 4-level floor -- match no modelled region, so `regime`
    reached `MapRegime.VMALLOC` by elimination. Six of the sixteen x86_64 dumps
    in this corpus are LA57.
    """

    #: Documentation/arch/x86/x86_64/mm.rst, 5-level table: the direct map runs
    #: from `__PAGE_OFFSET_BASE_L5` for 32 PiB.
    LA57_WINDOW = (0xFF11_0000_0000_0000, 0xFF90_FFFF_FFFF_FFFF)
    #: A width x86_64 does not model, used as its "declines" case. x86_64 has no
    #: 39-bit paging at all. AArch64 *does* model 39 -- it is the Android GKI
    #: layout -- so it needs its own unmodelled width below.
    UNMODELLED_VA_BITS = 39
    #: A width AArch64 does not model: 42 is a 64 KiB-granule configuration,
    #: two levels of thirteen-bit indices, which nothing here has measured.
    AARCH64_UNMODELLED_VA_BITS = 42

    def test_the_la57_window_is_exactly_32_pib_from_the_documented_floor(self) -> None:
        """The upper bound is arithmetic, not a transcription: 32 PiB is 2**55."""
        low, high = self.LA57_WINDOW
        assert high - low + 1 == 2**55
        assert X86_64Arch().linear_map_va_range(va_bits=57) == self.LA57_WINDOW

    def test_the_two_x86_64_windows_are_disjoint(self) -> None:
        """LA57 sits 119.5 PB *below* the 4-level map, so a union would be wrong.

        `0xffff888000000000` is the 4-level direct-map default and KASAN shadow
        on a 5-level kernel. Unioning the windows would translate the latter
        with the former's formula.
        """
        arch = X86_64Arch()
        four_level = arch.linear_map_va_range(va_bits=48)
        five_level = arch.linear_map_va_range(va_bits=57)
        assert four_level is not None and five_level is not None
        assert five_level[1] < four_level[0]

    def test_x86_64_defaults_to_the_four_level_window(self) -> None:
        """An unstated width is 4-level, and the default is pinned to it."""
        arch = X86_64Arch()
        assert arch.linear_map_va_range() == arch.linear_map_va_range(va_bits=48)
        assert arch.linear_map_va_range() == (
            0xFFFF_8800_0000_0000,
            0xFFFF_C87F_FFFF_FFFF,
        )

    def test_x86_64_declines_a_width_it_does_not_model(self) -> None:
        arch = X86_64Arch()
        assert arch.linear_map_va_range(va_bits=self.UNMODELLED_VA_BITS) is None
        assert arch.default_linear_map_base(va_bits=self.UNMODELLED_VA_BITS) is None

    def test_x86_64_defaults_to_the_four_level_base(self) -> None:
        arch = X86_64Arch()
        assert arch.default_linear_map_base() == arch.default_linear_map_base(
            va_bits=48
        )
        assert arch.default_linear_map_base() == 0xFFFF_8880_0000_0000

    def test_la57_offers_a_window_but_no_default_base(self) -> None:
        """The safety crux of the change, and it must not be "improved" away.

        Every LA57 kernel is 4.14 or newer, so `CONFIG_RANDOMIZE_MEMORY` is
        always in play, and all sixteen `page_offset_base` values measured in
        this corpus differ from their link-time default. Returning
        `__PAGE_OFFSET_BASE_L5` here would be a number that is wrong on every
        dump that can reach the branch, and arithmetic cannot detect a wrong
        base. `None` means unknown, and the LINEAR regime then declines.
        """
        arch = X86_64Arch()
        assert arch.linear_map_va_range(va_bits=57) is not None
        assert arch.default_linear_map_base(va_bits=57) is None

    def test_aarch64_48_bit_answers_are_exactly_what_the_corpus_relies_on(
        self,
    ) -> None:
        """All three ARM64 corpus rows are VA_BITS=48, and none of them may move.

        `debian-12_6.1.0-28-arm64`, `fedora-40_6.8.5-301.fc40.aarch64` and
        `ubuntu-24.04-arm64_6.8.0-106-generic` all publish `NUMBER(VA_BITS)=48`
        via vmcoreinfo, so the 48-bit column is the whole measured behaviour of
        this architecture. Written as literals rather than as a comparison
        against the source's own derivation: what is pinned is the *values*, not
        that the file agrees with itself.
        """
        arch = AArch64Arch()
        assert arch.linear_map_va_range() == arch.linear_map_va_range(va_bits=48)
        assert arch.linear_map_va_range() == (
            0xFFFF_0000_0000_0000,
            0xFFFF_7FFF_FFFF_FFFF,
        )
        assert arch.default_linear_map_base() == arch.default_linear_map_base(
            va_bits=48
        )
        assert arch.default_linear_map_base() == 0xFFFF_0000_0000_0000
        fmt = arch.paging_format(va_bits=48)
        assert fmt is not None and fmt.levels == 4
        assert fmt == arch.paging_format()

    def test_aarch64_models_the_39_bit_layout(self) -> None:
        """`PAGE_OFFSET = -(1 << 39)`, `PAGE_END = -(1 << 38)`, three levels.

        The Android GKI configuration, and the reason the 48-bit gate had to
        become a table: without it a 39-bit kernel took 48-bit constants and
        every linear-map translation was 511.5 TiB out.
        """
        arch = AArch64Arch()
        assert arch.linear_map_va_range(va_bits=39) == (
            0xFFFF_FF80_0000_0000,
            0xFFFF_FFBF_FFFF_FFFF,
        )
        assert arch.default_linear_map_base(va_bits=39) == 0xFFFF_FF80_0000_0000
        fmt = arch.paging_format(va_bits=39)
        assert fmt is not None and fmt.levels == 3

    def test_the_two_aarch64_windows_are_disjoint(self) -> None:
        """The 39-bit map sits 511.5 TiB *above* the 48-bit one, so no union."""
        arch = AArch64Arch()
        wide = arch.linear_map_va_range(va_bits=48)
        narrow = arch.linear_map_va_range(va_bits=39)
        assert wide is not None and narrow is not None
        assert wide[1] < narrow[0]

    @pytest.mark.parametrize("va_bits", [36, 42, 47, 52])
    def test_aarch64_declines_every_width_outside_its_table(
        self, va_bits: int
    ) -> None:
        """The table is partial on purpose, and 52 must never be added to it.

        `ARM64_VA_BITS_52` falls back to 48 at runtime on hardware without LVA,
        so the published width and the live layout can disagree; 36, 42 and 47
        are 16 KiB- and 64 KiB-granule layouts this file does not model.
        """
        arch = AArch64Arch()
        assert arch.linear_map_va_range(va_bits=va_bits) is None
        assert arch.default_linear_map_base(va_bits=va_bits) is None
        assert arch.paging_format(va_bits=va_bits) is None

    @pytest.mark.parametrize("va_bits", [None, 48, 39])
    def test_aarch64_reports_no_capability_gaps_at_a_modelled_width(
        self, va_bits: int | None
    ) -> None:
        """Both modelled widths answer all four questions, so the set is empty.

        Deliberately unlike x86_64, which has a window but no trustworthy base
        at 57 and therefore reports `LINEAR_MAP_BASE` there. arm64 never
        randomises `PAGE_OFFSET` -- it randomises `memstart_addr`, the physical
        start -- so the same formula that licenses the 48-bit base licenses the
        39-bit one.

        The 39-bit case is the one that had to *stay* green when the image
        window became width-aware. A width-blind window would have made 39 an
        unanswerable question rather than a differently-answered one, and an
        unstated kernel release is likewise not a gap: it is answered with the
        narrowest window the candidates admit.
        """
        assert AArch64Arch().capability_gaps(va_bits=va_bits) == frozenset()

    def test_an_unmodelled_aarch64_width_reports_every_gap(self) -> None:
        """A declared gap is the correct answer; a guessed base is not.

        Four members, not three: `KERNEL_IMAGE_WINDOW` joined the enum when the
        image window became width-aware, and at a width with no `KIMAGE_VADDR`
        candidate there is no window to state either. The set is written out
        rather than compared against `frozenset(Capability)` so that adding a
        fifth capability is a visible diff here instead of a silent pass.
        """
        assert AArch64Arch().capability_gaps(
            va_bits=self.AARCH64_UNMODELLED_VA_BITS
        ) == frozenset(
            {
                Capability.PAGE_TABLE_WALK,
                Capability.LINEAR_MAP_WINDOW,
                Capability.LINEAR_MAP_BASE,
                Capability.KERNEL_IMAGE_WINDOW,
            }
        )

    @pytest.mark.parametrize("va_bits", [None, 39, 48, 52, 57])
    def test_an_architecture_that_models_no_linear_map_says_so_at_every_width(
        self, va_bits: int | None
    ) -> None:
        """MIPS32 inherits the base class, whose answer is None regardless."""
        arch = get_arch("mips32")
        assert arch is not None
        assert arch.linear_map_va_range(va_bits=va_bits) is None
        assert arch.default_linear_map_base(va_bits=va_bits) is None


class TestImageDeltaFromVmcoreinfo:
    """Each architecture reads the image ``VA - PA`` delta out of its own key.

    Every expectation here is written out rather than recomputed from the
    constant under test: a test whose answer is ``X86_64_START_KERNEL_MAP -
    phys_base`` would agree with the subtraction whichever way round it ran,
    which is precisely the bug this guards. The x86_64 literals are the ones
    measured on the ``CONFIG_KALLSYMS=n`` capture the delta exists for --
    ``NUMBER(phys_base)=5305794560``.
    """

    def test_x86_64_subtracts_the_measured_phys_base_from_start_kernel_map(
        self,
    ) -> None:
        arch = X86_64Arch()
        assert (
            arch.image_delta_from_vmcoreinfo({"phys_base": 5305794560})
            == 0xFFFF_FFFE_43C0_0000
        )

    def test_x86_64_reads_a_zero_phys_base_as_a_stated_delta(self) -> None:
        """A kernel loaded at its link address has a delta, not a missing one."""
        arch = X86_64Arch()
        assert (
            arch.image_delta_from_vmcoreinfo({"phys_base": 0})
            == 0xFFFF_FFFF_8000_0000
        )

    def test_x86_64_does_not_read_the_aarch64_key(self) -> None:
        arch = X86_64Arch()
        assert arch.image_delta_from_vmcoreinfo({"kimage_voffset": 0x1234}) is None

    def test_x86_64_says_nothing_when_the_note_says_nothing(self) -> None:
        assert X86_64Arch().image_delta_from_vmcoreinfo({}) is None

    def test_aarch64_returns_kimage_voffset_verbatim(self) -> None:
        arch = AArch64Arch()
        assert (
            arch.image_delta_from_vmcoreinfo({"kimage_voffset": 0xFFFF_7DFE_0000_0000})
            == 0xFFFF_7DFE_0000_0000
        )

    def test_aarch64_does_not_read_the_x86_64_key(self) -> None:
        arch = AArch64Arch()
        assert arch.image_delta_from_vmcoreinfo({"phys_base": 5305794560}) is None

    def test_aarch64_says_nothing_when_the_note_says_nothing(self) -> None:
        assert AArch64Arch().image_delta_from_vmcoreinfo({}) is None

    @pytest.mark.parametrize("arch", DISTINCT_ARCHS, ids=lambda a: a.name)
    def test_an_unmodelled_architecture_declines_rather_than_guesses(
        self, arch: ArchDefinition
    ) -> None:
        """Only the two architectures that publish a key may answer one."""
        answered = arch.image_delta_from_vmcoreinfo(
            {"phys_base": 5305794560, "kimage_voffset": 0xFFFF_7DFE_0000_0000}
        )
        if arch.name in {"x86_64", "aarch64"}:
            assert answered is not None
        else:
            assert answered is None


class TestImageDeltaFromPhysBase:
    """Whether a load base determines the image delta is an architectural fact.

    Same discipline as `TestImageDeltaFromVmcoreinfo`: every expectation is a
    written-out literal, never ``X86_64_START_KERNEL_MAP - phys_base``. A test
    that recomputed the subtraction would pass with the operands swapped, which
    is exactly the mistake worth guarding. The measured base is the same
    ``NUMBER(phys_base)=5305794560`` the vmcoreinfo cases use, so the two
    readers can be checked against each other below.
    """

    #: ``0xffffffff80000000 - 5305794560``.
    MEASURED_PHYS_BASE = 5305794560
    MEASURED_DELTA = 0xFFFF_FFFE_43C0_0000

    #: The canonical name of every `ArchDefinition` subclass, written out. The
    #: list doubles as a count assertion: a tenth architecture must decide this
    #: question explicitly rather than inherit a pass.
    ALL_ARCH_NAMES = [
        "aarch64",
        "arm32",
        "arm32be",
        "mips32",
        "mips32be",
        "mips64",
        "mips64be",
        "x86_32",
        "x86_64",
    ]

    def test_x86_64_subtracts_the_measured_base_from_start_kernel_map(self) -> None:
        arch = X86_64Arch()
        assert (
            arch.image_delta_from_phys_base(self.MEASURED_PHYS_BASE)
            == 0xFFFF_FFFE_43C0_0000
        )

    def test_x86_64_reads_a_zero_base_as_a_stated_delta(self) -> None:
        """Loaded at the link address is a delta of the constant, not None."""
        assert X86_64Arch().image_delta_from_phys_base(0) == 0xFFFF_FFFF_8000_0000

    def test_aarch64_declines_because_kimage_voffset_is_not_derivable(self) -> None:
        assert AArch64Arch().image_delta_from_phys_base(self.MEASURED_PHYS_BASE) is None
        assert AArch64Arch().image_delta_from_phys_base(0) is None

    def test_the_registry_holds_exactly_the_enumerated_architectures(self) -> None:
        assert sorted(arch.name for arch in DISTINCT_ARCHS) == self.ALL_ARCH_NAMES

    @pytest.mark.parametrize("name", ALL_ARCH_NAMES)
    def test_only_the_two_x86_widths_answer_a_bare_load_base(self, name: str) -> None:
        """Every architecture but the two x86 widths declines rather than guesses.

        The two answer for different reasons, which is why both literals are
        written out. x86_64 subtracts, because ``__START_KERNEL_map`` is fixed
        and the load base is what moves. x86_32 has no separate text mapping at
        all -- the image is addressed through the linear map -- so its delta is
        ``PAGE_OFFSET`` whatever the base, measured at two load bases across one
        non-zero KASLR shift (see `X86_32Arch.image_delta_from_phys_base`).
        """
        arch = get_arch(name)
        assert arch is not None
        answered = arch.image_delta_from_phys_base(self.MEASURED_PHYS_BASE)
        if name == "x86_64":
            assert answered == 0xFFFF_FFFE_43C0_0000
        elif name == "x86_32":
            assert answered == 0xC000_0000
        else:
            assert answered is None

    @pytest.mark.parametrize("name", ALL_ARCH_NAMES)
    def test_only_x86_32_fixes_its_image_delta_at_build_time(self, name: str) -> None:
        """Every port answers `fixed_image_delta`; only i386's is load-base free.

        x86_64's delta is ``__START_KERNEL_map - phys_base`` and AArch64's is
        ``kimage_voffset`` -- boot facts -- and the untested ports have
        modelled no image delta at all, so all of them decline.
        """
        arch = get_arch(name)
        assert arch is not None
        expected = 0xC000_0000 if name == "x86_32" else None
        assert arch.fixed_image_delta == expected

    def test_the_note_reader_and_the_bare_reader_agree_on_x86_64(self) -> None:
        """Pins the delegation: one subtraction serves both entry points."""
        arch = X86_64Arch()
        assert arch.image_delta_from_vmcoreinfo(
            {"phys_base": self.MEASURED_PHYS_BASE}
        ) == arch.image_delta_from_phys_base(self.MEASURED_PHYS_BASE)
        assert arch.image_delta_from_vmcoreinfo({"phys_base": 0}) == (
            arch.image_delta_from_phys_base(0)
        )


class TestArchRegistry:
    def test_get_x86_64(self) -> None:
        arch = get_arch("x86_64")
        assert arch is not None
        assert arch.name == "x86_64"

    def test_get_amd64_alias(self) -> None:
        arch = get_arch("amd64")
        assert arch is not None
        assert arch.name == "x86_64"

    def test_get_aarch64(self) -> None:
        arch = get_arch("aarch64")
        assert arch is not None
        assert arch.name == "aarch64"

    def test_get_arm64_alias(self) -> None:
        arch = get_arch("arm64")
        assert arch is not None
        assert arch.name == "aarch64"

    def test_get_mips(self) -> None:
        arch = get_arch("mips")
        assert arch is not None
        assert arch.name == "mips32"

    def test_get_unknown(self) -> None:
        assert get_arch("riscv") is None

    def test_case_insensitive(self) -> None:
        assert get_arch("X86_64") is not None
        assert get_arch("AARCH64") is not None

    def test_list_archs(self) -> None:
        archs = list_archs()
        assert "x86_64" in archs
        assert "aarch64" in archs


class TestArchDetection:
    def test_detect_x86_64_from_banner(self) -> None:
        banner = (
            "Linux version 6.1.0 (gcc (Ubuntu 12.3.0-1ubuntu1~22.04) 12.3.0, GNU ld) "
            "x86_64-linux-gnu"
        )
        arch = detect_arch_from_banner(banner)
        assert arch is not None
        assert arch.name == "x86_64"

    def test_detect_aarch64_from_banner(self) -> None:
        banner = "Linux version 6.6.30-android15-8 (Android clang version 18.0.1) aarch64-linux-gnu"
        arch = detect_arch_from_banner(banner)
        assert arch is not None
        assert arch.name == "aarch64"

    def test_detect_unknown_banner(self) -> None:
        banner = "Linux version 6.1.0 (gcc) unknown-linux"
        assert detect_arch_from_banner(banner) is None

    def test_detect_x86_64_from_debian_amd64_banner(self) -> None:
        """Debian names the flavour in the release, never 'x86_64'.

        ``cloud-amd64`` occupies whole release components, so this is read by
        the anchored `release-flavour` rule.  Its Ubuntu sibling below carries
        ``amd64`` only in a build host and is read by the unanchored rule --
        the same two spellings, but two different rules and two different
        strengths.
        """
        banner = (
            "Linux version 5.10.0-39-cloud-amd64 "
            "(debian-kernel@lists.debian.org) (gcc-10 (Debian 10.2.1-6) "
            "10.2.1 20210110) #1 SMP Debian 5.10.251-1 (2026-03-09)"
        )
        arch = detect_arch_from_banner(banner)
        assert arch is not None
        assert arch.name == "x86_64"

    def test_detect_x86_64_from_ubuntu_amd64_banner(self) -> None:
        """Ubuntu buildd hostnames carry the 'amd64' tag."""
        banner = (
            "Linux version 5.4.0-216-generic (buildd@lcy02-amd64-014) "
            "(gcc version 9.4.0 (Ubuntu 9.4.0-1ubuntu1~20.04.2)) "
            "#236-Ubuntu SMP Fri Apr 11 19:53:21 UTC 2025"
        )
        arch = detect_arch_from_banner(banner)
        assert arch is not None
        assert arch.name == "x86_64"

    def test_aarch64_wins_over_amd64_in_buildd_host(self) -> None:
        """A kernel built on an amd64 host for aarch64 still detects aarch64.

        The two are not in competition: ``aarch64`` is anchored and ``amd64``
        is not, so the build host is never consulted.
        """
        banner = (
            "Linux version 6.8.0-106-generic (buildd@bos03-amd64-013) "
            "(aarch64-linux-gnu-gcc-13 (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0) "
            "#106-Ubuntu SMP PREEMPT_DYNAMIC"
        )
        arch = detect_arch_from_banner(banner)
        assert arch is not None
        assert arch.name == "aarch64"


class TestAndroidGKI:
    def test_detect_gki(self) -> None:
        banner = "Linux version 6.6.30-android15-8-g1234abcdef (Android clang version 18.0.1)"
        result = detect_android_gki(banner)
        assert result is not None
        assert result["android_version"] == "15"
        assert result["kmi_generation"] == "8"
        assert result["gki_kernel_version"] == "6.6"
        assert result["compiler"] == "aosp_clang"

    def test_not_android(self) -> None:
        banner = "Linux version 6.1.0-21-amd64 (gcc-12)"
        assert detect_android_gki(banner) is None

    def test_gki_without_clang(self) -> None:
        banner = "Linux version 5.10.107-android12-4 (gcc)"
        result = detect_android_gki(banner)
        assert result is not None
        assert result["android_version"] == "12"
        assert "compiler" not in result


#: Every architecture in the registry, spelled out by name and answer rather
#: than derived from a deny-list. Written this way on purpose: a tenth
#: architecture cannot inherit an answer by omission, because
#: `test_every_registered_architecture_is_named_here` fails until someone adds
#: a deliberate row for it.
_DEVICE_TREE_EXPECTATIONS: dict[str, bool] = {
    "x86_64": False,
    "x86_32": False,
    "aarch64": True,
    "arm32": True,
    "arm32be": True,
    "mips32": True,
    "mips32be": True,
    "mips64": True,
    "mips64be": True,
}


class _UndeclaredArch(ArchDefinition):
    """An architecture that implements only what is abstract, declaring nothing.

    It stands in for the tenth architecture somebody adds without thinking
    about device trees, and so pins what the ABC hands such a subclass.
    """

    @property
    def name(self) -> str:
        return "undeclared"

    @property
    def pointer_size(self) -> int:
        return 8

    @property
    def endianness(self) -> Endianness:
        return Endianness.LITTLE

    @property
    def page_size(self) -> int:
        return 4096

    @property
    def btf_scan_regions(self) -> tuple[ScanRegion, ...]:
        return ()

    @property
    def kallsyms_scan_regions(self) -> tuple[ScanRegion, ...]:
        return ()

    @property
    def kernel_text_vaddr_range(self) -> tuple[int, int]:
        return (0xFFFF_0000_0000_0000, 0xFFFF_FFFF_FFFF_FFFF)


class TestBootsFromDeviceTree:
    """`ArchDefinition.boots_from_device_tree`, the capability behind the DTB gate.

    It replaced an ``arch.name in ("x86_64", "x86_32")`` deny-list inside
    `DTBScanner.can_run`, which put architecture knowledge in a scanner instead
    of in an `ArchDefinition`.
    """

    @pytest.mark.parametrize(("arch_name", "expected"), sorted(_DEVICE_TREE_EXPECTATIONS.items()))
    def test_each_architecture_declares_its_own_answer(
        self, arch_name: str, expected: bool
    ) -> None:
        assert get_arch(arch_name).boots_from_device_tree is expected

    def test_every_registered_architecture_is_named_here(self) -> None:
        """No architecture may reach the gate without an expectation written down."""
        assert {arch.name for arch in DISTINCT_ARCHS} == set(_DEVICE_TREE_EXPECTATIONS)

    def test_the_base_class_default_is_true(self) -> None:
        """Over-scanning costs a fruitless pass; under-scanning loses DRAM ranges.

        An architecture nobody remembered to declare gets the scan, so the
        failure of omission is the cheap one.
        """
        assert _UndeclaredArch().boots_from_device_tree is True

    def test_only_x86_overrides_the_default(self) -> None:
        """The two False answers are declared, not inherited from a sibling.

        The three big-endian variants subclass their little-endian
        counterparts, so an override placed on the wrong class would still
        produce the right table; this pins where the overrides actually live.
        """
        owners = {
            arch.name for arch in DISTINCT_ARCHS if "boots_from_device_tree" in type(arch).__dict__
        }
        assert owners == {"x86_64", "x86_32"}


#: `ArchDefinition.cacheline_alignment_floor`, written down per architecture.
_CACHELINE_FLOOR_EXPECTATIONS: dict[str, int] = {
    "x86_64": 64,
    "x86_32": 1,
    "aarch64": 64,
    "arm32": 1,
    "arm32be": 1,
    "mips32": 1,
    "mips32be": 1,
    "mips64": 1,
    "mips64be": 1,
}


class TestCachelineAlignmentFloor:
    """The divisor the timekeeping recovery checks ``____cacheline_aligned`` against."""

    @pytest.mark.parametrize(
        ("arch_name", "expected"), sorted(_CACHELINE_FLOOR_EXPECTATIONS.items())
    )
    def test_each_architecture_declares_its_floor(self, arch_name: str, expected: int) -> None:
        assert get_arch(arch_name).cacheline_alignment_floor == expected

    def test_every_registered_architecture_is_named_here(self) -> None:
        assert {arch.name for arch in DISTINCT_ARCHS} == set(_CACHELINE_FLOOR_EXPECTATIONS)

    def test_the_base_class_default_cannot_reject(self) -> None:
        """Every address is a multiple of 1, so an undeclared arch never refuses on it."""
        assert _UndeclaredArch().cacheline_alignment_floor == 1
