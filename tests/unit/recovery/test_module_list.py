"""Tests for recovering the ``modules`` list head by carving ``struct module``.

The recovery does the same job as the BTF-driven twin in ``data_symbols`` but
without BTF: the ``struct module`` head-region offsets come from a versioned
layout table, and the sentinel is identified as the one ring member that lands
in the kernel-image VA window rather than in vmalloc.  Two properties carry the
weight, and each has its own test class below.

First, correctness of discrimination: the head is the image-window pointer, the
modules themselves are in vmalloc, and only a ring that closes as a
doubly-linked list of readable ``struct module`` objects confirms a head.
Second, the abstention discipline: without translation for the vmalloc ring the
recovery declines with a named refusal rather than emitting a guessed address,
and it separates "nothing could be read" from "everything was read and
rejected" the way the rest of the package does.

The layout offsets in every fixture are DELIBERATELY not the ones any real
kernel uses, so a hardcoded literal in the implementation is a test failure
rather than a coincidence, and a second differently-shaped layout is exercised
too.  The physical candidate scan needs real bytes, so a ``_FakeDump`` backed by
sparse segments stands in for the image; the ring walk needs only translation
and pointer reads, so those enter through injected dict-backed callables.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.base import ArchDefinition
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.config import PakunodaConfig
from pakunoda.recovery import module_list as _module_list
from pakunoda.recovery.module_list import (
    MODULE_LIST_AMBIGUOUS_WARNING,
    MODULE_LIST_NO_CANDIDATES_WARNING,
    MODULE_LIST_NO_TRANSLATION_WARNING,
    MODULE_LIST_RING_UNCONFIRMED_WARNING,
    PROVENANCE,
    _looks_like_module_name,
    _ModuleLayout,
    recover_modules_symbol,
    resolve_module_layout,
)
from tests.conftest import (
    ARM64_39BIT_IMAGE_FLOOR,
    ARM64_FEDORA_40_MODULES_HEAD,
    image_va_floor,
)


def _install_layout(monkeypatch: pytest.MonkeyPatch, layout: _ModuleLayout) -> None:
    """Make *layout* the only layout the resolver knows, for this test.

    The public entry point resolves the ``struct module`` offsets from the
    frozen version table rather than taking them as a parameter, so a fixture
    with deliberately-non-real offsets can only reach the carve by being the
    table's sole entry.  Patching it here is what lets these tests prove no
    real offset is hardcoded while still driving the true public API -- the
    real table is exercised undisturbed in ``TestLayoutTable``.
    """
    from types import MappingProxyType

    monkeypatch.setattr(
        _module_list, "_MODULE_LAYOUTS", MappingProxyType({"0.0-999.0": layout}),
    )

#: A layout no real kernel uses, so a literal offset in the impl fails a test.
#: ``name_off`` is 24 on a real 64-bit kernel and 40 here.
_LAYOUT = _ModuleLayout(state_off=0, list_off=8, name_off=40, name_len=56)

#: A second, differently-shaped layout, to prove nothing memorised the first.
_ODD_LAYOUT = _ModuleLayout(state_off=4, list_off=16, name_off=64, name_len=48)


# ---------------------------------------------------------------------------
# A physical image the scan can carve, plus dict-backed translation for the ring
# ---------------------------------------------------------------------------


class _FakeFormat:
    def __init__(self, ranges: list[tuple[int, int]]) -> None:
        self._ranges = ranges

    def physical_ranges(self) -> list[tuple[int, int]]:
        return self._ranges


class _FakeDump:
    """Physical memory as one contiguous byte segment starting at 0.

    ``read`` returns the requested slice and raises the dump's own
    ``OutOfBoundsError`` past the end, so the scan's edge handling is
    exercised rather than stubbed away.
    """

    def __init__(self, image: bytes) -> None:
        self._image = image
        self.format = _FakeFormat([(0, len(image))])

    def read(self, phys: int, size: int) -> bytes:
        from pakunoda.errors import OutOfBoundsError

        if phys < 0 or phys + size > len(self._image):
            raise OutOfBoundsError(f"read [{phys:#x}, +{size}) outside the dump")
        return self._image[phys:phys + size]

    def read_u32(self, phys: int, endian: object) -> int:
        from pakunoda.errors import OutOfBoundsError

        if phys < 0 or phys + 4 > len(self._image):
            raise OutOfBoundsError(f"read_u32 at {phys:#x} outside the dump")
        return int(struct.unpack_from(f"{endian.value}I", self._image, phys)[0])  # type: ignore[attr-defined]


@dataclass
class _Placement:
    """Where a ``struct module`` sits, and what its ``list`` pointers hold."""

    phys: int
    next_va: int
    prev_va: int
    name: bytes = b"testmod"
    state: int = 0


class _ImageBuilder:
    """Assemble a physical image of ``struct module`` frames for a layout.

    Frames are laid out at pointer-aligned physical offsets; the builder both
    writes their bytes and records the VA->PA mapping the ring walk needs, so
    a test states placements once and gets both a dump and a translator that
    agree.
    """

    def __init__(self, arch: ArchDefinition, layout: _ModuleLayout) -> None:
        self._arch = arch
        self._layout = layout
        self._frame = max(
            layout.state_off + 4,
            layout.list_off + 2 * arch.pointer_size,
            layout.name_off + layout.name_len,
        )
        self._buf = bytearray(0)
        self._va_at_phys: dict[int, int] = {}

    def place(self, p: _Placement) -> None:
        end = p.phys + self._frame
        if end > len(self._buf):
            self._buf.extend(b"\x00" * (end - len(self._buf)))
        fmt = self._arch
        struct.pack_into(fmt.struct_format("I"), self._buf, p.phys + self._layout.state_off, p.state)
        struct.pack_into(fmt.pointer_format, self._buf, p.phys + self._layout.list_off, p.next_va)
        struct.pack_into(
            fmt.pointer_format, self._buf,
            p.phys + self._layout.list_off + fmt.pointer_size, p.prev_va,
        )
        name = p.name[:self._layout.name_len - 1]
        self._buf[p.phys + self._layout.name_off:p.phys + self._layout.name_off + len(name)] = name

    def pad_to(self, size: int) -> None:
        if size > len(self._buf):
            self._buf.extend(b"\x00" * (size - len(self._buf)))

    def dump(self) -> _FakeDump:
        return _FakeDump(bytes(self._buf))


class _Translator:
    """A VA->PA map plus a physical pointer store, both plain dicts.

    ``list`` entries on the ring are addressed by VA and translated here; the
    dump's own bytes are what ``_reads_as_module`` checks, so the two must
    agree on where each module sits -- which `_ring_world` arranges.
    """

    def __init__(self) -> None:
        self.phys_of_va: dict[int, int] = {}
        self.ptr_at_phys: dict[int, int] = {}

    def va_to_phys(self, va: int) -> int | None:
        return self.phys_of_va.get(va)

    def read_ptr(self, phys: int) -> int | None:
        return self.ptr_at_phys.get(phys)


def _recover(
    dump: _FakeDump,
    arch: ArchDefinition,
    translator: _Translator,
    *,
    va_pa_delta: int | None = None,
    va_bits: int | None = None,
    version_hint: str | None = None,
) -> tuple[int | None, str]:
    return recover_modules_symbol(
        dump,  # type: ignore[arg-type]
        arch,
        PakunodaConfig(),
        read_ptr=translator.read_ptr,
        va_to_phys=translator.va_to_phys,
        va_pa_delta=va_pa_delta,
        va_bits=va_bits,
        version_hint=version_hint,
    )


# ---------------------------------------------------------------------------
# VA windows: a module region and an image region for each architecture
# ---------------------------------------------------------------------------


def _image_va(arch: ArchDefinition) -> int:
    """A VA comfortably inside the kernel-image window, where the head lives."""
    return image_va_floor(arch) + 0x1000


def _module_va(arch: ArchDefinition) -> int:
    """A VA outside the image window, standing for vmalloc/module space.

    On both arches the image floor sits above the linear map, so an address
    one megabyte below the floor is a kernel VA that is not in the image --
    exactly the region every real ``module.list`` entry occupies.  On arm64
    the floor is now ``KIMAGE_VADDR`` rather than ``MODULES_VADDR``, so this
    address lands 1 MiB inside module space proper instead of 1 MiB below it;
    that is what the fixture always meant, and it is now literally true.
    """
    return image_va_floor(arch) - 0x10_0000


def _ring_world(
    arch: ArchDefinition,
    layout: _ModuleLayout,
    module_count: int,
    *,
    head_va: int | None = None,
    module_va_base: int | None = None,
) -> tuple[_FakeDump, _Translator, int]:
    """Build a closed module ring of *module_count* nodes through an image head.

    Returns the dump, the translator, and the head VA.  Each module's frame is
    carved into the physical image (so the scan finds it) and mapped through
    the translator by its ``list`` VA (so the ring walk reads it); the ring
    closes through a head placed in the kernel-image window.

    *head_va* and *module_va_base* default to the architecture's narrowest
    modelled window, which is what a recovery with no release in hand sees.
    A test that wants a different generation's window states both explicitly,
    because moving the head without moving the modules would put them in the
    same region and dissolve the discriminator the recovery turns on.
    """
    if head_va is None:
        head_va = _image_va(arch)
    if module_va_base is None:
        module_va_base = _module_va(arch)
    ptr_size = arch.pointer_size
    builder = _ImageBuilder(arch, layout)
    translator = _Translator()

    module_bases = [0x2000 + i * 0x1000 for i in range(module_count)]
    list_vas = [module_va_base + i * 0x1000 for i in range(module_count)]

    for i, (phys, list_va) in enumerate(zip(module_bases, list_vas, strict=True)):
        next_va = list_vas[(i + 1) % module_count] if i + 1 < module_count else head_va
        prev_va = list_vas[i - 1] if i > 0 else head_va
        builder.place(_Placement(
            phys=phys, next_va=next_va, prev_va=prev_va, name=b"mod%d" % i,
        ))
        # The list VA translates to the module's list field: phys + list_off.
        translator.phys_of_va[list_va] = phys + layout.list_off
        translator.ptr_at_phys[phys + layout.list_off] = next_va
        translator.ptr_at_phys[phys + layout.list_off + ptr_size] = prev_va

    builder.pad_to(0x2000 + module_count * 0x1000)
    dump = builder.dump()

    # The head is a ``list_head``: both its ``next`` (at head_va) and ``prev``
    # (at head_va + ptr_size) are read by VA, so both slots must translate --
    # the real walker-backed translator resolves them from one page mapping.
    head_phys = 0x100
    translator.phys_of_va[head_va] = head_phys
    translator.phys_of_va[head_va + ptr_size] = head_phys + ptr_size
    translator.ptr_at_phys[head_phys] = list_vas[0]
    translator.ptr_at_phys[head_phys + ptr_size] = list_vas[-1]
    return dump, translator, head_va


_ARCHES = [X86_64Arch(), AArch64Arch()]
_ARCH_IDS = ["x86_64", "aarch64"]


class TestHappyPath:
    """A carved candidate and a closed ring yield the image-window head VA."""

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_three_module_ring_returns_its_image_window_head(
        self, arch: ArchDefinition, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _install_layout(monkeypatch, _LAYOUT)
        dump, translator, head_va = _ring_world(arch, _LAYOUT, module_count=3)

        found, provenance = _recover(dump, arch, translator)

        assert found == head_va
        assert provenance == PROVENANCE

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_the_head_is_picked_out_from_the_module_window_pointers(
        self, arch: ArchDefinition, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The returned VA is the one ring member inside the image window.

        Every module's ``list`` field is in the module window and only the
        head is in the image, so the answer must be neither a module's list VA
        nor its physical base.
        """
        _install_layout(monkeypatch, _LAYOUT)
        dump, translator, head_va = _ring_world(arch, _LAYOUT, module_count=3)

        found, _ = _recover(dump, arch, translator)

        assert found == head_va
        assert found >= image_va_floor(arch)
        assert found not in translator.phys_of_va.values()

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_second_layout_shape_is_honoured(
        self, arch: ArchDefinition, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The odd layout moves every member; a memorised offset would miss it.

        Carving, name-gating and the ring walk all read the frame at the odd
        layout's offsets; a scan that memorised any member would place it
        wrong and never confirm the ring.
        """
        _install_layout(monkeypatch, _ODD_LAYOUT)
        dump, translator, head_va = _ring_world(arch, _ODD_LAYOUT, module_count=2)

        found, provenance = _recover(dump, arch, translator)

        assert found == head_va
        assert provenance == PROVENANCE


#: The release whose generation of the arm64 image window this fixture uses.
#: Any 6.8 release keys the same generation, so the ubuntu-24.04 string stands
#: in for the fedora-40 kernel the address below was measured on.
_POST_66_ARM64_RELEASE = "6.8.0-106-generic"

# ``ARM64_FEDORA_40_MODULES_HEAD``, imported from ``tests.conftest``, is the
# ``modules`` global head measured on fedora-40 6.8.5-301.fc40.aarch64.  A
# post-6.6 arm64 kernel grows ``MODULES_VSIZE`` from 128 MiB to 2 GiB, which
# carries ``KIMAGE_VADDR`` up with it, so this address sits 2 GiB above the base
# the pre-6.7 generation derives and fell outside the old window entirely.  It
# stays a recorded measurement rather than a computed one on purpose: a test
# that recomputed it from the same table it is meant to police would prove
# nothing.

#: A VA inside arm64 module space under either generation, well clear of both
#: the pre-6.7 window and the post-6.6 one, standing for where every real
#: ``struct module`` allocation lives.
_POST_66_ARM64_MODULE_BASE = 0xFFFF_8000_4000_0000


class TestPost66Arm64Window:
    """The release reaches the window, and a measured 6.8 head proves it.

    This is the concrete defect the release threading fixes.  Before it, the
    arm64 image window was pinned to the pre-6.7 generation at every release,
    and the head measured on a real 6.8 kernel lands 2 GiB above that window's
    top -- so ``_nominated_heads`` nominated nothing, the ring was never
    walked, and the recovery refused an answer it had all the evidence for.
    """

    def test_a_measured_6_8_head_is_recovered_when_the_release_is_given(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """With the release, the 6.8 window contains the measured head."""
        arch = AArch64Arch()
        _install_layout(monkeypatch, _LAYOUT)
        dump, translator, head_va = _ring_world(
            arch, _LAYOUT, module_count=3,
            head_va=ARM64_FEDORA_40_MODULES_HEAD,
            module_va_base=_POST_66_ARM64_MODULE_BASE,
        )

        found, provenance = _recover(
            dump, arch, translator, version_hint=_POST_66_ARM64_RELEASE
        )

        assert found == head_va == ARM64_FEDORA_40_MODULES_HEAD
        assert provenance == PROVENANCE

    def test_the_same_head_is_refused_without_the_release(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Without the release the narrowest window applies and excludes it.

        The refusal names the carved candidates rather than a translation
        failure: all three modules were found and read, and the head was
        rejected only because no release said where the image is.  Refusing is
        the right answer at that point -- an unstated generation must not be
        allowed to admit an address the architecture cannot place.
        """
        arch = AArch64Arch()
        _install_layout(monkeypatch, _LAYOUT)
        dump, translator, _head_va = _ring_world(
            arch, _LAYOUT, module_count=3,
            head_va=ARM64_FEDORA_40_MODULES_HEAD,
            module_va_base=_POST_66_ARM64_MODULE_BASE,
        )

        found, reason = _recover(dump, arch, translator)

        assert found is None
        assert reason == MODULE_LIST_RING_UNCONFIRMED_WARNING.format(3)


#: A ``modules`` head 16 MiB into the 39-bit arm64 image window, the layout an
#: Android GKI kernel runs. Offset from `tests.conftest`'s shared floor rather
#: than written out again: the floor is the measurement, this is arithmetic on
#: it. The floor itself stays a literal there rather than a call to
#: `kernel_image_va_range`, which is the function under test.
_ARM64_39BIT_MODULES_HEAD = ARM64_39BIT_IMAGE_FLOOR + 0x0100_0000

#: Module space for that same build, 1 MiB below the image floor -- a kernel VA
#: on aarch64, and outside the image window at *either* width, which is what
#: keeps the head/module discriminator intact.
_ARM64_39BIT_MODULE_BASE = ARM64_39BIT_IMAGE_FLOOR - 0x0010_0000


class TestAddressWidthWindow:
    """The address width selects the image window, exactly as the release does.

    `ArchDefinition.kernel_image_va_range` takes the width and the release as
    the two halves of one key, and until this class existed only the release
    half travelled from the pipeline.  On aarch64 that is a real capability
    loss and not a formality: a 39-bit build's image window sits
    ``0x7fc000000000`` *above* the 48-bit default -- ``0xffffffc0...`` against
    ``0xffff8000...`` -- so a width-less recovery
    measures an Android GKI head against a window it cannot possibly be in.
    """

    def test_a_39_bit_head_is_found_when_the_width_is_supplied(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        arch = AArch64Arch()
        _install_layout(monkeypatch, _LAYOUT)
        dump, translator, head_va = _ring_world(
            arch, _LAYOUT, module_count=3,
            head_va=_ARM64_39BIT_MODULES_HEAD,
            module_va_base=_ARM64_39BIT_MODULE_BASE,
        )

        found, provenance = _recover(dump, arch, translator, va_bits=39)

        assert found == head_va == _ARM64_39BIT_MODULES_HEAD
        assert provenance == PROVENANCE

    def test_the_same_head_is_refused_without_the_width(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The default width is 48, and the 39-bit head is nowhere near it.

        The refusal names the carved candidates, not a translation failure:
        all three modules were found and read, and the head was rejected only
        because the architecture was asked about the wrong address width.
        """
        arch = AArch64Arch()
        _install_layout(monkeypatch, _LAYOUT)
        dump, translator, _head_va = _ring_world(
            arch, _LAYOUT, module_count=3,
            head_va=_ARM64_39BIT_MODULES_HEAD,
            module_va_base=_ARM64_39BIT_MODULE_BASE,
        )

        found, reason = _recover(dump, arch, translator)

        assert found is None
        assert reason == MODULE_LIST_RING_UNCONFIRMED_WARNING.format(3)

    def test_a_48_bit_head_is_refused_when_39_is_supplied(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The width cuts both ways, so it is not a widening of the window."""
        arch = AArch64Arch()
        _install_layout(monkeypatch, _LAYOUT)
        dump, translator, _head_va = _ring_world(arch, _LAYOUT, module_count=3)

        found, reason = _recover(dump, arch, translator, va_bits=39)

        assert found is None
        assert reason == MODULE_LIST_RING_UNCONFIRMED_WARNING.format(3)


class TestImageWindowGate:
    """`_in_image_window` answers for the width it is given, not the default."""

    def test_a_39_bit_image_address_needs_the_39_bit_width(self) -> None:
        arch = AArch64Arch()

        assert _module_list._in_image_window(arch, _ARM64_39BIT_MODULES_HEAD, va_bits=39)
        assert not _module_list._in_image_window(arch, _ARM64_39BIT_MODULES_HEAD)

    def test_a_48_bit_image_address_is_refused_at_39_bits(self) -> None:
        arch = AArch64Arch()
        forty_eight_bit_image_va = 0xFFFF_8000_0900_0000

        assert _module_list._in_image_window(arch, forty_eight_bit_image_va)
        assert not _module_list._in_image_window(arch, forty_eight_bit_image_va, va_bits=39)


class TestAddressWidthReachesTheRingWalk:
    """The width the head was nominated under also governs the walk and the delta.

    `_nominated_heads` is not the only consumer of the image window inside this
    recovery: `_confirm_ring` refuses a ring node that lands inside it, and
    `_delta_backed_translator` applies the image delta only inside it. All
    three must be asked at one width, because a head admitted under one and
    then walked or translated under another is refused for a reason that reads
    as missing evidence rather than as the disagreement it is.
    """

    def test_a_ring_node_inside_the_39_bit_window_is_refused_at_that_width(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A ring whose nodes are image addresses is not a list of modules.

        Every node here sits inside ``[0xffffffc008000000, 0xffffffc00fffffff]``
        -- the shape a second static ``list_head`` in ``.data`` would produce,
        not a ring of vmalloc-allocated modules. Asked at 39 bits the walk sees
        that and refuses.

        The mutation this pins is `_confirm_ring` dropping the width while
        `_nominated_heads` keeps it: the head is then still nominated, the nodes
        read as ordinary vmalloc addresses against the 48-bit window, and the
        ring is *confirmed* -- measured, and this assertion is what goes red.
        Running the whole recovery without the width is **not** that mutation
        and proves nothing here: at 48 bits the head is never nominated, so the
        call declines earlier with the byte-identical message. The width's
        effect at the *call site* is pinned by
        `TestAddressWidthWindow` above, which is where that contrast lives.
        """
        arch = AArch64Arch()
        _install_layout(monkeypatch, _LAYOUT)
        dump, translator, _head_va = _ring_world(
            arch, _LAYOUT, module_count=3,
            head_va=_ARM64_39BIT_MODULES_HEAD,
            module_va_base=0xFFFF_FFC0_0A00_0000,
        )

        found, reason = _recover(dump, arch, translator, va_bits=39)

        assert found is None
        assert reason == MODULE_LIST_RING_UNCONFIRMED_WARNING.format(3)

    def test_the_image_delta_translates_a_39_bit_head_at_that_width(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No walker reaches the head, so only the width-keyed delta can.

        `_delta_backed_translator` applies the image delta to image-window VAs
        and to nothing else. At the default width a 39-bit head is not an
        image-window VA, so the delta is withheld and the head is reported
        untranslatable -- a missing walker, which is not what happened.
        """
        arch = AArch64Arch()
        _install_layout(monkeypatch, _LAYOUT)
        dump, translator, head_va = _ring_world(
            arch, _LAYOUT, module_count=3,
            head_va=_ARM64_39BIT_MODULES_HEAD,
            module_va_base=_ARM64_39BIT_MODULE_BASE,
        )
        head_phys = translator.phys_of_va.pop(head_va)  # walker cannot see the head
        delta = arch.mask_pointer(head_va) - head_phys

        found, provenance = _recover(
            dump, arch, translator, va_pa_delta=delta, va_bits=39
        )

        assert found == head_va == _ARM64_39BIT_MODULES_HEAD
        assert provenance == PROVENANCE


class TestImageDelta:
    """The head in ``.data`` is reachable by the image delta with no walker."""

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_the_head_is_read_through_the_image_delta_when_translate_declines(
        self, arch: ArchDefinition, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No walker translates the head VA, but the image delta does.

        The head lives in the kernel image, so a kernel-image delta reaches it
        even when the injected ``va_to_phys`` (which stands for a walker the
        no-BTF branch lacks) answers None for it.  The ring nodes still need
        the walker-backed translator; only the head uses the delta.
        """
        _install_layout(monkeypatch, _LAYOUT)
        dump, translator, head_va = _ring_world(arch, _LAYOUT, module_count=3)
        head_phys = translator.phys_of_va.pop(head_va)  # walker cannot see the head
        delta = arch.mask_pointer(head_va) - head_phys

        found, provenance = _recover(dump, arch, translator, va_pa_delta=delta)

        assert found == head_va
        assert provenance == PROVENANCE


class TestAbstention:
    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_no_candidates_is_an_absence(self, arch: ArchDefinition) -> None:
        """An all-zero image carves nothing: state passes, the name never does."""
        dump = _FakeDump(b"\x00" * 0x10000)
        found, refusal = _recover(dump, arch, _Translator())

        assert found is None
        assert refusal is MODULE_LIST_NO_CANDIDATES_WARNING

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_garbage_name_is_not_a_candidate(
        self, arch: ArchDefinition, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """State in range but the name is non-identifier bytes: not a module."""
        _install_layout(monkeypatch, _LAYOUT)
        builder = _ImageBuilder(arch, _LAYOUT)
        builder.place(_Placement(
            phys=0x2000,
            next_va=_image_va(arch),
            prev_va=_image_va(arch),
            name=b"\x01\x02\x03\xff",
            state=0,
        ))
        builder.pad_to(0x8000)
        found, refusal = _recover(builder.dump(), arch, _Translator())

        assert found is None
        assert refusal is MODULE_LIST_NO_CANDIDATES_WARNING

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_no_translation_for_the_ring_declines_named(
        self, arch: ArchDefinition, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A candidate nominates an image head, but the ring is untranslatable.

        The modules are carved and nominate a head in the image window, yet no
        injected translation reaches their vmalloc ``list`` fields -- the
        no-BTF-without-a-walker case.  It declines with the translation refusal,
        never a guessed head.
        """
        _install_layout(monkeypatch, _LAYOUT)
        dump, translator, head_va = _ring_world(arch, _LAYOUT, module_count=3)
        translator.phys_of_va.clear()  # the walker reaches nothing on the ring
        translator.ptr_at_phys.clear()

        found, refusal = _recover(dump, arch, translator)

        assert found is None
        assert refusal == MODULE_LIST_NO_TRANSLATION_WARNING.format(3)

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_ring_that_does_not_round_trip_declines_named(
        self, arch: ArchDefinition, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Translation works, but ``prev`` does not point back: unconfirmed.

        The first module's ``prev`` is corrupted so the doubly-linked
        round-trip fails.  The memory was read and the ring did not close as a
        module list, which is a different finding from "could not read", so the
        refusal is the unconfirmed one.
        """
        _install_layout(monkeypatch, _LAYOUT)
        dump, translator, head_va = _ring_world(arch, _LAYOUT, module_count=3)
        # Corrupt the first node's prev so it no longer points at the head.
        first_list_phys = translator.phys_of_va[_module_va(arch)]
        translator.ptr_at_phys[first_list_phys + arch.pointer_size] = _module_va(arch)

        found, refusal = _recover(dump, arch, translator)

        assert found is None
        assert refusal == MODULE_LIST_RING_UNCONFIRMED_WARNING.format(3)

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_an_empty_ring_is_not_confirmed(
        self, arch: ArchDefinition, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A head whose ring holds no modules proves nothing about the head.

        Every static ``list_head`` in ``.data`` heads a consistent empty ring,
        so an empty one must not be accepted as the module list.
        """
        _install_layout(monkeypatch, _LAYOUT)
        arch_ = arch
        head_va = _image_va(arch_)
        builder = _ImageBuilder(arch_, _LAYOUT)
        # One module whose list points at the head, but the head points at
        # itself (empty ring) rather than at the module.
        builder.place(_Placement(
            phys=0x2000, next_va=head_va, prev_va=head_va, name=b"lonely",
        ))
        builder.pad_to(0x8000)
        translator = _Translator()
        head_phys = 0x100
        translator.phys_of_va[head_va] = head_phys
        translator.phys_of_va[head_va + arch_.pointer_size] = head_phys + arch_.pointer_size
        translator.ptr_at_phys[head_phys] = head_va  # next == head: empty
        translator.ptr_at_phys[head_phys + arch_.pointer_size] = head_va

        found, refusal = _recover(builder.dump(), arch_, translator)

        assert found is None
        assert refusal == MODULE_LIST_RING_UNCONFIRMED_WARNING.format(1)


class TestModuleNameRule:
    """The name gate, restated here from the BTF-driven twin's private rule."""

    @pytest.mark.parametrize("name", [b"ext4", b"nf_tables", b"_underscore", b"a"])
    def test_plausible_names_pass(self, name: bytes) -> None:
        assert _looks_like_module_name(name + b"\x00")

    @pytest.mark.parametrize(
        "raw",
        [
            b"\x00rest",          # empty before the NUL
            b"9leading_digit\x00",  # first byte a digit
            b"has space\x00",     # space is not an identifier byte
            b"noterminator",       # never NUL-terminated within the field
            b"\xff\xfe\x00",       # non-ASCII bytes
        ],
    )
    def test_garbage_names_fail(self, raw: bytes) -> None:
        assert not _looks_like_module_name(raw)


class TestLayoutTable:
    """The versioned layout table is data, and the resolver selects from it."""

    def test_no_hint_gives_the_modern_default(self) -> None:
        layout = resolve_module_layout(None)
        assert layout.name_len == 56
        assert layout.state_off == 0

    def test_a_version_hint_in_range_resolves(self) -> None:
        assert resolve_module_layout("6.8.0-106-generic").name_len == 56

    def test_an_unparsable_hint_falls_back_to_default(self) -> None:
        assert resolve_module_layout("not-a-version") == resolve_module_layout(None)

    def test_an_out_of_range_hint_falls_back_to_default(self) -> None:
        # No table row covers a 99.x kernel, so the default answers.
        assert resolve_module_layout("99.1") == resolve_module_layout(None)


def _two_ring_world(
    arch: ArchDefinition, layout: _ModuleLayout
) -> tuple[_FakeDump, _Translator, tuple[int, int]]:
    """Two independent closed rings, each through its own image-window head.

    Each head is nominated twice (by its ring's two neighbours) and each ring
    confirms, so the recovery sees two equally-valid heads -- the ambiguous case
    it must decline rather than arbitrarily pick between.
    """
    ptr_size = arch.pointer_size
    builder = _ImageBuilder(arch, layout)
    translator = _Translator()
    heads = (image_va_floor(arch) + 0x1000, image_va_floor(arch) + 0x2000)
    head_phys = (0x100, 0x200)
    module_va_base = image_va_floor(arch) - 0x10_0000

    for ring, (head_va, hphys) in enumerate(zip(heads, head_phys, strict=True)):
        bases = [0x2000 + (ring * 3 + i) * 0x1000 for i in range(3)]
        list_vas = [module_va_base + (ring * 3 + i) * 0x1000 for i in range(3)]
        for i, (phys, list_va) in enumerate(zip(bases, list_vas, strict=True)):
            next_va = list_vas[i + 1] if i + 1 < 3 else head_va
            prev_va = list_vas[i - 1] if i > 0 else head_va
            builder.place(_Placement(
                phys=phys, next_va=next_va, prev_va=prev_va, name=b"r%dm%d" % (ring, i),
            ))
            translator.phys_of_va[list_va] = phys + layout.list_off
            translator.ptr_at_phys[phys + layout.list_off] = next_va
            translator.ptr_at_phys[phys + layout.list_off + ptr_size] = prev_va
        translator.phys_of_va[head_va] = hphys
        translator.phys_of_va[head_va + ptr_size] = hphys + ptr_size
        translator.ptr_at_phys[hphys] = list_vas[0]
        translator.ptr_at_phys[hphys + ptr_size] = list_vas[-1]

    builder.pad_to(0x2000 + 6 * 0x1000)
    return builder.dump(), translator, heads


class TestAmbiguity:
    """Two equally-valid confirmed heads are declined, not arbitrarily chosen."""

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_two_confirmed_rings_decline_as_ambiguous(
        self, arch: ArchDefinition, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _install_layout(monkeypatch, _LAYOUT)
        dump, translator, _heads = _two_ring_world(arch, _LAYOUT)

        found, reason = _recover(dump, arch, translator)

        assert found is None
        assert reason == MODULE_LIST_AMBIGUOUS_WARNING.format(2)
