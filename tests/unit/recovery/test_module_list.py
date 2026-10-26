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
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.config import PakunodaConfig
from pakunoda.recovery import module_list as _module_list
from pakunoda.recovery.module_list import (
    MODULE_LIST_AMBIGUOUS_WARNING,
    MODULE_LIST_NO_CANDIDATES_WARNING,
    MODULE_LIST_NO_TRANSLATION_WARNING,
    MODULE_LIST_RING_UNCONFIRMED_WARNING,
    MODULE_LIST_UNKNOWN_LAYOUT_WARNING,
    PROVENANCE,
    _confirm_ring,
    _looks_like_module_name,
    _ModuleLayout,
    _reads_as_module,
    _RingVerdict,
    _scan_module_candidates,
    recover_modules_symbol,
    resolve_module_layout,
)
from tests.conftest import (
    ARM64_39BIT_IMAGE_FLOOR,
    ARM64_FEDORA_40_MODULES_HEAD,
    image_va_floor,
)

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition


def _install_layout(monkeypatch: pytest.MonkeyPatch, layout: _ModuleLayout) -> None:
    """Make *layout* the only layout the resolver knows, for this test.

    The public entry point resolves the ``struct module`` offsets from the
    frozen version table rather than taking them as a parameter, so a fixture
    with deliberately-non-real offsets can only reach the carve by being the
    table's sole entry.  Patching it here is what lets these tests prove no
    real offset is hardcoded while still driving the true public API -- the
    real table is exercised undisturbed in ``TestLayoutTable``.

    The table is keyed on ``(version-range label, pointer size)``, so *layout*
    is installed under every width these tests use and under both an
    any-version label and the default one.  The default label is what a
    ``version_hint=None`` run falls back to, so omitting it would make every
    hint-less test decline for want of a layout rather than exercise the carve.
    """
    from types import MappingProxyType

    monkeypatch.setattr(
        _module_list,
        "_MODULE_LAYOUTS",
        MappingProxyType(
            {
                (label, width): layout
                for label in ("0.0-999.0", _module_list._DEFAULT_LAYOUT_LABEL)
                for width in (4, 8)
            }
        ),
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
        return self._image[phys : phys + size]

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
        struct.pack_into(
            fmt.struct_format("I"), self._buf, p.phys + self._layout.state_off, p.state
        )
        struct.pack_into(fmt.pointer_format, self._buf, p.phys + self._layout.list_off, p.next_va)
        struct.pack_into(
            fmt.pointer_format,
            self._buf,
            p.phys + self._layout.list_off + fmt.pointer_size,
            p.prev_va,
        )
        name = p.name[: self._layout.name_len - 1]
        self._buf[p.phys + self._layout.name_off : p.phys + self._layout.name_off + len(name)] = (
            name
        )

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
        builder.place(
            _Placement(
                phys=phys,
                next_va=next_va,
                prev_va=prev_va,
                name=b"mod%d" % i,
            )
        )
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
            arch,
            _LAYOUT,
            module_count=3,
            head_va=ARM64_FEDORA_40_MODULES_HEAD,
            module_va_base=_POST_66_ARM64_MODULE_BASE,
        )

        found, provenance = _recover(dump, arch, translator, version_hint=_POST_66_ARM64_RELEASE)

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
            arch,
            _LAYOUT,
            module_count=3,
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
            arch,
            _LAYOUT,
            module_count=3,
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
            arch,
            _LAYOUT,
            module_count=3,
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
            arch,
            _LAYOUT,
            module_count=3,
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
            arch,
            _LAYOUT,
            module_count=3,
            head_va=_ARM64_39BIT_MODULES_HEAD,
            module_va_base=_ARM64_39BIT_MODULE_BASE,
        )
        head_phys = translator.phys_of_va.pop(head_va)  # walker cannot see the head
        delta = arch.mask_pointer(head_va) - head_phys

        found, provenance = _recover(dump, arch, translator, va_pa_delta=delta, va_bits=39)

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
        builder.place(
            _Placement(
                phys=0x2000,
                next_va=_image_va(arch),
                prev_va=_image_va(arch),
                name=b"\x01\x02\x03\xff",
                state=0,
            )
        )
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
        builder.place(
            _Placement(
                phys=0x2000,
                next_va=head_va,
                prev_va=head_va,
                name=b"lonely",
            )
        )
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
            b"\x00rest",  # empty before the NUL
            b"9leading_digit\x00",  # first byte a digit
            b"has space\x00",  # space is not an identifier byte
            b"noterminator",  # never NUL-terminated within the field
            b"\xff\xfe\x00",  # non-ASCII bytes
        ],
    )
    def test_garbage_names_fail(self, raw: bytes) -> None:
        assert not _looks_like_module_name(raw)


class TestLayoutTable:
    """The versioned layout table is data, and the resolver selects from it."""

    def test_no_hint_gives_the_modern_default(self) -> None:
        layout = resolve_module_layout(None, pointer_size=8)
        assert layout is not None
        assert layout.name_len == 56
        assert layout.state_off == 0

    def test_a_version_hint_in_range_resolves(self) -> None:
        layout = resolve_module_layout("6.8.0-106-generic", pointer_size=8)
        assert layout is not None
        assert layout.name_len == 56

    def test_an_unparsable_hint_falls_back_to_default(self) -> None:
        assert resolve_module_layout("not-a-version", pointer_size=8) == resolve_module_layout(
            None, pointer_size=8
        )

    def test_an_out_of_range_hint_falls_back_to_default(self) -> None:
        # No table row covers a 99.x kernel, so the default answers.
        assert resolve_module_layout("99.1", pointer_size=8) == resolve_module_layout(
            None, pointer_size=8
        )


class TestLayoutTableIsKeyedOnPointerWidth:
    """The width is half the key, and the half that cannot fall back.

    The i386 row is not a guess: it is the ``struct module`` head region as
    read out of two real Volatility 2 ``module.dwarf`` files twelve years
    apart -- Debian 2.6.26 i386 and Debian 4.19 i686 -- both of which report
    ``state`` at 0, ``list`` at 4 and ``name`` at 12, with ``name`` running
    the 60 bytes to ``mkobj`` at 72.  Before the key carried the width, a
    32-bit dump silently received the LP64 row and read ``name`` 12 bytes past
    where it lives.
    """

    def test_a_32_bit_dump_gets_the_i386_row(self) -> None:
        layout = resolve_module_layout("4.19.0-12-686", pointer_size=4)
        assert layout == _ModuleLayout(state_off=0, list_off=4, name_off=12, name_len=60)

    def test_a_32_bit_dump_with_no_hint_gets_the_i386_row(self) -> None:
        assert resolve_module_layout(None, pointer_size=4) == resolve_module_layout(
            "2.6.26-2-686", pointer_size=4
        )

    def test_the_two_widths_do_not_share_a_row(self) -> None:
        wide = resolve_module_layout(None, pointer_size=8)
        narrow = resolve_module_layout(None, pointer_size=4)
        assert wide is not None and narrow is not None
        assert wide != narrow
        # Every member past ``state`` moves, and ``name_len`` moves the other way.
        assert (wide.list_off, wide.name_off, wide.name_len) == (8, 24, 56)
        assert (narrow.list_off, narrow.name_off, narrow.name_len) == (4, 12, 60)
        assert wide.state_off == narrow.state_off == 0

    @pytest.mark.parametrize("pointer_size", [2, 6, 16])
    def test_an_unknown_width_declines_rather_than_substituting(self, pointer_size: int) -> None:
        # Unlike an unmatched version, an unmatched width has no default: the
        # offsets differ at every member past ``state``, so another row is
        # wrong rather than merely coarse.
        assert resolve_module_layout(None, pointer_size=pointer_size) is None
        assert resolve_module_layout("6.8", pointer_size=pointer_size) is None


class TestI386RowMatchesTheDwarfGroundTruth:
    """The 32-bit row is checked against the donor files it was read from.

    Both Volatility 2 ``module.dwarf`` fixtures in the tree are ILP32 kernels
    twelve years apart, and both are ground truth for ``struct module``.  This
    class is the reason the row is data rather than arithmetic: it pins the
    table to a measurement that can be re-taken, so a future edit that
    "simplifies" the offsets into a formula fails here.
    """

    @pytest.mark.parametrize(
        ("fixture", "expected_sizeof"),
        [("debian_2_6_26_i386.dwarf", 576), ("debian_4_19_i686.dwarf", 512)],
    )
    def test_the_dwarf_reports_the_table_s_offsets(
        self, fixture: str, expected_sizeof: int
    ) -> None:
        from pathlib import Path

        from pakunoda.recovery.dwarfdump_profile import load_dwarfdump

        profile = load_dwarfdump(
            Path(__file__).parent.parent.parent / "fixtures" / "dwarf" / fixture
        )
        aggregate = profile.aggregate("module")
        assert aggregate is not None
        offsets = aggregate.member_offsets
        row = resolve_module_layout(None, pointer_size=4)
        assert row is not None
        assert offsets["state"] == row.state_off
        assert offsets["list"] == row.list_off
        assert offsets["name"] == row.name_off
        # ``name`` is a char array running to the member that follows it, so
        # its length is measured as that gap rather than asserted separately.
        assert offsets["mkobj"] - offsets["name"] == row.name_len
        # Recorded to show the head region held still even though the struct
        # as a whole did not: the two builds disagree about its total size.
        assert aggregate.byte_size == expected_sizeof
        assert profile.pointer_size == 4


class TestRecoveryDeclinesOnAnUnknownWidth:
    """No layout means no sweep, and a refusal that names the architecture."""

    def test_it_refuses_before_carving_anything(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from types import MappingProxyType

        arch = X86_64Arch()
        monkeypatch.setattr(_module_list, "_MODULE_LAYOUTS", MappingProxyType({}))

        def _forbidden(*_args: object, **_kwargs: object) -> list[object]:
            raise AssertionError("the sweep must not run without a layout")

        monkeypatch.setattr(_module_list, "_scan_module_candidates", _forbidden)
        address, reason = _recover(_FakeDump([]), arch, _Translator())
        assert address is None
        assert reason == MODULE_LIST_UNKNOWN_LAYOUT_WARNING.format(arch.pointer_size)

    def test_the_refusal_blames_the_width_not_the_release(self) -> None:
        # The misattribution this replaces: the table is labelled by kernel
        # version, so an operator reading a bad result blamed the release.
        reason = MODULE_LIST_UNKNOWN_LAYOUT_WARNING.format(4)
        assert "4-byte-pointer architecture" in reason
        assert "version" not in reason and "release" not in reason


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
            builder.place(
                _Placement(
                    phys=phys,
                    next_va=next_va,
                    prev_va=prev_va,
                    name=b"r%dm%d" % (ring, i),
                )
            )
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


# ---------------------------------------------------------------------------
# The individual ring-walk verdicts, driven one refusal condition at a time
# ---------------------------------------------------------------------------


def _walk(
    dump: _FakeDump,
    arch: ArchDefinition,
    head_va: int,
    translator: _Translator,
    layout: _ModuleLayout = _LAYOUT,
) -> _RingVerdict:
    """`_confirm_ring` against a dict-backed world, with no image delta.

    The verdict is what these tests assert on, so they call the walk directly
    rather than through `recover_modules_symbol`: the public entry point folds
    every UNCONFIRMED cause into one message, which cannot tell an unreadable
    ring node apart from a node that read fine and was rejected.  The
    fixtures are the same ones the public-API tests use.
    """
    return _confirm_ring(
        dump,  # type: ignore[arg-type]
        arch,
        head_va,
        layout,
        translator.read_ptr,
        translator.va_to_phys,
    )


def _open_chain_world(
    arch: ArchDefinition, layout: _ModuleLayout, node_count: int
) -> tuple[_FakeDump, _Translator, int]:
    """A ring of *node_count* modules, laid out to outrun the walk bound.

    Structurally identical to `_ring_world` -- every node translates, reads as
    a ``struct module``, and points back at its predecessor, and the last
    node's ``next`` returns to the head -- but with the frames packed at a
    128-byte stride so a chain longer than `_MAX_RING_ENTRIES` costs a few
    hundred kilobytes rather than a few megabytes.  The nodes stay a megabyte
    below the image floor, so the walk's own image-window rejection never
    fires and the only thing that can stop it is the bound.
    """
    ptr_size = arch.pointer_size
    stride = 0x80
    head_va = _image_va(arch)
    builder = _ImageBuilder(arch, layout)
    translator = _Translator()

    bases = [0x2000 + i * stride for i in range(node_count)]
    list_vas = [_module_va(arch) + i * stride for i in range(node_count)]

    for i, (phys, list_va) in enumerate(zip(bases, list_vas, strict=True)):
        next_va = list_vas[i + 1] if i + 1 < node_count else head_va
        prev_va = list_vas[i - 1] if i > 0 else head_va
        builder.place(
            _Placement(
                phys=phys,
                next_va=next_va,
                prev_va=prev_va,
                name=b"chain",
            )
        )
        translator.phys_of_va[list_va] = phys + layout.list_off
        translator.ptr_at_phys[phys + layout.list_off] = next_va
        translator.ptr_at_phys[phys + layout.list_off + ptr_size] = prev_va

    builder.pad_to(0x2000 + node_count * stride)
    head_phys = 0x100
    translator.phys_of_va[head_va] = head_phys
    translator.phys_of_va[head_va + ptr_size] = head_phys + ptr_size
    translator.ptr_at_phys[head_phys] = list_vas[0]
    translator.ptr_at_phys[head_phys + ptr_size] = list_vas[-1]
    return builder.dump(), translator, head_va


class TestRingVerdictsAreReachedOneConditionAtATime:
    """Each ring-walk refusal is driven by its own condition, and only that one.

    `_confirm_ring` has four ways to decline past the head: a ring node that
    does not translate (UNTRANSLATABLE), a node whose bytes are not a
    ``struct module``, a node whose ``list`` pointers cannot be read, and a
    walk that never terminates within `_MAX_RING_ENTRIES`.  All but the first
    collapse into one message at the public entry point, so a regression that
    made any of them stop refusing would be invisible from the outside: the
    recovery would confirm a head it had not proved.  That is the shape of the
    defect where a decoy ``list_head`` made Volatility walk ``ftrace_events``
    and report 1,293 modules where 46 were loaded -- a confident wrong
    ``modules`` address is worse than a missing symbol.  Every test below
    asserts that the *other* conditions were not the cause, so the mapping
    from condition to verdict stays pinned rather than merely the verdict
    count.
    """

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_an_untranslatable_ring_node_is_untranslatable_not_unconfirmed(
        self, arch: ArchDefinition
    ) -> None:
        """Condition: ``to_phys(node)`` is None for a node past the head.

        The head reads fine, so the walk gets underway and then loses
        translation on the first module -- the vmalloc-without-a-walker case
        seen from inside the ring rather than at its head.  Nothing was
        disproved, so this must stay UNTRANSLATABLE: were it to degrade to
        UNCONFIRMED the caller would report "everything was read and
        rejected", telling an operator that a better translator would not
        help when it is the only thing that would.
        """
        dump, translator, head_va = _ring_world(arch, _LAYOUT, module_count=3)
        first_list_va = _module_va(arch)
        del translator.phys_of_va[first_list_va]  # only the node loses translation

        assert translator.va_to_phys(head_va) is not None  # the head still reads
        assert translator.va_to_phys(first_list_va) is None

        assert _walk(dump, arch, head_va, translator) is _RingVerdict.UNTRANSLATABLE

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_the_node_level_refusal_reaches_the_caller_as_the_translation_warning(
        self, arch: ArchDefinition, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The same condition, seen through the public entry point.

        `recover_modules_symbol` sets ``translation_blocked`` from an
        UNTRANSLATABLE verdict, so a ring that dies at its first *node* must
        produce the translation refusal, not the unconfirmed one.  Losing that
        propagation would rename a missing walker as a disproved ring.
        """
        _install_layout(monkeypatch, _LAYOUT)
        dump, translator, _head_va = _ring_world(arch, _LAYOUT, module_count=3)
        del translator.phys_of_va[_module_va(arch)]

        found, refusal = _recover(dump, arch, translator)

        assert found is None
        assert refusal == MODULE_LIST_NO_TRANSLATION_WARNING.format(3)

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_node_whose_bytes_are_not_a_module_is_unconfirmed(self, arch: ArchDefinition) -> None:
        """Condition: `_reads_as_module` rejects the node's frame.

        The first ring node is remapped onto zeroed padding inside the dump.
        It translates, so this is not the untranslatable case, and its
        ``state`` even passes (LIVE == 0) -- the name gate is what rejects it.
        A ring hop into memory that is not a ``struct module`` is precisely
        the decoy ``list_head`` walking off into unrelated kernel data, so
        this gate silently accepting is how a wrong head gets confirmed.
        """
        dump, translator, head_va = _ring_world(arch, _LAYOUT, module_count=3)
        first_list_va = _module_va(arch)
        padding_phys = 0x2800  # inside the dump, zeroed, between placed frames
        translator.phys_of_va[first_list_va] = padding_phys

        assert translator.va_to_phys(first_list_va) is not None  # not untranslatable
        assert not _reads_as_module(
            dump,  # type: ignore[arg-type]
            arch,
            padding_phys - _LAYOUT.list_off,
            _LAYOUT,
        )

        assert _walk(dump, arch, head_va, translator) is _RingVerdict.UNCONFIRMED

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_node_whose_list_pointers_cannot_be_read_is_unconfirmed(
        self, arch: ArchDefinition
    ) -> None:
        """Condition: ``read_ptr`` answers None for the node's ``list.next``.

        The node translates and its frame reads as a genuine module, so
        neither earlier refusal applies; the walk cannot continue only because
        the pointer read itself came back empty.  Treating an unreadable hop
        as a closed ring would confirm a head from a ring that was never
        walked to its end.
        """
        dump, translator, head_va = _ring_world(arch, _LAYOUT, module_count=3)
        first_list_phys = translator.phys_of_va[_module_va(arch)]
        del translator.ptr_at_phys[first_list_phys]  # 'next' becomes unreadable

        assert translator.va_to_phys(_module_va(arch)) is not None
        assert _reads_as_module(
            dump,  # type: ignore[arg-type]
            arch,
            first_list_phys - _LAYOUT.list_off,
            _LAYOUT,
        )
        assert translator.read_ptr(first_list_phys) is None

        assert _walk(dump, arch, head_va, translator) is _RingVerdict.UNCONFIRMED

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_ring_longer_than_the_walk_bound_is_unconfirmed(self, arch: ArchDefinition) -> None:
        """Condition: the walk exhausts `_MAX_RING_ENTRIES` without closing.

        Every hop here is translatable, reads as a module, and satisfies the
        doubly-linked check, so none of the three earlier refusals fires: the
        chain is simply longer than the bound.  Falling out of the loop must
        refuse, because a bound reached is a walk that never saw the head
        again -- returning CONFIRMED there would accept any sufficiently long
        run of module-shaped memory as the module ring.
        """
        node_count = _module_list._MAX_RING_ENTRIES + 5
        dump, translator, head_va = _open_chain_world(arch, _LAYOUT, node_count)

        assert node_count > _module_list._MAX_RING_ENTRIES

        assert _walk(dump, arch, head_va, translator) is _RingVerdict.UNCONFIRMED

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_the_same_long_ring_confirms_once_the_bound_admits_it(
        self, arch: ArchDefinition, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The bound, not a broken link, is what refused the chain above.

        The identical world is walked with `_MAX_RING_ENTRIES` raised past the
        chain's length and confirms, which is what makes the previous test a
        test of the termination bound rather than of an accidentally
        inconsistent fixture.
        """
        node_count = _module_list._MAX_RING_ENTRIES + 5
        dump, translator, head_va = _open_chain_world(arch, _LAYOUT, node_count)
        monkeypatch.setattr(_module_list, "_MAX_RING_ENTRIES", node_count + 1)

        assert _walk(dump, arch, head_va, translator) is _RingVerdict.CONFIRMED


# ---------------------------------------------------------------------------
# The carve's candidate ceiling, and the frame-read bounds guard
# ---------------------------------------------------------------------------

#: A compact layout whose frame is 32 bytes, so a dump holding more than
#: `_MAX_CANDIDATES` module-shaped frames is a couple of hundred kilobytes
#: rather than a megabyte per thousand candidates.  Like the other fixture
#: layouts it is not any real kernel's shape.
_DENSE_LAYOUT = _ModuleLayout(state_off=0, list_off=8, name_off=24, name_len=8)

#: Stride between the dense fixture's frames: exactly one frame, so every
#: 32-byte boundary in the image is a candidate.
_DENSE_STRIDE = 32


def _dense_candidate_world(arch: ArchDefinition, frame_count: int) -> tuple[_FakeDump, int]:
    """An image of *frame_count* back-to-back valid ``struct module`` frames.

    Returns the dump and the physical offset of the last frame, so a test can
    show the sweep stopped with readable candidates still ahead of it.
    """
    builder = _ImageBuilder(arch, _DENSE_LAYOUT)
    image_va = _image_va(arch)
    last_phys = 0
    for i in range(frame_count):
        last_phys = i * _DENSE_STRIDE
        builder.place(
            _Placement(
                phys=last_phys,
                next_va=image_va,
                prev_va=image_va,
                name=b"m",
            )
        )
    return builder.dump(), last_phys


class TestCarveStopsAtTheCandidateCeiling:
    """The physical sweep stops once `_MAX_CANDIDATES` frames have survived.

    The ceiling is not an optimisation: a dump producing thousands of
    survivors is a dump where the three gates are matching noise, and an
    unbounded list would let it turn the carve into a memory sink while
    proving nothing.  The cap is read from the module rather than restated
    here, so raising or lowering it in ``src`` moves these assertions with it.
    """

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_no_more_than_the_cap_is_collected(self, arch: ArchDefinition) -> None:
        """More module-shaped frames than the cap yield exactly the cap.

        The image holds ``_MAX_CANDIDATES + 64`` valid frames, so the sweep
        must break rather than run to the end of the dump.
        """
        cap = _module_list._MAX_CANDIDATES
        frame_count = cap + 64
        dump, _last_phys = _dense_candidate_world(arch, frame_count)

        candidates = _scan_module_candidates(
            dump,  # type: ignore[arg-type]
            arch,
            _DENSE_LAYOUT,
        )

        assert frame_count > cap  # the fixture really does over-supply
        assert len(candidates) == cap

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_the_sweep_stops_with_readable_candidates_still_ahead(
        self, arch: ArchDefinition
    ) -> None:
        """The break truncates the sweep; it does not merely exhaust the dump.

        The highest candidate returned lies strictly below the last frame in
        the image, and that trailing frame still reads as a ``struct module``
        -- so the sweep left findable candidates uncollected, which is what
        distinguishes the ceiling from running out of memory to scan.
        """
        cap = _module_list._MAX_CANDIDATES
        dump, last_phys = _dense_candidate_world(arch, cap + 64)

        candidates = _scan_module_candidates(
            dump,  # type: ignore[arg-type]
            arch,
            _DENSE_LAYOUT,
        )

        assert len(candidates) == cap
        assert max(c.phys for c in candidates) < last_phys
        assert _reads_as_module(
            dump,  # type: ignore[arg-type]
            arch,
            last_phys,
            _DENSE_LAYOUT,
        )


class TestFrameReadBoundsGuard:
    """`_reads_as_module` answers False rather than raising at a dump edge.

    A ring node can translate to a physical address at or past the end of the
    dump -- a truncated capture, a segment boundary, or a ``next`` pointer
    into memory the image does not contain.  The guard must turn that into a
    rejection, because an escaping `OutOfBoundsError` would abort the whole
    recovery mid-sweep instead of declining one candidate, and a raise that
    were ever caught and read as success would let an unreadable node pass
    the module test.
    """

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_frame_wholly_past_the_end_of_the_dump_is_rejected(
        self, arch: ArchDefinition
    ) -> None:
        """The ``state`` read itself falls outside the dump."""
        dump, _translator, _head_va = _ring_world(arch, _LAYOUT, module_count=3)
        end = dump.format.physical_ranges()[0][1]

        assert not _reads_as_module(
            dump,  # type: ignore[arg-type]
            arch,
            end + 0x1000,
            _LAYOUT,
        )

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_frame_straddling_the_end_of_the_dump_is_rejected(self, arch: ArchDefinition) -> None:
        """``state`` reads, ``name`` overruns: a short read, not a module.

        This is the half of the guard a "does the frame start inside the
        dump?" test would miss -- the frame begins in mapped memory and ends
        outside it, so only the ``name`` read fails.
        """
        dump, _translator, _head_va = _ring_world(arch, _LAYOUT, module_count=3)
        end = dump.format.physical_ranges()[0][1]
        straddling = end - 8  # state fits, the name field does not

        assert straddling + _LAYOUT.state_off + 4 <= end
        assert straddling + _LAYOUT.name_off + _LAYOUT.name_len > end

        assert not _reads_as_module(
            dump,  # type: ignore[arg-type]
            arch,
            straddling,
            _LAYOUT,
        )

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_negative_frame_offset_is_rejected(self, arch: ArchDefinition) -> None:
        """A node whose physical address is below ``list_off`` reads as nothing.

        The walk subtracts ``layout.list_off`` from the node's physical
        address to find the frame's start, so a node mapped near physical zero
        drives that below zero.
        """
        dump, _translator, _head_va = _ring_world(arch, _LAYOUT, module_count=3)

        assert not _reads_as_module(
            dump,  # type: ignore[arg-type]
            arch,
            -_LAYOUT.list_off,
            _LAYOUT,
        )

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_frame_inside_the_dump_still_reads_as_a_module(self, arch: ArchDefinition) -> None:
        """The control: the guard rejects edges, not every frame."""
        dump, _translator, _head_va = _ring_world(arch, _LAYOUT, module_count=3)

        assert _reads_as_module(
            dump,  # type: ignore[arg-type]
            arch,
            0x2000,
            _LAYOUT,
        )
