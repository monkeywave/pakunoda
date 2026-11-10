"""The ``modules`` recovery's two routes: the widened scan and the code xref.

Measured misses this pins (2026-10-08): on alma-8, alma-9 and rocky-9 the
sentinel sits +4.12..+4.17 MiB above init_task, just past the scan's old fixed
±4 MiB, so the scan now also covers the shared data window. On the three 6.1.128
dumps no module is loaded -- ``next == prev == self`` at ``modules`` -- which no
scan can tell from any other empty ``list_head``, so only the code that takes
``&modules`` can name it.
"""

from __future__ import annotations

import struct
from types import SimpleNamespace
from unittest.mock import patch

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.translate import MapRegime
from pakunoda.init_task import InitTaskResult
from pakunoda.symbol_synthesis.code_reads import _KernelFunctions
from pakunoda.symbol_synthesis.module_ring import (
    MODULES_AMBIGUOUS_WARNING,
    ModuleRingLayout,
    _ModuleRingProbe,
    _modules_scan_ranges,
    _modules_scan_stages,
    _scan_for_modules_list,
    _spans_outside,
)
from pakunoda.symbol_synthesis.modules import (
    MODULES_ROUTES_DISAGREE_WARNING,
    MODULES_WITHHELD_WARNING,
    MODULES_XREF_OUTSIDE_RIVALS_NOTE,
    _recover_modules,
)
from pakunoda.symbol_synthesis.readers import _page_memo_translator
from tests.unit.test_pipeline_pointer_following import _StubDump

ARCH = X86_64Arch()
DELTA = 0xFFFF_8880_0000_0000
MOD_LIST_OFF = 16
MOD_NAME_OFF = 48
MIB = 1024 * 1024

INIT_PHYS = 4 * MIB
FAR_SENTINEL_PHYS = INIT_PHYS + 42 * MIB // 10 // 8 * 8  # +4.2 MiB, past the old radius
EMPTY_SENTINEL_PHYS = INIT_PHYS + 0x1000
IMAGE_END_PHYS = INIT_PHYS + 5 * MIB  # entries above this are "vmalloc"
ENTRY_PHYS = INIT_PHYS + int(5.5 * MIB)
BUF_SIZE = INIT_PHYS + 6 * MIB
DATA_WINDOW = (INIT_PHYS + DELTA, INIT_PHYS + 5 * MIB + DELTA)
INIT_TASK = InitTaskResult(va=INIT_PHYS + DELTA, phys=INIT_PHYS, va_to_pa_delta=DELTA)


def _va_to_phys(va: int) -> int | None:
    phys = va - DELTA
    return phys if 0 <= phys < BUF_SIZE else None


def _in_image(va: int) -> bool:
    return 0 <= va - DELTA < IMAGE_END_PHYS


def _put(buf: bytearray, phys: int, value: int) -> None:
    struct.pack_into("<Q", buf, phys, value)


def _module_ring(
    buf: bytearray,
    sentinel_phys: int,
    names: list[bytes],
    entry_phys: int = ENTRY_PHYS,
) -> None:
    """Sentinel at *sentinel_phys* heading one module per name above the image."""
    sentinel_va = sentinel_phys + DELTA
    entries = [entry_phys + i * 0x100 for i in range(len(names))]
    _put(buf, sentinel_phys, entries[0] + DELTA)
    _put(buf, sentinel_phys + 8, entries[-1] + DELTA)
    for index, name in enumerate(names):
        last = index == len(names) - 1
        _put(buf, entries[index], sentinel_va if last else entries[index + 1] + DELTA)
        _put(buf, entries[index] + 8, sentinel_va if index == 0 else entries[index - 1] + DELTA)
        name_at = entries[index] - MOD_LIST_OFF + MOD_NAME_OFF
        buf[name_at : name_at + len(name) + 1] = name + b"\x00"


def _empty_head(buf: bytearray, phys: int) -> None:
    _put(buf, phys, phys + DELTA)
    _put(buf, phys + 8, phys + DELTA)


def _lea_function(target_va: int, function_va: int) -> tuple[bytes, int]:
    """``lea rax, [rip + disp]; ret`` -- an address-of reference to *target_va*."""
    disp = target_va - (function_va + 7)
    return bytes.fromhex("488d05") + struct.pack("<i", disp) + b"\xc3", function_va


def _read_function(target_va: int, *names: str):  # type: ignore[no-untyped-def]
    table = {
        name: _lea_function(target_va, target_va - 0x10000 + index * 0x100)
        for index, name in enumerate(names)
    }
    return _KernelFunctions(table.get, X86_64Arch().decode_data_references)


def _translator() -> SimpleNamespace:
    return SimpleNamespace(
        translate=_va_to_phys,
        in_image_window=_in_image,
        walker=object(),
        regime=lambda va: MapRegime.VMALLOC,
    )


def _layout(list_prev_off: int | None = None) -> ModuleRingLayout:
    return ModuleRingLayout(MOD_LIST_OFF, MOD_NAME_OFF, list_prev_off=list_prev_off)


def _recover(buf: bytearray, layout: ModuleRingLayout | None = None, **kwargs):  # type: ignore[no-untyped-def]
    return _recover_modules(
        _StubDump(data=bytes(buf)),
        ARCH,
        INIT_TASK,
        _translator(),
        layout or _layout(),
        va_pa_delta=DELTA,
        **kwargs,
    )


class TestScanRanges:
    def test_the_legacy_radius_is_always_covered(self) -> None:
        assert _modules_scan_ranges(INIT_PHYS, (), 8) == [(0, INIT_PHYS + 4 * MIB)]

    def test_overlapping_ranges_merge_and_disjoint_ones_stay_apart(self) -> None:
        far = (100 * MIB, 101 * MIB)
        near = (INIT_PHYS + 3 * MIB, INIT_PHYS + 6 * MIB)
        assert _modules_scan_ranges(INIT_PHYS, (far, near), 8) == [
            (0, INIT_PHYS + 6 * MIB),
            far,
        ]

    def test_starts_are_pointer_aligned_and_empty_ranges_dropped(self) -> None:
        ranges = _modules_scan_ranges(INIT_PHYS, ((50 * MIB + 3, 51 * MIB), (9, 9)), 4)
        assert ranges[-1] == (50 * MIB, 51 * MIB)
        assert len(ranges) == 2


class TestDataWindowReach:
    def _buf(self) -> bytearray:
        buf = bytearray(BUF_SIZE)
        _module_ring(buf, FAR_SENTINEL_PHYS, [b"nf_tables", b"virtio_net"])
        return buf

    def test_the_old_radius_alone_misses_a_sentinel_at_4_2_mib(self) -> None:
        found = _scan_for_modules_list(
            _ModuleRingProbe.memoized(
                _StubDump(data=bytes(self._buf())),
                ARCH,
                _va_to_phys,
                ModuleRingLayout(MOD_LIST_OFF, MOD_NAME_OFF),
                _in_image,
            ),
            INIT_PHYS,
            va_pa_delta=DELTA,
        )
        assert found is None

    def test_the_data_window_reaches_it(self) -> None:
        found, _ = _recover(self._buf(), data_window=DATA_WINDOW)
        assert found == FAR_SENTINEL_PHYS + DELTA


class _RecordingDump:
    """A `_StubDump` that remembers the start of every read."""

    def __init__(self, buf: bytearray) -> None:
        self._inner = _StubDump(data=bytes(buf))
        self.format = self._inner.format
        self.read_starts: list[int] = []

    def read(self, phys_offset: int, size: int) -> bytes:
        self.read_starts.append(phys_offset)
        return self._inner.read(phys_offset, size)

    def read_window_only_span(self) -> bool:
        """Whether any read began in the window beyond the legacy radius."""
        return any(WINDOW_ONLY[0] <= start < WINDOW_ONLY[1] for start in self.read_starts)


#: The physical span the data window adds beyond the legacy ±4 MiB radius.
WINDOW_ONLY = (INIT_PHYS + 4 * MIB, INIT_PHYS + 5 * MIB)
NEAR_SENTINEL_PHYS = INIT_PHYS + 0x2000
RIVAL_SENTINEL_PHYS = INIT_PHYS + 0x3000
RIVAL_ENTRY_PHYS = ENTRY_PHYS + 0x10000


def _scan_recording(buf: bytearray) -> tuple[int | None, _RecordingDump]:
    dump = _RecordingDump(buf)
    found, _ = _recover_modules(
        dump,
        ARCH,
        INIT_TASK,
        _translator(),  # type: ignore[arg-type]
        ModuleRingLayout(MOD_LIST_OFF, MOD_NAME_OFF),
        va_pa_delta=DELTA,
        data_window=DATA_WINDOW,
    )
    return found, dump


class TestScanStages:
    """T2: the 32 MiB window is read only when the legacy radius proves nothing."""

    def test_the_window_is_not_read_when_the_radius_validates_one_ring(self) -> None:
        buf = bytearray(BUF_SIZE)
        _module_ring(buf, NEAR_SENTINEL_PHYS, [b"nf_tables"])
        # A rival in the window would make the scan ambiguous -- if it were read.
        _module_ring(buf, FAR_SENTINEL_PHYS, [b"ext4"], entry_phys=RIVAL_ENTRY_PHYS)
        found, dump = _scan_recording(buf)
        assert found == NEAR_SENTINEL_PHYS + DELTA
        assert not dump.read_window_only_span()

    def test_the_window_is_scanned_when_the_radius_finds_nothing(self) -> None:
        """The alma/rocky case: ``modules`` at +4.2 MiB, past the radius."""
        buf = bytearray(BUF_SIZE)
        _module_ring(buf, FAR_SENTINEL_PHYS, [b"nf_tables", b"virtio_net"])
        found, dump = _scan_recording(buf)
        assert found == FAR_SENTINEL_PHYS + DELTA
        assert dump.read_window_only_span()

    def test_ambiguity_within_the_radius_is_still_refused(self) -> None:
        buf = bytearray(BUF_SIZE)
        _module_ring(buf, NEAR_SENTINEL_PHYS, [b"nf_tables"])
        _module_ring(buf, RIVAL_SENTINEL_PHYS, [b"ext4"], entry_phys=RIVAL_ENTRY_PHYS)
        found, refusal = _recover(buf, data_window=DATA_WINDOW)
        assert found is None
        assert refusal == MODULES_AMBIGUOUS_WARNING.format(2)

    def test_the_second_stage_skips_what_the_radius_covered(self) -> None:
        window = (WINDOW_ONLY[0] - MIB, WINDOW_ONLY[1])
        legacy, beyond = _modules_scan_stages(INIT_PHYS, (window,), 8)
        assert legacy == [(0, WINDOW_ONLY[0])]
        assert beyond == [WINDOW_ONLY]

    def test_spans_outside_cuts_the_middle_out(self) -> None:
        assert _spans_outside([(0, 100)], [(10, 20), (90, 120)]) == [(0, 10), (20, 90)]

    def test_validated_sink_receives_the_rival_heads(self) -> None:
        buf = bytearray(BUF_SIZE)
        _module_ring(buf, NEAR_SENTINEL_PHYS, [b"nf_tables"])
        _module_ring(buf, RIVAL_SENTINEL_PHYS, [b"ext4"], entry_phys=RIVAL_ENTRY_PHYS)
        heads: list[int] = []
        _scan_for_modules_list(
            _ModuleRingProbe.memoized(
                _StubDump(data=bytes(buf)),
                ARCH,
                _va_to_phys,
                ModuleRingLayout(MOD_LIST_OFF, MOD_NAME_OFF),
                _in_image,
            ),
            INIT_PHYS,
            va_pa_delta=DELTA,
            validated_sink=heads,
        )
        assert heads == [NEAR_SENTINEL_PHYS + DELTA, RIVAL_SENTINEL_PHYS + DELTA]


class TestPageMemoTranslator:
    PAGE = 0x1000

    @classmethod
    def _page_table(cls, va: int) -> int | None:
        """Non-linear and page-granular: odd pages unmapped, even ones scattered."""
        page, offset = divmod(va, cls.PAGE)
        return None if page % 2 else (page * 7919 % 4096) * cls.PAGE + offset

    def test_answers_exactly_what_the_translator_answers(self) -> None:
        memo = _page_memo_translator(self._page_table, self.PAGE)
        vas = [page * self.PAGE + offset for page in range(16) for offset in (0, 8, 0xFF8)]
        assert [memo(va) for va in vas] == [self._page_table(va) for va in vas]

    def test_each_page_is_translated_once(self) -> None:
        calls: list[int] = []

        def counting(va: int) -> int | None:
            calls.append(va)
            return self._page_table(va)

        memo = _page_memo_translator(counting, self.PAGE)
        for va in (0x10, 0x18, 0xFF0, 0x1010, 0x1020):
            memo(va)
        assert len(calls) == 2


class TestAmbiguousScanAndXref:
    """An ambiguous scan consults the code xref and accepts only a rival head."""

    def _rivals(self) -> bytearray:
        buf = bytearray(BUF_SIZE)
        _module_ring(buf, NEAR_SENTINEL_PHYS, [b"nf_tables"])
        _module_ring(buf, RIVAL_SENTINEL_PHYS, [b"ext4"], entry_phys=RIVAL_ENTRY_PHYS)
        return buf

    def test_an_xref_head_among_the_rivals_is_published(self) -> None:
        head_va = RIVAL_SENTINEL_PHYS + DELTA
        found, refusal = _recover(
            self._rivals(),
            read_function=_read_function(head_va, "print_modules"),
        )
        assert found == head_va
        assert refusal == ""

    def test_the_rivals_are_not_walked_again_for_the_xref(self) -> None:
        head_va = NEAR_SENTINEL_PHYS + DELTA
        with patch.object(_ModuleRingProbe, "accepts_head", side_effect=AssertionError):
            found, _ = _recover(
                self._rivals(),
                read_function=_read_function(head_va, "print_modules"),
            )
        assert found == head_va

    def test_an_xref_head_outside_the_rivals_keeps_the_refusal(self) -> None:
        buf = self._rivals()
        _empty_head(buf, EMPTY_SENTINEL_PHYS)
        empty_va = EMPTY_SENTINEL_PHYS + DELTA
        found, refusal = _recover(
            buf,
            read_function=_read_function(empty_va, "print_modules", "find_module_all"),
        )
        assert found is None
        assert refusal.startswith(MODULES_AMBIGUOUS_WARNING.format(2))
        assert MODULES_XREF_OUTSIDE_RIVALS_NOTE.format(empty_va) in refusal

    def test_an_xref_without_an_answer_keeps_the_refusal_with_its_note(self) -> None:
        found, refusal = _recover(
            self._rivals(),
            read_function=_read_function(EMPTY_SENTINEL_PHYS + DELTA, "print_modules"),
        )
        assert found is None
        assert refusal.startswith(MODULES_AMBIGUOUS_WARNING.format(2))
        assert "Code xref:" in refusal


class TestCodeXrefRoute:
    def test_an_empty_list_is_found_with_two_nominating_functions(self) -> None:
        buf = bytearray(BUF_SIZE)
        _empty_head(buf, EMPTY_SENTINEL_PHYS)
        head_va = EMPTY_SENTINEL_PHYS + DELTA
        found, _ = _recover(
            buf,
            read_function=_read_function(head_va, "print_modules", "find_module_all"),
        )
        assert found == head_va

    def test_a_single_nomination_of_an_empty_list_is_refused(self) -> None:
        buf = bytearray(BUF_SIZE)
        _empty_head(buf, EMPTY_SENTINEL_PHYS)
        head_va = EMPTY_SENTINEL_PHYS + DELTA
        found, refusal = _recover(buf, read_function=_read_function(head_va, "print_modules"))
        assert found is None
        assert refusal.startswith(MODULES_WITHHELD_WARNING)
        assert "Code xref:" in refusal

    def test_the_routes_disagreeing_is_refused(self) -> None:
        buf = bytearray(BUF_SIZE)
        _module_ring(buf, FAR_SENTINEL_PHYS, [b"nf_tables"])
        _empty_head(buf, EMPTY_SENTINEL_PHYS)
        empty_va = EMPTY_SENTINEL_PHYS + DELTA
        found, refusal = _recover(
            buf,
            data_window=DATA_WINDOW,
            read_function=_read_function(empty_va, "print_modules", "find_symbol"),
        )
        assert found is None
        assert refusal == MODULES_ROUTES_DISAGREE_WARNING.format(
            FAR_SENTINEL_PHYS + DELTA,
            empty_va,
        )

    def test_the_routes_agreeing_publish(self) -> None:
        buf = bytearray(BUF_SIZE)
        _module_ring(buf, FAR_SENTINEL_PHYS, [b"nf_tables"])
        head_va = FAR_SENTINEL_PHYS + DELTA
        found, _ = _recover(
            buf,
            data_window=DATA_WINDOW,
            read_function=_read_function(head_va, "print_modules"),
        )
        assert found == head_va

    def test_the_xref_alone_proves_a_ring_the_scan_cannot_reach(self) -> None:
        buf = bytearray(BUF_SIZE)
        _module_ring(buf, FAR_SENTINEL_PHYS, [b"nf_tables"])
        head_va = FAR_SENTINEL_PHYS + DELTA
        found, _ = _recover(buf, read_function=_read_function(head_va, "print_modules"))
        assert found == head_va

    def test_the_scan_head_is_not_walked_again_for_the_xref(self) -> None:
        """E10: an xref nominating the scan's own head reuses its verdict."""
        buf = bytearray(BUF_SIZE)
        _module_ring(buf, FAR_SENTINEL_PHYS, [b"nf_tables"])
        head_va = FAR_SENTINEL_PHYS + DELTA
        with patch.object(_ModuleRingProbe, "accepts_head", side_effect=AssertionError):
            found, _ = _recover(
                buf,
                data_window=DATA_WINDOW,
                read_function=_read_function(head_va, "print_modules"),
            )
        assert found == head_va

    def test_list_head_prev_offset_comes_from_the_caller(self) -> None:
        """R2: a ``prev`` offset that does not point back rejects the ring."""
        buf = bytearray(BUF_SIZE)
        _module_ring(buf, FAR_SENTINEL_PHYS, [b"nf_tables"])
        found, _ = _recover(buf, data_window=DATA_WINDOW, layout=_layout(list_prev_off=16))
        assert found is None

    def test_first_entries_no_regime_claims_are_never_walked(self) -> None:
        """A ``struct module`` is never outside every mapping window."""
        buf = bytearray(BUF_SIZE)
        _module_ring(buf, FAR_SENTINEL_PHYS, [b"nf_tables"])
        translator = _translator()
        translator.regime = lambda va: None
        found, _ = _recover_modules(
            _StubDump(data=bytes(buf)),
            ARCH,
            INIT_TASK,
            translator,
            ModuleRingLayout(MOD_LIST_OFF, MOD_NAME_OFF),
            va_pa_delta=DELTA,
            data_window=DATA_WINDOW,
        )
        assert found is None
