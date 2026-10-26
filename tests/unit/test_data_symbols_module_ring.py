"""Tests for the module-ring validation that guards the ``modules`` scan.

``_scan_for_modules_list`` used to accept any candidate whose *first* ring
entry had printable bytes at the ``struct module.name`` offset.  Every static
``list_head`` in ``.data`` heads a perfectly consistent doubly-linked ring, so
that check proved nothing: on the ``CONFIG_KALLSYMS_ALL=n`` ARM64 dump
``debian-12_6.1.0-28-arm64`` the scan picked ``event_initcall_finish``, a
``struct trace_event_call`` on the ``ftrace_events`` chain whose leading
``list_head`` sat 0x468 bytes from ``init_task`` -- closer than the real
sentinel.  Volatility's ``lsmod`` then reported 1293 trace events where ground
truth has 44 modules -- measured 2026-08-07 by running Vol3 `lsmod` against
the ground-truth ISF; earlier notes in this repo said 46, which was never checked.

These tests pin the replacement: the whole ring must close back on the
sentinel and *every* name on it must be identifier-like.
"""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING, Any

import pytest

from pakunoda.arch.registry import X86_32
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.translate import MapRegime, VirtualTranslator
from pakunoda.data_symbols import (
    _MAX_MODULE_RING,
    _is_plausible_module_name,
    _module_name_len,
    _read_module_name,
    _scan_for_modules_list,
    _walk_module_ring,
)

# Reuse the MemoryDump stub the other data_symbols tests already use, so both
# modules agree on what a read past the end of the dump does (it raises).
from tests.unit.test_pipeline_pointer_following import _StubDump

if TYPE_CHECKING:
    from collections.abc import Sequence

# ---------------------------------------------------------------------------
# Synthetic ring layout
# ---------------------------------------------------------------------------

# Kernel-image VA-to-PA offset, matching the x86_64 direct map the sibling
# module's scan tests use.
_DELTA = 0xFFFF_8880_0000_0000

_MOD_LIST_OFF = 16  # struct module.list byte offset
_MODULE_NAME_LEN = _module_name_len(8)
_MOD_NAME_OFF = 48  # struct module.name byte offset (past the list_head)

_SENTINEL_PHYS = 0x800
_FIRST_ENTRY_PHYS = 0x1000
# One entry per stride: 56 name bytes read at +32 stay well inside it.
_ENTRY_STRIDE = 0x100

_PTR_FMT = "<Q"
_PTR_SIZE = 8

_SENTINEL_VA = _SENTINEL_PHYS + _DELTA


def _va_to_phys(va: int) -> int | None:
    """Kernel-image translation: the identity the real scan uses for .data."""
    phys = va - _DELTA
    return phys if phys >= 0 else None


def _members_in_vmalloc(va: int) -> bool:
    """Report every address as outside the image, where a real module lives.

    ``module_alloc`` never returns kernel-image memory, so this is what
    ``in_image`` reports for a genuine ring member.  Every case that probes a
    *different* rejection reason passes this, because the image-residency test
    runs first in the walk and would otherwise reject the ring before the
    behaviour under test is ever reached.
    """
    return False


def _members_in_kernel_image(va: int) -> bool:
    """Report every address as kernel-image resident, as a static ring is."""
    return True


def _entry_phys(index: int) -> int:
    """Physical address of the ``list`` member of ring entry *index*."""
    return _FIRST_ENTRY_PHYS + index * _ENTRY_STRIDE


def _name_phys(entry_phys: int) -> int:
    """Physical address of ``module.name`` for an entry at *entry_phys*."""
    return entry_phys - _MOD_LIST_OFF + _MOD_NAME_OFF


def _write_module(buf: bytearray, entry_phys: int, next_va: int, name: bytes) -> None:
    """Write one ``struct module``: its ``list.next`` and its ``name``.

    ``list.prev`` is left zeroed because the ring walk never reads it -- the
    back pointer is checked once, by the caller, before the walk starts.
    """
    struct.pack_into(_PTR_FMT, buf, entry_phys, next_va)
    name_at = _name_phys(entry_phys)
    buf[name_at : name_at + len(name) + 1] = name + b"\x00"


def _build_ring(
    names: Sequence[bytes],
    *,
    closes_on_sentinel: bool = True,
) -> _StubDump:
    """Lay out one module per entry in *names*, chained through ``list.next``.

    With *closes_on_sentinel* the last entry points back at the sentinel, so
    the walk terminates.  Otherwise it points at the first entry, forming a
    cycle the sentinel is not on -- a ring that never closes.
    """
    buf = bytearray(_entry_phys(len(names)) + _ENTRY_STRIDE)
    last_index = len(names) - 1
    for index, name in enumerate(names):
        if index != last_index:
            next_va = _entry_phys(index + 1) + _DELTA
        elif closes_on_sentinel:
            next_va = _SENTINEL_VA
        else:
            next_va = _entry_phys(0) + _DELTA
        _write_module(buf, _entry_phys(index), next_va, name)
    return _StubDump(data=bytes(buf))


def _walk(
    dump: _StubDump,
    *,
    first_entry_va: int = _FIRST_ENTRY_PHYS + _DELTA,
    va_to_phys: Any = _va_to_phys,
    in_image: Any = _members_in_vmalloc,
) -> int | None:
    """Invoke ``_walk_module_ring`` with the synthetic layout's parameters."""
    return _walk_module_ring(
        dump,
        X86_64Arch(),
        _SENTINEL_VA,
        first_entry_va,
        ptr_fmt=_PTR_FMT,
        ptr_size=_PTR_SIZE,
        va_to_phys=va_to_phys,
        mod_list_off=_MOD_LIST_OFF,
        mod_name_off=_MOD_NAME_OFF,
        in_image=in_image,
    )


def _module_names(count: int) -> list[bytes]:
    """*count* distinct identifier-like module names."""
    return [f"mod{index}".encode("ascii") for index in range(count)]


# ---------------------------------------------------------------------------
# _is_plausible_module_name
# ---------------------------------------------------------------------------


class TestIsPlausibleModuleName:
    """Tests for _is_plausible_module_name (identifier-shaped names only)."""

    @pytest.mark.parametrize(
        "name",
        [
            b"ext4",
            b"nf_tables",
            b"snd-hda-intel",
            b"crc32c",
            b"9p",
            b"CRYPTO",
            b"x",
        ],
    )
    def test_accepts_identifier_names(self, name: bytes) -> None:
        """Accepts letters, digits, underscore and dash in any combination."""
        assert _is_plausible_module_name(name) is True

    def test_rejects_empty_name(self) -> None:
        """An empty name is never a loaded module."""
        assert _is_plausible_module_name(b"") is False

    @pytest.mark.parametrize("name", [b"kworker/0:1", b"swapper/0", b"ksoftirqd/0"])
    def test_rejects_task_comm_values(self, name: bytes) -> None:
        """Rejects task_struct.comm shapes -- `/` and `:` are not legal here.

        This is the case that stops a task list being mistaken for the module
        list: comm values are printable, so mere printability accepts them.
        """
        assert _is_plausible_module_name(name) is False

    @pytest.mark.parametrize(
        "name",
        [
            b"mod ule",  # space
            b"vmlinux.ko",  # dot
            b"mod+ule",  # punctuation
            b"\x01\x02\x03",  # control bytes
            b"caf\xc3\xa9",  # non-ASCII
        ],
    )
    def test_rejects_non_identifier_bytes(self, name: bytes) -> None:
        """Any byte outside [A-Za-z0-9_-] disqualifies the whole name."""
        assert _is_plausible_module_name(name) is False


# ---------------------------------------------------------------------------
# _read_module_name
# ---------------------------------------------------------------------------


class TestReadModuleName:
    """Tests for _read_module_name (NUL-terminated read at module.name)."""

    def test_reads_name_up_to_nul(self) -> None:
        """Returns the bytes before the first NUL of the name field."""
        entry_phys = _entry_phys(0)
        buf = bytearray(_entry_phys(1))
        buf[_name_phys(entry_phys) : _name_phys(entry_phys) + 6] = b"ext4\x00\x00"
        dump = _StubDump(data=bytes(buf))

        result = _read_module_name(
            dump,
            entry_phys,
            _MOD_LIST_OFF,
            _MOD_NAME_OFF,
            _MODULE_NAME_LEN,
        )
        assert result == b"ext4"

    def test_returns_none_when_module_base_is_negative(self) -> None:
        """A list member below its own struct offset cannot be a module."""
        dump = _StubDump(data=b"\x00" * 0x1000)

        result = _read_module_name(
            dump,
            mod_list_phys=8,
            mod_list_off=16,
            mod_name_off=_MOD_NAME_OFF,
            name_len=_MODULE_NAME_LEN,
        )
        assert result is None

    def test_returns_none_when_read_raises(self) -> None:
        """A name field outside the dump's physical range yields None."""
        dump = _StubDump(data=b"\x00" * 0x1000)

        result = _read_module_name(
            dump,
            mod_list_phys=0x800,
            mod_list_off=_MOD_LIST_OFF,
            mod_name_off=_MOD_NAME_OFF,
            name_len=_MODULE_NAME_LEN,
        )
        assert result is None

    def test_returns_none_without_nul_terminator(self) -> None:
        """56 unterminated bytes are not a name -- the field is not a string."""
        entry_phys = _entry_phys(0)
        buf = bytearray(_entry_phys(1))
        buf[_name_phys(entry_phys) : _name_phys(entry_phys) + 56] = b"A" * 56
        dump = _StubDump(data=bytes(buf))

        result = _read_module_name(
            dump,
            entry_phys,
            _MOD_LIST_OFF,
            _MOD_NAME_OFF,
            _MODULE_NAME_LEN,
        )
        assert result is None

    def test_returns_none_for_leading_nul(self) -> None:
        """An immediately-terminated name (nul == 0) is rejected, not empty."""
        entry_phys = _entry_phys(0)
        dump = _StubDump(data=b"\x00" * _entry_phys(1))

        result = _read_module_name(
            dump,
            entry_phys,
            _MOD_LIST_OFF,
            _MOD_NAME_OFF,
            _MODULE_NAME_LEN,
        )
        assert result is None


# ---------------------------------------------------------------------------
# _walk_module_ring
# ---------------------------------------------------------------------------


class TestWalkModuleRing:
    """Tests for _walk_module_ring (whole-ring validation)."""

    def test_returns_entry_count_for_closed_ring(self) -> None:
        """A ring of plausible modules closing on the sentinel returns N."""
        dump = _build_ring([b"ext4", b"nf_tables", b"snd-hda-intel"])

        assert _walk(dump) == 3

    def test_returns_one_for_single_module_ring(self) -> None:
        """The minimal ring -- one module -- returns 1."""
        dump = _build_ring([b"ext4"])

        assert _walk(dump) == 1

    def test_returns_count_at_the_ring_cap(self) -> None:
        """A ring of exactly _MAX_MODULE_RING entries is still accepted."""
        dump = _build_ring(_module_names(_MAX_MODULE_RING))

        assert _walk(dump) == _MAX_MODULE_RING

    def test_returns_none_when_ring_exceeds_cap(self) -> None:
        """One entry past the cap: the walk gives up rather than continue."""
        dump = _build_ring(_module_names(_MAX_MODULE_RING + 1))

        assert _walk(dump) is None

    def test_returns_none_when_ring_never_closes(self) -> None:
        """A cycle that excludes the sentinel terminates via the cap, as None.

        Every entry here is a plausible module, so only the failure to come
        back to the sentinel can reject it.
        """
        dump = _build_ring(_module_names(8), closes_on_sentinel=False)

        assert _walk(dump) is None

    def test_rejects_ftrace_events_decoy_with_implausible_later_entry(self) -> None:
        """A consistent ring whose later entries are not modules is rejected.

        This is the ``ftrace_events`` shape: the first entry carried printable
        bytes at the module ``name`` offset and satisfied the old single-entry
        check, while the rest of the chain is ``trace_event_call`` innards.
        """
        dump = _build_ring([b"initcall_finish", b"raw_syscalls", b"\xd8\x1e\x40\xf0"])

        assert _walk(dump) is None

    def test_rejects_ring_whose_first_entry_is_implausible(self) -> None:
        """The very first entry is validated too, not just the tail."""
        dump = _build_ring([b"kworker/0:1", b"ext4"])

        assert _walk(dump) is None

    def test_rejects_ring_whose_members_are_image_resident(self) -> None:
        """A flawless ring of static structs is rejected on regime alone.

        This is the ``devfreq_governor_list`` shape.  Its five governors are
        named ``passive``, ``userspace``, ``powersave``, ``performance`` and
        ``simple_ondemand`` -- all identifier-like -- and the ring closes on
        its sentinel, so no name rule and no closure rule can tell it from the
        module list.  What separates them is where the members live:
        ``module_alloc`` never hands back kernel-image memory, so a member in
        the image is a static ``.data`` object and not a ``struct module``.
        ``tcf_proto_base`` is the same shape.
        """
        dump = _build_ring(
            [
                b"passive",
                b"userspace",
                b"powersave",
                b"performance",
                b"simple_ondemand",
            ]
        )

        assert _walk(dump) == 5  # the ring is otherwise beyond reproach
        assert _walk(dump, in_image=_members_in_kernel_image) is None

    def test_returns_none_for_untranslatable_entry(self) -> None:
        """An entry VA that va_to_phys cannot translate rejects the ring."""
        dump = _build_ring([b"ext4"])

        assert _walk(dump, va_to_phys=lambda va: None) is None

    def test_returns_none_for_negative_translation(self) -> None:
        """A negative physical address rejects the ring."""
        dump = _build_ring([b"ext4"])

        assert _walk(dump, va_to_phys=lambda va: -1) is None

    def test_returns_none_when_entry_is_unreadable(self) -> None:
        """An entry translating outside the dump rejects the ring."""
        dump = _build_ring([b"ext4"])
        beyond_end = len(dump.data) + _DELTA

        assert _walk(dump, first_entry_va=beyond_end) is None


# ---------------------------------------------------------------------------
# _scan_for_modules_list -- end-to-end rejection of the decoy
# ---------------------------------------------------------------------------

# Layout for the scan-level fixtures: the candidate sentinel sits close to
# init_task (as the decoy did) and the ring entries sit further out.
_SCAN_INIT_TASK_PHYS = 0x200_0000
_SCAN_SENTINEL_PHYS = _SCAN_INIT_TASK_PHYS + 0x468  # the decoy's real distance
_SCAN_ENTRY_PHYS = _SCAN_INIT_TASK_PHYS + 0x8_0000


def _build_decoy_dump(names: Sequence[bytes]) -> _StubDump:
    """A candidate that satisfies every pre-walk check, with *names* on its ring.

    The sentinel's ``next``/``prev`` are non-zero kernel VAs, the first entry's
    ``list.prev`` points back at the sentinel, and the first name is printable.
    Only the ring walk can tell the shapes apart.
    """
    buf = bytearray(_SCAN_INIT_TASK_PHYS + 5 * 1024 * 1024)
    sentinel_va = _SCAN_SENTINEL_PHYS + _DELTA
    entry_phys = [_SCAN_ENTRY_PHYS + i * _ENTRY_STRIDE for i in range(len(names))]
    first_entry_va = entry_phys[0] + _DELTA

    # Sentinel: a single-entry list_head pair pointing at the first entry.
    struct.pack_into(_PTR_FMT, buf, _SCAN_SENTINEL_PHYS, first_entry_va)
    struct.pack_into(_PTR_FMT, buf, _SCAN_SENTINEL_PHYS + 8, first_entry_va)

    for index, name in enumerate(names):
        last = index == len(names) - 1
        next_va = sentinel_va if last else entry_phys[index + 1] + _DELTA
        _write_module(buf, entry_phys[index], next_va, name)
    # Doubly-linked invariant the old code checked: first entry points back.
    struct.pack_into(_PTR_FMT, buf, entry_phys[0] + 8, sentinel_va)

    return _StubDump(data=bytes(buf))


def _scan(
    dump: _StubDump,
    *,
    in_image: Any = _members_in_vmalloc,
) -> int | None:
    """Invoke ``_scan_for_modules_list`` over the scan-level layout."""
    return _scan_for_modules_list(
        dump,
        X86_64Arch(),
        _SCAN_INIT_TASK_PHYS,
        _MOD_LIST_OFF,
        _MOD_NAME_OFF,
        va_to_phys=_va_to_phys,
        va_pa_delta=_DELTA,
        in_image=in_image,
    )


class TestScanForModulesListRejectsDecoy:
    """The ftrace_events decoy must not survive _scan_for_modules_list."""

    def test_rejects_printable_non_identifier_name(self) -> None:
        """A comm-shaped name passes the old printable check but is rejected.

        Non-zero kernel-VA ``next``/``prev``, a non-empty name, and
        ``next->prev == candidate`` are all satisfied, and the scan's own name
        check only demands printable ASCII -- so this candidate is exactly what
        used to be returned.
        """
        dump = _build_decoy_dump([b"kworker/0:1"])

        assert _scan(dump) is None

    def test_rejects_ring_whose_second_entry_is_not_a_module(self) -> None:
        """A plausible first entry no longer vouches for the rest of the ring."""
        dump = _build_decoy_dump([b"initcall_finish", b"\xd8\x1e\x40\xf0"])

        assert _scan(dump) is None

    def test_accepts_ring_of_real_module_names(self) -> None:
        """Contrast case: an all-identifier ring at the same layout is returned."""
        dump = _build_decoy_dump([b"nf_tables", b"snd-hda-intel"])

        assert _scan(dump) == _SCAN_SENTINEL_PHYS + _DELTA


# ---------------------------------------------------------------------------
# i386: where "in the kernel image" and "regime is IMAGE" part company
# ---------------------------------------------------------------------------

#: The i386 kernel image lives *inside* lowmem, so `X86_32Arch`'s linear window
#: `[0xc0000000, 0xcffeffff]` wholly contains its image window `[0xc0100000,
#: 0xcc0fffff]`.  `VirtualTranslator.regime` tests linear first, so
#: `MapRegime.IMAGE` never occurs on this architecture.  Since image residency
#: is the *reject* condition in `_walk_module_ring`, the old
#: `regime_of(va) is MapRegime.IMAGE` spelling failed **open** here: a decoy
#: ring of static `.data` structures -- the `ftrace_events` class this whole
#: walk exists to reject -- was no longer rejected by residency.
_I386_DELTA = 0xC010_0000
_I386_PTR_FMT = "<I"
_I386_PTR_SIZE = 4
_I386_NAME_LEN = _module_name_len(_I386_PTR_SIZE)
_I386_SENTINEL_PHYS = 0x800
_I386_FIRST_ENTRY_PHYS = 0x1000
_I386_SENTINEL_VA = _I386_SENTINEL_PHYS + _I386_DELTA


def _i386_translator() -> VirtualTranslator:
    """A real i386 translator: no measured window, so the derived one answers."""
    return VirtualTranslator(
        arch=X86_32,
        image_delta=_I386_DELTA,
        linear_map_base=X86_32.default_linear_map_base(),
    )


def _i386_va_to_phys(va: int) -> int | None:
    phys = va - _I386_DELTA
    return phys if phys >= 0 else None


def _build_i386_ring(names: Sequence[bytes]) -> _StubDump:
    """A closed 32-bit ring whose every member sits in the kernel image."""
    buf = bytearray(_I386_FIRST_ENTRY_PHYS + (len(names) + 1) * _ENTRY_STRIDE)
    for index, name in enumerate(names):
        entry_phys = _I386_FIRST_ENTRY_PHYS + index * _ENTRY_STRIDE
        if index == len(names) - 1:
            next_va = _I386_SENTINEL_VA
        else:
            next_va = entry_phys + _ENTRY_STRIDE + _I386_DELTA
        struct.pack_into(_I386_PTR_FMT, buf, entry_phys, next_va)
        name_at = entry_phys - _MOD_LIST_OFF + _MOD_NAME_OFF
        buf[name_at : name_at + len(name) + 1] = name + b"\x00"
    return _StubDump(data=bytes(buf))


def _walk_i386(dump: _StubDump, *, in_image: Any) -> int | None:
    return _walk_module_ring(
        dump,
        X86_32,
        _I386_SENTINEL_VA,
        _I386_FIRST_ENTRY_PHYS + _I386_DELTA,
        ptr_fmt=_I386_PTR_FMT,
        ptr_size=_I386_PTR_SIZE,
        va_to_phys=_i386_va_to_phys,
        mod_list_off=_MOD_LIST_OFF,
        mod_name_off=_MOD_NAME_OFF,
        in_image=in_image,
    )


class TestI386ImageResidencyStillRejects:
    """The one site whose behaviour the overlap actually changed."""

    def test_the_decoy_members_classify_linear_not_image(self) -> None:
        """The premise: `regime` never says IMAGE about an i386 image address."""
        translator = _i386_translator()
        member_va = _I386_FIRST_ENTRY_PHYS + _I386_DELTA

        assert translator.regime(member_va) is MapRegime.LINEAR
        assert translator.in_image_window(member_va)

    def test_the_old_spelling_accepted_the_decoy(self) -> None:
        """Fail-open, pinned so the regression cannot come back unnoticed.

        Not a test of shipped code -- nothing calls this any more -- but of the
        comparison that used to stand where `in_image` now does. Without it the
        fix below reads as a refactor rather than as a behaviour change.
        """
        translator = _i386_translator()
        dump = _build_i386_ring([b"ext4", b"btrfs", b"nfs"])

        assert (
            _walk_i386(
                dump,
                in_image=lambda va: translator.regime(va) is MapRegime.IMAGE,
            )
            == 3
        )

    def test_the_predicate_rejects_the_decoy(self) -> None:
        """`in_image_window` restores the rejection the regime test lost."""
        translator = _i386_translator()
        dump = _build_i386_ring([b"ext4", b"btrfs", b"nfs"])

        assert _walk_i386(dump, in_image=translator.in_image_window) is None
