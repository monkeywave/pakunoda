"""R249: the ``modules`` recovery's two soundness fixes.

On Pixel 7 Android the derived image window spans the modules loaded around
the image, so 305 of 320 real modules counted as image-resident and the true
ring was rejected; meanwhile the USB FunctionFS ``ffs_devices`` ring ("ptp",
"mtp", "adb") carried valid names at the module-name offset and was published.

Pinned here: `VirtualTranslator.in_image_by_walk` lets a verified walk overrule
a too-wide window, `_has_module_state` requires ``struct module.state`` to hold
a `enum module_state` value, `_walk_module_ring` applies that check to every
member, and `_recover_modules` honours an injected residency predicate on both
of its routes.
"""

from __future__ import annotations

import importlib
import struct
from dataclasses import replace
from typing import TYPE_CHECKING, Any

import pytest

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.data_symbols import _has_module_state, _recover_modules, _walk_module_ring

if TYPE_CHECKING:
    from types import SimpleNamespace

    from pakunoda.core.translate import VirtualTranslator


def _fixtures(module: str) -> Any:
    """A sibling test module's fixtures, imported without mypy following it.

    The modules reused below predate strict typing of their stubs (each fails
    `mypy` on its own with ``arg-type`` errors), and a static import would
    report those errors against this file too.
    """
    return importlib.import_module(f"tests.unit.{module}")


_translate_tests = _fixtures("core.test_translate")
_ring_tests = _fixtures("test_data_symbols_module_ring")
_routes_tests = _fixtures("test_data_symbols_modules_routes")
_StubDump = _fixtures("test_pipeline_pointer_following")._StubDump
_StubWalker = _translate_tests._StubWalker
_x86_64 = _translate_tests._x86_64
_DELTA = _ring_tests._DELTA
_FIRST_ENTRY_PHYS = _ring_tests._FIRST_ENTRY_PHYS
_MOD_LIST_OFF = _ring_tests._MOD_LIST_OFF
_MOD_NAME_OFF = _ring_tests._MOD_NAME_OFF
_PTR_FMT = _ring_tests._PTR_FMT
_PTR_SIZE = _ring_tests._PTR_SIZE
_SENTINEL_VA = _ring_tests._SENTINEL_VA
_build_ring = _ring_tests._build_ring
_entry_phys = _ring_tests._entry_phys
_members_in_vmalloc = _ring_tests._members_in_vmalloc
_va_to_phys = _ring_tests._va_to_phys
ARCH = _routes_tests.ARCH
BUF_SIZE = _routes_tests.BUF_SIZE
DATA_WINDOW = _routes_tests.DATA_WINDOW
DELTA = _routes_tests.DELTA
ENTRY_PHYS = _routes_tests.ENTRY_PHYS
FAR_SENTINEL_PHYS = _routes_tests.FAR_SENTINEL_PHYS
INIT_TASK = _routes_tests.INIT_TASK
MOD_LIST_OFF = _routes_tests.MOD_LIST_OFF
MOD_NAME_OFF = _routes_tests.MOD_NAME_OFF
_in_image = _routes_tests._in_image
_module_ring = _routes_tests._module_ring
_read_function = _routes_tests._read_function
_translator = _routes_tests._translator

# ---------------------------------------------------------------------------
# VirtualTranslator.in_image_by_walk
# ---------------------------------------------------------------------------

#: A non-KASLR x86_64 ``MODULES_VADDR`` address: inside the derived image
#: window, but never image memory.
MODULE_VA = 0xFFFF_FFFF_A000_1000
#: Where the MMU actually puts that module page -- anywhere but ``va - delta``.
MODULE_WALKED_PHYS = 0x7_3450_0000
#: A genuine kernel-text address, which the walk maps by the image delta.
IMAGE_VA = 0xFFFF_FFFF_8100_0000


def _walked(answers: dict[int, int]) -> VirtualTranslator:
    """The x86_64 test translator with a walker that answers *answers* only."""
    translator: VirtualTranslator = replace(_x86_64(), walker=_StubWalker(answers))
    return translator


def _image_phys(translator: VirtualTranslator, va: int) -> int:
    assert translator.image_delta is not None
    return va - translator.image_delta


class TestInImageByWalk:
    def test_the_derived_window_contains_the_module_address(self) -> None:
        """The premise: the window alone calls a module image-resident."""
        assert _x86_64().in_image_window(MODULE_VA)

    def test_a_walk_elsewhere_than_the_image_delta_is_not_image(self) -> None:
        translator = _walked({MODULE_VA: MODULE_WALKED_PHYS})
        assert _image_phys(translator, MODULE_VA) != MODULE_WALKED_PHYS
        assert translator.in_image_window(MODULE_VA)
        assert translator.in_image_by_walk(MODULE_VA) is False

    def test_a_walk_onto_the_image_delta_is_image(self) -> None:
        translator = _x86_64()
        walked = _walked({IMAGE_VA: _image_phys(translator, IMAGE_VA)})
        assert walked.in_image_by_walk(IMAGE_VA) is True

    @pytest.mark.parametrize("va", [MODULE_VA, IMAGE_VA, 0xFFFF_8880_0000_1000, 0x1000])
    def test_without_a_walker_it_is_the_window(self, va: int) -> None:
        translator = _x86_64()
        assert translator.walker is None
        assert translator.in_image_by_walk(va) is translator.in_image_window(va)

    def test_without_an_image_delta_it_is_the_window(self) -> None:
        translator = replace(_walked({MODULE_VA: MODULE_WALKED_PHYS}), image_delta=None)
        assert translator.in_image_by_walk(MODULE_VA) is translator.in_image_window(MODULE_VA)

    def test_a_declined_walk_keeps_the_windows_answer(self) -> None:
        translator = _walked({})
        assert translator.in_image_by_walk(MODULE_VA) is True

    def test_outside_the_window_is_never_image_and_is_not_walked(self) -> None:
        linear_va = 0xFFFF_8880_0000_1000
        walker = _StubWalker({linear_va: linear_va - _x86_64().image_delta})
        translator = replace(_x86_64(), walker=walker)
        assert not translator.in_image_window(linear_va)
        assert translator.in_image_by_walk(linear_va) is False
        assert walker.calls == []


# ---------------------------------------------------------------------------
# _has_module_state
# ---------------------------------------------------------------------------

STATE_LIST_PHYS = 0x100
STATE_LIST_OFF = 16
STATE_OFF = 0
STATE_PHYS = STATE_LIST_PHYS - STATE_LIST_OFF + STATE_OFF
#: A kernel pointer's low word, as ``ffs_devices`` carries in this slot.
POINTER_LOW_WORD = 0x8123_4560


def _state_dump(value: int) -> Any:
    buf = bytearray(0x200)
    struct.pack_into("<Q", buf, STATE_PHYS, 0xFFFF_FFC0_0000_0000 | value)
    return _StubDump(data=bytes(buf))


def _has_state(dump: Any, list_phys: int = STATE_LIST_PHYS) -> bool:
    return _has_module_state(
        dump,
        X86_64Arch(),
        list_phys,
        STATE_LIST_OFF,
        STATE_OFF,
    )


class TestHasModuleState:
    @pytest.mark.parametrize("state", [0, 1, 2, 3])
    def test_every_module_state_is_accepted(self, state: int) -> None:
        assert _has_state(_state_dump(state)) is True

    @pytest.mark.parametrize("value", [4, POINTER_LOW_WORD])
    def test_a_value_past_the_enum_is_rejected(self, value: int) -> None:
        assert _has_state(_state_dump(value)) is False

    def test_the_word_is_read_in_the_architectures_byte_order(self) -> None:
        buf = bytearray(0x200)
        struct.pack_into(">I", buf, STATE_PHYS, 1)  # 0x01000000 little-endian
        assert _has_state(_StubDump(data=bytes(buf))) is False

    def test_an_unreadable_address_is_rejected(self) -> None:
        assert _has_state(_state_dump(1), list_phys=0x10_0000) is False


# ---------------------------------------------------------------------------
# _walk_module_ring with mod_state_off
# ---------------------------------------------------------------------------

#: ``struct module.state`` sits before ``list`` in the real layout.
RING_STATE_OFF = 0
FFS_NAMES = [b"ptp", b"mtp", b"adb"]


def _ring_with_states(states: list[int]) -> Any:
    """The module-ring fixture with *states* written into each member's state slot."""
    buf = bytearray(_build_ring(FFS_NAMES).data)
    for index, state in enumerate(states):
        state_at = _entry_phys(index) - _MOD_LIST_OFF + RING_STATE_OFF
        struct.pack_into("<I", buf, state_at, state)
    return _StubDump(data=bytes(buf))


def _walk_states(dump: Any, state_off: int | None) -> int | None:
    return _walk_module_ring(
        dump,
        X86_64Arch(),
        _SENTINEL_VA,
        _FIRST_ENTRY_PHYS + _DELTA,
        ptr_fmt=_PTR_FMT,
        ptr_size=_PTR_SIZE,
        va_to_phys=_va_to_phys,
        mod_list_off=_MOD_LIST_OFF,
        mod_name_off=_MOD_NAME_OFF,
        in_image=_members_in_vmalloc,
        mod_state_off=state_off,
    )


class TestWalkModuleRingState:
    def test_the_ffs_devices_decoy_is_rejected(self) -> None:
        """Valid names, a pointer in the state slot: not the module list."""
        dump = _ring_with_states([POINTER_LOW_WORD] * len(FFS_NAMES))
        assert _walk_states(dump, RING_STATE_OFF) is None

    def test_one_bad_member_rejects_the_ring(self) -> None:
        dump = _ring_with_states([0, 0, POINTER_LOW_WORD])
        assert _walk_states(dump, RING_STATE_OFF) is None

    def test_the_same_ring_with_valid_states_is_accepted(self) -> None:
        dump = _ring_with_states([0, 1, 2])
        assert _walk_states(dump, RING_STATE_OFF) == len(FFS_NAMES)

    def test_no_state_offset_keeps_the_old_behaviour(self) -> None:
        dump = _ring_with_states([POINTER_LOW_WORD] * len(FFS_NAMES))
        assert _walk_states(dump, None) == len(FFS_NAMES)


# ---------------------------------------------------------------------------
# _recover_modules with an injected in_image predicate
# ---------------------------------------------------------------------------

RING_NAMES = [b"nf_tables", b"virtio_net"]


def _ring_buf() -> bytearray:
    buf = bytearray(BUF_SIZE)
    _module_ring(buf, FAR_SENTINEL_PHYS, RING_NAMES)
    return buf


def _members_as_image(va: int) -> bool:
    """The Pixel 7 failure: the ring's members read as image-resident."""
    return bool(_in_image(va)) or va - DELTA >= ENTRY_PHYS


def _window_must_not_be_asked(va: int) -> bool:
    raise AssertionError("in_image_window consulted despite an injected predicate")


def _strict_translator() -> SimpleNamespace:
    translator: SimpleNamespace = _translator()
    translator.in_image_window = _window_must_not_be_asked
    return translator


def _recover(translator: Any, **kwargs: Any) -> tuple[int | None, str]:
    return _recover_modules(
        _StubDump(data=bytes(_ring_buf())),
        ARCH,
        INIT_TASK,
        translator,
        mod_list_off=MOD_LIST_OFF,
        mod_name_off=MOD_NAME_OFF,
        va_pa_delta=DELTA,
        **kwargs,
    )


HEAD_VA = FAR_SENTINEL_PHYS + DELTA


class TestRecoverModulesInjectedPredicate:
    def test_the_scan_publishes_the_ring_by_default(self) -> None:
        found, _ = _recover(_translator(), data_window=DATA_WINDOW)
        assert found == HEAD_VA

    def test_the_scan_uses_the_predicate_not_the_window(self) -> None:
        found, _ = _recover(_strict_translator(), data_window=DATA_WINDOW, in_image=_in_image)
        assert found == HEAD_VA

    def test_a_predicate_rejecting_the_ring_changes_the_scan_outcome(self) -> None:
        found, _ = _recover(_translator(), data_window=DATA_WINDOW, in_image=_members_as_image)
        assert found is None

    def test_the_xref_alone_publishes_the_ring_by_default(self) -> None:
        found, _ = _recover(_translator(), read_function=_read_function(HEAD_VA, "print_modules"))
        assert found == HEAD_VA

    def test_the_xref_uses_the_predicate_not_the_window(self) -> None:
        found, _ = _recover(
            _strict_translator(),
            in_image=_in_image,
            read_function=_read_function(HEAD_VA, "print_modules"),
        )
        assert found == HEAD_VA

    def test_a_predicate_rejecting_the_ring_changes_the_xref_outcome(self) -> None:
        found, _ = _recover(
            _translator(),
            in_image=_members_as_image,
            read_function=_read_function(HEAD_VA, "print_modules"),
        )
        assert found is None
