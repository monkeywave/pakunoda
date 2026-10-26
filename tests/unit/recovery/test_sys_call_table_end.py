"""Tests for the symbol that ends ``sys_call_table`` and the content-measured length.

Two halves. `measure_table_length` runs on the shared synthetic kernel image
(`synthetic_sys_call_table`), so it is measured by the very tables the
name-free validator accepts. `recover_sys_call_table_end` runs on a small
fake memory: the measured x86_64 layout (NR rows, zero padding, then a
``vm_special_mapping`` whose ``name`` is ``"[vdso]"``), the arm64 layout (an
unnamed string straight after the table), the ``"[vvar]"`` decoy, and a fake
`SweptBodies` whose immediates agree, disagree, or are absent.
"""

from __future__ import annotations

from functools import partial

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.data_refs import DecodedFunction, ImmediateKind, ImmediateOperand
from pakunoda.arch.x86_32 import X86_32Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
from pakunoda.recovery.fingerprints import NI_SYS_CALL_TABLE_AARCH64, NI_SYS_CALL_TABLE_X86_64
from pakunoda.recovery.sys_call_table_end import (
    PAKUNODA_SYS_CALL_TABLE_END,
    SYS_CALL_TABLE_END_NO_NR_WARNING,
    SYS_CALL_TABLE_END_NR_DISAGREES_WARNING,
    VDSO_MAPPING,
    nr_candidates,
    recover_sys_call_table_end,
)
from pakunoda.recovery.sys_call_table_name_free import (
    measure_table_length,
    recover_never_assigned,
)
from tests.unit.recovery.synthetic_swept import FakeReads, FakeSweptBodies, body, imm
from tests.unit.recovery.synthetic_sys_call_table import (
    SyntheticImage,
    arm_image,
    small_window,  # noqa: F401 (autouse)
    x86_image,
)

_ROWS = (NI_SYS_CALL_TABLE_X86_64, NI_SYS_CALL_TABLE_AARCH64)
_X86_RELEASE = "6.1.128-pakunoda-nokallsyms"
_NR_61 = 451
_NR_68 = 462

#: Measured: S2alln (6.8) ``sys_call_table`` and the ``vdso_mapping`` after it.
_TABLE = 0xFFFF_FFFF_8240_02C0
_VDSO_68 = 0xFFFF_FFFF_8240_1140
_STRINGS = 0xFFFF_FFFF_8260_0000


# ---------------------------------------------------------------------------
# measure_table_length on the shared synthetic tables
# ---------------------------------------------------------------------------


def _x86_table(image: SyntheticImage, length: int) -> list[int]:
    return image.table(NI_SYS_CALL_TABLE_X86_64.pinned_at((6, 1)) | {335}, length, seed=0)


class TestMeasureTableLength:
    def test_x86_table_length_is_measured(self) -> None:
        image = x86_image(_X86_RELEASE)
        base = image.place(_x86_table(image, _NR_61))
        assert measure_table_length(base, _ROWS, image.extent, image.inputs()) == _NR_61

    def test_arm_table_length_is_measured(self) -> None:
        image = arm_image()
        pinned = NI_SYS_CALL_TABLE_AARCH64.pinned_at((6, 1))
        base = image.place(image.table(pinned, _NR_61, seed=0))
        assert measure_table_length(base, _ROWS, image.extent, image.inputs()) == _NR_61

    def test_agrees_with_the_base_the_validator_found(self) -> None:
        image = x86_image("6.8.0-52-generic")
        table = image.table(NI_SYS_CALL_TABLE_X86_64.pinned_at((6, 8)) | {335}, _NR_68, seed=0)
        image.place(table)
        inputs = image.inputs()
        base, _ = recover_never_assigned(_ROWS, image.extent, inputs)
        assert base is not None
        assert measure_table_length(base, _ROWS, image.extent, inputs) == _NR_68

    def test_a_base_off_by_one_slot_is_not_measured(self) -> None:
        image = x86_image(_X86_RELEASE)
        base = image.place(_x86_table(image, _NR_61))
        assert measure_table_length(base + 8, _ROWS, image.extent, image.inputs()) is None

    def test_a_table_too_short_for_the_pinned_slots_is_not_measured(self) -> None:
        image = x86_image(_X86_RELEASE)
        base = image.place(_x86_table(image, 400))  # ends before slot 423
        assert measure_table_length(base, _ROWS, image.extent, image.inputs()) is None

    def test_unknown_release_is_not_measured(self) -> None:
        image = x86_image(_X86_RELEASE)
        base = image.place(_x86_table(image, _NR_61))
        inputs = image.inputs(release="")
        assert measure_table_length(base, _ROWS, image.extent, inputs) is None

    def test_an_unmapped_base_is_not_measured(self) -> None:
        image = x86_image(_X86_RELEASE)
        assert measure_table_length(0x10, _ROWS, image.extent, image.inputs()) is None

    def test_a_stub_that_is_not_enosys_is_not_measured(self) -> None:
        image = x86_image(_X86_RELEASE, stub=bytes.fromhex("31c0c3"))  # xor eax,eax; ret
        base = image.place(_x86_table(image, _NR_61))
        assert measure_table_length(base, _ROWS, image.extent, image.inputs()) is None


# ---------------------------------------------------------------------------
# recover_sys_call_table_end
# ---------------------------------------------------------------------------


def _btf(*, with_mapping: bool = True) -> BTFTypeTable:
    """``struct vm_special_mapping`` as 6.x lays it out: ``name`` first."""
    types = [
        BTFType(id=0, kind=BTFKind.VOID, name="", size=0),
        BTFType(id=1, kind=BTFKind.INT, name="int", size=4),
    ]
    if with_mapping:
        members = [
            BTFMember(name=n, type_id=0, bit_offset=64 * i)
            for i, n in enumerate(("name", "pages", "fault", "mremap"))
        ]
        types.append(
            BTFType(id=2, kind=BTFKind.STRUCT, name="vm_special_mapping", size=32, members=members)
        )
    return BTFTypeTable(types)


def _memory(nr: int, padding: int, after: tuple[int, ...]) -> FakeReads:
    """The table's tail word, *padding* zero words, then the words *after*."""
    memory = FakeReads()
    end = _TABLE + nr * 8
    memory.put_words(end - 8, 0xFFFF_FFFF_8100_1000, *([0] * padding), *after, 0, 0, 0, 0)
    memory.put_bytes(_STRINGS, b"[vdso]\x00[vvar]\x00")
    return memory


def _x86_memory(nr: int = _NR_68, padding: int = 2, name: int = _STRINGS) -> FakeReads:
    """The measured 6.8 shape: two zero words, then ``vdso_mapping``."""
    return _memory(nr, padding, (name, 0xFFFF_FFFF_8300_0000, 0xFFFF_FFFF_8100_2000, 0))


def _body(*immediates: ImmediateOperand) -> DecodedFunction:
    return body(immediates=immediates)


def _do_syscall_64(nr: int) -> FakeSweptBodies:
    """x86_64: the 8-byte ``cmp`` against NR and the 4-byte one against NR - 1."""
    compare = ImmediateKind.COMPARE
    return FakeSweptBodies({"do_syscall_64": _body(imm(nr, compare, 8), imm(nr - 1, compare, 4))})


#: Both 64-bit architectures' bound functions, so one fake can host either body.
_ALL_BOUND = X86_64Arch().syscall_bound_functions + AArch64Arch().syscall_bound_functions

_recover = partial(
    recover_sys_call_table_end,
    table_va=_TABLE,
    word_bytes=8,
    nr_bound_functions=_ALL_BOUND,
)


class TestBoundary:
    def test_x86_68_names_vdso_mapping_after_two_zero_words(self) -> None:
        found, reason = _recover(
            nr_content=_NR_68, bodies=None, reads=_x86_memory(), btf_table=_btf()
        )
        assert (found, reason) == ((VDSO_MAPPING, _VDSO_68), "")
        assert _VDSO_68 == _TABLE + 464 * 8

    def test_one_padding_word_as_on_61(self) -> None:
        found, _ = _recover(
            nr_content=_NR_61, bodies=None, reads=_x86_memory(_NR_61, padding=1), btf_table=_btf()
        )
        assert found == (VDSO_MAPPING, _TABLE + 452 * 8)

    def test_arm_unnamed_string_gets_the_marker_at_nr(self) -> None:
        memory = _memory(_NR_61, 0, (int.from_bytes(b"compat\x00\x00", "little"),))
        found, reason = _recover(nr_content=_NR_61, bodies=None, reads=memory, btf_table=_btf())
        assert (found, reason) == ((PAKUNODA_SYS_CALL_TABLE_END, _TABLE + _NR_61 * 8), "")

    def test_vvar_mapping_is_not_vdso_and_gets_the_marker(self) -> None:
        memory = _x86_memory(name=_STRINGS + 7)  # name -> "[vvar]"
        found, _ = _recover(nr_content=_NR_68, bodies=None, reads=memory, btf_table=_btf())
        assert found == (PAKUNODA_SYS_CALL_TABLE_END, _TABLE + _NR_68 * 8)

    def test_without_btf_the_marker_is_published(self) -> None:
        found, _ = _recover(nr_content=_NR_68, bodies=None, reads=_x86_memory(), btf_table=None)
        assert found == (PAKUNODA_SYS_CALL_TABLE_END, _TABLE + _NR_68 * 8)

    def test_btf_without_vm_special_mapping_gets_the_marker(self) -> None:
        found, _ = _recover(
            nr_content=_NR_68, bodies=None, reads=_x86_memory(), btf_table=_btf(with_mapping=False)
        )
        assert found is not None and found[0] == PAKUNODA_SYS_CALL_TABLE_END

    def test_padding_beyond_four_words_gets_the_marker(self) -> None:
        memory = _x86_memory(padding=4)
        found, _ = _recover(nr_content=_NR_68, bodies=None, reads=memory, btf_table=_btf())
        assert found == (PAKUNODA_SYS_CALL_TABLE_END, _TABLE + _NR_68 * 8)

    def test_an_unreadable_tail_gets_the_marker(self) -> None:
        found, _ = _recover(nr_content=_NR_68, bodies=None, reads=FakeReads(), btf_table=_btf())
        assert found == (PAKUNODA_SYS_CALL_TABLE_END, _TABLE + _NR_68 * 8)

    def test_a_dangling_name_pointer_gets_the_marker(self) -> None:
        memory = _x86_memory(name=0xFFFF_FFFF_8270_0000)
        found, _ = _recover(nr_content=_NR_68, bodies=None, reads=memory, btf_table=_btf())
        assert found is not None and found[0] == PAKUNODA_SYS_CALL_TABLE_END


class TestLength:
    @pytest.mark.parametrize("nr_content", [None, 0])
    def test_no_content_length_refuses(self, nr_content: int | None) -> None:
        found, reason = _recover(
            nr_content=nr_content,
            bodies=_do_syscall_64(_NR_68),
            reads=_x86_memory(),
            btf_table=_btf(),
        )
        assert (found, reason) == (None, SYS_CALL_TABLE_END_NO_NR_WARNING)

    def test_code_compare_agrees(self) -> None:
        found, reason = _recover(
            nr_content=_NR_68, bodies=_do_syscall_64(_NR_68), reads=_x86_memory(), btf_table=_btf()
        )
        assert (found, reason) == ((VDSO_MAPPING, _VDSO_68), "")

    def test_code_compare_disagrees(self) -> None:
        found, reason = _recover(
            nr_content=_NR_68, bodies=_do_syscall_64(_NR_61), reads=_x86_memory(), btf_table=_btf()
        )
        assert found is None
        assert reason == SYS_CALL_TABLE_END_NR_DISAGREES_WARNING.format(
            _NR_68, "do_syscall_64", "0x1c3"
        )  # the 4-byte 0x1c2 is no candidate

    def test_the_narrow_compare_against_nr_minus_one_does_not_count(self) -> None:
        # Content one short of the bound: only the 4-byte cmp matches -- refused.
        found, reason = _recover(
            nr_content=_NR_68 - 1,
            bodies=_do_syscall_64(_NR_68),
            reads=_x86_memory(_NR_68 - 1),
            btf_table=_btf(),
        )
        assert found is None and "do_syscall_64" in reason

    def test_arm_move_in_constprop_agrees(self) -> None:
        bodies = FakeSweptBodies(
            {"el0_svc_common.constprop.0": _body(imm(_NR_61, ImmediateKind.MOVE, 4))}
        )
        memory = _memory(_NR_61, 0, (int.from_bytes(b"compat\x00\x00", "little"),))
        found, reason = _recover(nr_content=_NR_61, bodies=bodies, reads=memory, btf_table=_btf())
        assert (found, reason) == ((PAKUNODA_SYS_CALL_TABLE_END, _TABLE + _NR_61 * 8), "")

    def test_a_decoded_body_without_immediates_disagrees(self) -> None:
        bodies = FakeSweptBodies({"el0_svc_common": _body()})
        found, reason = _recover(
            nr_content=_NR_61, bodies=bodies, reads=_x86_memory(_NR_61, padding=1), btf_table=_btf()
        )
        assert found is None
        assert reason == SYS_CALL_TABLE_END_NR_DISAGREES_WARNING.format(
            _NR_61, "el0_svc_common", "none"
        )

    def test_one_of_two_bodies_carrying_nr_confirms_it(self) -> None:
        bodies = FakeSweptBodies(
            {
                "el0_svc_common.constprop.0": _body(imm(_NR_61, ImmediateKind.MOVE, 4)),
                "el0_svc_common": _body(),  # receives NR in a register: no immediate
            }
        )
        memory = _memory(_NR_61, 0, (int.from_bytes(b"compat\x00\x00", "little"),))
        found, reason = _recover(nr_content=_NR_61, bodies=bodies, reads=memory, btf_table=_btf())
        assert (found, reason) == ((PAKUNODA_SYS_CALL_TABLE_END, _TABLE + _NR_61 * 8), "")

    def test_two_bodies_neither_carrying_nr_refuses(self) -> None:
        bodies = FakeSweptBodies(
            {
                "el0_svc_common.constprop.0": _body(imm(_NR_68, ImmediateKind.MOVE, 4)),
                "el0_svc_common": _body(),
            }
        )
        found, reason = _recover(
            nr_content=_NR_61, bodies=bodies, reads=_x86_memory(_NR_61, padding=1), btf_table=_btf()
        )
        assert found is None
        assert reason == SYS_CALL_TABLE_END_NR_DISAGREES_WARNING.format(
            _NR_61, "el0_svc_common.constprop.0, el0_svc_common", "0x1ce"
        )

    def test_no_body_decoded_leaves_content_alone(self) -> None:
        found, reason = _recover(
            nr_content=_NR_68, bodies=FakeSweptBodies(), reads=_x86_memory(), btf_table=_btf()
        )
        assert (found, reason) == ((VDSO_MAPPING, _VDSO_68), "")

    def test_no_bound_functions_leaves_content_alone(self) -> None:
        """An empty tuple asks for no body, even one that would disagree."""
        found, reason = _recover(
            nr_content=_NR_68,
            bodies=_do_syscall_64(_NR_61),
            reads=_x86_memory(),
            btf_table=_btf(),
            nr_bound_functions=(),
        )
        assert (found, reason) == ((VDSO_MAPPING, _VDSO_68), "")

    def test_only_the_named_bound_functions_are_consulted(self) -> None:
        """An x86_64 body is invisible to the arm64 names."""
        arm_names = AArch64Arch().syscall_bound_functions
        found, reason = _recover(
            nr_content=_NR_68,
            bodies=_do_syscall_64(_NR_61),
            reads=_x86_memory(),
            btf_table=_btf(),
            nr_bound_functions=arm_names,
        )
        assert (found, reason) == ((VDSO_MAPPING, _VDSO_68), "")


class TestSyscallBoundFunctions:
    def test_x86_64_bounds_in_do_syscall_64(self) -> None:
        assert X86_64Arch().syscall_bound_functions == ("do_syscall_64",)

    def test_aarch64_passes_nr_from_el0_svc_common(self) -> None:
        assert AArch64Arch().syscall_bound_functions == (
            "el0_svc_common.constprop.0",
            "el0_svc_common",
        )

    def test_base_default_is_empty(self) -> None:
        """An architecture that names none inherits the base default."""
        assert "syscall_bound_functions" not in vars(X86_32Arch)
        assert X86_32Arch().syscall_bound_functions == ()


class TestNrCandidates:
    def test_pointer_wide_compares_and_any_move(self) -> None:
        decoded = _body(
            imm(0x1CE, ImmediateKind.COMPARE, 8),
            imm(0x1CD, ImmediateKind.COMPARE, 4),
            imm(0x1C3, ImmediateKind.MOVE, 4),
        )
        assert nr_candidates(decoded, 8) == {0x1CE, 0x1C3}

    def test_word_width_selects_the_compare(self) -> None:
        decoded = _body(imm(0x1CE, ImmediateKind.COMPARE, 8), imm(0x1CD, ImmediateKind.COMPARE, 4))
        assert nr_candidates(decoded, 4) == {0x1CD}
