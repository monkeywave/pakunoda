"""Tests for the namespace and credential family of synthesized data symbols.

Five globals -- ``init_nsproxy``, ``init_fs``, ``init_cred``, ``init_pid_ns``
and ``init_user_ns`` -- reachable from ``init_task`` and, until now, not
reached. ``init_pid_ns`` is the one that motivated the rest: Vol3
``linux.pidhashtable`` requires it outright, it is in `VOL3_REQUIRED_SYMBOLS`,
and it had no recovery at all while sitting one dereference from a pointer
`_follow_nsproxy_to_init_net` was already reading and throwing away.

What is pinned here is mostly the *refusals*. A wrong ``init_pid_ns`` is worse
than an absent one -- the plugin does not degrade on a bad namespace, it walks
it and prints a container's processes as the host's -- so the acceptance rule
is two independent derivations agreeing on an image-resident address, and every
way that rule can fail has a test.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING
from unittest.mock import patch

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.translate import X86_64_LA57_DIRECT_MAP_LO, MapRegime
from pakunoda.init_task import InitTaskResult, btf_member_offset
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFTypeTable
from pakunoda.symbol_synthesis.entry import synthesize_data_symbols
from pakunoda.symbol_synthesis.namespaces import (
    PID_NAMESPACE_CHILD_REAPER_WARNING,
    PID_NAMESPACE_LEVEL_WARNING,
    PID_NAMESPACE_UNREADABLE_WARNING,
    _published_derivation,
    _recover_init_pid_ns,
    _recover_init_user_ns,
    _reject_implausible_pid_namespace,
    _upid_zero_namespace,
)
from pakunoda.symbol_synthesis.pointer_chains import (
    NsproxyChain,
    _dereference,
    _follow_nsproxy_to_init_net,
    _init_task_pointer,
)
from pakunoda.symbol_synthesis.sources import (
    CORROBORATION_NO_SOURCE_WARNING,
    NO_IMAGE_WINDOW_SILENCE,
    OFF_IMAGE_SILENCE,
    DerivationSource,
    _corroborate,
    _only_if_image_resident,
)
from tests.unit.test_pipeline_pointer_following import (
    _build_btf_table,
    _make_btf_type,
    _StubDump,
)

if TYPE_CHECKING:
    from collections.abc import Collection

# ---------------------------------------------------------------------------
# A synthetic kernel image
# ---------------------------------------------------------------------------
#
# Everything is in the x86_64 kernel-image regime, so a VA is its physical
# address plus one delta and the residency gate accepts it. That is the
# arrangement a real dump has for every symbol in this family -- they are all
# statically linked -- and it is what lets a test express "this pointer went
# somewhere it should not have" by simply writing a linear-map address.

_DELTA = 0xFFFF_FFFF_8000_0000
_INIT_TASK_PHYS = 0x10_0000
_NSPROXY_PHYS = 0x20_0000
_PID_PHYS = 0x21_0000
_PID_NS_PHYS = 0x22_0000
_USER_NS_PHYS = 0x23_0000
_CRED_PHYS = 0x24_0000
_FS_PHYS = 0x25_0000
_NET_PHYS = 0x26_0000
_REAPER_PHYS = 0x27_0000
_IMAGE_SIZE = 0x30_0000

#: A slab address: a legal kernel VA that is not in the image window, which is
#: what a borrowed or reassigned pointer looks like on a real dump.
_LINEAR_MAP_VA = 0xFFFF_8880_0400_0000

#: A kernel VA (inside `X86_64Arch.kernel_va_range`) that the stub `regime`
#: below places in no mapping: below the 4-level direct map, above nothing.
_UNMAPPED_KERNEL_VA = 0xFF00_0000_0400_0000

#: Every member offset the family reads, by struct. Small, but laid out in the
#: same order and shape the real structures use, so an off-by-one in the
#: `pid.numbers[0].ns` arithmetic (a flexible array, not a pointer) shows up as
#: a wrong address rather than as a read of the same word.
_MEMBERS: dict[str, dict[str, int]] = {
    "task_struct": {"nsproxy": 0x100, "thread_pid": 0x108, "fs": 0x110, "cred": 0x118},
    "nsproxy": {"net_ns": 0x20, "pid_ns_for_children": 0x28},
    "pid": {"numbers": 0x40},
    "upid": {"nr": 0x0, "ns": 0x8},
    "pid_namespace": {"level": 0x10, "child_reaper": 0x18, "user_ns": 0x20},
    "cred": {"user_ns": 0x30},
}


def _va(phys: int) -> int:
    """The kernel-image VA of a physical address in this synthetic dump."""
    return phys + _DELTA


def _btf(omit: Collection[str] = ()) -> BTFTypeTable:
    """Describe the structures above, minus any ``"struct.member"`` in *omit*.

    Omission is how a version difference is expressed: on a pre-4.19 kernel BTF
    simply has no ``task_struct.thread_pid``, and the derivation that needs it
    has to drop out rather than fail.
    """
    types = [
        _make_btf_type(
            id=index,
            name=struct_name,
            kind=BTFKind.STRUCT,
            members=[
                BTFMember(name=member, type_id=0, bit_offset=offset * 8)
                for member, offset in members.items()
                if f"{struct_name}.{member}" not in omit
            ],
        )
        for index, (struct_name, members) in enumerate(_MEMBERS.items(), start=1)
    ]
    return _build_btf_table(types)


def _build_space(
    *,
    nsproxy_va: int = _va(_NSPROXY_PHYS),
    thread_pid_va: int = _va(_PID_PHYS),
    fs_va: int = _va(_FS_PHYS),
    cred_va: int = _va(_CRED_PHYS),
    nsproxy_pid_ns_va: int = _va(_PID_NS_PHYS),
    upid_pid_ns_va: int = _va(_PID_NS_PHYS),
    level: int = 0,
    child_reaper_va: int = _va(_REAPER_PHYS),
    pid_ns_user_ns_va: int = _va(_USER_NS_PHYS),
    cred_user_ns_va: int = _va(_USER_NS_PHYS),
) -> _StubDump:
    """Lay out the synthetic image; pass ``0`` for any field to NULL it."""
    buf = bytearray(_IMAGE_SIZE)
    fields = {
        _INIT_TASK_PHYS + _MEMBERS["task_struct"]["nsproxy"]: nsproxy_va,
        _INIT_TASK_PHYS + _MEMBERS["task_struct"]["thread_pid"]: thread_pid_va,
        _INIT_TASK_PHYS + _MEMBERS["task_struct"]["fs"]: fs_va,
        _INIT_TASK_PHYS + _MEMBERS["task_struct"]["cred"]: cred_va,
        _NSPROXY_PHYS + _MEMBERS["nsproxy"]["net_ns"]: _va(_NET_PHYS),
        _NSPROXY_PHYS + _MEMBERS["nsproxy"]["pid_ns_for_children"]: nsproxy_pid_ns_va,
        _PID_PHYS + _MEMBERS["pid"]["numbers"] + _MEMBERS["upid"]["ns"]: upid_pid_ns_va,
        _PID_NS_PHYS + _MEMBERS["pid_namespace"]["child_reaper"]: child_reaper_va,
        _PID_NS_PHYS + _MEMBERS["pid_namespace"]["user_ns"]: pid_ns_user_ns_va,
        _CRED_PHYS + _MEMBERS["cred"]["user_ns"]: cred_user_ns_va,
    }
    for offset, value in fields.items():
        struct.pack_into("<Q", buf, offset, value)
    struct.pack_into("<I", buf, _PID_NS_PHYS + _MEMBERS["pid_namespace"]["level"], level)
    return _StubDump(data=bytes(buf))


@dataclass(frozen=True)
class _Readers:
    """The three closures `synthesize_data_symbols` builds, over a stub dump.

    Rebuilt here rather than imported because they are nested functions by
    design -- they close over the architecture and the translator -- and the
    helpers under test take them as parameters precisely so a test can supply
    its own.
    """

    dump: _StubDump

    def read_ptr(self, phys: int) -> int | None:
        arch = X86_64Arch()
        try:
            raw: int = struct.unpack("<Q", self.dump.read(phys, 8))[0]
        except Exception:
            return None
        if raw == 0:
            return None
        masked = arch.mask_pointer(raw)
        return masked if arch.is_kernel_va(masked) else None

    def read_u32(self, phys: int) -> int | None:
        try:
            value: int = struct.unpack("<I", self.dump.read(phys, 4))[0]
        except Exception:
            return None
        return value

    def va_to_phys(self, va: int) -> int | None:
        phys = va - _DELTA
        return phys if 0 <= phys < len(self.dump.data) else None

    def regime(self, va: int) -> MapRegime | None:
        """The 4-level x86_64 layout: image, linear map, or no mapping at all.

        Deliberately narrower than `VirtualTranslator.regime`, which names any
        unplaced kernel VA ``VMALLOC`` by elimination: a stub that can also say
        "no mapping" is what lets a test reach the one refusal the
        child_reaper gate still files for an untranslatable pointer.
        """
        arch = X86_64Arch()
        linear = arch.linear_map_va_range(va_bits=48)
        if linear is not None and linear[0] <= va <= linear[1]:
            return MapRegime.LINEAR
        low, high = _IMAGE_WINDOW
        return MapRegime.IMAGE if low <= va <= high else None


#: The window `X86_64Arch.kernel_image_va_range` answers with at 48 bits.
_IMAGE_WINDOW = X86_64Arch().kernel_image_va_range(va_bits=48)


def _chain(readers: _Readers, btf: BTFTypeTable) -> NsproxyChain:
    """Walk ``init_task.nsproxy`` over the synthetic image."""
    return _follow_nsproxy_to_init_net(
        btf,
        _INIT_TASK_PHYS,
        btf_member_offset,
        readers.read_ptr,
        readers.va_to_phys,
    )


def _recover_pid_ns(
    readers: _Readers,
    btf: BTFTypeTable,
    symbols: dict[str, int] | None = None,
) -> tuple[int | None, str]:
    """Drive `_recover_init_pid_ns` over the synthetic image."""
    return _recover_init_pid_ns(
        btf,
        _INIT_TASK_PHYS,
        _chain(readers, btf),
        read_ptr=readers.read_ptr,
        read_u32=readers.read_u32,
        va_to_phys=readers.va_to_phys,
        regime=readers.regime,
        image_window=_IMAGE_WINDOW,
        symbols=symbols,
        reshift=lambda value: value,
    )


# ---------------------------------------------------------------------------
# The corroboration rule itself
# ---------------------------------------------------------------------------


class TestCorroborate:
    """Two independent derivations must agree, and each failure is its own."""

    def test_two_agreeing_sources_are_accepted(self) -> None:
        agreed, refusal = _corroborate(
            "s",
            [
                DerivationSource("a", 0x1000),
                DerivationSource("b", 0x1000),
                DerivationSource("c", None, "silent"),
            ],
        )
        assert agreed == 0x1000
        assert refusal == "", "an accepted symbol has nothing to explain"

    def test_no_source_names_every_silence(self) -> None:
        """Nothing was read, so nothing was rejected -- and each reason differs."""
        _, refusal = _corroborate(
            "s",
            [
                DerivationSource("a", None, "BTF lacks the member"),
                DerivationSource("b", None, "the pointer was NULL"),
            ],
        )
        assert refusal.startswith(
            CORROBORATION_NO_SOURCE_WARNING.split("{")[0].format(),
        )
        assert "BTF lacks the member" in refusal
        assert "the pointer was NULL" in refusal

    def test_a_single_answer_is_refused(self) -> None:
        """One reading is not a recovery: nothing could contradict it."""
        agreed, refusal = _corroborate(
            "s",
            [
                DerivationSource("a", 0x2000),
                DerivationSource("b", None, "BTF lacks the member"),
                DerivationSource("c", None, "not in the symbol table"),
            ],
        )
        assert agreed is None
        assert "only one of its 3" in refusal
        assert "a = 0x2000" in refusal
        # The silent sources still say why, because that is what tells a reader
        # whether the missing corroboration was ever available on this kernel.
        assert "BTF lacks the member" in refusal
        assert "not in the symbol table" in refusal

    def test_disagreement_is_refused_loudly_and_never_broken(self) -> None:
        """A tie is a defect signal, so no source order or preference wins."""
        agreed, refusal = _corroborate(
            "s",
            [
                DerivationSource("a", 0x3000),
                DerivationSource("b", 0x4000),
            ],
        )
        assert agreed is None
        assert "do not agree" in refusal
        assert "a = 0x3000" in refusal and "b = 0x4000" in refusal

    def test_disagreement_outranks_the_single_source_reason(self) -> None:
        """Three sources, two answers: the disagreement is the finding."""
        _, refusal = _corroborate(
            "s",
            [
                DerivationSource("a", 0x3000),
                DerivationSource("b", 0x4000),
                DerivationSource("c", None, "silent"),
            ],
        )
        assert "do not agree" in refusal
        assert "only one of its" not in refusal


class TestImageResidency:
    """A rejection gate: it can silence a source, never promote one."""

    def test_an_image_address_passes_through_unchanged(self) -> None:
        source = DerivationSource("a", _va(_PID_NS_PHYS))
        assert _only_if_image_resident(source, _IMAGE_WINDOW) is source

    def test_a_linear_map_address_is_silenced_with_its_value(self) -> None:
        """A slab address under a static symbol's name is the R16 defect."""
        silenced = _only_if_image_resident(
            DerivationSource("a", _LINEAR_MAP_VA),
            _IMAGE_WINDOW,
        )
        assert silenced.va is None
        assert f"{_LINEAR_MAP_VA:#x}" in silenced.silence
        assert OFF_IMAGE_SILENCE.split("{")[0] in silenced.silence

    def test_an_unplaceable_image_silences_rather_than_admits(self) -> None:
        """None from `kernel_image_va_range` must fail closed, not fall through."""
        silenced = _only_if_image_resident(DerivationSource("a", _va(0)), None)
        assert silenced.va is None
        assert NO_IMAGE_WINDOW_SILENCE.split("{")[0] in silenced.silence

    def test_an_already_silent_source_is_left_alone(self) -> None:
        source = DerivationSource("a", None, "BTF lacks the member")
        assert _only_if_image_resident(source, _IMAGE_WINDOW) is source


# ---------------------------------------------------------------------------
# The individual derivations
# ---------------------------------------------------------------------------


class TestDerivationSteps:
    """Each step names itself when it fails, and composes its route when it does not."""

    def test_init_task_pointer_reads_a_member(self) -> None:
        readers = _Readers(_build_space())
        source = _init_task_pointer(_btf(), _INIT_TASK_PHYS, "fs", readers.read_ptr)
        assert source.va == _va(_FS_PHYS)
        assert source.name == "init_task.fs"

    def test_init_task_pointer_reports_an_absent_btf_member(self) -> None:
        readers = _Readers(_build_space())
        source = _init_task_pointer(
            _btf(omit={"task_struct.fs"}),
            _INIT_TASK_PHYS,
            "fs",
            readers.read_ptr,
        )
        assert source.va is None
        assert source.silence == "BTF does not describe 'task_struct.fs'"

    def test_init_task_pointer_reports_a_null_field(self) -> None:
        readers = _Readers(_build_space(fs_va=0))
        source = _init_task_pointer(_btf(), _INIT_TASK_PHYS, "fs", readers.read_ptr)
        assert source.va is None
        assert "did not read as a kernel pointer" in source.silence

    def test_dereference_composes_the_route_into_the_name(self) -> None:
        readers = _Readers(_build_space())
        source = _dereference(
            _btf(),
            DerivationSource("init_cred", _va(_CRED_PHYS)),
            "cred",
            "user_ns",
            read_ptr=readers.read_ptr,
            va_to_phys=readers.va_to_phys,
        )
        assert source.va == _va(_USER_NS_PHYS)
        assert source.name == "init_cred -> cred.user_ns"

    def test_dereference_keeps_the_owners_own_reason(self) -> None:
        """The first thing that went wrong is the thing worth reporting."""
        readers = _Readers(_build_space())
        source = _dereference(
            _btf(),
            DerivationSource("init_cred", None, "the field was NULL"),
            "cred",
            "user_ns",
            read_ptr=readers.read_ptr,
            va_to_phys=readers.va_to_phys,
        )
        assert source.va is None
        assert source.silence == "the field was NULL"

    def test_dereference_reports_an_untranslatable_owner(self) -> None:
        readers = _Readers(_build_space())
        source = _dereference(
            _btf(),
            DerivationSource("init_cred", _LINEAR_MAP_VA),
            "cred",
            "user_ns",
            read_ptr=readers.read_ptr,
            va_to_phys=readers.va_to_phys,
        )
        assert source.va is None
        assert "did not translate to a physical address" in source.silence

    def test_upid_indexes_the_array_rather_than_dereferencing_it(self) -> None:
        """``pid.numbers`` is a flexible array, so the read is base + two offsets.

        Reading a pointer *at* ``numbers`` would return the first upid's ``nr``
        field reinterpreted as an address, which is why ``nr`` exists in the
        synthetic layout at all: it is left zero, so that mistake reads as a
        NULL rather than accidentally as the right answer.
        """
        readers = _Readers(_build_space())
        source = _upid_zero_namespace(
            _btf(),
            DerivationSource("init_task.thread_pid", _va(_PID_PHYS)),
            read_ptr=readers.read_ptr,
            va_to_phys=readers.va_to_phys,
        )
        assert source.va == _va(_PID_NS_PHYS)
        assert source.name == "init_task.thread_pid -> pid.numbers[0].ns"

    def test_upid_needs_both_members_described(self) -> None:
        readers = _Readers(_build_space())
        source = _upid_zero_namespace(
            _btf(omit={"upid.ns"}),
            DerivationSource("init_task.thread_pid", _va(_PID_PHYS)),
            read_ptr=readers.read_ptr,
            va_to_phys=readers.va_to_phys,
        )
        assert source.va is None
        assert "'pid.numbers' and 'upid.ns'" in source.silence

    def test_published_derivation_reshifts_into_the_runtime_frame(self) -> None:
        """The symbol table is de-shifted; every other source walks live memory."""
        source = _published_derivation(
            "init_pid_ns",
            {"init_pid_ns": 0x1000},
            lambda value: value + 0x555,
        )
        assert source.va == 0x1555

    def test_published_derivation_is_silent_without_a_symbol_table(self) -> None:
        source = _published_derivation("init_pid_ns", None, lambda value: value)
        assert source.va is None
        assert "no symbol table" in source.silence

    def test_published_derivation_is_silent_when_the_name_is_absent(self) -> None:
        source = _published_derivation("init_pid_ns", {}, lambda value: value)
        assert source.va is None
        assert "not among the symbols" in source.silence


# ---------------------------------------------------------------------------
# init_pid_ns
# ---------------------------------------------------------------------------


class TestInitPidNsRecovery:
    """Three derivations, two must agree, and the structure must check out."""

    def test_all_three_sources_agree(self) -> None:
        readers = _Readers(_build_space())
        va, refusal = _recover_pid_ns(
            readers,
            _btf(),
            {"init_pid_ns": _va(_PID_NS_PHYS)},
        )
        assert va == _va(_PID_NS_PHYS)
        assert refusal == ""

    def test_the_two_structural_sources_suffice_without_kallsyms(self) -> None:
        """The point of the recovery: it answers where no symbol table does."""
        readers = _Readers(_build_space())
        va, refusal = _recover_pid_ns(readers, _btf(), None)
        assert va == _va(_PID_NS_PHYS)
        assert refusal == ""

    def test_a_pre_4_19_kernel_falls_back_to_nsproxy_plus_kallsyms(self) -> None:
        """``task_struct.thread_pid`` arrived in 4.19; before it, pids lived in
        ``task_struct.pids[]``, so BTF's silence drops the source and the other
        two still corroborate."""
        readers = _Readers(_build_space())
        va, refusal = _recover_pid_ns(
            readers,
            _btf(omit={"task_struct.thread_pid"}),
            {"init_pid_ns": _va(_PID_NS_PHYS)},
        )
        assert va == _va(_PID_NS_PHYS)
        assert refusal == ""

    def test_a_null_nsproxy_leaves_thread_pid_and_kallsyms(self) -> None:
        readers = _Readers(_build_space(nsproxy_va=0))
        va, refusal = _recover_pid_ns(
            readers,
            _btf(),
            {"init_pid_ns": _va(_PID_NS_PHYS)},
        )
        assert va == _va(_PID_NS_PHYS)
        assert refusal == ""

    def test_only_one_source_is_refused(self) -> None:
        """One survivor is a reading, not a proof, so it is withheld."""
        readers = _Readers(_build_space())
        va, refusal = _recover_pid_ns(readers, _btf(omit={"upid.ns"}), None)
        assert va is None
        assert "only one of its 3" in refusal
        # And the two silences say whether corroboration was ever available.
        assert "'pid.numbers' and 'upid.ns'" in refusal
        assert "no symbol table" in refusal

    def test_no_source_at_all_is_reported_as_such(self) -> None:
        """Nothing was read, so nothing was rejected -- a weaker claim."""
        readers = _Readers(_build_space(nsproxy_va=0))
        va, refusal = _recover_pid_ns(readers, _btf(omit={"upid.ns"}), None)
        assert va is None
        assert CORROBORATION_NO_SOURCE_WARNING.split("{")[0] in refusal
        assert "only one of its" not in refusal

    def test_two_sources_that_disagree_are_refused(self) -> None:
        """A real defect signal, reported rather than resolved."""
        other = _va(_USER_NS_PHYS)
        readers = _Readers(_build_space(upid_pid_ns_va=other))
        va, refusal = _recover_pid_ns(readers, _btf(), None)
        assert va is None
        assert "do not agree" in refusal
        assert f"{_va(_PID_NS_PHYS):#x}" in refusal and f"{other:#x}" in refusal

    def test_an_off_image_reading_is_dropped_rather_than_published(self) -> None:
        """A linear-map answer is not init_pid_ns, so it leaves one source."""
        readers = _Readers(_build_space(upid_pid_ns_va=_LINEAR_MAP_VA))
        va, refusal = _recover_pid_ns(readers, _btf(), None)
        assert va is None
        assert "only one of its 3" in refusal
        assert OFF_IMAGE_SILENCE.split("{")[0] in refusal

    def test_a_non_zero_level_is_rejected(self) -> None:
        """A container's namespace agrees on everything else and differs here."""
        readers = _Readers(_build_space(level=3))
        va, refusal = _recover_pid_ns(readers, _btf(), None)
        assert va is None
        assert PID_NAMESPACE_LEVEL_WARNING.split("{")[0] in refusal
        assert "level=3" in refusal

    def test_an_implausible_child_reaper_is_rejected(self) -> None:
        """Every live pid_namespace has the task that inherits its orphans."""
        readers = _Readers(_build_space(child_reaper_va=0))
        va, refusal = _recover_pid_ns(readers, _btf(), None)
        assert va is None
        assert "is not a kernel pointer" in refusal
        assert PID_NAMESPACE_CHILD_REAPER_WARNING.split("{")[0] in refusal

    def test_a_child_reaper_in_no_kernel_mapping_is_rejected(self) -> None:
        """Untranslatable *and* unplaceable: the one untranslatable refusal left."""
        readers = _Readers(_build_space(child_reaper_va=_UNMAPPED_KERNEL_VA))
        va, refusal = _recover_pid_ns(readers, _btf(), None)
        assert va is None
        assert "does not translate to physical memory" in refusal
        assert "lies in no kernel mapping" in refusal

    def test_an_untranslatable_linear_map_child_reaper_is_no_evidence(self) -> None:
        """The LA57 shape: the reaper is slab and the linear base is unknown.

        Missing evidence is not evidence against, exactly as for an
        undescribed ``level``. Measured: refusing here withheld a
        twice-corroborated ``init_pid_ns`` on all seven LA57 corpus dumps.
        """
        readers = _Readers(_build_space(child_reaper_va=_LINEAR_MAP_VA))
        va, refusal = _recover_pid_ns(readers, _btf(), None)
        assert va == _va(_PID_NS_PHYS)
        assert refusal == ""

    def test_the_gates_are_skipped_when_btf_does_not_describe_them(self) -> None:
        """Absent evidence is not evidence against: an unrun gate cannot reject."""
        readers = _Readers(_build_space(level=3, child_reaper_va=0))
        va, refusal = _recover_pid_ns(
            readers,
            _btf(omit={"pid_namespace.level", "pid_namespace.child_reaper"}),
            None,
        )
        assert va == _va(_PID_NS_PHYS)
        assert refusal == ""

    def test_an_unreadable_candidate_is_refused_rather_than_accepted(self) -> None:
        """The gates did not pass; they never ran."""
        refusal = _reject_implausible_pid_namespace(
            "init_pid_ns",
            _va(_PID_NS_PHYS),
            btf_table=_btf(),
            read_ptr=lambda phys: None,
            read_u32=lambda phys: None,
            va_to_phys=lambda va: None,
            regime=lambda va: None,
        )
        assert PID_NAMESPACE_UNREADABLE_WARNING.split("{")[0] in refusal

    def test_an_unreadable_level_field_is_refused(self) -> None:
        """Translated but not readable is still "the gate never ran"."""
        refusal = _reject_implausible_pid_namespace(
            "init_pid_ns",
            _va(_PID_NS_PHYS),
            btf_table=_btf(),
            read_ptr=lambda phys: None,
            read_u32=lambda phys: None,
            va_to_phys=lambda va: va - _DELTA,
            regime=lambda va: None,
        )
        assert PID_NAMESPACE_UNREADABLE_WARNING.split("{")[0] in refusal


# ---------------------------------------------------------------------------
# init_user_ns
# ---------------------------------------------------------------------------


class TestInitUserNsRecovery:
    """Two structural anchors, both recovered here, plus the symbol table."""

    def _recover(
        self,
        readers: _Readers,
        btf: BTFTypeTable,
        *,
        pid_ns: DerivationSource,
        symbols: dict[str, int] | None = None,
    ) -> tuple[int | None, str]:
        return _recover_init_user_ns(
            btf,
            pid_ns=pid_ns,
            init_cred=_init_task_pointer(
                btf,
                _INIT_TASK_PHYS,
                "cred",
                readers.read_ptr,
            ),
            read_ptr=readers.read_ptr,
            va_to_phys=readers.va_to_phys,
            image_window=_IMAGE_WINDOW,
            symbols=symbols,
            reshift=lambda value: value,
        )

    def test_pid_ns_and_cred_agree(self) -> None:
        readers = _Readers(_build_space())
        va, refusal = self._recover(
            readers,
            _btf(),
            pid_ns=DerivationSource("init_pid_ns", _va(_PID_NS_PHYS)),
        )
        assert va == _va(_USER_NS_PHYS)
        assert refusal == ""

    def test_a_refused_pid_ns_propagates_its_own_reason(self) -> None:
        """Not a fourth kind of silence: the anchor says why it failed."""
        readers = _Readers(_build_space(cred_va=0))
        va, refusal = self._recover(
            readers,
            _btf(),
            pid_ns=DerivationSource("init_pid_ns", None, "the sources disagreed"),
        )
        assert va is None
        assert "the sources disagreed" in refusal
        assert "did not read as a kernel pointer" in refusal

    def test_a_lone_cred_route_is_refused(self) -> None:
        readers = _Readers(_build_space())
        va, refusal = self._recover(
            readers,
            _btf(),
            pid_ns=DerivationSource("init_pid_ns", None, "was never recovered"),
        )
        assert va is None
        assert "only one of its 3" in refusal

    def test_the_symbol_table_can_supply_the_second_source(self) -> None:
        readers = _Readers(_build_space())
        va, refusal = self._recover(
            readers,
            _btf(),
            pid_ns=DerivationSource("init_pid_ns", None, "was never recovered"),
            symbols={"init_user_ns": _va(_USER_NS_PHYS)},
        )
        assert va == _va(_USER_NS_PHYS)
        assert refusal == ""

    def test_disagreement_between_the_two_anchors_is_refused(self) -> None:
        readers = _Readers(_build_space(cred_user_ns_va=_va(_NET_PHYS)))
        va, refusal = self._recover(
            readers,
            _btf(),
            pid_ns=DerivationSource("init_pid_ns", _va(_PID_NS_PHYS)),
        )
        assert va is None
        assert "do not agree" in refusal


# ---------------------------------------------------------------------------
# End to end, through synthesize_data_symbols
# ---------------------------------------------------------------------------


def _synthesize(
    dump: _StubDump,
    btf: BTFTypeTable,
    **kwargs: object,
) -> tuple[dict[str, int], dict[str, str]]:
    """Run the whole synthesis over the synthetic image, collecting refusals."""
    refusals: dict[str, str] = {}
    synthesized = synthesize_data_symbols(
        dump,  # type: ignore[arg-type]
        X86_64Arch(),
        InitTaskResult(
            va=_va(_INIT_TASK_PHYS),
            phys=_INIT_TASK_PHYS,
            va_to_pa_delta=_DELTA,
        ),
        0,
        btf,
        refusal_sink=refusals,
        **kwargs,  # type: ignore[arg-type]
    )
    return synthesized, refusals


class TestTheFamilyReachesTheProfile:
    """The wiring: five new names, produced or refused, never silent."""

    def test_every_new_symbol_is_synthesized(self) -> None:
        synthesized, _ = _synthesize(_build_space(), _btf())
        assert synthesized["init_nsproxy"] == _va(_NSPROXY_PHYS)
        assert synthesized["init_fs"] == _va(_FS_PHYS)
        assert synthesized["init_cred"] == _va(_CRED_PHYS)
        assert synthesized["init_pid_ns"] == _va(_PID_NS_PHYS)
        assert synthesized["init_user_ns"] == _va(_USER_NS_PHYS)

    def test_a_slab_pointer_is_refused_rather_than_published(self) -> None:
        """`init_task.fs` holding a linear-map address is the R16 shape again."""
        synthesized, refusals = _synthesize(
            _build_space(fs_va=_LINEAR_MAP_VA),
            _btf(),
        )
        assert "init_fs" not in synthesized
        assert "outside the kernel-image window" in refusals["init_fs"]

    def test_every_refusal_names_itself_rather_than_hitting_the_backstop(self) -> None:
        """`UNEXPLAINED_ABSENCE_WARNING` is a defect report about this module.

        With nothing readable, all five must still explain themselves.
        """
        _, refusals = _synthesize(_StubDump(data=bytes(_IMAGE_SIZE)), _btf())
        for name in (
            "init_nsproxy",
            "init_fs",
            "init_cred",
            "init_pid_ns",
            "init_user_ns",
        ):
            assert "no step recorded why" not in refusals[name], name


# ---------------------------------------------------------------------------
# LA57: slab pointers only a verified walk translates
# ---------------------------------------------------------------------------
#
# On a 5-level x86_64 kernel `default_linear_map_base` is None, so no
# arithmetic translates a direct-map pointer: struct pid, the child_reaper task
# and every netns but init_net are unreachable until the page-table walker
# exists. The family is recovered after the walker for exactly that reason.

#: Where the synthetic slab lives: inside the LA57 direct map, so the
#: translator classifies it LINEAR and -- with no base -- cannot translate it.
_LA57_SLAB_VA = X86_64_LA57_DIRECT_MAP_LO + 0x1_0000_0000
_SLAB_PHYS = 0x2A_0000
_SLAB_PID_VA = _LA57_SLAB_VA
_SLAB_REAPER_VA = _LA57_SLAB_VA + 0x1000
_SLAB_NETNS_LIST_VA = _LA57_SLAB_VA + 0x2000

_NET_LIST_OFF = 0x10
_SENTINEL_PHYS = 0x28_0000

#: `_MEMBERS` plus what the net_namespace_list ring walk reads.
_RING_MEMBERS = {
    "net": {"list": _NET_LIST_OFF},
    "list_head": {"next": 0x0, "prev": 0x8},
}


@dataclass(frozen=True)
class _SlabWalker:
    """A verified walk, reduced to what it answers: the synthetic slab."""

    def walk(self, va: int) -> int | None:
        offset = va - _LA57_SLAB_VA
        return _SLAB_PHYS + offset if 0 <= offset < _IMAGE_SIZE - _SLAB_PHYS else None


def _slab_phys(va: int) -> int:
    walked = _SlabWalker().walk(va)
    assert walked is not None
    return walked


def _btf_with_ring() -> BTFTypeTable:
    """`_btf()` plus ``net.list`` and ``list_head``, so the ring walk can run."""
    types = [
        _make_btf_type(
            id=index,
            name=struct_name,
            kind=BTFKind.STRUCT,
            members=[
                BTFMember(name=member, type_id=0, bit_offset=offset * 8)
                for member, offset in members.items()
            ],
        )
        for index, (struct_name, members) in enumerate(
            {**_MEMBERS, **_RING_MEMBERS}.items(),
            start=1,
        )
    ]
    return _build_btf_table(types)


def _build_la57_space() -> _StubDump:
    """The image, with struct pid, the reaper and one netns moved into slab.

    The netns ring is init_net -> the static sentinel -> one slab netns ->
    init_net, so exactly one static node besides init_net exists, and the walk
    can only close it by translating the slab node.
    """
    buf = bytearray(
        _build_space(
            thread_pid_va=_SLAB_PID_VA,
            child_reaper_va=_SLAB_REAPER_VA,
        ).data
    )
    pid_ns_slot = _MEMBERS["pid"]["numbers"] + _MEMBERS["upid"]["ns"]
    struct.pack_into("<Q", buf, _slab_phys(_SLAB_PID_VA) + pid_ns_slot, _va(_PID_NS_PHYS))
    ring = [
        (_NET_PHYS + _NET_LIST_OFF, _va(_NET_PHYS) + _NET_LIST_OFF),
        (_SENTINEL_PHYS, _va(_SENTINEL_PHYS)),
        (_slab_phys(_SLAB_NETNS_LIST_VA), _SLAB_NETNS_LIST_VA),
    ]
    for index, (phys, _) in enumerate(ring):
        next_va = ring[(index + 1) % len(ring)][1]
        prev_va = ring[index - 1][1]
        struct.pack_into("<QQ", buf, phys, next_va, prev_va)
    return _StubDump(data=bytes(buf))


def _synthesize_la57(
    dump: _StubDump,
    *,
    walker: _SlabWalker | None,
) -> tuple[dict[str, int], dict[str, str]]:
    """Synthesize as a 5-level kernel, with *walker* standing in for the walk."""
    with patch(
        "pakunoda.symbol_synthesis.translation._build_verified_walker",
        return_value=walker,
    ):
        return _synthesize(dump, _btf_with_ring(), inferred_va_bits=57)


class TestLa57NamespaceFamily:
    """What the walker buys the namespace family, and what it no longer costs."""

    def test_untranslatable_reaper_no_longer_refuses_without_a_walker(self) -> None:
        """Image-resident sources agree; the slab reaper is no evidence."""
        dump = _build_space(child_reaper_va=_SLAB_REAPER_VA)
        synthesized, refusals = _synthesize_la57(dump, walker=None)
        assert synthesized["init_pid_ns"] == _va(_PID_NS_PHYS)
        assert "init_pid_ns" not in refusals
        assert synthesized["init_user_ns"] == _va(_USER_NS_PHYS)

    def test_slab_pointers_are_unreachable_without_a_walker(self) -> None:
        """The contrast case: struct pid and the slab netns need a walk."""
        synthesized, refusals = _synthesize_la57(_build_la57_space(), walker=None)
        assert "init_pid_ns" not in synthesized
        assert "only one of its 3" in refusals["init_pid_ns"]
        assert "net_namespace_list" not in synthesized
        assert "net_namespace_list" in refusals

    def test_the_walker_recovers_the_full_family(self) -> None:
        """All three init_pid_ns sources and the netns ring, through the walk."""
        synthesized, refusals = _synthesize_la57(
            _build_la57_space(),
            walker=_SlabWalker(),
        )
        assert synthesized["init_pid_ns"] == _va(_PID_NS_PHYS)
        assert synthesized["init_user_ns"] == _va(_USER_NS_PHYS)
        assert synthesized["net_namespace_list"] == _va(_SENTINEL_PHYS)
        for name in ("init_pid_ns", "init_user_ns", "net_namespace_list"):
            assert name not in refusals, refusals.get(name)
