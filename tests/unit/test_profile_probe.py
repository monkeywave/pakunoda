"""Tests for the init_task structural probe on fallback profiles.

The scenarios mirror the two real failures that motivated the probe: a donor
profile for a near-miss build whose members are uniformly shifted by eight
bytes, and one whose ``task_struct`` nests almost every member inside an
anonymous aggregate. Both previously produced a profile that loaded cleanly and
enumerated no processes.
"""

from __future__ import annotations

import struct
from typing import Any

import pytest

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.memory_dump import OutOfBoundsError
from pakunoda.profile_probe import (
    CheckOutcome,
    probe_profile,
    resolve_init_task_phys,
)

# Synthetic layout. Offsets are small so the whole dump fits in a few pages.
COMM_OFF = 0x40
PID_OFF = 0x10
TGID_OFF = 0x14
MM_OFF = 0x20
TASKS_OFF = 0x30

BANNER_PHYS = 0x1000
INIT_TASK_PHYS = 0x2000
NEXT_TASK_PHYS = 0x3000
DUMP_SIZE = 0x8000

BANNER_VA = 0xFFFF_FFFF_82A0_0000
INIT_TASK_VA = BANNER_VA + (INIT_TASK_PHYS - BANNER_PHYS)

# First candidate the direct-map search tries, so tests stay fast.
PAGE_OFFSET_BASE = 0xFFFF_8880_0000_0000

SYMBOLS = {"linux_banner": BANNER_VA, "init_task": INIT_TASK_VA}


class _StubFormat:
    """Minimal DumpFormat: one contiguous physical range."""

    def __init__(self, size: int) -> None:
        self._size = size

    def physical_ranges(self) -> list[tuple[int, int]]:
        return [(0, self._size)]


class _StubDump:
    """Byte-buffer stand-in for MemoryDump with the accessors the probe uses."""

    def __init__(self, data: bytearray) -> None:
        self.data = data
        self.format = _StubFormat(len(data))

    def __len__(self) -> int:
        return len(self.data)

    def read(self, phys_offset: int, size: int) -> bytes:
        if phys_offset < 0 or phys_offset + size > len(self.data):
            raise OutOfBoundsError(f"read {phys_offset:#x}+{size} out of range")
        return bytes(self.data[phys_offset : phys_offset + size])

    def read_u32(self, offset: int, endian: Any) -> int:
        return int(struct.unpack(f"{endian.value}I", self.read(offset, 4))[0])

    def read_u64(self, offset: int, endian: Any) -> int:
        return int(struct.unpack(f"{endian.value}Q", self.read(offset, 8))[0])

    def read_cstring(self, offset: int, max_len: int = 256) -> bytes:
        raw = self.read(offset, max_len)
        end = raw.find(b"\x00")
        return raw if end < 0 else raw[:end]


def _put_u64(buf: bytearray, offset: int, value: int) -> None:
    buf[offset : offset + 8] = struct.pack("<Q", value)


def _put_u32(buf: bytearray, offset: int, value: int) -> None:
    buf[offset : offset + 4] = struct.pack("<I", value)


def _make_dump(
    *,
    comm: bytes = b"swapper/0",
    pid: int = 0,
    tgid: int = 0,
    mm: int = 0,
    close_cycle: bool = True,
    tasks_next: int | None = None,
) -> _StubDump:
    """Build a dump containing a plausible init_task and one neighbour task."""
    buf = bytearray(DUMP_SIZE)
    sentinel_va = INIT_TASK_VA + TASKS_OFF
    neighbour_tasks_va = PAGE_OFFSET_BASE + NEXT_TASK_PHYS + TASKS_OFF

    buf[INIT_TASK_PHYS + COMM_OFF : INIT_TASK_PHYS + COMM_OFF + len(comm)] = comm
    _put_u32(buf, INIT_TASK_PHYS + PID_OFF, pid)
    _put_u32(buf, INIT_TASK_PHYS + TGID_OFF, tgid)
    _put_u64(buf, INIT_TASK_PHYS + MM_OFF, mm)
    _put_u64(
        buf,
        INIT_TASK_PHYS + TASKS_OFF,
        neighbour_tasks_va if tasks_next is None else tasks_next,
    )
    _put_u64(buf, INIT_TASK_PHYS + TASKS_OFF + 8, neighbour_tasks_va)

    # Neighbour task: next closes the ring back onto init_task, prev points to
    # init_task, which is what lets the direct-map base be calibrated.
    _put_u64(
        buf,
        NEXT_TASK_PHYS + TASKS_OFF,
        sentinel_va if close_cycle else neighbour_tasks_va,
    )
    _put_u64(buf, NEXT_TASK_PHYS + TASKS_OFF + 8, sentinel_va)
    return _StubDump(buf)


def _profile(*, shift: int = 0, drop: str | None = None) -> dict[str, Any]:
    """A flat task_struct profile, optionally shifted or missing a field."""
    fields = {
        "comm": {"offset": COMM_OFF + shift, "type": {"kind": "array", "count": 16,
                 "subtype": {"kind": "base", "name": "char"}}},
        "pid": {"offset": PID_OFF + shift, "type": {"kind": "base", "name": "int"}},
        "tgid": {"offset": TGID_OFF + shift, "type": {"kind": "base", "name": "int"}},
        "mm": {"offset": MM_OFF + shift, "type": {"kind": "pointer",
               "subtype": {"kind": "struct", "name": "mm_struct"}}},
        "tasks": {"offset": TASKS_OFF + shift, "type": {"kind": "struct", "name": "list_head"}},
    }
    if drop is not None:
        fields.pop(drop)
    return {"user_types": {"task_struct": {"kind": "struct", "size": 0x100, "fields": fields}}}


def _nested_profile() -> dict[str, Any]:
    """The Ubuntu 18.04 shape: everything but one field inside an anonymous member."""
    inner_base = 0x8
    return {
        "user_types": {
            "task_struct": {
                "kind": "struct",
                "size": 0x100,
                "fields": {
                    "state": {"offset": 0, "type": {"kind": "base", "name": "long int"}},
                    "unnamed_field_0": {
                        "offset": inner_base,
                        "anonymous": True,
                        "type": {"kind": "struct", "name": "unnamed_abc"},
                    },
                },
            },
            "unnamed_abc": {
                "kind": "struct",
                "size": 0xF8,
                "fields": {
                    "comm": {"offset": COMM_OFF - inner_base, "type": {"kind": "base", "name": "char"}},
                    "pid": {"offset": PID_OFF - inner_base, "type": {"kind": "base", "name": "int"}},
                    "tgid": {"offset": TGID_OFF - inner_base, "type": {"kind": "base", "name": "int"}},
                    "mm": {"offset": MM_OFF - inner_base, "type": {"kind": "pointer",
                           "subtype": {"kind": "struct", "name": "mm_struct"}}},
                    "tasks": {"offset": TASKS_OFF - inner_base, "type": {"kind": "struct", "name": "list_head"}},
                },
            },
        }
    }


def _run(profile: dict[str, Any], dump: _StubDump | None = None, **kwargs: Any) -> Any:
    return probe_profile(
        dump if dump is not None else _make_dump(),
        X86_64Arch(),
        profile,
        kwargs.pop("banner_phys", BANNER_PHYS),
        kwargs.pop("symbols", SYMBOLS),
        **kwargs,
    )


def _outcome(verdict: Any, name: str) -> CheckOutcome | None:
    for check in verdict.checks:
        if check.name == name:
            return check.outcome
    return None


class TestResolveInitTaskPhys:
    def test_uses_the_virtual_distance_from_the_banner(self) -> None:
        assert resolve_init_task_phys(BANNER_PHYS, SYMBOLS) == INIT_TASK_PHYS

    def test_is_invariant_to_kaslr(self) -> None:
        """Both symbols shift together, so the difference is unchanged."""
        shifted = {name: va + 0x1000_0000 for name, va in SYMBOLS.items()}
        assert resolve_init_task_phys(BANNER_PHYS, shifted) == INIT_TASK_PHYS

    @pytest.mark.parametrize("missing", ["linux_banner", "init_task"])
    def test_returns_none_without_both_symbols(self, missing: str) -> None:
        symbols = {k: v for k, v in SYMBOLS.items() if k != missing}
        assert resolve_init_task_phys(BANNER_PHYS, symbols) is None

    def test_returns_none_when_arithmetic_underflows(self) -> None:
        symbols = {"linux_banner": BANNER_VA, "init_task": BANNER_VA - 0x9999}
        assert resolve_init_task_phys(0, symbols) is None


class TestProbeAcceptsCorrectProfiles:
    def test_accepts_a_matching_profile(self) -> None:
        verdict = _run(_profile())

        assert verdict.accepted
        assert verdict.init_task_phys == INIT_TASK_PHYS
        assert not verdict.failures

    def test_accepts_a_profile_whose_fields_are_nested(self) -> None:
        """Flattening is applied, so an anonymous wrapper is not a failure."""
        verdict = _run(_nested_profile())

        assert verdict.accepted, verdict.summary()
        assert _outcome(verdict, "comm") is CheckOutcome.PASSED

    def test_accepts_bare_swapper_comm(self) -> None:
        verdict = _run(_profile(), _make_dump(comm=b"swapper"))
        assert verdict.accepted

    def test_confirms_the_tasks_list_closes(self) -> None:
        verdict = _run(_profile())
        assert _outcome(verdict, "tasks_cycle") is CheckOutcome.PASSED

    def test_accepts_an_empty_task_list(self) -> None:
        """tasks.next pointing at itself is a valid, if unusual, ring."""
        dump = _make_dump(tasks_next=INIT_TASK_VA + TASKS_OFF)
        verdict = _run(_profile(), dump)

        assert verdict.accepted
        assert _outcome(verdict, "tasks_cycle") is CheckOutcome.PASSED


class TestProbeRejectsWrongProfiles:
    def test_rejects_a_uniformly_shifted_profile(self) -> None:
        """The Debian 10 failure: every member eight bytes off."""
        verdict = _run(_profile(shift=8))

        assert not verdict.accepted
        assert _outcome(verdict, "comm") is CheckOutcome.FAILED
        assert "expected b'swapper/0'" in verdict.summary()

    def test_rejects_a_profile_missing_comm_entirely(self) -> None:
        verdict = _run(_profile(drop="comm"))

        assert not verdict.accepted
        assert _outcome(verdict, "fields_present") is CheckOutcome.FAILED
        assert "comm" in verdict.summary()

    def test_rejects_nonzero_init_task_pid(self) -> None:
        verdict = _run(_profile(), _make_dump(pid=42))

        assert not verdict.accepted
        assert _outcome(verdict, "pid") is CheckOutcome.FAILED

    def test_rejects_non_null_init_task_mm(self) -> None:
        verdict = _run(_profile(), _make_dump(mm=0xFFFF_8880_1234_5000))

        assert not verdict.accepted
        assert _outcome(verdict, "mm") is CheckOutcome.FAILED

    def test_rejects_tasks_pointers_that_are_not_kernel_addresses(self) -> None:
        verdict = _run(_profile(), _make_dump(tasks_next=0x1234))

        assert not verdict.accepted
        assert _outcome(verdict, "tasks_pointers") is CheckOutcome.FAILED

    def test_reports_a_tasks_list_that_never_closes(self) -> None:
        verdict = _run(_profile(), _make_dump(close_cycle=False))
        assert _outcome(verdict, "tasks_cycle") is CheckOutcome.FAILED


class TestProbeWithoutEvidence:
    """The gate refuses only on positive evidence, never on absence of it."""

    @pytest.mark.parametrize("missing", ["linux_banner", "init_task"])
    def test_inconclusive_when_kallsyms_lacks_the_anchor(self, missing: str) -> None:
        symbols = {k: v for k, v in SYMBOLS.items() if k != missing}
        verdict = _run(_profile(), symbols=symbols)

        assert verdict.accepted
        assert _outcome(verdict, "anchor") is CheckOutcome.INCONCLUSIVE

    def test_inconclusive_without_a_banner_address(self) -> None:
        verdict = _run(_profile(), banner_phys=None)

        assert verdict.accepted
        assert _outcome(verdict, "anchor") is CheckOutcome.INCONCLUSIVE

    def test_inconclusive_without_an_architecture(self) -> None:
        verdict = probe_profile(_make_dump(), None, _profile(), BANNER_PHYS, SYMBOLS)

        assert verdict.accepted
        assert _outcome(verdict, "anchor") is CheckOutcome.INCONCLUSIVE

    def test_unreadable_anchor_is_inconclusive_not_failed(self) -> None:
        """An anchor beyond the dump proves nothing about the profile."""
        far = {"linux_banner": BANNER_VA, "init_task": BANNER_VA + DUMP_SIZE * 4}
        verdict = _run(_profile(), symbols=far)

        assert verdict.accepted
        assert not verdict.failures

    def test_cycle_check_is_inconclusive_off_x86_64(self) -> None:
        """The direct-map candidate range is x86_64's, so others cannot walk."""
        from pakunoda.arch.aarch64 import AArch64Arch

        verdict = probe_profile(
            _make_dump(), AArch64Arch(), _profile(), BANNER_PHYS, SYMBOLS,
        )
        cycle = _outcome(verdict, "tasks_cycle")

        assert cycle is not CheckOutcome.FAILED
        assert not any(c.name == "tasks_cycle" and c.failed for c in verdict.checks)


class TestVerdictReporting:
    def test_metadata_round_trips_every_check(self) -> None:
        verdict = _run(_profile(shift=8))
        meta = verdict.to_metadata()

        assert meta["accepted"] is False
        assert meta["anchor"] == "kallsyms_banner_delta"
        assert meta["init_task_phys"] == INIT_TASK_PHYS
        assert {c["name"] for c in meta["checks"]} >= {"comm"}
        assert all(
            c["outcome"] in {"passed", "failed", "inconclusive"} for c in meta["checks"]
        )

    def test_summary_names_the_failing_check(self) -> None:
        assert "comm" in _run(_profile(shift=8)).summary()

    def test_summary_of_a_clean_run(self) -> None:
        assert _run(_profile()).summary() == "all structural checks passed"
