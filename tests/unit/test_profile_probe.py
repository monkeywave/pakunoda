"""Tests for the init_task structural probe on fallback profiles.

The scenarios mirror the two real failures that motivated the probe: a donor
profile for a near-miss build whose members are uniformly shifted by eight
bytes, and one whose ``task_struct`` nests almost every member inside an
anonymous aggregate. Both previously produced a profile that loaded cleanly and
enumerated no processes.
"""

from __future__ import annotations

import struct
from types import SimpleNamespace
from typing import Any

import pytest

from pakunoda.arch.x86_32 import X86_32Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.config import PakunodaConfig
from pakunoda.core.memory_dump import OutOfBoundsError
from pakunoda.profile_probe import (
    CheckOutcome,
    max_physical_address,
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
        "comm": {
            "offset": COMM_OFF + shift,
            "type": {"kind": "array", "count": 16, "subtype": {"kind": "base", "name": "char"}},
        },
        "pid": {"offset": PID_OFF + shift, "type": {"kind": "base", "name": "int"}},
        "tgid": {"offset": TGID_OFF + shift, "type": {"kind": "base", "name": "int"}},
        "mm": {
            "offset": MM_OFF + shift,
            "type": {"kind": "pointer", "subtype": {"kind": "struct", "name": "mm_struct"}},
        },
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
                    "comm": {
                        "offset": COMM_OFF - inner_base,
                        "type": {"kind": "base", "name": "char"},
                    },
                    "pid": {
                        "offset": PID_OFF - inner_base,
                        "type": {"kind": "base", "name": "int"},
                    },
                    "tgid": {
                        "offset": TGID_OFF - inner_base,
                        "type": {"kind": "base", "name": "int"},
                    },
                    "mm": {
                        "offset": MM_OFF - inner_base,
                        "type": {
                            "kind": "pointer",
                            "subtype": {"kind": "struct", "name": "mm_struct"},
                        },
                    },
                    "tasks": {
                        "offset": TASKS_OFF - inner_base,
                        "type": {"kind": "struct", "name": "list_head"},
                    },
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


class TestResolveInitTaskPhysUpperBound:
    """R78(c): ``max_phys`` is the only thing rejecting an in-arithmetic anchor.

    Each test pairs the bounded call with the identical unbounded call, so a
    passing assertion cannot be satisfied by some other rejection path: the
    unbounded half proves the anchor is otherwise perfectly acceptable.
    """

    @staticmethod
    def _symbols_landing_at(phys: int) -> dict[str, int]:
        """Symbols whose banner-relative displacement resolves to ``phys``."""
        return {
            "linux_banner": BANNER_VA,
            "init_task": BANNER_VA + (phys - BANNER_PHYS),
        }

    def test_anchor_at_max_phys_is_rejected(self) -> None:
        """Exactly at the bound is out: the range is half-open."""
        max_phys = DUMP_SIZE
        symbols = self._symbols_landing_at(max_phys)

        assert resolve_init_task_phys(BANNER_PHYS, symbols, max_phys=max_phys) is None
        # Same call without the bound: the anchor is accepted, so the bound is
        # demonstrably the only reason the first assertion returned None.
        assert resolve_init_task_phys(BANNER_PHYS, symbols) == max_phys

    def test_anchor_one_below_max_phys_is_returned(self) -> None:
        """One byte under the bound is in, pinning the comparison exclusive."""
        max_phys = DUMP_SIZE
        symbols = self._symbols_landing_at(max_phys - 1)

        assert resolve_init_task_phys(BANNER_PHYS, symbols, max_phys=max_phys) == max_phys - 1

    def test_anchor_far_past_the_dump_is_rejected(self) -> None:
        """A page-cached banner copy displaces the anchor past end-of-RAM."""
        symbols = self._symbols_landing_at(DUMP_SIZE * 4)

        assert resolve_init_task_phys(BANNER_PHYS, symbols, max_phys=DUMP_SIZE) is None
        assert resolve_init_task_phys(BANNER_PHYS, symbols) == DUMP_SIZE * 4


class TestMaxPhysicalAddress:
    def test_prefers_the_declared_ranges_over_the_file_length(self) -> None:
        """A dump with a memory hole describes addresses past its own size."""
        dump = _make_dump()
        dump.format = _StubFormat(DUMP_SIZE)  # type: ignore[assignment]
        dump.format.physical_ranges = lambda: [  # type: ignore[method-assign]
            (0, 0x1000),
            (DUMP_SIZE * 2, DUMP_SIZE * 3),
        ]

        assert max_physical_address(dump) == DUMP_SIZE * 3  # type: ignore[arg-type]

    def test_falls_back_to_the_file_length_when_ranges_raise(self) -> None:
        dump = _make_dump()

        def _boom() -> list[tuple[int, int]]:
            raise RuntimeError("no range table")

        dump.format.physical_ranges = _boom  # type: ignore[method-assign]

        assert max_physical_address(dump) == DUMP_SIZE  # type: ignore[arg-type]


class TestProductionCallSitesPassTheBound:
    """R78(c) reaches both callers, not just the function it was added to.

    Both tests spy on the real ``resolve_init_task_phys`` and assert the caller
    supplied a concrete ``max_phys``; a caller that forgot the keyword would
    still work and still pass every other test in this file, so nothing else
    here can catch the omission.
    """

    def test_probe_profile_passes_the_dump_bound(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import pakunoda.profile_probe as pp

        seen: list[int | None] = []
        real = pp.resolve_init_task_phys

        def spy(banner_phys: int, symbols: dict[str, int], **kw: Any) -> int | None:
            seen.append(kw.get("max_phys"))
            return real(banner_phys, symbols, **kw)

        monkeypatch.setattr(pp, "resolve_init_task_phys", spy)
        verdict = _run(_profile())

        assert verdict.accepted
        assert seen == [DUMP_SIZE]

    def test_no_btf_fallback_passes_the_dump_bound(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import pakunoda.profile_selector as ps

        seen: list[int | None] = []
        monkeypatch.setattr(
            ps,
            "resolve_init_task_phys",
            lambda banner_phys, symbols, **kw: (seen.append(kw.get("max_phys")), None)[1],
        )
        # Stop the run right after the anchor is derived: the scan and the
        # finder are not what this test is about.
        monkeypatch.setattr(ps, "_scan_live_kallsyms", lambda *a, **k: (dict(SYMBOLS), 0))
        monkeypatch.setattr(ps, "settled_banner_phys", lambda result: BANNER_PHYS)
        monkeypatch.setattr(ps, "find_init_task_blind", lambda *a, **k: None)

        result = SimpleNamespace(warnings=[], metadata={}, timings={}, scan_results=[])
        assert (
            ps.no_btf_fallback(
                _make_dump(),  # type: ignore[arg-type]
                X86_64Arch(),
                PakunodaConfig(),
                result,
            )
            is None
        )
        assert seen == [DUMP_SIZE]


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
            _make_dump(),
            AArch64Arch(),
            _profile(),
            BANNER_PHYS,
            SYMBOLS,
        )
        cycle = _outcome(verdict, "tasks_cycle")

        assert cycle is not CheckOutcome.FAILED
        assert not any(c.name == "tasks_cycle" and c.failed for c in verdict.checks)


class TestSuppliedAnchor:
    """A caller-supplied init_task turns a no-evidence accept into a real check.

    The no-BTF donor legs locate ``init_task`` by scanning for ``swapper/0``
    before they reach the gate. That address used to stop at the gate, so a
    dump with no banner copy was accepted on absence of evidence while the
    evidence sat one frame up the stack.
    """

    def test_a_wrong_profile_is_refused_without_a_banner(self) -> None:
        """The case the gate previously accepted: no banner, shifted donor."""
        verdict = _run(
            _profile(shift=8),
            banner_phys=None,
            init_task_phys=INIT_TASK_PHYS,
        )

        assert not verdict.accepted
        assert _outcome(verdict, "comm") is CheckOutcome.FAILED

    def test_a_correct_profile_is_accepted_on_evidence(self) -> None:
        verdict = _run(_profile(), banner_phys=None, init_task_phys=INIT_TASK_PHYS)

        assert verdict.accepted
        assert verdict.evidence
        assert _outcome(verdict, "comm") is CheckOutcome.PASSED

    def test_it_is_recorded_as_the_scan_anchor(self) -> None:
        verdict = _run(_profile(), banner_phys=None, init_task_phys=INIT_TASK_PHYS)

        assert verdict.anchor == "init_task_scan"
        assert verdict.init_task_phys == INIT_TASK_PHYS

    def test_the_banner_delta_wins_when_both_are_available(self) -> None:
        """Precedence is what makes this change unable to alter any answer.

        A dump that could already anchor must probe at exactly the address it
        probed at before, so a wrong supplied anchor cannot move it.
        """
        verdict = _run(_profile(), init_task_phys=INIT_TASK_PHYS + 0x1000)

        assert verdict.anchor == "kallsyms_banner_delta"
        assert verdict.init_task_phys == INIT_TASK_PHYS

    def test_the_cycle_abstains_when_kallsyms_never_named_init_task(self) -> None:
        """The one check that needs the live VA, which a scan cannot supply."""
        verdict = _run(
            _profile(),
            banner_phys=None,
            symbols={},
            init_task_phys=INIT_TASK_PHYS,
        )

        assert _outcome(verdict, "tasks_cycle") is CheckOutcome.INCONCLUSIVE
        # The other four still ran, which is the point of supplying an anchor.
        assert _outcome(verdict, "comm") is CheckOutcome.PASSED
        assert _outcome(verdict, "mm") is CheckOutcome.PASSED

    def test_no_anchor_at_all_still_accepts(self) -> None:
        """The documented fail-open policy is unchanged by this addition."""
        verdict = _run(_profile(shift=8), banner_phys=None, init_task_phys=None)

        assert verdict.accepted
        assert _outcome(verdict, "anchor") is CheckOutcome.INCONCLUSIVE


#: Where a stale second copy of the kernel image would put its never-booted
#: ``init_task``: the banner delta computed from that copy's banner lands here.
STALE_IMAGE_SHIFT = 0x2000
STALE_INIT_TASK_PHYS = INIT_TASK_PHYS + STALE_IMAGE_SHIFT
STALE_BANNER_PHYS = BANNER_PHYS + STALE_IMAGE_SHIFT


def _dump_with_stale_image_copy() -> _StubDump:
    """A valid init_task at `INIT_TASK_PHYS`, a garbage one where the delta lands.

    The stale copy's ``comm`` is garbage and its ``tasks`` pointers are zero,
    so a probe anchored there fails ``comm`` and ``tasks_pointers`` -- what
    debian12 x86_64 6.1, fedora40 arm64 6.8 and ubuntu2404 x86_64 6.8 show.
    """
    dump = _make_dump()
    garbage = b"ksoftirqd/0"
    start = STALE_INIT_TASK_PHYS + COMM_OFF
    dump.data[start : start + len(garbage)] = garbage
    return dump


class TestVerifiedSuppliedAnchor:
    """A caller that self-tested its anchor may put it ahead of the banner delta.

    On three corpus dumps the delta resolves to a stale second copy of the
    kernel image, so the probe fails on a decoy and rejects the layout leg's
    correct profile. The leg placed ``init_task`` from candidates that passed
    the banner self-test and showed ``swapper`` in-window, which is stronger
    evidence than the delta has, so it may opt in to the new precedence.
    Callers that do not opt in -- in particular the blind scan the donor leg
    passes -- keep the old order exactly.
    """

    def test_the_verified_anchor_wins_over_a_delta_on_a_stale_copy(self) -> None:
        verdict = _run(
            _profile(),
            _dump_with_stale_image_copy(),
            banner_phys=STALE_BANNER_PHYS,
            init_task_phys=INIT_TASK_PHYS,
            prefer_supplied_anchor=True,
        )

        assert verdict.accepted
        assert verdict.anchor == "init_task_verified"
        assert verdict.init_task_phys == INIT_TASK_PHYS
        assert _outcome(verdict, "comm") is CheckOutcome.PASSED
        assert _outcome(verdict, "tasks_pointers") is CheckOutcome.PASSED

    def test_the_same_dump_is_refused_on_the_delta_without_the_opt_in(self) -> None:
        """The defect, pinned: the delta anchors on the stale copy and fails."""
        verdict = _run(
            _profile(),
            _dump_with_stale_image_copy(),
            banner_phys=STALE_BANNER_PHYS,
            init_task_phys=INIT_TASK_PHYS,
        )

        assert not verdict.accepted
        assert verdict.anchor == "kallsyms_banner_delta"
        assert verdict.init_task_phys == STALE_INIT_TASK_PHYS
        assert _outcome(verdict, "comm") is CheckOutcome.FAILED
        assert _outcome(verdict, "tasks_pointers") is CheckOutcome.FAILED

    def test_opting_in_without_an_anchor_falls_back_to_the_delta(self) -> None:
        verdict = _run(_profile(), init_task_phys=None, prefer_supplied_anchor=True)

        assert verdict.accepted
        assert verdict.anchor == "kallsyms_banner_delta"
        assert verdict.init_task_phys == INIT_TASK_PHYS

    def test_the_default_still_prefers_the_delta_over_a_supplied_anchor(self) -> None:
        """Existing callers see no change: delta first, supplied anchor second."""
        verdict = _run(
            _profile(),
            init_task_phys=INIT_TASK_PHYS + 0x1000,
            prefer_supplied_anchor=False,
        )

        assert verdict.anchor == "kallsyms_banner_delta"
        assert verdict.init_task_phys == INIT_TASK_PHYS

    def test_opting_in_without_a_banner_is_still_the_verified_label(self) -> None:
        verdict = _run(
            _profile(),
            banner_phys=None,
            init_task_phys=INIT_TASK_PHYS,
            prefer_supplied_anchor=True,
        )

        assert verdict.accepted
        assert verdict.anchor == "init_task_verified"

    def test_the_verified_label_reaches_the_metadata(self) -> None:
        verdict = _run(
            _profile(),
            _dump_with_stale_image_copy(),
            banner_phys=STALE_BANNER_PHYS,
            init_task_phys=INIT_TASK_PHYS,
            prefer_supplied_anchor=True,
        )
        meta = verdict.to_metadata()

        assert meta["anchor"] == "init_task_verified"
        assert meta["init_task_phys"] == INIT_TASK_PHYS
        assert meta["accepted"] is True


class TestMmIsReadAtPointerWidth:
    """`init_task.mm` is a pointer, so it must be read as one.

    A fixed 64-bit read at ``mm``'s offset on a 32-bit kernel returns
    ``mm | (active_mm << 32)`` -- ``active_mm`` sits directly after ``mm`` and
    on ``init_task`` it is ``&init_mm``, never null. The check therefore read
    non-zero and recorded FAILED, refusing a *correct* profile on every 32-bit
    little-endian dump. This is the fail-closed direction, so it cost profiles
    rather than accepting bad ones.
    """

    @staticmethod
    def _dump_32bit() -> _StubDump:
        """init_task with a NULL 4-byte `mm` followed by a non-null `active_mm`."""
        dump = _make_dump()
        _put_u32(dump.data, INIT_TASK_PHYS + MM_OFF, 0)
        _put_u32(dump.data, INIT_TASK_PHYS + MM_OFF + 4, 0xC1234567)
        return dump

    def test_a_32bit_null_mm_is_not_read_as_the_next_field(self) -> None:
        verdict = probe_profile(
            self._dump_32bit(),
            X86_32Arch(),
            _profile(),
            BANNER_PHYS,
            SYMBOLS,
        )

        assert _outcome(verdict, "mm") is CheckOutcome.PASSED

    def test_the_64bit_read_is_unchanged(self) -> None:
        """The fix must not weaken the 64-bit case it was already right about."""
        assert _outcome(_run(_profile()), "mm") is CheckOutcome.PASSED
        assert (
            _outcome(_run(_profile(), _make_dump(mm=0xFFFF_8880_0000_1000)), "mm")
            is CheckOutcome.FAILED
        )


class TestVerdictReporting:
    def test_metadata_round_trips_every_check(self) -> None:
        verdict = _run(_profile(shift=8))
        meta = verdict.to_metadata()

        assert meta["accepted"] is False
        assert meta["anchor"] == "kallsyms_banner_delta"
        assert meta["init_task_phys"] == INIT_TASK_PHYS
        assert {c["name"] for c in meta["checks"]} >= {"comm"}
        assert all(c["outcome"] in {"passed", "failed", "inconclusive"} for c in meta["checks"])

    def test_summary_names_the_failing_check(self) -> None:
        assert "comm" in _run(_profile(shift=8)).summary()

    def test_summary_of_a_clean_run(self) -> None:
        assert _run(_profile()).summary() == "all structural checks passed"

    def test_an_accept_on_no_evidence_does_not_claim_checks_passed(self) -> None:
        """The sentence an operator most needed, which it could not say.

        `summary` used to answer "all structural checks passed" whether six
        checks had passed or none had run, because its only other branch was
        unreachable: it required `accepted` False *and* no failing check, a
        pair no return path in `probe_profile` produces.
        """
        verdict = _run(_profile(), banner_phys=None)

        assert verdict.accepted
        assert not verdict.evidence
        assert "accepted on no evidence" in verdict.summary()
        assert "all structural checks passed" not in verdict.summary()

    def test_summary_counts_the_inconclusive_checks(self) -> None:
        """A partly-checked accept is neither clean nor evidence-free."""
        from pakunoda.arch.aarch64 import AArch64Arch

        verdict = probe_profile(
            _make_dump(),
            AArch64Arch(),
            _profile(),
            BANNER_PHYS,
            SYMBOLS,
        )

        assert verdict.accepted
        assert verdict.evidence
        assert "inconclusive" in verdict.summary()
        assert "tasks_cycle" in verdict.summary()

    def test_a_refusal_with_no_failing_check_states_what_it_knows(self) -> None:
        """Reachable only from a hand-built verdict, so it must not invent a cause.

        `probe_profile` never returns this pair -- every refusal it produces
        carries a FAILED check. The branch stays because without it such a
        verdict would fall through to "all structural checks passed", which is
        the worst answer available.
        """
        from pakunoda.profile_probe import ProbeVerdict

        assert ProbeVerdict(accepted=False).summary() == ("refused with no failing check")

    def test_evidence_excludes_inconclusive_checks(self) -> None:
        verdict = _run(_profile(), banner_phys=None)

        assert verdict.checks
        assert verdict.evidence == ()
