"""The deadline observed *inside* a scan, not only between pipeline stages.

`pipeline._RunClock` alone can only prove that a stage boundary is refused.
These tests cover the other half: that a scan already running stops at the
limit, that a sealed clock never makes it stop, and that a scanner given no
deadline behaves exactly as it did before the parameter existed.
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import TYPE_CHECKING
from unittest.mock import patch

import pytest

from pakunoda.arch.base import ScannerWave, ScanRegion
from pakunoda.arch.registry import get_arch
from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import BTF_MAGIC
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.core.scan_result import BTFHint, ScanResult
from pakunoda.errors import ScanTimeoutError
from pakunoda.pipeline import PipelineResult, _RunClock
from pakunoda.scanners import base as base_module
from pakunoda.scanners import kallsyms_scanner as kallsyms_module
from pakunoda.scanners.base import Scanner
from pakunoda.scanners.btf_scanner import BTFScanner
from pakunoda.scanners.dtb_scanner import DTBScanner
from pakunoda.scanners.kallsyms_scanner import KallsymsScanner
from pakunoda.scanners.kernel_config_scanner import KernelConfigScanner
from pakunoda.scanners.linux_banner_scanner import LinuxBannerScanner
from pakunoda.scanners.vmcoreinfo_scanner import VMCoreinfoScanner

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.deadline import Deadline


#: One config and one architecture for the whole module: every test here
#: varies the deadline, never these.
CONFIG = PakunodaConfig()
ARCH = get_arch("x86_64")


# --- Doubles ---------------------------------------------------------------


class _CountingDeadline:
    """A `core.deadline.Deadline` that refuses on demand and counts its calls.

    A real `_RunClock` cannot say *how many* checkpoints a loop reached, and
    that count is the whole difference between a check inside a loop and one
    hoisted above it. The sealing tests below use the real clock instead,
    because sealing is its behaviour and not this double's.
    """

    def __init__(self, refuse_after: int | None = None) -> None:
        self.calls: list[str] = []
        self._refuse_after = refuse_after

    def check(self, activity: str) -> None:
        self.calls.append(activity)
        if self._refuse_after is not None and len(self.calls) > self._refuse_after:
            raise ScanTimeoutError(f"stub deadline expired during '{activity}'")


class _RefusingScanner(Scanner):
    """A `Scanner` whose body raises, to reach `scan`'s deadline arm.

    `_RecordingScanner` cannot: the only expired-deadline test refuses at the
    *entry* check, which sits above the ``try``, so the ``except
    ScanTimeoutError`` body was never executed by anything.
    """

    @property
    def name(self) -> str:
        return "refusing"

    @property
    def wave(self) -> ScannerWave:
        return ScannerWave.PRIMARY

    def _scan(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        config: PakunodaConfig,
        deadline: Deadline | None = None,
    ) -> list[ScanResult]:
        raise ScanTimeoutError("refused mid-scan")


class _RecordingScanner(Scanner):
    """A `Scanner` that records whether its `_scan` body ever ran."""

    def __init__(self) -> None:
        self.ran = False
        self.deadline_seen: Deadline | None = None

    @property
    def name(self) -> str:
        return "recording"

    @property
    def wave(self) -> ScannerWave:
        return ScannerWave.PRIMARY

    def _scan(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        config: PakunodaConfig,
        deadline: Deadline | None = None,
    ) -> list[ScanResult]:
        self.ran = True
        self.deadline_seen = deadline
        return []


# --- Fixtures --------------------------------------------------------------


@pytest.fixture
def zero_dump(tmp_path: Path) -> Path:
    """A 64 KB raw image of zeros: enough span, no content to slow a sweep."""
    path = tmp_path / "zeros.raw"
    path.write_bytes(b"\x00" * 65536)
    return path


@pytest.fixture
def token_index_prefix_dump(tmp_path: Path) -> Path:
    """A raw image with three 4-byte-aligned ``token_index`` openings.

    ``_search_token_index_fast`` sweeps with `token_index_sweep_pattern`, which
    constrains the first five entries, so an all-zero image yields no
    candidates at all and its per-candidate loop never runs. These three make
    it run three times; each is rejected by `_is_valid_token_index_fast`
    afterwards, which is irrelevant to a checkpoint taken at the top of the
    loop body.
    """
    data = bytearray(b"\x00" * 4096)
    prefix = struct.pack("<6H", 0, 2, 4, 6, 8, 10)
    for offset in (0x100, 0x200, 0x300):
        data[offset:offset + len(prefix)] = prefix
    path = tmp_path / "token_index_prefix.raw"
    path.write_bytes(bytes(data))
    return path


@pytest.fixture
def btf_magic_dump(tmp_path: Path) -> Path:
    """A raw image carrying three 4-byte-aligned BTF magics and nothing else.

    They all fail `_validate_candidate` -- there is no header behind them --
    which is what the per-candidate deadline test wants: three trips round the
    loop body, none of which can end the sweep early by succeeding.
    """
    data = bytearray(b"\x00" * 4096)
    magic = struct.pack("<H", BTF_MAGIC)
    for offset in (0x100, 0x200, 0x300):
        data[offset:offset + len(magic)] = magic
    path = tmp_path / "btf_magic.raw"
    path.write_bytes(bytes(data))
    return path


@pytest.fixture
def small_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    """Shrink the slow path's 4 MB window so a 64 KB image spans sixteen.

    Patching the constants rather than writing a 50 MB fixture: the loop under
    test is ``range(start, end, _SLOW_PATH_STEP_BYTES)``, and how many bytes a
    window holds is not what is being asserted.

    Both constants, not just the step. `_search_region_slow` reads
    ``min(_SLOW_PATH_CHUNK_BYTES, end - offset)``, so leaving the chunk at 4 MB
    makes every window read the whole remaining region -- 557 KB of reads over
    a 64 KB image, and 25 ms per test instead of 2.5 ms.
    """
    monkeypatch.setattr(kallsyms_module, "_SLOW_PATH_STEP_BYTES", 4096)
    monkeypatch.setattr(kallsyms_module, "_SLOW_PATH_CHUNK_BYTES", 4096)


# --- Scanner.scan: the entry checkpoint ------------------------------------


class TestScannerEntryCheckpoint:
    """`Scanner.scan` refuses to start a scanner that is already out of time."""

    def test_an_expired_deadline_stops_the_scan_before_it_starts(
        self, zero_dump: Path
    ) -> None:
        """Not merely raising: the scan body must never have run."""
        scanner = _RecordingScanner()
        deadline = _CountingDeadline(refuse_after=0)
        with MemoryDump(zero_dump) as dump:
            with pytest.raises(ScanTimeoutError):
                scanner.scan(dump, None, CONFIG, deadline)
        assert scanner.ran is False
        assert deadline.calls == ["scanner recording startup"]

    def test_a_live_deadline_is_handed_on_to_the_scan_body(
        self, zero_dump: Path
    ) -> None:
        """The parameter reaches `_scan`; a scanner with loops needs it there."""
        scanner = _RecordingScanner()
        deadline = _CountingDeadline()
        with MemoryDump(zero_dump) as dump:
            scanner.scan(dump, None, CONFIG, deadline)
        assert scanner.ran is True
        assert scanner.deadline_seen is deadline

    def test_omitting_the_deadline_changes_nothing(self, zero_dump: Path) -> None:
        """The default is off, so the three-argument call still works and runs."""
        scanner = _RecordingScanner()
        with MemoryDump(zero_dump) as dump:
            assert scanner.scan(dump, None, CONFIG) == []
        assert scanner.ran is True
        assert scanner.deadline_seen is None

    def test_a_refusal_from_the_body_is_logged_without_a_traceback(
        self, zero_dump: Path
    ) -> None:
        """`scan`'s deadline arm: expected control flow, not a crash.

        The run was given a limit and reached it, so an operator reading ``-v``
        must not be shown `logger.exception`'s traceback for something they
        asked for. Nothing else reaches this arm -- the entry check refuses
        above the ``try``.
        """
        scanner = _RefusingScanner()
        with MemoryDump(zero_dump) as dump:
            with (
                patch.object(base_module.logger, "exception") as mock_exception,
                patch.object(base_module.logger, "info") as mock_info,
            ):
                with pytest.raises(ScanTimeoutError):
                    scanner.scan(dump, None, CONFIG)

        mock_exception.assert_not_called()
        assert any(
            "stopped at the deadline" in call.args[0]
            for call in mock_info.call_args_list
        )

    @pytest.mark.parametrize(
        "scanner_cls",
        [
            BTFScanner,
            DTBScanner,
            KallsymsScanner,
            KernelConfigScanner,
            LinuxBannerScanner,
            VMCoreinfoScanner,
        ],
    )
    def test_every_scanner_still_takes_three_arguments(
        self, scanner_cls: type[Scanner], zero_dump: Path
    ) -> None:
        """Every pre-existing call site passes three arguments and must keep working."""
        with MemoryDump(zero_dump) as dump:
            assert scanner_cls().scan(dump, None, CONFIG) == []


# --- The kallsyms slow path: the finest-grained checkpoint -----------------


class TestKallsymsSlowPathDeadline:
    """The per-window check in `_search_region_slow`, at 4 MB granularity."""

    def test_the_deadline_fires_inside_a_region_not_only_between_regions(
        self, zero_dump: Path, small_windows: None
    ) -> None:
        """The point of the whole change: one long region no longer runs to its end.

        Sixteen windows, a deadline that refuses on the fourth. A check hoisted
        above the loop would be called once and never refuse; a region-level
        check only would let all sixteen windows run.
        """
        deadline = _CountingDeadline(refuse_after=3)
        scanner = KallsymsScanner()
        with MemoryDump(zero_dump) as dump:
            with pytest.raises(ScanTimeoutError):
                scanner._search_region_slow(
                    dump, 0, 65536, ARCH, CONFIG, deadline=deadline
                )
        assert len(deadline.calls) == 4
        assert deadline.calls == ["kallsyms slow-path chunk scan"] * 4

    def test_a_region_is_checked_once_per_window(
        self, zero_dump: Path, small_windows: None
    ) -> None:
        """Sixteen 4 KB windows over 64 KB, so sixteen checkpoints and no refusal."""
        deadline = _CountingDeadline()
        scanner = KallsymsScanner()
        with MemoryDump(zero_dump) as dump:
            assert scanner._search_region_slow(
                dump, 0, 65536, ARCH, CONFIG, deadline=deadline
            ) is None
        assert len(deadline.calls) == 16

    def test_no_deadline_scans_the_whole_region(
        self, zero_dump: Path, small_windows: None
    ) -> None:
        """Off by default: the parameter absent must not alter the sweep."""
        scanner = KallsymsScanner()
        with MemoryDump(zero_dump) as dump:
            assert scanner._search_region_slow(
                dump, 0, 65536, ARCH, CONFIG
            ) is None


# --- The forwarding chain, end to end --------------------------------------


class TestTheDeadlineReachesTheInnerLoops:
    """`scan()` to the leaf checkpoint, without reaching in.

    Every other test in this file calls a leaf method directly and passes
    ``deadline=`` itself, so none of them can see whether `scan` actually
    forwards it. Nine ``deadline=`` keywords separate `KallsymsScanner.scan`
    and `BTFScanner.scan` from their inner loops; dropping any one of them
    turns the feature off in production while leaving those tests green.

    This is the same shape as the bug
    `test_a_mid_scan_deadline_is_not_downgraded_to_a_warning` pins in the
    pipeline: a seam nothing drove end to end.
    """

    def test_kallsyms_scan_reaches_the_slow_path_checkpoint(
        self, zero_dump: Path, small_windows: None
    ) -> None:
        """Through `_scan` -> `_scan_for_table` -> `_search_region` -> slow.

        A zero dump reaches no candidate table, so `_scan` takes its
        single-pass path and these are 16 windows and one sweep seen once.
        The two-call-site mutation trap this test used to carry moved to
        `test_kallsyms_second_pass_also_forwards_the_deadline`, which forces
        the second pass rather than relying on a dump that no longer triggers
        it.
        """
        deadline = _CountingDeadline()
        with MemoryDump(zero_dump) as dump:
            KallsymsScanner().scan(dump, ARCH, CONFIG, deadline)
        assert deadline.calls.count("kallsyms slow-path chunk scan") == 16
        assert deadline.calls.count("kallsyms token-index sweep") == 1
        assert deadline.calls[0] == "scanner kallsyms startup"

    def test_kallsyms_second_pass_also_forwards_the_deadline(
        self, zero_dump: Path, small_windows: None, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The second `_scan_for_table` call site forwards its deadline too.

        **Counts, not membership.** `_scan` can call `_scan_for_table` twice --
        once refusing to infer a base, once allowing it -- so dropping the
        ``deadline`` from either call still leaves the other forwarding it and
        an ``in deadline.calls`` assertion still passes. Measured, that trap is
        real: both mutants survived a membership-based version of this test.

        The second pass is now taken only when the first reached a decode, so
        the wrapper below reports one -- while still running the genuine
        `_scan_for_table`, whose internal forwarding is what is under test.
        Doubling both counts is the assertion.
        """
        real = KallsymsScanner._scan_for_table

        def force_second_pass(
            self: KallsymsScanner, *args: object, **kwargs: object
        ) -> list[ScanResult]:
            out = real(self, *args, **kwargs)  # type: ignore[arg-type]
            self._decode_attempts = 1
            self._base_inference_requests = 1
            return out

        monkeypatch.setattr(
            KallsymsScanner, "_scan_for_table", force_second_pass
        )
        deadline = _CountingDeadline()
        with MemoryDump(zero_dump) as dump:
            KallsymsScanner().scan(dump, ARCH, CONFIG, deadline)
        assert deadline.calls.count("kallsyms slow-path chunk scan") == 32
        assert deadline.calls.count("kallsyms token-index sweep") == 2

    def test_a_hinted_kallsyms_scan_reaches_the_phase_1_checkpoints(
        self, zero_dump: Path, small_windows: None
    ) -> None:
        """Phase 1 runs only with hints, so an unhinted scan cannot pin it.

        Three radii around one hint, over one readable range, through
        ``_search_region(fast_only=True)``: three sweeps, plus phase 2's one,
        in the one pass a zero dump now takes. Without a hint
        `all_hints` is empty and the phase 1 loop body never executes at all
        -- which is why dropping its ``deadline=`` survived until this test
        existed.
        """
        deadline = _CountingDeadline()
        with MemoryDump(zero_dump) as dump:
            KallsymsScanner(banner_phys_hints=[0x4000]).scan(
                dump, ARCH, CONFIG, deadline
            )
        assert deadline.calls.count("kallsyms token-index sweep") == 4

    def test_btf_scan_reaches_the_sweep_checkpoint(
        self, btf_magic_dump: Path
    ) -> None:
        """Through `_scan` -> `_collect_candidates`."""
        deadline = _CountingDeadline()
        with MemoryDump(btf_magic_dump) as dump:
            BTFScanner().scan(dump, ARCH, CONFIG, deadline)
        assert deadline.calls == [
            "scanner btf startup",
            "BTF magic sweep",
            "BTF candidate validation",
            "BTF candidate validation",
            "BTF candidate validation",
        ]

    def test_a_deadline_that_expires_mid_kallsyms_stops_the_whole_scan(
        self, zero_dump: Path, small_windows: None
    ) -> None:
        """The end-to-end property, not just that a checkpoint was reached."""
        deadline = _CountingDeadline(refuse_after=3)
        with MemoryDump(zero_dump) as dump:
            with pytest.raises(ScanTimeoutError):
                KallsymsScanner().scan(dump, ARCH, CONFIG, deadline)

    def test_a_deadline_that_expires_mid_btf_stops_the_whole_scan(
        self, btf_magic_dump: Path
    ) -> None:
        deadline = _CountingDeadline(refuse_after=1)
        with MemoryDump(btf_magic_dump) as dump:
            with pytest.raises(ScanTimeoutError):
                BTFScanner().scan(dump, ARCH, CONFIG, deadline)


# --- Sealing, mid-scan -----------------------------------------------------


class TestSealingGovernsMidScanChecks:
    """A sealed clock never refuses -- inside a scan exactly as at a boundary."""

    def test_an_expired_unsealed_clock_stops_the_slow_path(
        self, zero_dump: Path, small_windows: None
    ) -> None:
        """The control for the test below: without sealing, this clock does refuse."""
        clock = _RunClock(0.0, None, PipelineResult())
        with MemoryDump(zero_dump) as dump:
            with pytest.raises(ScanTimeoutError):
                KallsymsScanner()._search_region_slow(
                    dump, 0, 65536, ARCH, CONFIG, deadline=clock
                )

    def test_a_sealed_clock_lets_a_running_scan_finish(
        self, zero_dump: Path, small_windows: None
    ) -> None:
        """Same clock, same zero limit, sealed: the sweep must run to its end.

        A profile the run has already paid for cannot be thrown away by a
        checkpoint that fires afterwards, and the in-scan check asks the same
        private predicate `begin` does rather than re-deriving the rule.
        """
        clock = _RunClock(0.0, None, PipelineResult())
        clock.seal()
        with MemoryDump(zero_dump) as dump:
            assert KallsymsScanner()._search_region_slow(
                dump, 0, 65536, ARCH, CONFIG, deadline=clock
            ) is None

    def test_a_stored_profile_seals_the_clock_against_mid_scan_checks(
        self,
    ) -> None:
        """The `isf_json` backstop reaches `check`, not only `begin`."""
        result = PipelineResult()
        clock = _RunClock(0.0, None, result)
        with pytest.raises(ScanTimeoutError):
            clock.check("kallsyms slow-path chunk scan")

        result.isf_json = {"base_types": {}}
        clock.check("kallsyms slow-path chunk scan")  # must not raise

    def test_a_scanner_entry_check_honours_sealing_too(
        self, zero_dump: Path
    ) -> None:
        """`Scanner.scan` uses the same clock, so the same rule has to hold."""
        clock = _RunClock(0.0, None, PipelineResult())
        clock.seal()
        scanner = _RecordingScanner()
        with MemoryDump(zero_dump) as dump:
            scanner.scan(dump, None, CONFIG, clock)
        assert scanner.ran is True


# --- BTF: per sweep and per candidate --------------------------------------


class TestBTFCollectCandidatesDeadline:
    """`_collect_candidates` checks once before the sweep and once per match."""

    def _collect(
        self, dump: MemoryDump, deadline: Deadline,
        seen: set[int] | None = None,
    ) -> list[ScanResult]:
        results: list[ScanResult] = []
        BTFScanner()._collect_candidates(
            dump,
            struct.pack("<H", BTF_MAGIC),
            ScanRegion(0, 4096, 4, "test window"),
            None,
            CONFIG,
            seen=set() if seen is None else seen,
            results=results,
            scan_cap=256,
            deadline=deadline,
        )
        return results

    def test_an_already_seen_match_is_not_a_checkpoint(
        self, btf_magic_dump: Path
    ) -> None:
        """The check sits below the `seen` skip, and the placement is observable.

        The blind sweep deliberately re-yields every offset the windowed stages
        already examined, so in production *seen* arrives full. Skipping one of
        those costs a 20 ns set lookup and does no I/O -- there is nothing there
        worth interrupting, and measured over 100,000 pre-seen matches a
        checkpoint above the skip costs 53-85 % on top of the lookup.

        Pinning it needs a pre-populated *seen*: with an empty one both
        placements agree, which is how a first version of these tests let the
        difference through.
        """
        deadline = _CountingDeadline()
        with MemoryDump(btf_magic_dump) as dump:
            self._collect(dump, deadline, seen={0x100, 0x200, 0x300})
        assert deadline.calls == ["BTF magic sweep"]

    def test_only_the_unseen_matches_are_checkpoints(
        self, btf_magic_dump: Path
    ) -> None:
        """One of three pre-seen: the other two are still checked."""
        deadline = _CountingDeadline()
        with MemoryDump(btf_magic_dump) as dump:
            self._collect(dump, deadline, seen={0x200})
        assert deadline.calls == [
            "BTF magic sweep",
            "BTF candidate validation",
            "BTF candidate validation",
        ]

    def test_the_sweep_and_each_candidate_are_checkpoints(
        self, btf_magic_dump: Path
    ) -> None:
        """One check for the sweep, then one per magic match: three matches, four calls."""
        deadline = _CountingDeadline()
        with MemoryDump(btf_magic_dump) as dump:
            assert self._collect(dump, deadline) == []
        assert deadline.calls == [
            "BTF magic sweep",
            "BTF candidate validation",
            "BTF candidate validation",
            "BTF candidate validation",
        ]

    def test_an_expired_deadline_stops_before_the_sweep(
        self, btf_magic_dump: Path
    ) -> None:
        """`scan_pattern` is eager, so the only place to refuse it is before it."""
        deadline = _CountingDeadline(refuse_after=0)
        with MemoryDump(btf_magic_dump) as dump:
            with pytest.raises(ScanTimeoutError):
                self._collect(dump, deadline)
        assert deadline.calls == ["BTF magic sweep"]

    def test_no_deadline_validates_every_candidate(
        self, btf_magic_dump: Path
    ) -> None:
        seen: set[int] = set()
        results: list[ScanResult] = []
        with MemoryDump(btf_magic_dump) as dump:
            BTFScanner()._collect_candidates(
                dump,
                struct.pack("<H", BTF_MAGIC),
                ScanRegion(0, 4096, 4, "test window"),
                None,
                CONFIG,
                seen=seen,
                results=results,
                scan_cap=256,
            )
        assert seen == {0x100, 0x200, 0x300}


# --- The kallsyms fast path -----------------------------------------------


class TestKallsymsFastPathDeadline:
    """The region sweep and the candidate loop in `_search_token_index_fast`."""

    def test_the_region_sweep_is_a_checkpoint(self, zero_dump: Path) -> None:
        """One sweep of the region, one checkpoint before it.

        The sweep used to be fifteen `scan_pattern` descents, one per value of
        ``values[1]``, and each needed its own checkpoint so a blind whole-image
        tier could not run fourteen more of them past the limit.
        `token_index_sweep_pattern` makes it a single descent, so one
        checkpoint is the whole of that bound rather than a sample of it.
        """
        deadline = _CountingDeadline()
        with MemoryDump(zero_dump) as dump:
            KallsymsScanner()._search_token_index_fast(
                dump, 0, 65536, ARCH, CONFIG, deadline=deadline
            )
        assert deadline.calls.count("kallsyms token-index sweep") == 1

    def test_an_expired_deadline_stops_before_the_sweep(
        self, zero_dump: Path
    ) -> None:
        deadline = _CountingDeadline(refuse_after=0)
        with MemoryDump(zero_dump) as dump:
            with pytest.raises(ScanTimeoutError):
                KallsymsScanner()._search_token_index_fast(
                    dump, 0, 65536, ARCH, CONFIG, deadline=deadline
                )
        # The full list, not ``len(calls) == 1``: this spelling also pins that
        # the refusal came from the sweep checkpoint and not from some later
        # one reached first.
        assert deadline.calls == ["kallsyms token-index sweep"]

    def test_each_surviving_candidate_is_a_checkpoint(
        self, token_index_prefix_dump: Path
    ) -> None:
        """Decoding a candidate costs about 3 s, so the loop must be interruptible."""
        deadline = _CountingDeadline()
        with MemoryDump(token_index_prefix_dump) as dump:
            KallsymsScanner()._search_token_index_fast(
                dump, 0, 4096, ARCH, CONFIG, deadline=deadline
            )
        assert deadline.calls.count(
            "kallsyms token-index candidate validation"
        ) == 3

    def test_the_deadline_fires_between_candidates(
        self, token_index_prefix_dump: Path
    ) -> None:
        """One sweep, then the first candidate: the second check refuses."""
        deadline = _CountingDeadline(refuse_after=1)
        with MemoryDump(token_index_prefix_dump) as dump:
            with pytest.raises(ScanTimeoutError):
                KallsymsScanner()._search_token_index_fast(
                    dump, 0, 4096, ARCH, CONFIG, deadline=deadline
                )
        assert deadline.calls == [
            "kallsyms token-index sweep",
            "kallsyms token-index candidate validation",
        ]


class TestTheDonorLegsCarryTheClock:
    """R163: the legs where every checkpoint above used to be a no-op.

    `KallsymsScanner` has taken a deadline since the clock existed, but the
    donor and structural-recovery legs reach it through
    `profile_selector.extract_and_deshift_kallsyms`, which took none -- so on
    those legs every ``if deadline is not None`` guard in this module was
    unconditionally skipped and the scan `profile_selector` records as having
    once run 256 s could not be interrupted at all.

    These tests are about the *wiring*, so the scanner is replaced by a
    recorder: what they must prove is that a clock arrives, not that a scan
    then observes it -- the classes above already prove the second half.
    """

    @staticmethod
    def _scanner_seeing(
        monkeypatch: pytest.MonkeyPatch, module: object, seen: list[object]
    ) -> None:
        """Replace `KallsymsScanner` where *module* looks it up, and record."""

        class _Recorder:
            def __init__(self, **_kwargs: object) -> None:
                pass

            def can_run(self, *_args: object, **_kwargs: object) -> bool:
                return True

            def scan(
                self,
                _dump: object,
                _arch: object,
                _config: object,
                deadline: object = None,
            ) -> list[ScanResult]:
                seen.append(deadline)
                return []

        monkeypatch.setattr(module, "KallsymsScanner", _Recorder)

    def test_extract_and_deshift_forwards_its_deadline_to_the_scan(
        self, monkeypatch: pytest.MonkeyPatch, zero_dump: Path
    ) -> None:
        from pakunoda import profile_selector

        seen: list[object] = []
        self._scanner_seeing(monkeypatch, profile_selector, seen)
        deadline = _CountingDeadline()

        with MemoryDump(zero_dump) as dump:
            profile_selector.extract_and_deshift_kallsyms(
                dump, ARCH, CONFIG, [], deadline=deadline
            )

        assert seen == [deadline]

    def test_a_caller_with_no_clock_is_unchanged(
        self, monkeypatch: pytest.MonkeyPatch, zero_dump: Path
    ) -> None:
        """The default stays ``None``, so nothing acquires a clock by accident."""
        from pakunoda import profile_selector

        seen: list[object] = []
        self._scanner_seeing(monkeypatch, profile_selector, seen)

        with MemoryDump(zero_dump) as dump:
            profile_selector.extract_and_deshift_kallsyms(dump, ARCH, CONFIG, [])

        assert seen == [None]

    def test_scan_live_kallsyms_forwards_its_deadline(
        self, monkeypatch: pytest.MonkeyPatch, zero_dump: Path
    ) -> None:
        """The three profile-selection legs reach the scan through this."""
        from pakunoda import profile_selector

        seen: list[object] = []
        self._scanner_seeing(monkeypatch, profile_selector, seen)
        deadline = _CountingDeadline()
        result = PipelineResult(success=False)

        with MemoryDump(zero_dump) as dump:
            profile_selector._scan_live_kallsyms(
                dump, ARCH, CONFIG, result, deadline=deadline
            )

        assert seen == [deadline]

    def test_the_ws8_leg_forwards_its_deadline_and_ranks_its_btf_hints(
        self, monkeypatch: pytest.MonkeyPatch, zero_dump: Path
    ) -> None:
        """Both R162 and R163 land on this leg, so both are pinned together.

        The hints must arrive as `BTFHint`s -- the scanner ranks them
        kernel-sized-first before capping, and only a hint that states its size
        can be ranked -- and the run's clock must arrive with them.
        """
        import pakunoda.pipeline as pipeline_module

        calls: list[dict[str, object]] = []

        def recording(
            _dump: object, _arch: object, _config: object,
            banner_hints: object, btf_hints: object = None,
            *, kernel_version: str = "", deadline: object = None,
            **_kwargs: object,
        ) -> object:
            calls.append({"btf_hints": btf_hints, "deadline": deadline})
            raise ScanTimeoutError("refused inside the WS8 scan")

        monkeypatch.setattr(
            pipeline_module, "extract_and_deshift_kallsyms", recording
        )
        deadline = _CountingDeadline()
        result = PipelineResult(success=False)
        result.scan_results = [
            ScanResult(
                offset=0x1000, scanner_name="btf", confidence=0.9,
                evidence=(), artifact_type="btf", data=None,
                metadata={"total_size": 4096},
            )
        ]

        with MemoryDump(zero_dump) as dump:
            # The timeout must propagate: caught by the broad arm it would
            # return None, and the leg would emit a symbol-less profile with
            # `timed_out` False -- a wrong answer reported as a complete one.
            with pytest.raises(ScanTimeoutError):
                pipeline_module.Pipeline._scan_kallsyms_for_ws8(
                    dump, ARCH, CONFIG, result, deadline=deadline
                )

        assert calls[0]["deadline"] is deadline
        hints = calls[0]["btf_hints"]
        assert isinstance(hints, list)
        assert hints == [BTFHint(offset=0x1000, total_size=4096)]
