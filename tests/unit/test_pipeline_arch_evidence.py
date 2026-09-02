"""The architecture cascade's cheap tier, wired into the discovery wave.

The tier records a verdict and decides nothing, and every test here holds one
half of that sentence in place.

*Records*: `ARCH_VERDICT_KEY` is written on every discovery wave, the wave where
all four rungs abstain included -- an absent key would read as "the tier never
ran", which is the one thing a rung is forbidden to say. And the block it writes
is JSON-native, because `cli._extract_payload` hands ``result.metadata`` to
``json.dumps(..., default=str)`` unchanged: an enum or a dataclass left in the
block would not fail, it would reach the operator as an unparseable repr.
`TestTheBlockIsJsonNative` is the test that pins that hazard.

*Decides nothing*: the returned architecture, `result.warnings`, `result.errors`
and `result.timings` are all unchanged by the tier. Warnings are load-bearing
here rather than cosmetic -- ``run.warnings`` is diffed by the corpus gate, and
`x86_32` declares three capability gaps against a corpus holding two Debian i386
images, so one appended caveat would fail two rows.

The positive leg drives a **real** `MemoryDump` over a flat temporary file, in
the shape `tests/unit/arch/test_windows.py` established: no mock format can tell
us whether the windows a real dump serves are the windows the probes are handed.
"""

from __future__ import annotations

import json
from contextlib import ExitStack
from itertools import count
from typing import TYPE_CHECKING, Any, Protocol
from unittest.mock import patch

import pytest

from pakunoda.arch.base import Endianness, banner_local_regions
from pakunoda.config import PakunodaConfig
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.pipeline import ARCH_VERDICT_KEY, Pipeline, PipelineResult
from tests.conftest import banner_result as _banner_result
from tests.conftest import mock_dump_context as _mock_dump_context
from tests.fixtures.generate_fixtures import PROBE_FILLER, probe_btf, probe_token_index

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence
    from pathlib import Path

    from pakunoda.core.scan_result import ScanResult

#: Filler that holds no structure either probe counts, so every table a test
#: plants is a table the test put there. Taken from `PROBE_FILLER` rather than
#: respelled, exactly as `tests/unit/arch/test_windows.py` takes it.
FILLER = PROBE_FILLER[:1]

#: Where the two probe structures are planted in the synthetic image, and the
#: banner hint that must reach both. All three sit inside one physical range, so
#: `banner_local_regions` returns a single window covering the whole image.
TOKEN_INDEX_AT = 0x8000
BTF_AT = 0x10000
BANNER_AT = 0x20000
IMAGE_SIZE = 0x40000

#: The byte order as the block spells it: the word, never the struct format
#: character. The cascade's own decline prose says "little", so a block spelling
#: `Endianness.LITTLE.value` would spell one fact two ways in one document.
LITTLE = "little"

#: The two rungs that read a window rather than a header or a string.
PROBE_RUNGS = ("btf_orientation", "token_index")


class RawFactory(Protocol):
    """Builds a raw dump of *size* bytes holding each blob at its offset."""

    def __call__(self, *blobs: tuple[int, bytes], size: int = ...) -> MemoryDump: ...


@pytest.fixture
def raw_dump(tmp_path: Path) -> Iterator[RawFactory]:
    """A factory for real `MemoryDump`s over a flat image, one file per call.

    Filled with `FILLER` rather than written sparsely, because a hole reads as
    zeros and zeros are what both candidate sweeps look for -- a sparse image
    would hand these tests millions of candidate offsets that no kernel put
    there.
    """
    with ExitStack() as stack:
        counter = count()

        def build(*blobs: tuple[int, bytes], size: int = IMAGE_SIZE) -> MemoryDump:
            path = tmp_path / f"raw-{next(counter)}.img"
            with path.open("wb") as image:
                image.write(FILLER * size)
                for offset, blob in blobs:
                    image.seek(offset)
                    image.write(blob)
                image.truncate(size)
            return stack.enter_context(MemoryDump(path))

        yield build


def run_discovery(
    dump: Any,
    banner_results: Sequence[ScanResult],
    *,
    arch: str = "auto",
) -> tuple[Any, PipelineResult]:
    """`Pipeline._discovery_wave` with both scanners stubbed out.

    The banner scanner is handed *banner_results* unsorted on purpose: the
    in-place ranking inside `_discovery_wave` is what decides which result
    becomes the tier's one hint, so a test that pre-sorted them would be
    checking its own arithmetic.
    """
    pipeline = Pipeline()
    result = PipelineResult()
    with (
        patch("pakunoda.pipeline.LinuxBannerScanner") as mock_banner,
        patch("pakunoda.pipeline.DTBScanner") as mock_dtb,
    ):
        mock_banner.return_value.scan.return_value = list(banner_results)
        mock_dtb.return_value.can_run.return_value = False
        detected = pipeline._discovery_wave(dump, PakunodaConfig(arch=arch), result)
    return detected, result


def claim_of(block: dict[str, Any], rung: str) -> dict[str, Any]:
    """One rung's recorded claim."""
    return next(claim for claim in block["claims"] if claim["rung"] == rung)


def evidence_of(block: dict[str, Any], rung: str) -> list[str]:
    """Every evidence fragment the named rung published."""
    return claim_of(block, rung)["evidence"]


def block_from(
    dump: Any, banner_results: Sequence[ScanResult], *, arch: str = "auto"
) -> dict[str, Any]:
    """The recorded verdict block from one discovery wave."""
    _, result = run_discovery(dump, banner_results, arch=arch)
    return result.metadata[ARCH_VERDICT_KEY]


class TestTheTierRecordsEvenWhenEveryRungAbstains:
    """Silence is a finding, and an absent key would be read as its opposite.

    The MagicMock dump serves no physical ranges at all, so
    `banner_local_regions` returns nothing, `dump.read` is never called and both
    window rungs abstain with "no window was probed". Without the key, that run
    is indistinguishable from one where the tier was never wired in.
    """

    def test_the_key_is_recorded_and_says_the_cascade_resolved_nothing(self) -> None:
        """An absent key reads as "the tier never ran"; a key holding a
        confident-looking default would be worse still."""
        _, result = run_discovery(_mock_dump_context(), [])

        assert ARCH_VERDICT_KEY in result.metadata
        block = result.metadata[ARCH_VERDICT_KEY]
        assert block["resolved"] is False
        assert block["arch"] is None
        assert block["endianness"] is None
        assert block["support"] == "UNKNOWN"
        assert block["needs_escalation"] is True

    def test_every_rung_records_its_own_reason_for_silence(self) -> None:
        """A decline that cannot say which rung stayed silent is the one thing
        `ArchClaim` forbids, so all four reasons have to survive to the block."""
        block = block_from(_mock_dump_context(), [])

        rungs = {claim["rung"] for claim in block["claims"]}
        assert rungs == {"elf_header", "banner", *PROBE_RUNGS}
        assert all(claim["abstention"] for claim in block["claims"])
        assert block["decline_reason"].startswith(
            "could not determine the target architecture"
        )
        for rung in rungs:
            assert rung in block["decline_reason"]

    def test_no_window_was_read_rather_than_read_and_found_empty(self) -> None:
        """The two silences send an operator to different places. A dump serving
        no ranges must report the scanner-side one, and must not blame a read
        that never happened."""
        block = block_from(_mock_dump_context(), [_banner_result()])

        assert "nothing was read" in claim_of(block, "btf_orientation")["abstention"]
        assert block["window_error"] is None

    def test_a_dump_serving_no_ranges_is_never_read_from(self) -> None:
        """The tier reads only through `banner_local_regions`. A computed offset
        would hand a MagicMock's return value to the probes and raise inside
        them, breaking every suite that drives the pipeline on this fixture."""
        dump = _mock_dump_context()

        run_discovery(dump, [_banner_result()])

        dump.read.assert_not_called()


class TestTheTierDecidesNothing:
    """The fail-open is untouched, and nothing operator-facing moves.

    `result.warnings` is the load-bearing one: the corpus gate diffs it, so a
    caveat appended here would fail the two Debian i386 rows on prose alone.
    """

    def test_warnings_errors_and_timings_are_unchanged_by_the_tier(self) -> None:
        result = PipelineResult()
        result.warnings.append("a warning from some earlier stage")
        before_warnings = list(result.warnings)

        Pipeline._record_arch_evidence(
            _mock_dump_context(), PakunodaConfig(), [], result
        )

        assert result.warnings == before_warnings
        assert result.errors == []
        assert result.timings == {}

    def test_a_partial_architecture_contributes_no_caveat_to_warnings(self) -> None:
        """`x86_32` declares three capability gaps, and the verdict carries them
        as `caveats`. They belong in the block and nowhere near `warnings`."""
        result = PipelineResult()
        banner = _banner_result(arch_hint="i686")

        Pipeline._record_arch_evidence(
            _mock_dump_context(), PakunodaConfig(), [banner], result
        )

        block = result.metadata[ARCH_VERDICT_KEY]
        assert block["arch"] == "x86_32"
        assert block["support"] == "PARTIAL"
        assert len(block["caveats"]) == 3
        assert result.warnings == []

    def test_the_fail_open_still_answers_x86_64_and_warns_exactly_once(self) -> None:
        """An auto-arch run with no banner: the fall-through invents x86_64 and
        says so, that stays the only warning the wave produces, and the verdict
        beside it still declines. The two are allowed to disagree, and must --
        the tier reports what the image established, the fall-through reports
        what the run then used."""
        detected, result = run_discovery(_mock_dump_context(), [])

        assert detected is not None
        assert detected.name == "x86_64"
        assert len(result.warnings) == 1
        assert "defaulting to x86_64" in result.warnings[0]
        assert result.metadata[ARCH_VERDICT_KEY]["arch"] is None

    def test_the_banner_still_decides_the_returned_architecture(self) -> None:
        """`detect_arch_from_banner` keeps the wave's answer; the tier is not
        allowed to have moved it."""
        detected, result = run_discovery(
            _mock_dump_context(), [_banner_result(arch_hint="aarch64")]
        )

        assert detected.name == "aarch64"
        assert result.warnings == []

    def test_an_explicit_arch_is_recorded_but_not_acted_on(self) -> None:
        """No rung constructs an EXPLICIT claim today, so a `--arch` run can
        record an unresolved verdict. The operator's own answer is kept beside
        it so that verdict cannot be read as a finding about the image -- and an
        `auto` run must not invent one."""
        detected, result = run_discovery(_mock_dump_context(), [], arch="aarch64")
        block = result.metadata[ARCH_VERDICT_KEY]

        assert detected.name == "aarch64"
        assert block["explicit_arch"] == "aarch64"
        assert block["resolved"] is False

        assert block_from(_mock_dump_context(), [])["explicit_arch"] is None


class TestHintAccountingIsTopOne:
    """One hint is offered to the probes, and the cap is published, never silent.

    Graduating to top-3 is a later decision for this caller; what must not
    happen is a run that probed one neighbourhood out of four and recorded a
    number nobody could check.
    """

    def test_the_cap_is_published_as_used_out_of_offered(self) -> None:
        """Worth most on the branch where the probes established nothing: "no
        window, one hint of three" is what tells an operator to escalate, where
        a bare "no window" would read as an exhausted search."""
        banners = [
            _banner_result(offset=0x1000, confidence=0.5),
            _banner_result(offset=0x2000, confidence=0.95),
            _banner_result(offset=0x3000, confidence=0.7),
        ]

        block = block_from(_mock_dump_context(), banners)
        none_offered = block_from(_mock_dump_context(), [])

        for rung in PROBE_RUNGS:
            fragments = evidence_of(block, rung)
            assert "orientation.hints=1/3" in fragments
            assert "orientation.windows_probed=0" in fragments
            assert "orientation.window_bytes=0" in fragments
            assert "orientation.hints=0/0" in evidence_of(none_offered, rung)

    def test_the_hint_is_the_best_banner_not_the_first_scanned(self) -> None:
        """`_discovery_wave` ranks `banner_results` in place *after* extending
        `result.scan_results`, so element 0 of the unranked list is not the best
        banner. Taking the hint from the wrong list would probe a neighbourhood
        the scanner had already outranked."""
        banners = [
            _banner_result(offset=0x1000, confidence=0.5),
            _banner_result(offset=0x2000, confidence=0.95),
            _banner_result(offset=0x3000, confidence=0.7),
        ]
        seen: list[list[int]] = []

        def spy(dump: Any, hints: Sequence[int], *args: Any, **kwargs: Any) -> tuple[()]:
            seen.append(list(hints))
            return ()

        with patch("pakunoda.pipeline.banner_local_regions", side_effect=spy):
            run_discovery(_mock_dump_context(), banners)

        assert seen == [[0x2000]]


class TestTheBlockIsJsonNative:
    """`cli._extract_payload` hands `result.metadata` straight to
    ``json.dumps(..., default=str)``.

    That call never raises, which is the hazard: a dataclass or an enum left in
    the block is silently stringified into a repr, and the operator receives
    ``"<ArchSupport.UNKNOWN: 'unknown'>"`` where a value was promised. Dumping
    *without* ``default=`` is what turns that silence into a failure, and the
    round-trip is what proves nothing was stringified on the way.
    """

    def test_the_block_and_the_whole_metadata_survive_a_bare_round_trip(self) -> None:
        """Both outcomes, because the abstaining block and the resolved one hold
        different types; and `result.metadata` whole, because that is the object
        the CLI dumps rather than the block on its own."""
        for banners in ([], [_banner_result()]):
            _, result = run_discovery(_mock_dump_context(), banners)
            block = result.metadata[ARCH_VERDICT_KEY]

            assert json.loads(json.dumps(block)) == block
            assert json.loads(json.dumps(result.metadata)) == result.metadata


class TestARealDumpIsActuallyProbed:
    """The positive leg: windows are read, and both probes answer from them.

    Every other test here would pass against a tier that never opened a dump.
    This one plants a little-endian ``token_index`` and a little-endian BTF
    header in a real image and requires the recorded evidence to count them.
    """

    def image(self, raw_dump: RawFactory) -> MemoryDump:
        return raw_dump(
            (TOKEN_INDEX_AT, probe_token_index("<")),
            (BTF_AT, probe_btf()),
        )

    def block(self, raw_dump: RawFactory) -> dict[str, Any]:
        return block_from(self.image(raw_dump), [_banner_result(offset=BANNER_AT)])

    def test_one_window_covering_the_planted_structures_is_read(
        self, raw_dump: RawFactory
    ) -> None:
        """The default radius is 8 MiB against a 256 KiB image, so the window is
        the whole of it -- and the byte count must match what
        `banner_local_regions` actually returns rather than the image length,
        because the start is rounded up to the alignment."""
        dump = self.image(raw_dump)
        expected = sum(
            region.end - region.start
            for region in banner_local_regions(dump, [BANNER_AT])
        )
        block = block_from(dump, [_banner_result(offset=BANNER_AT)])

        assert expected > 0
        for rung in PROBE_RUNGS:
            fragments = evidence_of(block, rung)
            assert "orientation.windows_probed=1" in fragments
            assert f"orientation.window_bytes={expected}" in fragments
            assert "orientation.hints=1/1" in fragments

    def test_both_probes_pin_the_byte_order_and_name_no_architecture(
        self, raw_dump: RawFactory
    ) -> None:
        """The canonical partial claim: byte order counted out of the window,
        without an architecture and without a pointer width invented from "BTF
        is present, so 64-bit". The byte order is the word, not ``<``."""
        block = self.block(raw_dump)
        counted = {
            "btf_orientation": "btf.self_consistent",
            "token_index": "token_index.valid",
        }

        for rung, fragment in counted.items():
            claim = claim_of(block, rung)
            assert claim["abstention"] is None
            assert claim["endianness"] == LITTLE
            assert claim["arch"] is None
            assert claim["pointer_size"] is None
            assert f"w0.{fragment}.little=1" in claim["evidence"]
            assert f"w0.{fragment}.big=0" in claim["evidence"]

    def test_the_verdict_resolves_quietly_and_needs_no_escalation(
        self, raw_dump: RawFactory
    ) -> None:
        """The banner names x86_64 from an anchored rule and both probes agree
        with its byte order, so nothing is left for an expensive rung to settle
        -- which is the case `needs_escalation` exists to answer False for. The
        positive path stays as silent as the declining one."""
        dump = self.image(raw_dump)
        detected, result = run_discovery(dump, [_banner_result(offset=BANNER_AT)])
        block = result.metadata[ARCH_VERDICT_KEY]

        assert detected.name == "x86_64"
        assert result.warnings == []
        assert result.errors == []
        assert block["resolved"] is True
        assert block["arch"] == "x86_64"
        assert block["endianness"] == LITTLE == str(Endianness.LITTLE)
        assert block["pointer_size"] == 8
        assert block["conflicts"] == []
        assert block["needs_escalation"] is False
        assert json.loads(json.dumps(block)) == block
