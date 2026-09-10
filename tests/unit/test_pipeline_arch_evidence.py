"""The architecture cascade, wired into the discovery wave.

Until S6 this file's thesis was "the tier records a verdict and decides
nothing", and every test held one half of that sentence in place. **S6 made the
second half false on purpose**, so the sentence is now: the tier records a
verdict, and it decides only where nothing above it did.

*Records*: `ARCH_VERDICT_KEY` is written on every discovery wave, the wave where
every rung abstains included -- an absent key would read as "the tier never
ran", which is the one thing a rung is forbidden to say. And the block it writes
is JSON-native, because `cli._extract_payload` hands ``result.metadata`` to
``json.dumps(..., default=str)`` unchanged: an enum or a dataclass left in the
block would not fail, it would reach the operator as an unparseable repr.
`TestTheBlockIsJsonNative` is the test that pins that hazard.

*Decides only where nothing above it did*: `_resolve_arch_evidence` returns the
whole `ArchVerdict` and `_discovery_wave` takes its ``arch`` **only when `arch
is None`**, so `detect_arch_from_banner`'s reading and the x86_64 fall-through
are both untouched. `TestTheCascadeBindsOnlyWhereNothingElseAnswered` holds that
boundary; replacing the fall-through is S7's, not this file's.

*Still decides nothing about output*: `result.warnings`, `result.errors` and
`result.timings` remain unchanged by the tier, escalation included. Warnings are
load-bearing here rather than cosmetic -- ``run.warnings`` is diffed by the
corpus gate, and `x86_32` declares three capability gaps against a corpus
holding two Debian i386 images, so one appended caveat would fail two rows.
`result.timings` matters for the same reason in reverse: the escalation tier is
expensive and records no timing key of its own, so its cost is measured from the
``discovery_wave`` bucket the caller already brackets.

The positive leg drives a **real** `MemoryDump` over a flat temporary file, in
the shape `tests/unit/arch/test_windows.py` established: no mock format can tell
us whether the windows a real dump serves are the windows the probes are handed.
"""

from __future__ import annotations

import gzip
import json
from contextlib import ExitStack
from itertools import count
from typing import TYPE_CHECKING, Any, Protocol
from unittest.mock import patch

import pytest

from pakunoda.arch.base import Endianness, banner_local_regions
from pakunoda.arch.evidence import ArchClaim, resolve_architecture
from pakunoda.arch.registry import AARCH64
from pakunoda.config import PakunodaConfig
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.core.scan_result import ScanResult
from pakunoda.pipeline import (
    ARCH_VERDICT_KEY,
    Pipeline,
    PipelineResult,
    _escalation_claims,
    _kernel_config_options,
    _kernel_config_version,
)
from tests.conftest import banner_result as _banner_result
from tests.conftest import mock_dump_context as _mock_dump_context
from tests.fixtures.generate_fixtures import (
    PROBE_FILLER,
    probe_btf,
    probe_token_index,
    synthetic_abi,
    synthetic_utsname,
)
from tests.unit.arch.banners import CROSS_BUILT_GENERIC_ON_AMD64_BANNER

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence
    from pathlib import Path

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

#: The two rungs that read the whole image, and so run only on escalation.
#: Added at S6, when they gained their first production caller.
ESCALATION_RUNGS = ("kernel_config", "utsname")

#: A config naming an architecture, not merely a family. The byte-order key is
#: not decoration: arm64 ships both ways, so `read_kernel_config` withholds the
#: architecture and publishes only the family and the width without it -- the
#: same discipline the MIPS banner rung applies. x86 needs no such key.
#: `tests/unit/arch/test_kernel_config.py` carries the version boundary behind
#: that (`CONFIG_CPU_BIG_ENDIAN` gained `depends on BROKEN` in 6.18, commit
#: `1cf89b6bf660`); it is recorded there rather than restated here so the two
#: copies cannot drift into disagreeing about it.
ARM64_CONFIG = b"CONFIG_ARM64=y\nCONFIG_64BIT=y\nCONFIG_CPU_LITTLE_ENDIAN=y\n"
X86_64_CONFIG = b"CONFIG_X86_64=y\nCONFIG_X86=y\nCONFIG_64BIT=y\n"

#: A **big-endian** config, and the only genuine byte-order test at this level.
#: `synthetic_utsname` cannot serve here: its own docstring records that a
#: `new_utsname` record holds no integer and no pointer, so it reads identically
#: at either order -- "a big-endian test that only checks this field passes for
#: the wrong reason". The config rung is where byte order is actually stated.
MIPS32BE_CONFIG = b"CONFIG_MIPS=y\nCONFIG_32BIT=y\nCONFIG_CPU_BIG_ENDIAN=y\n"

#: A family and a width with the byte order left unstated. MIPS is the family
#: that makes this reachable, and the reading must withhold the architecture
#: rather than default the order.
MIPS_NO_ORDER_CONFIG = b"CONFIG_MIPS=y\nCONFIG_32BIT=y\n"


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


def unanchored_banner() -> ScanResult:
    """A banner naming x86_64 only by an *unanchored* rule.

    `tests.conftest.banner_result` builds a compiler target triple, which is an
    anchored rule and reads at MODERATE. Six of the 25 corpus images are not
    that shape: native x86_64 Ubuntu and Debian kernels spell the architecture
    in a build-host or release token and carry a bare ``gcc`` compiler field,
    which `claim_from_banner` reads at WEAK while `detect_arch_from_banner`
    still answers x86_64. That split is why escalation reaches rows whose
    banner *did* answer, so a test file about escalation needs the shape.
    How many corpus rows it reaches is recorded once, in the escalation census
    in `dfrws_roadmap.md`, and deliberately not restated here.

    The string is **taken from `tests.unit.arch.banners`, not respelled here**.
    That module exists precisely because two files each wrote this shape out and
    each claimed in a comment that the other carried the same one -- a
    correspondence nothing checked, which went silently false when a hostname
    changed. Writing a third copy would rebuild exactly that trap; the wrapper
    below is local because `tests/conftest.py` endorses per-suite wrappers, but
    the *bytes* are shared.
    """
    return ScanResult(
        offset=BANNER_AT,
        scanner_name="linux_banner",
        confidence=0.9,
        evidence=("has_build_number", "clean_termination"),
        artifact_type="banner",
        data=CROSS_BUILT_GENERIC_ON_AMD64_BANNER.encode(),
        metadata={
            "banner_text": CROSS_BUILT_GENERIC_ON_AMD64_BANNER,
            "kernel_version": "4.15.0-212-generic",
        },
    )


def ikcfg_blob(config_text: bytes) -> bytes:
    """One IKCFG_ST/IKCFG_ED pair around a gzipped config, as the kernel emits."""
    return b"IKCFG_ST" + gzip.compress(config_text) + b"IKCFG_ED"


def config_dump(raw_dump: RawFactory, config_text: bytes) -> MemoryDump:
    """A real dump holding one embedded kernel config."""
    return raw_dump((0x1000, ikcfg_blob(config_text)))


def banner_text(version: str) -> str:
    """The banner *string* the discovery wave hands the escalation tier.

    `tests.conftest.banner_result` builds the whole `ScanResult`; only the text
    out of its metadata reaches `_escalation_claims`. Lifted here so the tests
    that weigh a config's header version against the running release name the
    two versions and nothing else.
    """
    return _banner_result(version=version).metadata["banner_text"]


def probed_image(raw_dump: RawFactory) -> MemoryDump:
    """The synthetic image whose banner and probes all agree on x86_64.

    Module-level rather than a method on either class that needs it: two
    identical copies would let a change to the planted structures silently
    desynchronise the class that pins the *cheap* tier settling from the one
    that pins the probes being read at all, and those two must stay the same
    image for either to mean anything.
    """
    return raw_dump(
        (TOKEN_INDEX_AT, probe_token_index("<")),
        (BTF_AT, probe_btf()),
    )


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
        `ArchClaim` forbids, so every reason has to survive to the block.

        **Widened at S6, not relaxed.** This fixture escalates -- no banner, no
        ELF header, no readable window -- so the two expensive rungs now run as
        well and the set is six where it was four. Each of the two new entries
        is held to exactly the terms the original four were: it must appear, it
        must carry an abstention, and it must be named in `decline_reason`. The
        assertion below is stronger after this change than before it, which is
        the only ground on which a pinned contract may be edited.
        """
        block = block_from(_mock_dump_context(), [])

        rungs = {claim["rung"] for claim in block["claims"]}
        assert rungs == {"elf_header", "banner", *PROBE_RUNGS, *ESCALATION_RUNGS}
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


class TestTheTierMovesNothingOperatorFacing:
    """The fail-open is untouched, and nothing operator-facing moves.

    `result.warnings` is the load-bearing one: the corpus gate diffs it, so a
    caveat appended here would fail the two Debian i386 rows on prose alone.

    **Renamed at S6.** This class was `TestTheTierDecidesNothing`, which S6 made
    into a false claim in its own name -- the tier now decides, where nothing
    above it did, and `TestTheCascadeBindsOnlyWhereNothingElseAnswered` pins
    that. Every member here was and remains true, because all of them are about
    *output surfaces* rather than about decisions; only the name over-reached.
    """

    def test_warnings_errors_and_timings_are_unchanged_by_the_tier(self) -> None:
        result = PipelineResult()
        result.warnings.append("a warning from some earlier stage")
        before_warnings = list(result.warnings)

        Pipeline._resolve_arch_evidence(
            _mock_dump_context(), PakunodaConfig(), [], result
        )

        assert result.warnings == before_warnings
        assert result.errors == []
        assert result.timings == {}

    def test_a_partial_architecture_contributes_no_caveat_to_warnings(self) -> None:
        """A gapped architecture's caveats belong in the block, never in `warnings`.

        The exemplar is `arm32`, reached through an ``armv7l`` hint, and it
        replaced ``i686`` here rather than the assertion being softened.
        x86-32 was the partial architecture when this test was written, then
        closed its page-table-walk gap, and has now closed its last one -- a
        measured `linear_map_va_range` and a `kernel_image_va_range` -- so it
        resolves COMPLETE and would leave this class's whole subject
        untested. arm32 declares six members and models no paging, no
        linear-map window and no link-time linear-map base.

        The count is pinned at three, unlike before. It was left open while the
        exemplar was an architecture actively growing capabilities, which is
        the churn that made pinning it a nuisance; arm32 has had these three
        gaps since it was declared, and an unpinned count cannot tell "caveats
        are carried" from "one caveat leaked and two were dropped".
        """
        result = PipelineResult()
        banner = _banner_result(arch_hint="armv7l")

        Pipeline._resolve_arch_evidence(
            _mock_dump_context(), PakunodaConfig(), [banner], result
        )

        block = result.metadata[ARCH_VERDICT_KEY]
        assert block["arch"] == "arm32"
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

    def block(self, raw_dump: RawFactory) -> dict[str, Any]:
        return block_from(probed_image(raw_dump), [_banner_result(offset=BANNER_AT)])

    def test_one_window_covering_the_planted_structures_is_read(
        self, raw_dump: RawFactory
    ) -> None:
        """The default radius is 8 MiB against a 256 KiB image, so the window is
        the whole of it -- and the byte count must match what
        `banner_local_regions` actually returns rather than the image length,
        because the start is rounded up to the alignment."""
        dump = probed_image(raw_dump)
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
        dump = probed_image(raw_dump)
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


class TestTheEscalationTierRunsOnlyWhenTheCheapOneCannotSettleIt:
    """S6's cost contract. The expensive rungs read the whole image -- the
    ``IKCFG_ST`` sweep is a full linear pass and the utsname record sweep is
    another -- so a tier that ran them unconditionally would spend most of a
    run's budget re-confirming what an anchored banner already answers for
    free. `needs_escalation` is the gate, and these tests hold it.
    """

    def test_a_settled_cheap_verdict_never_reaches_the_expensive_rungs(
        self, raw_dump: RawFactory
    ) -> None:
        """The absence of the two rungs from `claims` is the assertion. They are
        recorded whenever they run, abstention included, so their absence cannot
        mean "ran and said nothing" -- it can only mean the gate held."""
        block = block_from(probed_image(raw_dump), [_banner_result(offset=BANNER_AT)])

        rungs = {claim["rung"] for claim in block["claims"]}
        assert block["needs_escalation"] is False
        assert rungs.isdisjoint(ESCALATION_RUNGS)

    def test_an_unsettled_verdict_runs_them_and_neither_names_an_arch(
        self,
    ) -> None:
        """The mirror of the test above, on the fixture that cannot settle.

        That the two rungs *appear* at all is already pinned by
        `TestTheTierRecordsEvenWhenEveryRungAbstains`, whose exact-set assertion
        subsumes it, and so is that each carries an abstention. What is new here
        is the two facts that one does not cover: that the gate opened, and that
        neither rung named an architecture on a dump holding neither a config
        nor a utsname record.
        """
        block = block_from(_mock_dump_context(), [])

        assert block["needs_escalation"] is True
        for rung in ESCALATION_RUNGS:
            assert claim_of(block, rung)["arch"] is None


class TestTheConfigRungNeedsNoBlobSelectionPolicy:
    """A dump can hold several ``IKCFG_ST`` blobs and the scanner ranks none of
    them: most hits are page-cached copies of `scripts/extract-ikconfig`, and a
    real config need not belong to the running kernel. Rather than invent an
    oracle, every blob that decompressed speaks and `resolve_architecture`
    settles them -- agreement resolves, disagreement declines.
    """

    def test_one_readable_config_resolves_the_architecture(
        self, raw_dump: RawFactory
    ) -> None:
        dump = config_dump(raw_dump, ARM64_CONFIG)
        block = block_from(dump, [])

        assert block["arch"] == "aarch64"
        assert block["resolved"] is True
        assert claim_of(block, "kernel_config")["strength"] == "STRONG"

    def test_two_agreeing_configs_still_resolve(self, raw_dump: RawFactory) -> None:
        """Duplicated blobs are the common case -- a config in the image and a
        page-cached copy of the same one -- and must not read as a conflict."""
        same = ARM64_CONFIG
        dump = raw_dump((0x1000, ikcfg_blob(same)), (0x9000, ikcfg_blob(same)))
        block = block_from(dump, [])

        assert block["arch"] == "aarch64"
        assert block["conflicts"] == []
        # The assertion that actually pins the dedup. Without it this test is
        # vacuous with respect to its own subject: two identical STRONG claims
        # agree, so `arch` and `conflicts` read the same whether the collapse
        # happened or not, and deleting the dedup loop leaves the test green.
        kernel_config = [c for c in block["claims"] if c["rung"] == "kernel_config"]
        assert len(kernel_config) == 1

    def test_two_disagreeing_configs_decline_rather_than_pick_one(
        self, raw_dump: RawFactory
    ) -> None:
        """The whole reason no selection policy was written. Both claims are
        STRONG, so this is an equal-strength tie, which `resolve_architecture`
        declines by design. Picking by physical order would be inventing an
        oracle; declining hands the row back to the fall-through unchanged.
        """
        dump = raw_dump(
            (0x1000, ikcfg_blob(ARM64_CONFIG)),
            (0x8000, ikcfg_blob(X86_64_CONFIG)),
        )
        detected, result = run_discovery(dump, [])
        block = result.metadata[ARCH_VERDICT_KEY]

        assert block["arch"] is None
        assert block["resolved"] is False
        assert block["conflicts"] != []
        # And the row lands exactly where it did before this tier existed.
        assert detected.name == "x86_64"
        assert any("defaulting to x86_64" in w for w in result.warnings)


class TestTheCascadeBindsOnlyWhereNothingElseAnswered:
    """S6 wires the verdict for resolution and leaves every other decision
    alone. The fall-through at the end of `_discovery_wave` stays -- replacing
    it is S7's -- and a banner that already answered is not overruled.
    """

    def test_a_silent_banner_lets_the_cascade_answer(
        self, raw_dump: RawFactory
    ) -> None:
        """The Android shape: a real ARM64 kernel whose banner names no
        architecture. Before S6 this row reached the fall-through and was told
        it was x86_64; now the config rung answers and is believed."""
        dump = config_dump(raw_dump, ARM64_CONFIG)
        detected, result = run_discovery(dump, [])

        assert detected.name == "aarch64"
        assert result.warnings == []

    # "S6 delivers the escalation tier and no decline" -- that a cascade
    # settling nothing still lands on the fall-through is pinned once, by
    # `TestTheTierMovesNothingOperatorFacing.
    # test_the_fail_open_still_answers_x86_64_and_warns_exactly_once`, on this
    # same fixture and with a stricter warning count. A second copy here would
    # only add a place for the two to disagree.

    def test_an_explicit_arch_is_not_overruled_by_the_cascade(
        self, raw_dump: RawFactory
    ) -> None:
        """``--arch`` outranks evidence. The config says aarch64 and the
        operator said x86_64; the operator wins and the disagreement is
        recorded rather than resolved away."""
        dump = config_dump(raw_dump, ARM64_CONFIG)
        detected, result = run_discovery(dump, [], arch="x86_64")

        assert detected.name == "x86_64"
        assert result.metadata[ARCH_VERDICT_KEY]["arch"] == "aarch64"

    def test_an_anchored_banner_settles_it_before_escalation_can_run(
        self, raw_dump: RawFactory
    ) -> None:
        """A banner naming the architecture by an *anchored* rule -- a compiler
        target triple, or an RPM-family release spelling `.x86_64` -- claims at
        MODERATE, so the cheap verdict resolves and the expensive rungs are
        never reached. The config planted below names a different architecture
        and is never consulted. This is the majority shape on the corpus.
        """
        dump = config_dump(raw_dump, ARM64_CONFIG)
        detected, result = run_discovery(dump, [_banner_result(arch_hint="x86_64")])
        block = result.metadata[ARCH_VERDICT_KEY]

        assert detected.name == "x86_64"
        assert block["arch"] == "x86_64"
        assert block["needs_escalation"] is False
        assert {claim["rung"] for claim in block["claims"]}.isdisjoint(
            ESCALATION_RUNGS
        )

    def test_a_weak_banner_is_escalated_past_but_still_not_overruled(
        self, raw_dump: RawFactory
    ) -> None:
        """The live case for the `arch is None` guard, and the reason it exists.

        An *unanchored* banner claims WEAK, so `needs_escalation` fires even
        though `detect_arch_from_banner` has already given the wave an answer.
        The planted config then claims STRONG for a **different** architecture
        and wins the cascade outright. So the verdict records aarch64 while the
        run stays on x86_64: recorded, and deliberately not acted on, because
        re-deciding an already-answered image is a larger change than S6 on the
        rows S6 must not disturb. Acting on it is a later task's to argue.

        This is not a hypothetical shape: it is how native x86_64 Ubuntu and
        Debian kernels read when they spell the architecture `amd64` in a
        build-host or release token and carry a bare ``gcc`` compiler field
        with no target triple. S5a put a count on it; S6 measured one of the
        rows it named and found the opposite, so the count is contested and
        lives in `dfrws_roadmap.md` rather than being restated here.
        """
        dump = config_dump(raw_dump, ARM64_CONFIG)
        detected, result = run_discovery(dump, [unanchored_banner()])
        block = result.metadata[ARCH_VERDICT_KEY]

        assert block["needs_escalation"] is True
        assert block["arch"] == "aarch64"
        assert claim_of(block, "banner")["strength"] == "WEAK"
        assert detected.name == "x86_64"
        assert result.warnings == []

    def test_the_tier_stays_silent_on_warnings_errors_and_timings(
        self, raw_dump: RawFactory
    ) -> None:
        """Re-asserted on an escalating fixture that actually resolves, because
        the existing version of this test escalates but resolves nothing."""
        dump = config_dump(raw_dump, ARM64_CONFIG)
        result = PipelineResult()

        returned = Pipeline._resolve_arch_evidence(dump, PakunodaConfig(), [], result)

        assert returned.resolved
        assert returned.arch is not None
        assert returned.arch.name == "aarch64"
        assert result.warnings == []
        assert result.errors == []
        assert result.timings == {}


class TestTheConfigMappingIsNarrowedRatherThanTrusted:
    """`ScanResult.metadata` is ``dict[str, object]``, so the projected config
    mapping arrives typed as `object`. The narrowing is the whole of the
    "extraction step" S6 needed.
    """

    def test_a_scan_result_yields_its_projected_mapping(self) -> None:
        found = ScanResult(
            offset=0,
            scanner_name="kernel_config",
            confidence=0.9,
            evidence=(),
            artifact_type="kernel_config",
            metadata={"arch_config": {"CONFIG_ARM64": "y"}},
        )
        assert _kernel_config_options(found) == {"CONFIG_ARM64": "y"}

    @pytest.mark.parametrize("metadata", [{}, {"arch_config": None}])
    def test_anything_that_is_not_a_mapping_narrows_to_none(
        self, metadata: dict[str, Any]
    ) -> None:
        """A missing key and a null both mean "no options", and
        `claim_from_kernel_config` abstains on either."""
        found = ScanResult(
            offset=0,
            scanner_name="kernel_config",
            confidence=0.9,
            evidence=(),
            artifact_type="kernel_config",
            metadata=metadata,
        )
        assert _kernel_config_options(found) is None


class TestTheConfigsPreambleVersionReachesTheRung:
    """A11. `_kernel_config_options` narrows the projection; this narrows the
    one fact the projection cannot carry -- which kernel the blob configures.
    """

    def _found(self, metadata: dict[str, Any]) -> ScanResult:
        return ScanResult(
            offset=0,
            scanner_name="kernel_config",
            confidence=0.9,
            evidence=(),
            artifact_type="kernel_config",
            metadata=metadata,
        )

    def test_a_scan_result_yields_its_preamble_version(self) -> None:
        found = self._found({"config_kernel_version": "6.19.11"})
        assert _kernel_config_version(found) == "6.19.11"

    @pytest.mark.parametrize(
        "metadata", [{}, {"config_kernel_version": None}, {"config_kernel_version": 6}]
    )
    def test_anything_that_is_not_a_string_narrows_to_none(
        self, metadata: dict[str, Any]
    ) -> None:
        """A missing key, a null and a non-string all mean "unstated", and
        `claim_from_kernel_config` reads the config unchanged on any of them."""
        assert _kernel_config_version(self._found(metadata)) is None


class TestAForeignConfigIsDeclinedThroughTheWholeTier:
    """A11, end to end: a real dump, the real scanner, the real rung.

    The three unit-level tests above pin the pieces; this pins that the
    preamble a `KernelConfigScanner` lifted off a gzipped blob reaches
    `claim_from_kernel_config` together with the banner the wave scanned, which
    is the wiring the defect was in.
    """

    #: An ARM64 config, so its influence on the cascade is unmistakable beside
    #: an x86_64 banner. The preamble is the modern form.
    def blob(self, version: str) -> bytes:
        return (
            b"#\n# Automatically generated file; DO NOT EDIT.\n"
            + f"# Linux/arm64 {version} Kernel Configuration\n".encode()
            + b"#\nCONFIG_ARM64=y\nCONFIG_64BIT=y\n"
            b"# CONFIG_CPU_BIG_ENDIAN is not set\n"
        )

    def config_rung(
        self, raw_dump: RawFactory, version: str, banner: str | None
    ) -> ArchClaim:
        dump = config_dump(raw_dump, self.blob(version))
        claims = _escalation_claims(dump, PakunodaConfig(), banner)
        return next(c for c in claims if c.rung == "kernel_config")

    def test_a_config_naming_the_running_kernel_still_resolves_it(
        self, raw_dump: RawFactory
    ) -> None:
        """The control. Header ``6.1.0``, banner ``6.1.0`` -- the rung reads the
        blob exactly as it did before this check existed."""
        claim = self.config_rung(
            raw_dump, "6.1.0", banner_text("6.1.0")
        )
        assert claim.speaks
        assert claim.arch is not None
        assert claim.arch.name == "aarch64"

    def test_a_config_for_another_kernel_is_declined_with_both_versions(
        self, raw_dump: RawFactory
    ) -> None:
        """The defect. Header ``9.9.9``, banner ``6.1.0``: before this, the rung
        published a STRONG aarch64 claim off a blob that could only have been a
        ``/boot/config-*`` for a kernel this image is not running."""
        claim = self.config_rung(
            raw_dump, "9.9.9", banner_text("6.1.0")
        )
        assert not claim.speaks
        assert claim.arch is None
        assert claim.abstention is not None
        assert "9.9.9" in claim.abstention
        assert "6.1.0" in claim.abstention

    def test_a_localversion_suffix_is_not_a_disagreement(
        self, raw_dump: RawFactory
    ) -> None:
        """Header ``6.1.0`` against release ``6.1.0-21-amd64``. This is the
        shape of every real image, so a rule that refused here would silence the
        rung on the whole corpus rather than on the page-cached case."""
        claim = self.config_rung(
            raw_dump,
            "6.1.0",
            banner_text("6.1.0-21-amd64"),
        )
        assert claim.speaks

    def test_two_blobs_alike_but_for_their_preamble_are_two_claims(
        self, raw_dump: RawFactory
    ) -> None:
        """The dedup in `_escalation_claims` keys on the whole *reading*, and
        the preamble version is part of it.

        Both blobs here project to the identical `ARCH_CONFIG_KEYS` mapping and
        differ only in the kernel they say they configure -- the running one and
        a page-cached ``/boot/config-*``. Deduping on the options alone would
        collapse them into whichever the sweep reached first, and on this image
        that is the foreign one: the tier would publish a single decline and
        throw away the config that actually answers.
        """
        dump = raw_dump(
            (0x1000, ikcfg_blob(self.blob("9.9.9"))),
            (0x20000, ikcfg_blob(self.blob("6.1.0"))),
        )
        banner = banner_text("6.1.0")
        config_claims = [
            c
            for c in _escalation_claims(dump, PakunodaConfig(), banner)
            if c.rung == "kernel_config"
        ]

        assert len(config_claims) == 2
        assert [c.speaks for c in config_claims] == [False, True]
        assert resolve_architecture(config_claims).arch is AARCH64

    def test_the_wave_hands_the_tier_the_banner_it_scanned(
        self, raw_dump: RawFactory
    ) -> None:
        """The one step the tests above cannot reach by calling
        `_escalation_claims` directly: that `_resolve_arch_evidence` threads the
        banner it ranked into the tier at all.

        `unanchored_banner` is WEAK, so this image escalates, and its release is
        ``4.15.0-212-generic``. The planted config's preamble names ``9.9.9``,
        so the recorded rung must carry the refusal and both versions. Passing
        None instead -- the whole of the defect, at the call site -- leaves the
        rung publishing a STRONG aarch64 claim here.

        **This test is the only thing pinning that wiring.** `claims` is
        thoroughly covered on both sides of the gate, but nothing else asserts
        that `_resolve_arch_evidence` actually hands the banner over; delete or
        weaken this and the whole attribution check reverts to inert with every
        other test in the suite still green. It is deliberately not duplicated,
        so do not "tidy" it away as redundant with the `claims` tests -- they
        call the rung directly and cannot reach this call site.
        """
        dump = raw_dump((0x1000, ikcfg_blob(self.blob("9.9.9"))))
        block = block_from(dump, [unanchored_banner()])
        recorded = claim_of(block, "kernel_config")

        assert recorded["arch"] is None
        assert recorded["abstention"] is not None
        assert "9.9.9" in recorded["abstention"]
        assert "4.15.0-212-generic" in recorded["abstention"]

    def test_an_image_with_no_banner_reads_the_config_unchanged(
        self, raw_dump: RawFactory
    ) -> None:
        """`_escalation_claims` is handed None when the wave found no banner,
        and an unstated attribution may not become a refusal."""
        claim = self.config_rung(raw_dump, "9.9.9", None)
        assert claim.speaks
        assert claim.arch is not None
        assert claim.arch.name == "aarch64"


class TestTheUtsnameRungReachesTheCascade:
    """The utsname rung's first *positive* claim through the pipeline.

    Every other escalation test in this file has it abstaining, which leaves the
    highest-strength rung the tier added -- DECISIVE, against the config rung's
    STRONG -- pinned only at the unit level. `claim_from_utsname` is well tested
    in `tests/unit/arch/test_claims.py`; what was untested is the *wiring*: that
    `_escalation_claims` hands it a record this pipeline actually carved, and
    that a DECISIVE claim reaches `resolve_architecture` and binds.
    """

    def dump_with(self, raw_dump: RawFactory, abi_name: str) -> MemoryDump:
        """A dump holding one `struct new_utsname` and nothing else."""
        return raw_dump((0x3000, synthetic_utsname(synthetic_abi(abi_name))))

    def test_a_carved_record_resolves_the_architecture(
        self, raw_dump: RawFactory
    ) -> None:
        """No banner, no config -- the utsname rung alone settles the image."""
        detected, result = run_discovery(self.dump_with(raw_dump, "aarch64"), [])
        block = result.metadata[ARCH_VERDICT_KEY]

        assert detected.name == "aarch64"
        assert block["arch"] == "aarch64"
        assert claim_of(block, "utsname")["strength"] == "DECISIVE"
        assert claim_of(block, "utsname")["machine"] == "aarch64"
        assert result.warnings == []

    def test_a_token_that_cannot_state_byte_order_publishes_only_the_width(
        self, raw_dump: RawFactory
    ) -> None:
        """`UTS_MACHINE` is `mips`/`mips64` on both MIPS byte orders -- the
        token is ambiguous, not backwards. So the rung must publish the width it
        does know and withhold the architecture it does not, and the row must
        land on the fall-through rather than on a guessed order.
        """
        detected, result = run_discovery(self.dump_with(raw_dump, "mips64be"), [])
        block = result.metadata[ARCH_VERDICT_KEY]

        assert claim_of(block, "utsname")["machine"] == "mips64"
        assert block["arch"] is None
        assert block["pointer_size"] == 8
        assert block["endianness"] is None
        assert detected.name == "x86_64"


class TestTheCascadeBindsABigEndianArchitecture:
    """Byte order is parameterised, and a stated big-endian order is honoured.

    The binding block in `_discovery_wave` names no architecture, so nothing in
    it can prefer little-endian -- but "nothing in it" is an argument, and this
    is the measurement. It also pins the other half: a config that names a
    family and a width but *not* an order must withhold the architecture rather
    than default it, which is the same discipline the MIPS banner rung applies.
    """

    def test_a_stated_big_endian_order_binds_a_big_endian_arch(
        self, raw_dump: RawFactory
    ) -> None:
        detected, result = run_discovery(
            config_dump(raw_dump, MIPS32BE_CONFIG), []
        )
        block = result.metadata[ARCH_VERDICT_KEY]

        assert detected.name == "mips32be"
        assert block["arch"] == "mips32be"
        assert block["endianness"] == "big"
        assert block["pointer_size"] == 4
        assert result.warnings == []

    def test_an_unstated_order_withholds_the_arch_and_keeps_the_width(
        self, raw_dump: RawFactory
    ) -> None:
        """The byte order must come back `None`, never `little`. A default here
        would be a confidently wrong architecture on a big-endian image."""
        detected, result = run_discovery(
            config_dump(raw_dump, MIPS_NO_ORDER_CONFIG), []
        )
        block = result.metadata[ARCH_VERDICT_KEY]

        assert block["arch"] is None
        assert block["endianness"] is None
        assert block["pointer_size"] == 4
        assert detected.name == "x86_64"
        assert any("defaulting to x86_64" in w for w in result.warnings)
