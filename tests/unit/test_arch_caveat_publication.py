"""What the run says about the architecture it actually bound.

Two facts used to exist without a reader, and this file is what makes both
reachable and keeps them that way.

The first is PAE. `arch.detection.BannerReading.configured_arch` returns
``X86_32Arch(pae=True)`` for a Debian ``686-pae`` flavour, that instance's
`arch.x86_32.X86_32Arch.paging_format` declines -- PAE needs 2/9/9 index bits
and `PagingFormat` carries one ``index_bits``, and ``12 + 3n = 32`` has no
integer solution -- and its `capability_gaps` therefore publishes
``Capability.PAGE_TABLE_WALK``. Before `detect_configured_arch_from_banner`
existed, nothing outside two docstrings ever read that property, so the decline
was taken and never stated: a PAE i386 dump emitted a profile whose translation
layer had silently given up, and the operator read no caveat. That is the exact
fail-open shape the capability identifiers exist to remove.

The second is publication. A gap is a property of the architecture the run
*bound*, and `ARCH_VERDICT_KEY`'s own ``caveats`` list is not that: those are
the evidence cascade's gaps, and the wave binds the cascade's answer only where
nothing above it spoke. On every image whose banner spoke -- which is almost
all of them -- the recorded caveats describe an architecture the run did not
use. `pipeline.ARCH_CAVEATS_KEY` is the one an operator can act on.

The identity assertions here are load-bearing in the other direction too.
`detect_arch_from_banner` must keep returning the registry singleton, because
callers and tests compare its answer with ``is``; the PAE instance is reachable
only through the second function. Collapsing the two would be an invisible
change to every non-PAE IA-32 row.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any
from unittest.mock import patch

import pytest

from pakunoda.arch.base import Capability
from pakunoda.arch.detection import (
    X86_32_PAE,
    configured_arch_for,
    detect_arch_from_banner,
    detect_configured_arch_from_banner,
)
from pakunoda.arch.evidence import (
    ArchClaim,
    ArchSupport,
    ArchVerdict,
    ClaimStrength,
    resolve_architecture,
)
from pakunoda.arch.registry import AARCH64, X86_32, X86_64
from pakunoda.arch.x86_32 import X86_32Arch
from pakunoda.config import PakunodaConfig
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.core.scan_result import ScanResult
from pakunoda.pipeline import ARCH_CAVEATS_KEY, PipelineResult
from pakunoda.pipeline_stages import discovery_wave
from pakunoda.pipeline_stages.discovery import _publish_arch_caveats

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

    from pakunoda.arch.base import ArchDefinition

#: A Debian IA-32 banner, PAE and non-PAE, spelled the way the images spell it.
#: ``6.1.0-50-686-pae`` is `experiments/dumps/acquired/debian-12_6.1.0-50-686-pae.elf`
#: and ``4.19.0-12-686`` is ``debian32-memdump3.raw``; both are in the corpus,
#: which is why they are the two this file ranges over rather than invented
#: releases.
PAE_BANNER = (
    "Linux version 6.1.0-50-686-pae (debian-kernel@lists.debian.org) "
    "(i686-linux-gnu-gcc-12 (Debian 12.2.0-14) 12.2.0) #1 SMP Debian 6.1.90-1"
)

NON_PAE_BANNER = (
    "Linux version 4.19.0-12-686 (debian-kernel@lists.debian.org) "
    "(gcc version 8.3.0 (Debian 8.3.0-6)) #1 SMP Debian 4.19.152-1 (2020-10-18)"
)

#: Every banner on which the two reading functions must return the *same
#: object*. One per architecture the corpus contains, plus the IA-32 flavour
#: that states non-PAE by omission -- that last one is the row this change most
#: had to leave alone.
IDENTICAL_BANNERS = (
    "Linux version 6.5.0-41-generic (x86_64-linux-gnu-gcc-12) #1 SMP",
    "Linux version 6.8.0-106-generic (aarch64-linux-gnu-gcc-13) #1 SMP",
    NON_PAE_BANNER,
    "Linux version 2.6.26-2-686 (Debian 2.6.26-26lenny1) (gcc 4.1.3) #1 SMP",
)


class TestThePaeReadingIsReachable:
    """`configured_arch` had no caller. These are its callers."""

    def test_a_pae_flavour_yields_the_pae_instance(self) -> None:
        """The whole point: a ``-pae`` release binds an arch that declines."""
        assert detect_configured_arch_from_banner(PAE_BANNER) is X86_32_PAE

    def test_the_pae_instance_declines_the_page_table_walk(self) -> None:
        """Asserted here, not only in the arch tests, because this file is
        about the chain: a reading nobody consumes cannot publish a caveat."""
        arch = detect_configured_arch_from_banner(PAE_BANNER)
        assert arch is not None
        assert arch.paging_format() is None
        assert Capability.PAGE_TABLE_WALK in arch.capability_gaps()

    def test_a_non_pae_flavour_yields_the_registry_singleton(self) -> None:
        """Not merely an equal instance -- the same object.

        A second ``X86_32Arch()`` would compare equal and still break every
        ``is X86_32`` comparison elsewhere, which is how this change could
        disturb the 21 non-PAE rows while every value test still passed.
        """
        assert detect_configured_arch_from_banner(NON_PAE_BANNER) is X86_32

    @pytest.mark.parametrize("banner", IDENTICAL_BANNERS)
    def test_the_two_readers_agree_wherever_no_pae_is_stated(self, banner: str) -> None:
        """Identity, so the swap at the pipeline's call site is a no-op here."""
        assert detect_configured_arch_from_banner(banner) is detect_arch_from_banner(banner)

    def test_the_old_reader_still_answers_the_registry_singleton_on_pae(self) -> None:
        """The constraint that forced two functions instead of one change.

        Tests outside this file assert ``detect_arch_from_banner`` returns
        `X86_32` for a ``686-pae`` release; the PAE instance is reachable only
        through the new function.
        """
        assert detect_arch_from_banner(PAE_BANNER) is X86_32
        assert detect_arch_from_banner(PAE_BANNER) is not X86_32_PAE

    def test_a_banner_naming_no_architecture_still_answers_none(self) -> None:
        """The new reader must not invent an architecture where the old one
        abstained -- `configured_arch` passes an unresolved reading through."""
        assert detect_configured_arch_from_banner("not a kernel banner") is None


class TestThePublishedCaveats:
    """`_publish_arch_caveats`, the block an operator reads."""

    @staticmethod
    def _published(arch: ArchDefinition) -> dict[str, Any]:
        result = PipelineResult()
        _publish_arch_caveats(result, arch)
        block = result.metadata[ARCH_CAVEATS_KEY]
        assert isinstance(block, dict)
        return block

    def test_a_pae_arch_publishes_the_page_table_walk_gap(self) -> None:
        """Gate 3. Without this the decline is taken and never stated."""
        block = self._published(X86_32_PAE)
        assert block["gaps"] == ["PAGE_TABLE_WALK"]
        assert block["caveats"] == [
            "no page-table walk: virtual addresses outside the linear map cannot be translated"
        ]

    def test_the_block_names_the_instance_and_not_only_the_architecture(self) -> None:
        """``x86_32`` names both instances, so the name alone cannot tell a
        reader which one translated addresses. The repr can."""
        pae = self._published(X86_32_PAE)
        plain = self._published(X86_32)
        assert pae["arch"] == plain["arch"] == "x86_32"
        assert pae["detail"] != plain["detail"]
        assert "pae=True" in pae["detail"]

    @pytest.mark.parametrize("arch", [X86_64, AARCH64, X86_32])
    def test_an_architecture_with_no_gaps_publishes_an_empty_list(
        self, arch: ArchDefinition
    ) -> None:
        """Measured: all three answer every modelled question at their default
        width, so the key is present and empty rather than absent."""
        block = self._published(arch)
        assert block["gaps"] == []
        assert block["caveats"] == []

    def test_the_key_is_written_even_when_there_is_nothing_to_report(self) -> None:
        """The key set must not depend on the answer, for the reason
        `_arch_verdict_block` always emits ``window_error``: an absent key
        would read as "the wave never ran"."""
        result = PipelineResult()
        _publish_arch_caveats(result, X86_64)
        assert ARCH_CAVEATS_KEY in result.metadata

    def test_nothing_reaches_warnings_or_errors(self) -> None:
        """Deliberate, and the reason this is metadata rather than a warning.

        The corpus gate diffs ``warnings``, and four of the six registry
        architectures declare a gap at their default width, so routing this
        through that list would rewrite rows on prose about a capability the
        run never needed.
        """
        result = PipelineResult()
        _publish_arch_caveats(result, X86_32_PAE)
        assert result.warnings == []
        assert result.errors == []

    def test_every_value_is_json_native(self) -> None:
        """``result.metadata`` is handed to ``json.dumps`` by the CLI, so an
        enum member left in ``gaps`` would reach a reader as a repr."""
        block = self._published(X86_32_PAE)
        assert all(isinstance(name, str) for name in block["gaps"])
        assert all(isinstance(text, str) for text in block["caveats"])
        assert isinstance(block["arch"], str)
        assert isinstance(block["detail"], str)

    def test_the_gap_list_is_ordered_the_same_way_on_every_run(self) -> None:
        """A frozenset has no order, and an unstable one would make two
        identical runs look different to a diff."""
        many = X86_32Arch(pae=True)
        assert self._published(many)["gaps"] == sorted(self._published(many)["gaps"])


def _run_discovery(dump: MemoryDump, banner: str) -> tuple[Any, PipelineResult]:
    """`discovery_wave._discovery_wave` over *dump*, with both scanners stubbed.

    Stubbed rather than fed a crafted image, because what is under test is
    which architecture the wave *binds* from a banner reading -- not whether
    the scanner can find the banner, which its own tests cover. The banner
    scanner's real result carries the same two metadata keys this one does.
    """
    result = PipelineResult()
    scan = ScanResult(
        offset=0x1000,
        scanner_name="linux_banner",
        confidence=0.9,
        evidence=("has_build_number", "clean_termination"),
        artifact_type="banner",
        data=banner.encode(),
        metadata={"banner_text": banner, "kernel_version": banner.split()[2]},
    )
    with (
        patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner") as mock_banner,
        patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner") as mock_dtb,
    ):
        mock_banner.return_value.scan.return_value = [scan]
        mock_dtb.return_value.can_run.return_value = False
        bound = discovery_wave._discovery_wave(dump, PakunodaConfig(), result)
    return bound, result


@pytest.fixture
def tiny_dump(tmp_path: Path) -> Iterator[MemoryDump]:
    """A small flat image, filled rather than sparse.

    A hole reads as zeros and zeros are what the orientation sweeps look for,
    so a sparse file would hand the cheap tier candidate offsets no kernel put
    there. Nothing here reads the content -- both scanners are stubbed -- but
    `_orientation_windows` does open the dump.
    """
    path = tmp_path / "tiny.img"
    path.write_bytes(b"\xcc" * 0x40000)
    with MemoryDump(path) as dump:
        yield dump


class TestTheWaveBindsAndPublishes:
    """The chain, in the place the pipeline actually runs it."""

    def test_a_pae_banner_binds_the_pae_arch_and_publishes_the_caveat(
        self, tiny_dump: MemoryDump
    ) -> None:
        """Gate 3, end to end through `_discovery_wave`.

        Both halves in one test on purpose: binding the PAE instance without
        publishing its gap, or publishing a gap for an architecture the wave
        did not bind, are each the defect this closes.
        """
        bound, result = _run_discovery(tiny_dump, PAE_BANNER)
        assert bound is X86_32_PAE
        block = result.metadata[ARCH_CAVEATS_KEY]
        assert block["gaps"] == ["PAGE_TABLE_WALK"]
        assert "pae=True" in block["detail"]

    def test_a_non_pae_banner_binds_the_singleton_and_publishes_nothing(
        self, tiny_dump: MemoryDump
    ) -> None:
        """The 21 rows this change must not disturb, asserted by identity."""
        bound, result = _run_discovery(tiny_dump, NON_PAE_BANNER)
        assert bound is X86_32
        assert result.metadata[ARCH_CAVEATS_KEY]["gaps"] == []

    def test_an_x86_64_banner_is_untouched(self, tiny_dump: MemoryDump) -> None:
        """`configured_arch` returns `arch` unchanged off IA-32, so the swap at
        the call site cannot reach the BTF leg."""
        banner = "Linux version 6.5.0-41-generic (x86_64-linux-gnu-gcc-12) #1 SMP"
        bound, result = _run_discovery(tiny_dump, banner)
        assert bound is X86_64
        assert result.metadata[ARCH_CAVEATS_KEY]["arch"] == "x86_64"

    def test_the_wave_adds_no_warning_on_a_pae_image(self, tiny_dump: MemoryDump) -> None:
        """The corpus gate diffs ``warnings``; the caveat is metadata only."""
        _, result = _run_discovery(tiny_dump, PAE_BANNER)
        assert result.warnings == []

    def test_an_explicitly_named_architecture_is_still_published(
        self, tiny_dump: MemoryDump
    ) -> None:
        """`_publish_arch_caveats` sits after every binding source, so a run
        driven by ``--arch`` reports its gaps too -- none, for the singleton,
        which is the honest answer and not a missing key."""
        result = PipelineResult()
        with (
            patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner") as mock_banner,
            patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner") as mock_dtb,
        ):
            mock_banner.return_value.scan.return_value = []
            mock_dtb.return_value.can_run.return_value = False
            bound = discovery_wave._discovery_wave(tiny_dump, PakunodaConfig(arch="x86_32"), result)
        assert bound is X86_32
        assert result.metadata[ARCH_CAVEATS_KEY]["arch"] == "x86_32"


class TestTheMappingIsSharedByEveryRungThatBinds:
    """`configured_arch_for`, the one place the fact selects an instance.

    `BannerReading.configured_arch` was the only consumer of the PAE reading,
    and the pipeline's banner branch was its only caller. Three further rungs
    bind an architecture -- `arch.claims.claim_from_banner` through the
    cascade, `arch.machine.read_machine`, and `arch.kernel_config`, which is the
    only rung that reads ``CONFIG_X86_PAE`` itself -- and each carried the bare
    non-PAE singleton. Sharing the mapping is what makes the four agree by
    construction rather than by three copies of one conditional.
    """

    def test_a_pae_reading_selects_the_pae_instance(self) -> None:
        assert configured_arch_for(X86_32, pae=True) is X86_32_PAE

    @pytest.mark.parametrize("pae", [False, None])
    def test_silence_and_a_negative_reading_both_bind_the_singleton(self, pae: bool | None) -> None:
        """Not an equal instance -- the same object, so every ``is X86_32``
        comparison in the tree keeps working."""
        assert configured_arch_for(X86_32, pae=pae) is X86_32

    @pytest.mark.parametrize("arch", [X86_64, AARCH64])
    def test_every_other_architecture_passes_through(self, arch: ArchDefinition) -> None:
        assert configured_arch_for(arch, pae=True) is arch

    def test_nothing_resolved_configures_nothing(self) -> None:
        assert configured_arch_for(None, pae=True) is None

    def test_the_already_configured_instance_is_idempotent(self) -> None:
        """A rung may hand back an instance that already carries the fact."""
        assert configured_arch_for(X86_32_PAE, pae=True) is X86_32_PAE


def _pae_config_verdict() -> ArchVerdict:
    """The verdict a PAE i386 image resolves when its banner is unreadable.

    Two rungs, shaped as the cascade produces them: the utsname rung is
    DECISIVE and wins the architecture while carrying no PAE reading, because
    ``UTS_MACHINE`` cannot express one; the config rung is one strength below
    and is the only rung that read ``CONFIG_X86_PAE``. Built through
    `resolve_architecture` rather than by hand so the verdict under test is one
    the combiner can actually produce.
    """
    config = ArchClaim(
        rung="kernel_config",
        strength=ClaimStrength.STRONG,
        support=ArchSupport.COMPLETE,
        arch=X86_32,
        endianness=X86_32.endianness,
        pointer_size=4,
        evidence=("CONFIG_X86=y", "CONFIG_X86_32=y", "CONFIG_X86_PAE=y"),
        pae=True,
    )
    utsname = ArchClaim(
        rung="utsname",
        strength=ClaimStrength.DECISIVE,
        support=ArchSupport.COMPLETE,
        arch=X86_32,
        endianness=X86_32.endianness,
        pointer_size=4,
        machine="i686",
    )
    return resolve_architecture([config, utsname])


def _run_discovery_on_cascade(dump: MemoryDump, verdict: ArchVerdict) -> tuple[Any, PipelineResult]:
    """`discovery_wave._discovery_wave` with no banner and a fixed cascade verdict.

    The banner scanner returns nothing, which is the regime under test: an
    image whose banner is unreadable reaches the cascade with no architecture
    bound, and whatever the cascade resolves is what translates addresses.
    """
    result = PipelineResult()
    with (
        patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner") as mock_banner,
        patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner") as mock_dtb,
        patch.object(
            discovery_wave,
            "_resolve_arch_evidence",
            staticmethod(lambda *_args, **_kwargs: verdict),
        ),
    ):
        mock_banner.return_value.scan.return_value = []
        mock_dtb.return_value.can_run.return_value = False
        bound = discovery_wave._discovery_wave(dump, PakunodaConfig(), result)
    return bound, result


class TestTheCascadeRungsPublishTooNow:
    """The three rungs the banner branch did not cover.

    The fail-open the PAE caveat exists to close was still reachable by every
    route that does not go through a Debian flavour token in a readable banner.
    This is that route, end to end through `_discovery_wave`.
    """

    def test_a_config_read_pae_binds_the_pae_arch_with_no_banner_at_all(
        self, tiny_dump: MemoryDump
    ) -> None:
        """Gate 3 for the cascade. The DECISIVE rung wins the architecture and
        cannot see PAE; the config rung sees it and does not win; the run must
        still bind the instance that declines."""
        bound, result = _run_discovery_on_cascade(tiny_dump, _pae_config_verdict())
        assert bound is X86_32_PAE
        block = result.metadata[ARCH_CAVEATS_KEY]
        assert block["gaps"] == ["PAGE_TABLE_WALK"]
        assert "pae=True" in block["detail"]

    def test_the_verdict_itself_declares_the_gap(self) -> None:
        """Not only the bound instance: `ARCH_VERDICT_KEY`'s own caveats are
        derived from the same reading, so the two records agree."""
        verdict = _pae_config_verdict()
        assert verdict.pae is True
        assert verdict.support is ArchSupport.PARTIAL
        assert any("page-table walk" in line for line in verdict.caveats)

    def test_a_cascade_that_read_no_pae_binds_the_singleton(self, tiny_dump: MemoryDump) -> None:
        """The rows this must not disturb, asserted by identity."""
        verdict = resolve_architecture(
            [
                ArchClaim(
                    rung="utsname",
                    strength=ClaimStrength.DECISIVE,
                    support=ArchSupport.COMPLETE,
                    arch=X86_32,
                    endianness=X86_32.endianness,
                    pointer_size=4,
                    machine="i686",
                )
            ]
        )
        bound, result = _run_discovery_on_cascade(tiny_dump, verdict)
        assert bound is X86_32
        assert result.metadata[ARCH_CAVEATS_KEY]["gaps"] == []

    def test_the_wave_still_adds_no_warning(self, tiny_dump: MemoryDump) -> None:
        """The caveat is metadata, for the reason `_publish_arch_caveats`
        gives: the corpus gate diffs ``warnings``."""
        _, result = _run_discovery_on_cascade(tiny_dump, _pae_config_verdict())
        assert result.warnings == []
