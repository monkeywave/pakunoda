"""Tests for the adapter that turns each detector's reading into an `ArchClaim`.

The file opens on the ELF-header rung, which matters out of proportion to how
often it fires: it is the **only** one that can reach a big-endian
`ArchDefinition`. `uname -m` cannot -- MIPS's `UTS_MACHINE` carries no
endianness component -- and a banner cannot either. So the big-endian cases
below are the point of that section, not padding. On the 25-image corpus it
fires exactly once, on `victoria-v8.kcore.img` (ELF32 `EM_386` -> `x86_32`);
the other 24 are LiME or raw and must abstain.

The sections that follow cover the other five rungs, and each is here for one
property the cascade would otherwise get wrong. The banner is the only rung
whose strength *varies*, and the unanchored half is the first producer for
`needs_escalation`'s WEAK-only branch. The utsname rung is DECISIVE and must
gate on the published identity rather than on `fired`, because a tied vote now
yields neither. The two byte-order probes name no architecture at all and sit
two strength levels apart on a measured margin. And every rung must abstain
with a reason and carry its own name on both paths, because that prose is what
reaches the operator when the whole cascade declines.
"""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch import claims
from pakunoda.arch.base import Endianness
from pakunoda.arch.claims import (
    _BANNER_NAMES_NOTHING,
    _NO_BANNER,
    _NO_UTSNAME_CARVE,
    _NO_UTSNAME_IDENTITY,
    _UNRECOGNISED_UTS_MACHINE,
    BANNER_RUNG,
    BTF_ORIENTATION_RUNG,
    DUMP_HEADER_RUNG,
    KERNEL_CONFIG_RUNG,
    TOKEN_INDEX_RUNG,
    UTSNAME_RUNG,
    HintAccounting,
    claim_from_banner,
    claim_from_btf_orientation,
    claim_from_btf_orientation_windows,
    claim_from_dump_header,
    claim_from_kernel_config,
    claim_from_token_index_orientation,
    claim_from_token_index_orientation_windows,
    claim_from_utsname,
)
from pakunoda.arch.detection import (
    X86_32_PAE,
    BannerReading,
    read_banner_arch,
)
from pakunoda.arch.evidence import (
    ArchClaim,
    ArchSupport,
    ClaimStrength,
    needs_escalation,
    resolve_architecture,
)
from pakunoda.arch.kernel_config import parse_config_options
from pakunoda.arch.machine import MachineReading, read_machine
from pakunoda.arch.orientation import (
    _NO_STRUCTURE_IN_ANY_WINDOW,
    OrientationReading,
    read_btf_orientation,
)
from pakunoda.arch.registry import (
    AARCH64,
    ARM32,
    ARM32BE,
    MIPS32,
    MIPS32BE,
    MIPS64,
    X86_32,
    X86_64,
)
from pakunoda.core.constants import LIME_MAGIC
from pakunoda.core.memory_dump import ELFCoreFormat, MemoryDump
from pakunoda.recovery.utsname import (
    TIED_VOTE_ABSTENTION,
    UtsnameCandidate,
    UtsnameFacts,
)
from tests.fixtures.generate_fixtures import (
    PROBE_FILLER,
    byteswapped_btf_header,
    probe_btf,
    probe_token_index,
)
from tests.unit.arch.banners import (
    CROSS_BUILT_GENERIC_ON_AMD64_BANNER,
    CROSS_BUILT_I386_ON_AMD64_BANNER,
)

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

EM_386, EM_ARM, EM_MIPS, EM_X86_64, EM_AARCH64 = 3, 40, 8, 62, 183

_PAYLOAD = 0x2000


def _elf_core(*, machine: int, is_64: bool = True, big_endian: bool = False) -> bytes:
    """A minimal ELF core with one PT_LOAD, in the requested class and order."""
    endian = ">" if big_endian else "<"
    ident = bytes([0x7F, *b"ELF", 2 if is_64 else 1, 2 if big_endian else 1, 1])
    ident += bytes(16 - len(ident))
    ehsize, phentsize = (64, 56) if is_64 else (52, 32)

    if is_64:
        header = ident + struct.pack(
            f"{endian}HHIQQQIHHHHHH",
            4,
            machine,
            1,
            0,
            ehsize,
            0,
            0,
            ehsize,
            phentsize,
            1,
            0,
            0,
            0,
        )
        phdr = struct.pack(
            f"{endian}IIQQQQQQ", 1, 5, ehsize + phentsize, 0, 0, _PAYLOAD, _PAYLOAD, 0x1000
        )
    else:
        header = ident + struct.pack(
            f"{endian}HHIIIIIHHHHHH",
            4,
            machine,
            1,
            0,
            ehsize,
            0,
            0,
            ehsize,
            phentsize,
            1,
            0,
            0,
            0,
        )
        phdr = struct.pack(
            f"{endian}IIIIIIII", 1, ehsize + phentsize, 0, 0, _PAYLOAD, _PAYLOAD, 5, 0x1000
        )
    return header + phdr + bytes(_PAYLOAD)


def _claim_for(tmp_path: Path, data: bytes, name: str = "core"):
    path = tmp_path / name
    path.write_bytes(data)
    with MemoryDump(path) as dump:
        return claim_from_dump_header(dump), dump.format


class TestElfCoresAreRead:
    @pytest.mark.parametrize(
        ("machine", "is_64", "expected"),
        [
            (EM_X86_64, True, X86_64),
            (EM_AARCH64, True, AARCH64),
            (EM_386, False, X86_32),
        ],
    )
    def test_a_little_endian_core_names_its_architecture(
        self, tmp_path: Path, machine: int, is_64: bool, expected: object
    ) -> None:
        claim, fmt = _claim_for(tmp_path, _elf_core(machine=machine, is_64=is_64))
        assert isinstance(fmt, ELFCoreFormat)
        assert claim.arch is expected
        assert claim.speaks
        assert claim.strength is ClaimStrength.DECISIVE

    def test_the_victoria_kcore_shape_resolves_to_x86_32(self, tmp_path: Path) -> None:
        """The one corpus image this rung fires on is an ELF32 `EM_386` core."""
        claim, _ = _claim_for(tmp_path, _elf_core(machine=EM_386, is_64=False))
        assert claim.arch is X86_32
        # COMPLETE since x86-32 closed its last capability gap with a measured
        # `linear_map_va_range` and a `kernel_image_va_range`. The property this
        # test guards is that EM_386 reads as x86_32 at all; the support level
        # is derived from `capability_gaps` and asserted in `test_machine`.
        assert claim.support is ArchSupport.COMPLETE

    def test_the_claim_pins_the_abi_it_read(self, tmp_path: Path) -> None:
        claim, _ = _claim_for(tmp_path, _elf_core(machine=EM_X86_64))
        assert claim.pointer_size == 8
        assert claim.endianness is X86_64.endianness
        assert "elf_e_machine" in claim.evidence


class TestItIsTheOnlyRungThatReachesBigEndian:
    """`uname -m` cannot distinguish these; `ei_data` can."""

    def test_big_endian_mips_resolves_to_the_be_definition(self, tmp_path: Path) -> None:
        claim, _ = _claim_for(tmp_path, _elf_core(machine=EM_MIPS, is_64=False, big_endian=True))
        assert claim.arch is MIPS32BE

    def test_little_endian_mips_resolves_to_the_le_definition(self, tmp_path: Path) -> None:
        """The mirror, so the test above is not passing for the wrong reason."""
        claim, _ = _claim_for(tmp_path, _elf_core(machine=EM_MIPS, is_64=False))
        assert claim.arch is MIPS32

    def test_big_endian_arm_resolves_to_the_be_definition(self, tmp_path: Path) -> None:
        claim, _ = _claim_for(tmp_path, _elf_core(machine=EM_ARM, is_64=False, big_endian=True))
        assert claim.arch is ARM32BE


class TestNonElfCapturesAbstain:
    def test_a_lime_capture_abstains_with_a_reason(self, tmp_path: Path) -> None:
        """Its first bytes are the LiME header, not an ELF one."""
        data = struct.pack("<IIQQQ", LIME_MAGIC, 1, 0, _PAYLOAD - 1, 0) + bytes(_PAYLOAD)
        claim, _ = _claim_for(tmp_path, data, name="capture.lime")
        assert not claim.speaks
        assert claim.abstention is not None
        assert "ELF" in claim.abstention
        assert claim.arch is None

    def test_a_raw_capture_abstains(self, tmp_path: Path) -> None:
        claim, fmt = _claim_for(tmp_path, bytes(_PAYLOAD), name="capture.raw")
        assert not isinstance(fmt, ELFCoreFormat)
        assert not claim.speaks
        assert claim.arch is None

    def test_an_elf_core_of_an_unmodelled_port_abstains_for_a_different_reason(
        self, tmp_path: Path
    ) -> None:
        """The two abstention paths must stay distinguishable.

        "no ELF header to read" and "the header names a port I do not know"
        send an operator to different next steps, so a decline that collapsed
        them would be less useful than either.
        """
        em_riscv = 243
        claim, fmt = _claim_for(tmp_path, _elf_core(machine=em_riscv))
        assert isinstance(fmt, ELFCoreFormat)
        assert not claim.speaks
        assert claim.abstention is not None
        assert "e_machine" in claim.abstention
        assert "ELF header" not in claim.abstention


class TestTheRungIsAlwaysIdentified:
    def test_a_speaking_claim_carries_the_rung_name(self, tmp_path: Path) -> None:
        claim, _ = _claim_for(tmp_path, _elf_core(machine=EM_X86_64))
        assert claim.rung == DUMP_HEADER_RUNG

    def test_an_abstaining_claim_carries_it_too(self, tmp_path: Path) -> None:
        """Otherwise the decline message cannot say which rung stayed silent."""
        claim, _ = _claim_for(tmp_path, bytes(_PAYLOAD), name="capture.raw")
        assert claim.rung == DUMP_HEADER_RUNG


# --- The kernel-config rung -------------------------------------------------
#
# A different rung in the same cascade, and the one that answers what the ELF
# rung above cannot reach: byte order on a capture with no ELF container. Its
# fragments are written in the shape `scripts/extract-ikconfig` emits, including
# the `# CONFIG_FOO is not set` comment form, because that form is the whole
# reason `parse_config_options` exists.

_X86_64_CONFIG = """\
CONFIG_X86_64=y
CONFIG_X86=y
CONFIG_64BIT=y
"""

_AARCH64_BE_CONFIG = """\
CONFIG_ARM64=y
CONFIG_64BIT=y
CONFIG_CPU_BIG_ENDIAN=y
"""

#: A banner whose release agrees with the ``5.15.0`` config header the
#: attribution tests pair it with, so the *passing* arm of that gate is
#: reachable. Ubuntu's two-part LOCALVERSION suffix is the point: agreement
#: here is agreement on the dotted-decimal head and not on the string.
_AGREEING_BANNER = (
    "Linux version 5.15.0-173-generic (buildd@lcy02-amd64-021) "
    "(gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0) #183-Ubuntu SMP"
)

#: The MIPS family and its width, byte order unstated -- the case the rung must
#: speak on rather than abstain.
_MIPS_NO_ORDER_CONFIG = """\
CONFIG_MIPS=y
CONFIG_32BIT=y
"""


def _config_claim(text: str):
    return claim_from_kernel_config(parse_config_options(text))


class TestTheConfigRungAbstainsWithAReason:
    """No blob, or a blob that decompressed to nothing, must still say why.

    That prose is what reaches the operator when every rung declines, so
    silence with no reason is the one thing a rung may not produce.
    """

    @pytest.mark.parametrize("options", [None, {}])
    def test_nothing_to_read_abstains(self, options: object) -> None:
        claim = claim_from_kernel_config(options)  # type: ignore[arg-type]
        assert not claim.speaks
        assert claim.abstention
        assert claim.arch is None
        assert claim.rung == KERNEL_CONFIG_RUNG

    def test_a_config_that_establishes_nothing_abstains_with_the_readers_note(
        self,
    ) -> None:
        """A readable config naming no architecture is not the same as no
        config, and the note is what distinguishes the two for the operator."""
        claim = claim_from_kernel_config({"CONFIG_PRINTK": "y"})
        assert not claim.speaks
        assert claim.abstention is not None
        assert "CONFIG_X86" in claim.abstention

    def test_the_abstention_names_the_reason_the_blob_is_missing(self) -> None:
        """CONFIG_IKCONFIG is a packaging decision -- present on 3 of the 25
        corpus images -- so "absent" is the expected case and the message has
        to distinguish it from a failure."""
        claim = claim_from_kernel_config(None)
        assert claim.abstention is not None
        assert "CONFIG_IKCONFIG" in claim.abstention


class TestAResolvingConfigSpeaksStrongly:
    """STRONG, not DECISIVE: a config states build options from which the
    architecture is *derived*, one inference step away from `e_machine` or
    `new_utsname.machine` naming it outright."""

    def test_the_claim_carries_the_architecture_and_its_abi(self) -> None:
        claim = _config_claim(_X86_64_CONFIG)
        assert claim.speaks
        assert claim.names_arch
        assert claim.arch is X86_64
        assert claim.strength is ClaimStrength.STRONG
        assert claim.endianness is Endianness.LITTLE
        assert claim.pointer_size == 8
        assert claim.evidence
        assert claim.rung == KERNEL_CONFIG_RUNG

    def test_the_evidence_quotes_the_options_it_rested_on(self) -> None:
        """Auditable fragments rather than a collapsed score, so a reviewer can
        check the reading against the config themselves."""
        claim = _config_claim(_X86_64_CONFIG)
        assert "CONFIG_X86_64=y" in claim.evidence


class TestAConfigForAnotherKernelIsNotEvidenceAboutThisImage:
    """A11. Nothing in the option table attributes a blob to the running kernel.

    Every ``CONFIG_`` line describes *a* build; only the preamble comment names
    *which*, and a memory image holds every config its page cache holds -- a
    ``/boot/config-*`` for the kernel installed before this one, a configured
    source tree on disk. Such a blob is perfectly self-consistent, so no
    counting argument over the blobs can reach it and only the banner can.

    Declining rather than demoting is the shape: a config for another kernel is
    not weaker evidence about this one, it is none.
    """

    #: A little-endian ARM64 config, so a decline is visible as an *absence of
    #: aarch64* rather than as agreement with an x86_64 banner by luck.
    _ARM64_OPTIONS = "CONFIG_ARM64=y\nCONFIG_64BIT=y\n# CONFIG_CPU_BIG_ENDIAN is not set\n"

    #: Ubuntu, whose release carries a two-part LOCALVERSION suffix -- the
    #: shape a naive ``!=`` against a header version refuses on every image.
    _UBUNTU_BANNER = _AGREEING_BANNER

    #: A release whose *minor* component is two digits, which is the only shape
    #: that separates a character prefix from a component prefix. ``6.1`` is a
    #: character prefix of ``6.19.11`` and is not a component prefix of it.
    _TWO_DIGIT_MINOR_BANNER = (
        "Linux version 6.19.11-arch1-1 (linux@archlinux) "
        "(gcc (GCC) 15.1.1 20250425) #1 SMP PREEMPT_DYNAMIC"
    )

    def _claim(self, version: str | None, banner: str | None) -> ArchClaim:
        return claim_from_kernel_config(
            parse_config_options(self._ARM64_OPTIONS),
            config_version=version,
            banner=banner,
        )

    def test_a_header_naming_another_kernel_declines(self) -> None:
        claim = self._claim("6.19.11", self._UBUNTU_BANNER)
        assert not claim.speaks
        assert claim.arch is None
        assert claim.endianness is None
        assert claim.pointer_size is None
        assert claim.rung == KERNEL_CONFIG_RUNG

    def test_the_decline_names_both_versions(self) -> None:
        """The operator has to be able to check the refusal, and the two
        versions are the whole of the argument for it."""
        claim = self._claim("6.19.11", self._UBUNTU_BANNER)
        assert claim.abstention is not None
        assert "6.19.11" in claim.abstention
        assert "5.15.0-173-generic" in claim.abstention

    def test_a_header_agreeing_up_to_the_localversion_still_speaks(self) -> None:
        """``KERNELRELEASE = KERNELVERSION + LOCALVERSION``, so the header's
        ``5.15.0`` and the banner's ``5.15.0-173-generic`` are the same kernel.
        Exact string inequality would refuse all 8,756 releases in the donor
        manifest; this is the case that measures."""
        claim = self._claim("5.15.0", self._UBUNTU_BANNER)
        assert claim.speaks
        assert claim.arch is AARCH64

    @pytest.mark.parametrize(
        ("version", "banner"),
        [
            (None, _UBUNTU_BANNER),
            ("5.15.0", None),
            (None, None),
        ],
    )
    def test_an_unstated_half_leaves_the_config_readable(
        self, version: str | None, banner: str | None
    ) -> None:
        """The three-state discipline, one rung up. A config carved without its
        preamble, and an image whose banner was never found, are both *unstated*
        -- and converting an unstated attribution into a refusal would silence
        the rung on every pre-3.x config and every banner-less capture."""
        claim = self._claim(version, banner)
        assert claim.speaks
        assert claim.arch is AARCH64

    def test_a_truncated_header_says_less_rather_than_disagreeing(self) -> None:
        """Component-wise prefix, not equality: a header carrying fewer
        components than the release has stated less, which is the unstated
        state again and not a contradiction."""
        assert self._claim("5.15", self._UBUNTU_BANNER).speaks
        assert not self._claim("5.16", self._UBUNTU_BANNER).speaks

    def test_the_prefix_is_over_components_and_not_over_characters(self) -> None:
        """The pair above cannot tell the two comparisons apart: ``5.15`` and
        ``5.16`` differ as characters exactly where they differ as components.
        A two-digit minor separates them. ``6.1`` is a *character* prefix of
        ``6.19.11`` and a different kernel; ``6.19`` is a *component* prefix and
        the same one. Measured: dropping the two ``.split(".")`` calls from
        `claims._config_names_another_kernel` leaves every other test in the
        suite green and re-admits the ``6.1`` config, so this assertion pair is
        the whole of what pins them."""
        assert not self._claim("6.1", self._TWO_DIGIT_MINOR_BANNER).speaks
        assert self._claim("6.19", self._TWO_DIGIT_MINOR_BANNER).speaks

    def test_a_header_that_is_not_a_version_leaves_the_config_readable(
        self,
    ) -> None:
        """One half of `claims._config_names_another_kernel`'s unparseable
        branch. A preamble whose token carries no dotted-decimal run at all --
        a corrupt carve, a vendor tree naming itself in words -- states nothing
        about which kernel this is, and an unstated attribution may not become a
        refusal. Flipping that branch to refuse instead would silence the config
        rung on every such blob with an abstention reading "is not the running
        kernel (None)"."""
        claim = self._claim("unknown", self._UBUNTU_BANNER)
        assert claim.speaks
        assert claim.arch is AARCH64

    def test_a_banner_with_no_release_leaves_the_config_readable(self) -> None:
        """The other half of the same branch. `detection.extract_release`
        returns None whenever the text it was handed is not a Linux banner, and
        a comparison that cannot be made is not a disagreement."""
        claim = self._claim("5.15.0", "this string is not a Linux banner")
        assert claim.speaks
        assert claim.arch is AARCH64

    def test_the_pipeline_shape_declines_rather_than_ranking(self) -> None:
        """End of the chain: two blobs, one attributable and one not, and the
        cascade is left with the attributable one alone rather than an
        equal-strength tie. `_escalation_claims` builds exactly this list."""
        foreign = self._claim("6.19.11", self._UBUNTU_BANNER)
        native = claim_from_kernel_config(
            parse_config_options(_X86_64_CONFIG),
            config_version="5.15.0",
            banner=self._UBUNTU_BANNER,
        )
        verdict = resolve_architecture([foreign, native])
        assert verdict.arch is X86_64


class TestAPartialConfigSpeaksRatherThanVanishing:
    """A config naming MIPS and its width without stating byte order has
    established something real, and `ArchClaim` is built for exactly that.

    Abstaining here would throw the width away and leave the operator with
    silence; speaking lets the half-claim *filter* the cascade's winner --
    a rung naming a 64-bit architecture now visibly contradicts it.
    """

    def test_it_speaks_without_naming_an_architecture(self) -> None:
        claim = _config_claim(_MIPS_NO_ORDER_CONFIG)
        assert claim.speaks
        assert claim.arch is None
        assert not claim.names_arch
        assert claim.pointer_size == 4
        assert claim.endianness is None

    def test_the_note_survives_into_the_evidence(self) -> None:
        """`abstention` is unavailable on a claim that speaks, so the note is
        the only place recording *which* half went unstated."""
        claim = _config_claim(_MIPS_NO_ORDER_CONFIG)
        assert any("byte order" in fragment for fragment in claim.evidence)

    def test_the_pinned_width_reaches_the_verdict(self) -> None:
        """A refusal that can say "4-byte pointers, which does not identify an
        architecture" is worth more than one that says nothing."""
        verdict = resolve_architecture([_config_claim(_MIPS_NO_ORDER_CONFIG)])
        assert not verdict.resolved
        assert verdict.pointer_size == 4
        assert verdict.decline_reason is not None
        assert "4-byte pointers" in verdict.decline_reason


class TestAnUnmodelledPortIsDeclinedByName:
    """64-bit big-endian ARM is a real Linux port `AArch64Arch` does not cover.

    Folding it into aarch64 would byte-swap every subsequent read; calling it
    "unknown" would tell the operator nothing. Naming it does both jobs.
    """

    def test_the_claim_names_the_port_it_cannot_serve(self) -> None:
        claim = _config_claim(_AARCH64_BE_CONFIG)
        assert claim.speaks
        assert claim.arch is None
        assert claim.support is ArchSupport.UNIMPLEMENTED
        assert claim.machine == "aarch64_be"

    def test_the_verdict_declines_by_name(self) -> None:
        verdict = resolve_architecture([_config_claim(_AARCH64_BE_CONFIG)])
        assert not verdict.resolved
        assert verdict.support is ArchSupport.UNIMPLEMENTED
        assert verdict.machine == "aarch64_be"
        assert verdict.decline_reason is not None
        assert "aarch64_be" in verdict.decline_reason

    def test_an_attributed_config_still_names_the_port(self) -> None:
        """A landing port is exactly the traffic A11's attribution gate must
        not eat, and nothing else reaches this combination: `_config_claim`
        passes neither half, so the gate is bypassed on every other test here,
        and the A11 class exercises a *modelled* arm64 config throughout. So
        this is the only place an ``aarch64_be`` config arrives with an
        agreeing header, which is the shape a real big-endian arm64 image
        would take."""
        claim = claim_from_kernel_config(
            parse_config_options(_AARCH64_BE_CONFIG),
            config_version="5.15.0",
            banner=_AGREEING_BANNER,
        )
        assert claim.speaks
        assert claim.arch is None
        assert claim.support is ArchSupport.UNIMPLEMENTED
        assert claim.machine == "aarch64_be"
        assert claim.endianness is Endianness.BIG
        assert claim.pointer_size == 8


class TestADecisiveRungOutranksTheConfigButTheClashIsRecorded:
    """Strength orders the rungs; it does not license discarding the loser.

    A config that disagrees with an `e_machine` is the shape a wrong answer
    takes -- a page-cached config from another machine, a misdetected
    container -- so the disagreement must be visible in the verdict even
    though the DECISIVE rung wins.
    """

    def _decisive_aarch64(self) -> ArchClaim:
        """Built directly rather than through the ELF path: this test is about
        the resolution rule, not about parsing a header."""
        return ArchClaim(
            rung=DUMP_HEADER_RUNG,
            strength=ClaimStrength.DECISIVE,
            support=ArchSupport.for_arch(AARCH64),
            arch=AARCH64,
            endianness=AARCH64.endianness,
            pointer_size=AARCH64.pointer_size,
            evidence=("elf_e_machine",),
        )

    def test_the_decisive_claim_wins(self) -> None:
        verdict = resolve_architecture([_config_claim(_X86_64_CONFIG), self._decisive_aarch64()])
        assert verdict.arch is AARCH64
        assert verdict.agreeing == (DUMP_HEADER_RUNG,)

    def test_the_conflict_is_recorded_rather_than_dropped(self) -> None:
        verdict = resolve_architecture([_config_claim(_X86_64_CONFIG), self._decisive_aarch64()])
        assert verdict.conflicts
        detail = verdict.conflicts[0].detail
        assert KERNEL_CONFIG_RUNG in detail
        assert DUMP_HEADER_RUNG in detail
        assert verdict.conflicts[0].resolved_to == DUMP_HEADER_RUNG
        assert detail in verdict.warnings()


# --- The banner rung --------------------------------------------------------
#
# The only rung whose strength varies, because the banner is one free-text
# string in which the same token means an architecture in one position and a
# build host in another.  The split below is the crux of this file: an anchored
# rule may stop the cascade, an unanchored one must never be the reason it
# stops.

#: Anchored: `arm64` is a spelling nothing but the architecture uses.
_AARCH64_BANNER = (
    "Linux version 6.8.0-106-generic (buildd@bos03-arm64-013) "
    "(gcc 13.2.0) #106-Ubuntu SMP Wed Sep 10 12:00:00 UTC 2025"
)

#: Anchored, though not by position: ``x86_64`` has only the one meaning, so the
#: literal rule matches it wherever it appears and this banner carries it in the
#: release and in the build host alike.
_X86_64_BANNER = (
    "Linux version 5.14.0-427.el9.x86_64 (mockbuild@x86-64-01.build.eng) "
    "(gcc 11.4.1) #1 SMP PREEMPT_DYNAMIC Fri May 3 10:00:00 UTC 2024"
)

# The two cross-built banners are `banners.CROSS_BUILT_GENERIC_ON_AMD64_BANNER`
# (whose *only* architecture token is its build host, so the rung must mark the
# claim WEAK) and `banners.CROSS_BUILT_I386_ON_AMD64_BANNER` (where the release
# anchors and the rung may answer MODERATE).  `test_detection` pins the readings
# of the same two strings.  They used to be respelled here under private names,
# with a comment in each file asserting the correspondence and nothing checking
# it; they are imported at the top of this file now, so the correspondence is
# the definition.

#: An `i686` token in the one position that is not evidence -- a hostname.
#: `read_banner_arch` declines here rather than letting the unanchored rules
#: answer, so the rung must abstain and say which of the two silences it is.
_UNANCHORED_686_BANNER = (
    "Linux version 2.6.32-5 (buildd@i686-builder-03) (gcc 4.4.5) "
    "#1 SMP Mon Jan 16 16:04:25 UTC 2012"
)


class TestAnAnchoredBannerAnswerIsModerate:
    """A position convention reserves, and nothing stronger.

    Not STRONG -- no arithmetic works out here, only a string sits where an
    architecture conventionally sits -- and not DECISIVE, because the kernel
    does not state its architecture in the banner, it describes its build.
    """

    @pytest.mark.parametrize(
        ("banner", "expected"),
        [
            (_AARCH64_BANNER, AARCH64),
            (_X86_64_BANNER, X86_64),
            # The 32-bit anchored case is not a row here: it needs its own
            # class, because what matters about it is *which* rule fired.  See
            # `TestAReleaseFlavourOutranksAnAmd64BuildHost`.
        ],
    )
    def test_it_names_the_architecture_at_moderate(self, banner: str, expected: object) -> None:
        claim = claim_from_banner(banner)
        assert claim.speaks
        assert claim.names_arch
        assert claim.arch is expected
        assert claim.strength is ClaimStrength.MODERATE

    def test_the_claim_pins_the_abi_of_the_architecture_it_named(self) -> None:
        claim = claim_from_banner(_AARCH64_BANNER)
        assert claim.endianness is AARCH64.endianness
        assert claim.pointer_size == AARCH64.pointer_size

    def test_the_evidence_names_the_rule_that_fired(self) -> None:
        """Auditable fragments, so a reviewer can check which position matched
        rather than trusting a level that was chosen somewhere else."""
        claim = claim_from_banner(_AARCH64_BANNER)
        assert "banner.rule=aarch64" in claim.evidence
        assert "banner.anchored=True" in claim.evidence


class TestAReleaseFlavourOutranksAnAmd64BuildHost:
    """The rung's side of defects A14 and A19, pinned at the claim.

    This banner used to be answered ``x86_64`` WEAK: the unanchored ``amd64``
    substring was evaluated ahead of the anchored Debian flavour rule, so the
    build host decided a question the release had already settled.  Anchored
    rules now run as a class before any unanchored one, and the flavour rule
    reads every architecture a release component can name rather than only
    Debian's IA-32 families -- so the claim is both right and firm.

    What these tests pin is the outcome at the rung: drop the general flavour
    rule and this banner falls straight back to ``amd64`` WEAK.  The structural
    half -- that the class filter, and not the order of `_BANNER_RULES`, is
    what keeps an unanchored rule from answering first -- is pinned in
    `test_detection` against a table deliberately sorted the wrong way round.
    """

    def test_the_claim_names_the_kernel_and_not_the_machine_that_built_it(
        self,
    ) -> None:
        """MODERATE rather than WEAK is the whole consequence of the fix: it is
        what lets the cascade stop here instead of opening the dump."""
        claim = claim_from_banner(CROSS_BUILT_I386_ON_AMD64_BANNER)
        assert claim.arch is X86_32
        assert claim.pointer_size == X86_32.pointer_size
        assert claim.strength is ClaimStrength.MODERATE
        assert "banner.anchored=True" in claim.evidence

    def test_the_evidence_names_the_general_rule_and_not_a_debian_special_case(
        self,
    ) -> None:
        """A19 widened the rule past ``686``; the rule name records that, and
        the claim carries no note because an anchored rule has no known
        misfire to disclose."""
        claim = claim_from_banner(CROSS_BUILT_I386_ON_AMD64_BANNER)
        assert "banner.rule=release-flavour" in claim.evidence
        assert not any("build host" in fragment for fragment in claim.evidence)


class TestAnUnanchoredBannerAnswerIsWeak:
    """The rung's whole reason for reporting provenance.

    Every one of these rules is a bare substring test known to fire on kernels
    that are not what it names, so an architecture reached this way is a lead
    and never a conclusion.
    """

    @pytest.mark.parametrize(
        ("banner", "expected"),
        [
            (CROSS_BUILT_GENERIC_ON_AMD64_BANNER, X86_64),
            (
                "Linux version 3.2.0 (gcc arm-linux-gnueabi 4.6) #1 PREEMPT",
                ARM32,
            ),
            # No MIPS banner belongs in this list: `read_banner_arch` names an
            # architecture for one, and the rung withholds it.  See
            # `TestAMipsBannerPublishesItsWidthAndNotItsByteOrder`.
            (
                "Linux version 4.9.0 (Intel(R) 64 compiler 17.0) #1 SMP",
                X86_64,
            ),
        ],
    )
    def test_it_names_an_architecture_but_only_weakly(self, banner: str, expected: object) -> None:
        claim = claim_from_banner(banner)
        assert claim.names_arch
        assert claim.arch is expected
        assert claim.strength is ClaimStrength.WEAK

    def test_a_build_host_is_not_evidence_of_the_target_so_this_stays_weak(
        self,
    ) -> None:
        """``amd64`` names the machine that compiled the kernel, not the kernel.

        Every anchored rule runs before this one and none can reach this
        banner: an Ubuntu release names no flavour, so the build host is the
        only architecture token present.  The rung answers rather than
        abstaining -- a lead is worth having -- but WEAK is what stops the
        cascade from acting on a token about the wrong machine.
        """
        claim = claim_from_banner(CROSS_BUILT_GENERIC_ON_AMD64_BANNER)
        assert claim.arch is X86_64
        assert claim.strength is ClaimStrength.WEAK

    def test_the_way_the_rule_fails_survives_into_the_evidence(self) -> None:
        """`abstention` is unavailable on a claim that speaks, so the reading's
        note is the only place recording how this rule is known to misfire."""
        claim = claim_from_banner(CROSS_BUILT_GENERIC_ON_AMD64_BANNER)
        assert any("build host" in fragment for fragment in claim.evidence)
        assert "banner.anchored=False" in claim.evidence


#: Anchored by `read_banner_arch`'s own rule, and answered with `MIPS64` -- a
#: little-endian singleton -- even though the token states only a family and a
#: width.
_MIPS64_BANNER = "Linux version 5.4.0 (mips64-linux-gnu-gcc) #1 SMP"

#: The unanchored half of the same problem: a bare `mips` substring, answered
#: with `MIPS32`, also little-endian.
_MIPS32_BANNER = "Linux version 4.14.0 (mips-linux-gnu-gcc) #1 SMP"


class TestAMipsBannerPublishesItsWidthAndNotItsByteOrder:
    """The rung's one asymmetry: it reads an architecture it will not publish.

    `arch/mips/Makefile` sets ``UTS_MACHINE`` to ``mips`` or ``mips64`` with no
    endianness component, and ``mipsel``/``mips64el`` are cross-compiler tool
    prefixes rather than machine names, so nothing a banner can say about MIPS
    fixes the byte order.  `read_banner_arch` answers with a little-endian
    definition anyway -- a pre-existing rule with production callers and a
    differential test pinning it -- so this rung filters it rather than
    changing it.  The width survives; the byte order does not.
    """

    @pytest.mark.parametrize(
        ("banner", "width", "strength"),
        [
            (_MIPS64_BANNER, 8, ClaimStrength.MODERATE),
            (_MIPS32_BANNER, 4, ClaimStrength.WEAK),
        ],
    )
    def test_it_speaks_as_a_partial_rather_than_naming_an_architecture(
        self, banner: str, width: int, strength: ClaimStrength
    ) -> None:
        claim = claim_from_banner(banner)

        assert claim.speaks
        assert not claim.names_arch
        assert claim.arch is None
        assert claim.endianness is None
        assert claim.pointer_size == width
        assert claim.strength is strength

    def test_the_reader_still_names_the_definition_this_rung_withholds(
        self,
    ) -> None:
        """The asymmetry stated as a test: the reading and the claim disagree,
        and that is the fix rather than an inconsistency."""
        assert read_banner_arch(_MIPS64_BANNER).arch is MIPS64
        assert MIPS64.endianness is Endianness.LITTLE
        assert claim_from_banner(_MIPS64_BANNER).arch is None

    def test_the_evidence_says_which_half_was_withheld_and_why(self) -> None:
        """`abstention` is unavailable on a claim that speaks, so the reason a
        MIPS banner pins no byte order has to travel in the evidence."""
        claim = claim_from_banner(_MIPS64_BANNER)

        assert "banner.rule=mips64" in claim.evidence
        assert any("byte order" in fragment for fragment in claim.evidence)

    def test_it_claims_no_support_for_an_architecture_it_did_not_name(
        self,
    ) -> None:
        assert claim_from_banner(_MIPS64_BANNER).support is ArchSupport.UNKNOWN


class TestTheBannerRungAbstainsWithAReason:
    def test_no_banner_at_all_abstains(self) -> None:
        """`mem.raw`, the Windows negative control, carries none.

        Pinned by identity rather than by "something was said": this prose is
        what an operator acts on when the whole cascade declines, so a silence
        that no longer names *this* reason is a regression even though it is
        still a silence.
        """
        claim = claim_from_banner(None)
        assert not claim.speaks
        assert claim.abstention == _NO_BANNER
        assert claim.arch is None

    def test_a_banner_naming_no_architecture_abstains(self) -> None:
        """The rung quotes the reader's own note rather than restating it."""
        banner = "Linux version 6.6.0 (gcc 13) #1 SMP"
        claim = claim_from_banner(banner)
        assert not claim.speaks
        assert claim.abstention == read_banner_arch(banner).note
        assert claim.arch is None

    def test_a_reading_with_no_note_still_says_the_banner_named_nothing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The fallback branch, which `read_banner_arch`'s notes normally cover.

        Every rule that declines attaches a note, so this reaches the rung's own
        words by handing it a note-less reading -- the one case where a shared
        constant would be the whole message.
        """
        monkeypatch.setattr(
            claims,
            "read_banner_arch",
            lambda banner: BannerReading(arch=None, rule="none", anchored=False),
        )

        claim = claim_from_banner("Linux version 6.6.0 (gcc 13) #1 SMP")

        assert claim.abstention == _BANNER_NAMES_NOTHING

    def test_an_unanchored_token_abstains_rather_than_falling_through(
        self,
    ) -> None:
        """The two silences must stay distinguishable: "this banner names
        nothing" and "this banner names something in a position that is not
        evidence" send an operator to different next steps."""
        claim = claim_from_banner(_UNANCHORED_686_BANNER)
        assert not claim.speaks
        assert claim.abstention is not None
        assert "build host" in claim.abstention

    def test_an_abstaining_claim_is_labelled_at_the_rungs_floor(self) -> None:
        """The rung has no single strength, so silence takes the weakest level
        it could have produced rather than the best one it might have."""
        assert claim_from_banner(None).strength is ClaimStrength.WEAK


class TestTheBannerRungIsAlwaysIdentified:
    def test_a_speaking_claim_carries_the_rung_name(self) -> None:
        assert claim_from_banner(_AARCH64_BANNER).rung == BANNER_RUNG

    def test_an_abstaining_claim_carries_it_too(self) -> None:
        assert claim_from_banner(None).rung == BANNER_RUNG


# --- The utsname rung -------------------------------------------------------
#
# `ClaimStrength.DECISIVE` names `new_utsname.machine` to define itself, so
# these tests are about what the carve leaves the rung to work out: a vote that
# ended level, a sweep that stopped at its cap, and a token that fixes the
# width while refusing to state the byte order.

_RELEASE = "6.5.0-41-generic"
_VERSION = "#41-Ubuntu SMP PREEMPT_DYNAMIC"


def _candidate(machine: str, *, phys: int = 0, version: str = _VERSION):
    """One decoded record, of the shape `carve_utsname` publishes."""
    return UtsnameCandidate(
        name_phys=phys,
        sysname="Linux",
        nodename="host",
        release=_RELEASE,
        version=version,
        machine=machine,
        domainname="(none)",
    )


def _utsname_facts(
    *,
    machine: str = "x86_64",
    copies: int = 3,
    dissenters: int = 0,
    hits_truncated: bool = False,
) -> UtsnameFacts:
    """A carve that voted: *copies* records agreeing, *dissenters* outvoted.

    A dissenter is a well-formed record carrying a different `version`, so it
    is a distinct identity to the one the vote published. Real carves produce
    them -- a second kernel image in the dump, a stale slab copy -- and with
    *dissenters* left at zero the agreeing count and the record total are the
    same number, which is precisely the distinction `_utsname_evidence`
    recomputes the count in order to make.
    """
    agreeing = tuple(_candidate(machine, phys=index * 0x1000) for index in range(copies))
    outvoted = tuple(
        _candidate(machine, phys=(copies + index) * 0x1000, version="#9 SMP OTHER")
        for index in range(dissenters)
    )
    return UtsnameFacts(
        candidates=agreeing + outvoted,
        image_resident=(),
        release=_RELEASE,
        version=_VERSION,
        machine=machine,
        unanimous=dissenters == 0,
        image_anchors=(),
        init_uts_ns_name_phys=None,
        abstention=None,
        hits_truncated=hits_truncated,
    )


def _tied_facts() -> UtsnameFacts:
    """A carve whose vote ended level: records published, identity withheld."""
    return UtsnameFacts(
        candidates=(
            _candidate("x86_64", phys=0x1000),
            _candidate("x86_64", phys=0x2000, version="# SMP PREEMPT_DYNAMIC"),
        ),
        image_resident=(),
        release=None,
        version=None,
        machine=None,
        unanimous=False,
        image_anchors=(),
        init_uts_ns_name_phys=None,
        abstention=TIED_VOTE_ABSTENTION,
    )


class TestAUtsnameTokenIsDecisive:
    """The kernel's own word for what it is, not a heuristic over one."""

    def test_the_claim_carries_the_architecture_and_its_abi(self) -> None:
        claim = claim_from_utsname(_utsname_facts())
        assert claim.speaks
        assert claim.names_arch
        assert claim.arch is X86_64
        assert claim.strength is ClaimStrength.DECISIVE
        assert claim.endianness is Endianness.LITTLE
        assert claim.pointer_size == 8
        assert claim.rung == UTSNAME_RUNG

    def test_the_evidence_counts_the_agreeing_records(self) -> None:
        """`UtsnameFacts` publishes no such count -- it votes and discards the
        agreeing list -- so the rung recomputes it rather than citing
        `image_resident`, which is a different quantity and is empty whenever
        the caller asked for the identity alone."""
        claim = claim_from_utsname(_utsname_facts(copies=3))
        assert "utsname.agreeing_records=3" in claim.evidence

    def test_the_token_is_carried_as_the_machine_field(self) -> None:
        assert claim_from_utsname(_utsname_facts()).machine == "x86_64"


class TestATiedVoteAbstains:
    """A carve can fire and still publish no identity, so `fired` is not a gate.

    Taking one of the tied triples would publish whichever record the sweep
    reached first, which is a fact about the dump's layout rather than about
    the kernel.
    """

    def test_the_facts_fired_without_naming_a_kernel(self) -> None:
        facts = _tied_facts()
        assert facts.fired
        assert facts.identity is None

    def test_the_rung_abstains_and_quotes_the_carves_own_reason(self) -> None:
        claim = claim_from_utsname(_tied_facts())
        assert not claim.speaks
        assert claim.arch is None
        assert claim.abstention == TIED_VOTE_ABSTENTION


class TestTheEvidenceCountsAgreementRatherThanRecords:
    """`_utsname_evidence` recomputes the agreeing count for a reason.

    The carve keeps no such field, and the number it would otherwise reach for
    -- how many records were carved -- is a different quantity that happens to
    coincide whenever every record agrees. It stops coinciding the moment a
    dump holds a record the vote outvoted: a second kernel image, a stale slab
    copy. Reporting the total there would overstate the support behind a
    DECISIVE claim by exactly the dissenters it beat, and the fragment is the
    only place a reader can check that support.
    """

    def test_only_the_records_backing_the_identity_are_counted(self) -> None:
        claim = claim_from_utsname(_utsname_facts(copies=3, dissenters=2))

        assert "utsname.agreeing_records=3" in claim.evidence
        assert "utsname.records=5" in claim.evidence

    def test_the_two_counts_are_reported_side_by_side(self) -> None:
        """Both numbers travel, so a reader sees the margin and not just the
        winner's tally."""
        claim = claim_from_utsname(_utsname_facts(copies=3, dissenters=2))

        assert "utsname.unanimous=False" in claim.evidence

    def test_a_capped_sweep_bounds_the_agreement_from_below(self) -> None:
        """The ``>=`` form still counts agreement rather than records: a
        truncated enumeration bounds both numbers, and they are still two."""
        claim = claim_from_utsname(_utsname_facts(copies=3, dissenters=2, hits_truncated=True))

        assert "utsname.agreeing_records>=3" in claim.evidence
        assert "utsname.records>=5" in claim.evidence

    def test_unanimous_records_make_the_two_counts_coincide(self) -> None:
        """The case every other fixture builds, stated as the special case it
        is rather than left as the only one tested."""
        claim = claim_from_utsname(_utsname_facts(copies=4))

        assert "utsname.agreeing_records=4" in claim.evidence
        assert "utsname.records=4" in claim.evidence
        assert "utsname.unanimous=True" in claim.evidence


class TestATruncatedSweepIsDeclaredRatherThanHidden:
    """Unanimity over a capped sweep is unanimity among what was looked at.

    The claim still speaks -- truncation makes *which* record won uncertain,
    not what a record says, and every copy is a memcpy of one immutable field
    -- but the counting argument is reported as a bound rather than a total.
    """

    def test_it_still_speaks_decisively(self) -> None:
        claim = claim_from_utsname(_utsname_facts(hits_truncated=True))
        assert claim.speaks
        assert claim.arch is X86_64
        assert claim.strength is ClaimStrength.DECISIVE

    def test_the_counts_are_reported_as_a_floor(self) -> None:
        claim = claim_from_utsname(_utsname_facts(copies=3, hits_truncated=True))
        assert "utsname.agreeing_records>=3" in claim.evidence
        assert "utsname.agreeing_records=3" not in claim.evidence

    def test_the_evidence_says_the_sweep_was_capped(self) -> None:
        claim = claim_from_utsname(_utsname_facts(hits_truncated=True))
        assert any("cap" in fragment for fragment in claim.evidence)


class TestAMipsTokenSpeaksWithoutNamingAnArchitecture:
    """`UTS_MACHINE` never carries a byte-order component on MIPS.

    So the token fixes the family and the width and leaves the order open, and
    the claim that results filters the cascade's winner rather than competing
    with it.  Abstaining would throw the width away.
    """

    def test_it_speaks_and_pins_the_width_only(self) -> None:
        claim = claim_from_utsname(_utsname_facts(machine="mips64"))
        assert claim.speaks
        assert claim.arch is None
        assert not claim.names_arch
        assert claim.pointer_size == 8
        assert claim.endianness is None

    def test_the_note_survives_into_the_evidence(self) -> None:
        claim = claim_from_utsname(_utsname_facts(machine="mips64"))
        assert any("byte order" in fragment for fragment in claim.evidence)

    def test_the_pinned_width_reaches_the_verdict(self) -> None:
        verdict = resolve_architecture([claim_from_utsname(_utsname_facts(machine="mips64"))])
        assert not verdict.resolved
        assert verdict.pointer_size == 8
        assert verdict.decline_reason is not None
        assert "8-byte pointers" in verdict.decline_reason


class TestAnUnmodelledPortIsDeclinedByItsOwnName:
    def test_the_claim_names_the_port_it_cannot_serve(self) -> None:
        claim = claim_from_utsname(_utsname_facts(machine="riscv64"))
        assert claim.speaks
        assert claim.arch is None
        assert claim.support is ArchSupport.UNIMPLEMENTED
        assert claim.machine == "riscv64"

    def test_the_verdict_declines_by_name(self) -> None:
        verdict = resolve_architecture([claim_from_utsname(_utsname_facts(machine="riscv64"))])
        assert verdict.support is ArchSupport.UNIMPLEMENTED
        assert verdict.decline_reason is not None
        assert "riscv64" in verdict.decline_reason


class TestTheUtsnameRungAbstainsWithAReason:
    def test_a_carve_that_never_ran_abstains(self) -> None:
        """Different from a carve that ran and found nothing, and the operator
        needs to be able to tell which happened.

        Pinned by identity: "still a silence" is not the property, since a
        carve that never ran and a carve that published nothing send an
        operator to different next steps.
        """
        claim = claim_from_utsname(None)
        assert not claim.speaks
        assert claim.abstention == _NO_UTSNAME_CARVE
        assert claim.arch is None

    def test_a_carve_that_published_no_identity_abstains_differently(self) -> None:
        """The carve ran, found nothing it could vote on, and recorded no
        reason of its own, so the rung supplies its own words."""
        silent_carve = UtsnameFacts(
            candidates=(),
            image_resident=(),
            release=None,
            version=None,
            machine=None,
            unanimous=False,
            image_anchors=(),
            init_uts_ns_name_phys=None,
            abstention=None,
            hits_truncated=False,
        )

        claim = claim_from_utsname(silent_carve)

        assert not claim.speaks
        assert claim.abstention == _NO_UTSNAME_IDENTITY

    def test_a_token_that_is_no_architecture_at_all_abstains(self) -> None:
        """The rung quotes `read_machine`'s note rather than restating it."""
        claim = claim_from_utsname(_utsname_facts(machine="notanarch"))
        assert not claim.speaks
        assert claim.abstention == read_machine("notanarch").note
        assert claim.abstention is not None
        assert "notanarch" in claim.abstention

    def test_a_reading_with_no_note_still_says_the_token_named_nothing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The fallback branch, which `read_machine`'s notes normally cover.

        Every unrecognised token gets a note, so this reaches the rung's own
        words by handing it a note-less reading -- the one case where a shared
        constant would be the whole message.
        """
        monkeypatch.setattr(
            claims,
            "read_machine",
            # The keyword mirrors `read_machine`'s own: this rung passes the
            # PAE reading it was given straight through, so a double that could
            # not accept it would only be testing itself.
            lambda machine, *, pae=None: MachineReading(
                machine=machine, arch=None, support=ArchSupport.UNKNOWN, pae=pae
            ),
        )

        claim = claim_from_utsname(_utsname_facts(machine="notanarch"))

        assert claim.abstention == _UNRECOGNISED_UTS_MACHINE


class TestTheRungsSilencesAreFiveDifferentSilences:
    """Collapsing any two of these would be invisible to a `is not None` test.

    The prose is what reaches an operator when the whole cascade declines, and
    each of the five sends them somewhere else: to the banner scanner, to
    another rung, to the escalation decision, to the carve, or to the machine
    table. `TestTheTwoOrientationSilencesAreNotTheSameSilence` makes the same
    argument for the byte-order rungs; this is that argument over the banner
    and utsname rungs, which have five constants between them rather than two.
    """

    SILENCES = (
        _NO_BANNER,
        _BANNER_NAMES_NOTHING,
        _NO_UTSNAME_CARVE,
        _NO_UTSNAME_IDENTITY,
        _UNRECOGNISED_UTS_MACHINE,
    )

    def test_no_two_of_them_are_the_same_string(self) -> None:
        assert len(set(self.SILENCES)) == len(self.SILENCES)

    @pytest.mark.parametrize("silence", SILENCES)
    def test_each_of_them_says_something(self, silence: str) -> None:
        """An empty constant is distinct from the other four and useless to
        the operator, so distinctness alone is not the whole property."""
        assert silence.strip()


class TestTheUtsnameRungIsAlwaysIdentified:
    def test_a_speaking_claim_carries_the_rung_name(self) -> None:
        assert claim_from_utsname(_utsname_facts()).rung == UTSNAME_RUNG

    def test_an_abstaining_claim_carries_it_too(self) -> None:
        assert claim_from_utsname(None).rung == UTSNAME_RUNG


# --- The two byte-order rungs -----------------------------------------------
#
# Both name no architecture at all: they pin endianness and let it filter the
# winner.  They sit two strength levels apart, and the gap is a measurement --
# 108 against 0 for BTF on the Ubuntu image, against a token_index predicate
# that scores the *wrong* order 50 to 9 on CentOS 7.

# The window builders are the shared ones in `generate_fixtures`, which
# `test_orientation` uses too: a probe fixture that is subtly wrong makes a
# big-endian test pass for the wrong reason, so it is built in one place.


class TestTheBtfOrientationRungPinsByteOrderAndNothingElse:
    """`ArchClaim`'s docstring names this probe as the canonical partial."""

    def test_it_establishes_little_endian_without_naming_an_architecture(
        self,
    ) -> None:
        claim = claim_from_btf_orientation(PROBE_FILLER + probe_btf() + PROBE_FILLER)
        assert claim.speaks
        assert claim.arch is None
        assert not claim.names_arch
        assert claim.endianness is Endianness.LITTLE
        assert claim.pointer_size is None
        assert claim.strength is ClaimStrength.STRONG

    def test_the_byteswapped_header_establishes_big_endian(self) -> None:
        """The mirror, so the test above cannot be passing for a fixed answer."""
        claim = claim_from_btf_orientation(
            PROBE_FILLER + byteswapped_btf_header(probe_btf()) + PROBE_FILLER
        )
        assert claim.endianness is Endianness.BIG

    def test_the_evidence_carries_the_counts_it_rests_on(self) -> None:
        claim = claim_from_btf_orientation(PROBE_FILLER + probe_btf() + PROBE_FILLER)
        assert any("self_consistent" in fragment for fragment in claim.evidence)

    def test_a_window_with_no_btf_abstains_rather_than_guessing(self) -> None:
        """0/0 is silence, never LITTLE.  This probe is never wrong, only
        quiet, which is what lets it run unconditionally."""
        claim = claim_from_btf_orientation(PROBE_FILLER)
        assert not claim.speaks
        assert claim.abstention is not None
        assert claim.endianness is None

    def test_no_window_at_all_abstains_for_a_different_reason(self) -> None:
        claim = claim_from_btf_orientation(None)
        assert not claim.speaks
        assert claim.abstention is not None
        assert "no window" in claim.abstention


class TestTheTokenIndexOrientationRungIsWeakByMeasurement:
    """50 against 9 in the wrong direction on CentOS 7 is why this is WEAK."""

    def test_it_establishes_little_endian_without_naming_an_architecture(
        self,
    ) -> None:
        claim = claim_from_token_index_orientation(
            PROBE_FILLER + probe_token_index("<") + PROBE_FILLER
        )
        assert claim.speaks
        assert claim.arch is None
        assert claim.endianness is Endianness.LITTLE
        assert claim.pointer_size is None
        assert claim.strength is ClaimStrength.WEAK

    def test_it_sits_two_levels_below_the_btf_probe(self) -> None:
        """Both pin the same quantity; only the strength separates them, and
        the separation is the whole argument for keeping both rungs."""
        btf = claim_from_btf_orientation(PROBE_FILLER + probe_btf() + PROBE_FILLER)
        tokens = claim_from_token_index_orientation(
            PROBE_FILLER + probe_token_index("<") + PROBE_FILLER
        )
        assert btf.endianness is tokens.endianness
        assert tokens.strength < btf.strength

    def test_a_window_with_no_table_abstains(self) -> None:
        claim = claim_from_token_index_orientation(PROBE_FILLER)
        assert not claim.speaks
        assert claim.abstention is not None
        assert claim.endianness is None

    def test_no_window_at_all_abstains(self) -> None:
        claim = claim_from_token_index_orientation(None)
        assert not claim.speaks
        assert claim.abstention is not None


class TestTheTwoOrientationSilencesAreNotTheSameSilence:
    """This prose is what reaches an operator when the whole cascade declines.

    "No window was handed over" is a report about the scanner: it located no
    region worth probing, so nothing was read.  "The window was read and the
    orders did not separate" is a report about the bytes, and sends the
    operator to another rung.  Collapsing the two would send someone to fix a
    scanner that had run correctly.
    """

    @pytest.mark.parametrize(
        "constructor",
        [claim_from_btf_orientation, claim_from_token_index_orientation],
    )
    def test_a_probed_window_does_not_claim_it_was_never_handed_one(
        self, constructor: Callable[[bytes | None], ArchClaim]
    ) -> None:
        no_window = constructor(None)
        probed = constructor(PROBE_FILLER)

        assert no_window.abstention is not None
        assert probed.abstention is not None
        assert probed.abstention != no_window.abstention
        assert "no window was handed" in no_window.abstention
        assert "no window was handed" not in probed.abstention

    def test_a_reading_with_no_note_still_says_the_window_was_read(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The fallback branch, which the probes' own notes normally cover.

        Both probes always attach a note when they decline, so this reaches the
        default by handing the constructor a note-less reading -- the one case
        where the wrong constant used to be the whole message.
        """
        monkeypatch.setattr(
            claims,
            "read_btf_orientation",
            lambda window: OrientationReading(endianness=None, little=0, big=0),
        )

        claim = claim_from_btf_orientation(PROBE_FILLER)

        assert claim.abstention is not None
        assert "no window was handed" not in claim.abstention
        assert "read its window" in claim.abstention


class TestTheOrientationRungsAreAlwaysIdentified:
    @pytest.mark.parametrize(
        ("constructor", "rung"),
        [
            (claim_from_btf_orientation, BTF_ORIENTATION_RUNG),
            (claim_from_token_index_orientation, TOKEN_INDEX_RUNG),
        ],
    )
    def test_a_speaking_claim_carries_the_rung_name(
        self, constructor: Callable[[bytes | None], ArchClaim], rung: str
    ) -> None:
        window = PROBE_FILLER + probe_btf() + probe_token_index("<") + PROBE_FILLER
        claim = constructor(window)
        assert claim.speaks
        assert claim.rung == rung

    @pytest.mark.parametrize(
        ("constructor", "rung"),
        [
            (claim_from_btf_orientation, BTF_ORIENTATION_RUNG),
            (claim_from_token_index_orientation, TOKEN_INDEX_RUNG),
        ],
    )
    def test_an_abstaining_claim_carries_it_too(
        self, constructor: Callable[[bytes | None], ArchClaim], rung: str
    ) -> None:
        claim = constructor(None)
        assert not claim.speaks
        assert claim.rung == rung


# --- Defect A12: what `ArchClaim.machine` means ------------------------------


class TestTheMachineFieldIsAUnameSpellingAndNeverAComparisonKey:
    """The two rungs that populate it differ in *availability*, not in meaning.

    utsname always has a `uname -m` token because reading that field is what it
    does; the config rung has one only where it can defend a `uname -m`
    spelling.  Comparing the two would be comparing "has a token" against "has
    an architecture", which is why `arch` is the key that compares.
    """

    def test_the_utsname_rung_populates_it_on_a_resolved_verdict(self) -> None:
        """The first rung that does.  A consumer must not read "no token" as
        "unknown architecture", because until now there was never a token."""
        verdict = resolve_architecture([claim_from_utsname(_utsname_facts())])
        assert verdict.resolved
        assert verdict.machine == "x86_64"

    def test_the_config_rung_leaves_it_empty_on_a_resolved_verdict(self) -> None:
        verdict = resolve_architecture([_config_claim(_X86_64_CONFIG)])
        assert verdict.resolved
        assert verdict.machine is None

    def test_the_elf_rung_leaves_it_empty_too(self, tmp_path: Path) -> None:
        claim, _ = _claim_for(tmp_path, _elf_core(machine=EM_X86_64))
        assert claim.names_arch
        assert claim.machine is None

    def test_two_rungs_agreeing_on_an_architecture_may_disagree_on_the_token(
        self,
    ) -> None:
        """The same machine, one token, one None -- so equality on `machine`
        would report a disagreement that does not exist."""
        utsname = claim_from_utsname(_utsname_facts())
        config = _config_claim(_X86_64_CONFIG)
        assert utsname.arch is config.arch
        assert utsname.machine != config.machine

    def test_the_verdict_records_no_conflict_between_them(self) -> None:
        """`_contradicts` asks about architecture, byte order and width; it
        does not ask about tokens, and this pins that it must not start."""
        verdict = resolve_architecture(
            [claim_from_utsname(_utsname_facts()), _config_claim(_X86_64_CONFIG)]
        )
        assert verdict.arch is X86_64
        assert verdict.conflicts == ()


# --- The rungs combined ------------------------------------------------------


class TestTheCascadeCombinesTheseRungs:
    """One test per shape the four new rungs make possible together."""

    def test_a_weak_only_winner_escalates_because_the_banner_cannot_settle_it(
        self,
    ) -> None:
        """The first live exercise of `needs_escalation`'s WEAK-only branch.

        A build-host-only banner is the case no reading of the banner can fix.
        A kernel built for a target other than its build host carries bytes
        indistinguishable from a native build of that host's architecture, so
        the rung that names x86-64 here is right about the machine and unable
        to be either right or wrong about the kernel.  It resolves, because a
        lead is worth having, and it must still escalate to a rung that opens
        the dump -- which is what the expensive tier is for.
        """
        verdict = resolve_architecture(
            [
                claim_from_banner(CROSS_BUILT_GENERIC_ON_AMD64_BANNER),
                claim_from_btf_orientation(None),
            ]
        )
        assert verdict.resolved
        assert verdict.arch is X86_64
        assert needs_escalation(verdict)

    def test_an_anchored_banner_with_an_agreeing_orientation_stops(self) -> None:
        """An endianness-only claim *filters* rather than competes: it backs no
        architecture, so it never appears in `agreeing`, and it does not stop
        the anchored banner from ending the cascade."""
        verdict = resolve_architecture(
            [
                claim_from_banner(_AARCH64_BANNER),
                claim_from_btf_orientation(PROBE_FILLER + probe_btf() + PROBE_FILLER),
            ]
        )
        assert verdict.arch is AARCH64
        assert verdict.agreeing == (BANNER_RUNG,)
        assert verdict.endianness is Endianness.LITTLE
        assert verdict.conflicts == ()
        assert not needs_escalation(verdict)

    def test_a_contradicting_orientation_is_recorded_and_escalates(self) -> None:
        """The partial cannot win -- it names no architecture -- but a byte
        order that contradicts the winner is exactly the shape a wrong answer
        takes, so it must be visible and it must escalate."""
        verdict = resolve_architecture(
            [
                claim_from_banner(_AARCH64_BANNER),
                claim_from_btf_orientation(
                    PROBE_FILLER + byteswapped_btf_header(probe_btf()) + PROBE_FILLER
                ),
            ]
        )
        assert verdict.arch is AARCH64
        assert verdict.conflicts
        assert BTF_ORIENTATION_RUNG in verdict.conflicts[0].detail
        assert needs_escalation(verdict)

    def test_the_utsname_rung_outranks_the_banner_it_contradicts(self) -> None:
        """DECISIVE over MODERATE, with the disagreement kept in the verdict."""
        verdict = resolve_architecture(
            [
                claim_from_banner(_X86_64_BANNER),
                claim_from_utsname(_utsname_facts(machine="aarch64")),
            ]
        )
        assert verdict.arch is AARCH64
        assert verdict.agreeing == (UTSNAME_RUNG,)
        assert verdict.conflicts[0].resolved_to == UTSNAME_RUNG
        assert BANNER_RUNG in verdict.conflicts[0].detail

    def test_a_mips_partial_and_a_byte_order_rung_still_do_not_resolve(
        self,
    ) -> None:
        """The pair a big-endian MIPS image would produce.  Between them they
        establish the width and the order and name no architecture, and the
        refusal says so rather than saying nothing.

        The planted table is byte-swapped, so the byte order the verdict reports
        is the big-endian one this docstring describes.  It used to be a
        little-endian window, which made the test true of a different image
        from the one it named.
        """
        verdict = resolve_architecture(
            [
                claim_from_utsname(_utsname_facts(machine="mips")),
                claim_from_token_index_orientation(
                    PROBE_FILLER + probe_token_index(">") + PROBE_FILLER
                ),
            ]
        )
        assert not verdict.resolved
        assert verdict.pointer_size == 4
        assert verdict.endianness is Endianness.BIG
        assert needs_escalation(verdict)

    def test_a_big_endian_mips_image_never_resolves_to_a_little_endian_arch(
        self,
    ) -> None:
        """The defect this rung's MIPS filter exists to prevent, end to end.

        A big-endian MIPS64 image whose utsname rung correctly withholds the
        byte order, whose BTF probe finds no BTF and whose ``token_index`` probe
        finds no table.  The banner is the only rung with anything to say, and
        `read_banner_arch` answers `MIPS64`, which is little-endian.  Published
        as an architecture that would resolve the cascade to a little-endian
        definition with no conflict recorded and no escalation asked for -- an
        answer indistinguishable from a measured one, on an image where every
        subsequent read would be byte-swapped.
        """
        verdict = resolve_architecture(
            [
                claim_from_banner(_MIPS64_BANNER),
                claim_from_utsname(_utsname_facts(machine="mips64")),
                claim_from_btf_orientation(PROBE_FILLER),
                claim_from_token_index_orientation(PROBE_FILLER),
            ]
        )

        assert not verdict.resolved
        assert verdict.arch is None
        assert verdict.endianness is None
        assert verdict.decline_reason is not None

    def test_the_declined_mips_verdict_still_carries_the_width_both_rungs_read(
        self,
    ) -> None:
        """Declining is not discarding.  Both MIPS rungs publish partials, so
        the refusal names the pointer width even though it names no
        architecture -- which is the whole reason the banner rung withholds half
        an answer instead of abstaining outright."""
        verdict = resolve_architecture(
            [
                claim_from_banner(_MIPS64_BANNER),
                claim_from_utsname(_utsname_facts(machine="mips64")),
            ]
        )

        assert not verdict.resolved
        assert verdict.pointer_size == 8
        assert needs_escalation(verdict)


class TestTheMultiWindowOrientationRungsReadEveryWindowTheyAreGiven:
    """Several windows exist because a physical-range gap splits one.

    `base.banner_local_regions` refuses to build a window across such a gap --
    `MemoryDump.read` splices over it in silence -- so the cheap tier hands
    these rungs a list rather than a buffer. The rung and its strength do not
    change; what changes is that the counts are summed and that the claim says
    how much was read.
    """

    def test_two_windows_speak_together_at_the_same_strength(self) -> None:
        claim = claim_from_btf_orientation_windows(
            [PROBE_FILLER + probe_btf(), PROBE_FILLER + probe_btf()]
        )

        assert claim.speaks
        assert claim.rung == BTF_ORIENTATION_RUNG
        assert claim.strength is ClaimStrength.STRONG
        assert claim.endianness is Endianness.LITTLE
        assert claim.arch is None
        assert claim.pointer_size is None

    def test_windows_disagreeing_abstain_rather_than_voting(self) -> None:
        """A 1-against-1 *disagreement* reaching the rung, not two silent windows.

        ``not speaks``, ``abstention is not None`` and ``endianness is None``
        are all satisfied by two windows holding no BTF whatsoever -- a
        0-against-0 reading in which the exclusivity rule never ran. So the
        per-window counts are asserted before the claim is built, and the
        abstention is pinned to the ambiguity prose rather than merely to being
        non-None. Those two facts are what separate a declined disagreement
        from silence, and this test's name promises the former.
        """
        windows = [
            PROBE_FILLER + probe_btf(),
            PROBE_FILLER + byteswapped_btf_header(probe_btf()),
        ]
        reads_little, reads_big = (read_btf_orientation(window) for window in windows)
        assert (reads_little.little, reads_little.big) == (1, 0)
        assert (reads_big.little, reads_big.big) == (0, 1)

        claim = claim_from_btf_orientation_windows(windows)

        assert not claim.speaks
        assert claim.endianness is None
        assert claim.abstention is not None
        assert "self-consistent under both byte orders" in claim.abstention
        assert "once the counts are summed" in claim.abstention
        assert claim.abstention != _NO_STRUCTURE_IN_ANY_WINDOW

    def test_windows_that_hold_nothing_are_a_different_silence(self) -> None:
        """The finding the test above must not be mistaken for.

        Two windows with no BTF in them also abstain, and the rung has to say
        so in its own words: this one sends an operator to another rung, while
        the ambiguity prose tells them the probe read structures and could not
        separate the orders.
        """
        claim = claim_from_btf_orientation_windows([PROBE_FILLER, PROBE_FILLER])

        assert not claim.speaks
        assert claim.endianness is None
        assert claim.abstention == _NO_STRUCTURE_IN_ANY_WINDOW

    def test_no_window_at_all_abstains_saying_nothing_was_read(self) -> None:
        claim = claim_from_btf_orientation_windows([])

        assert not claim.speaks
        assert claim.abstention is not None
        # Not merely "no window": three different production strings open that
        # way, and this rung must give the one meaning nothing was *read*.
        assert "no window was probed" in claim.abstention

    def test_the_token_index_wrapper_stays_weak(self) -> None:
        """Summing more windows raises both counts. More evidence for a
        predicate known to fire both ways is more of the same evidence."""
        claim = claim_from_token_index_orientation_windows(
            [
                PROBE_FILLER + probe_token_index("<") + PROBE_FILLER,
                PROBE_FILLER + probe_token_index("<") + PROBE_FILLER,
            ]
        )

        assert claim.speaks
        assert claim.rung == TOKEN_INDEX_RUNG
        assert claim.strength is ClaimStrength.WEAK
        assert claim.endianness is Endianness.LITTLE

    def test_the_single_window_rungs_are_untouched(self) -> None:
        """The multi-window shape is an addition, not a replacement.

        `evidence` is compared too, not only the verdict fields: the tempting
        unification is to make the single-window rung call the multi-window one
        with a list of one, and what that would silently change is the evidence
        -- three accounting fragments appended to every single-window claim.
        """
        window = PROBE_FILLER + probe_btf() + PROBE_FILLER
        single = claim_from_btf_orientation(window)
        multi = claim_from_btf_orientation_windows([window])

        assert single.rung == multi.rung
        assert single.strength is multi.strength
        assert single.endianness is multi.endianness
        assert "orientation.windows_probed=1" not in single.evidence

    def test_the_two_silences_keep_their_own_prose(self) -> None:
        """The other half of the same guard, on the abstaining branch.

        A `None` window and an empty list are near-identical findings with
        deliberately different operator-facing text, and that difference is
        what a unification would erase.
        """
        single = claim_from_btf_orientation(None)
        multi = claim_from_btf_orientation_windows([])

        assert single.abstention is not None
        assert multi.abstention is not None
        assert single.abstention != multi.abstention


class TestTheMultiWindowRungsPublishWhatTheyRead:
    """No silent caps: a claim must say how much of the image it looked at.

    A graduated top-1 -> top-3 -> all-hints escalation is the caller's policy,
    and it arrives later. These fragments are what make its decision legible
    when it does, which is why they are recorded even on the branch where the
    probe established nothing.
    """

    def test_a_speaking_claim_reports_windows_and_bytes(self) -> None:
        windows = [PROBE_FILLER + probe_btf(), PROBE_FILLER + probe_btf()]

        claim = claim_from_btf_orientation_windows(windows)

        assert "orientation.windows_probed=2" in claim.evidence
        total = sum(len(window) for window in windows)
        assert f"orientation.window_bytes={total}" in claim.evidence

    def test_a_speaking_claim_keeps_the_per_window_counts_too(self) -> None:
        claim = claim_from_btf_orientation_windows([PROBE_FILLER + probe_btf(), PROBE_FILLER])

        assert any(f.startswith("w0.btf.") for f in claim.evidence)
        assert any(f.startswith("w1.btf.") for f in claim.evidence)

    def test_the_accounting_survives_an_abstention(self) -> None:
        """`_silent` carries no evidence, and the accounting is worth most on
        exactly that branch."""
        claim = claim_from_btf_orientation_windows([PROBE_FILLER, PROBE_FILLER])

        assert not claim.speaks
        assert "orientation.windows_probed=2" in claim.evidence
        assert f"orientation.window_bytes={2 * len(PROBE_FILLER)}" in claim.evidence

    def test_hints_used_out_of_offered_is_recorded(self) -> None:
        claim = claim_from_token_index_orientation_windows(
            [PROBE_FILLER + probe_token_index("<")],
            hints=HintAccounting(used=1, offered=4),
        )

        assert "orientation.hints=1/4" in claim.evidence

    def test_a_half_stated_count_cannot_be_expressed(self) -> None:
        """The pair is one object, so "used but not offered" has no spelling.

        Two optional integers would have let a caller state `used` alone and be
        answered ``unstated``, dropping the number it did state -- the silent
        cap the fragment exists to prevent.
        """
        with pytest.raises(TypeError):
            HintAccounting(used=1)  # type: ignore[call-arg]

    def test_unstated_hints_are_said_rather_than_omitted(self) -> None:
        """An absent fragment reads as "no hints were involved"; this one says
        the rung was not told."""
        claim = claim_from_btf_orientation_windows([PROBE_FILLER + probe_btf()])

        assert "orientation.hints=unstated" in claim.evidence

    def test_an_empty_window_list_still_accounts_for_itself(self) -> None:
        claim = claim_from_btf_orientation_windows([], hints=HintAccounting(used=0, offered=3))

        assert "orientation.windows_probed=0" in claim.evidence
        assert "orientation.window_bytes=0" in claim.evidence
        assert "orientation.hints=0/3" in claim.evidence


#: A Debian i386 release that positively states non-PAE by naming the family
#: and no variant. ``debian32-memdump3.raw`` in the corpus.
_NON_PAE_686_BANNER = (
    "Linux version 4.19.0-12-686 (debian-kernel@lists.debian.org) "
    "(gcc version 8.3.0 (Debian 8.3.0-6)) #1 SMP Debian 4.19.152-1"
)

#: A 32-bit build that sets PAE, as `kernel_config._PAE` documents it: the
#: option is guarded by ``depends on X86_32``, so this shape and the unset
#: comment are the only two a real i386 config writes.
_I386_PAE_CONFIG = """\
CONFIG_X86_32=y
CONFIG_X86=y
# CONFIG_64BIT is not set
CONFIG_X86_PAE=y
"""


class TestEveryRungCanCarryThePaeFact:
    """``CONFIG_X86_PAE`` selects between two `ArchDefinition` instances.

    It is the one build option that does, which is why it travels with the
    claim rather than being re-derived downstream. Three properties are pinned
    here. The fact reaches the claim from each rung that can read it; the
    claim's `arch` stays the registry singleton, because `_contradicts` and
    `ArchVerdict.agreeing` compare it by identity; and a rung that cannot see
    the option says None rather than False, so silence is never mistaken for a
    measurement.
    """

    def test_the_banner_rung_publishes_the_flavour_reading(self) -> None:
        claim = claim_from_banner(CROSS_BUILT_I386_ON_AMD64_BANNER)
        assert claim.pae is True
        assert claim.arch is X86_32

    def test_the_banner_rung_records_the_reading_in_its_evidence(self) -> None:
        """A fact that decides which instance translates addresses has to be
        auditable, not merely carried."""
        claim = claim_from_banner(CROSS_BUILT_I386_ON_AMD64_BANNER)
        assert "banner.pae=True" in claim.evidence

    def test_a_non_pae_flavour_states_false_rather_than_nothing(self) -> None:
        """False is a Debian i386 kernel positively read as non-PAE; None is a
        banner that said nothing. `ArchVerdict.pae` ranks the two differently."""
        claim = claim_from_banner(_NON_PAE_686_BANNER)
        assert claim.pae is False
        assert "banner.pae=False" in claim.evidence

    @pytest.mark.parametrize(
        "banner",
        [
            "Linux version 6.5.0-41-generic (x86_64-linux-gnu-gcc-12) #1 SMP",
            "Linux version 6.8.0-106-generic (aarch64-linux-gnu-gcc-13) #1 SMP",
        ],
    )
    def test_a_banner_stating_no_flavour_leaves_the_fact_open(self, banner: str) -> None:
        """And leaves the evidence exactly as it was, so no non-IA-32 row moves."""
        claim = claim_from_banner(banner)
        assert claim.pae is None
        assert not any("banner.pae" in fragment for fragment in claim.evidence)

    def test_the_config_rung_publishes_the_option_it_read(self) -> None:
        """The strongest witness: this rung reads ``CONFIG_X86_PAE`` itself,
        where the banner rung reads a distro naming convention."""
        claim = _config_claim(_I386_PAE_CONFIG)
        assert claim.pae is True
        assert claim.strength is ClaimStrength.STRONG
        assert claim.arch is X86_32
        assert "CONFIG_X86_PAE=y" in claim.evidence

    def test_the_utsname_rung_carries_what_it_is_told(self) -> None:
        """``UTS_MACHINE`` is a CPU family and never a paging mode, so this
        DECISIVE rung can only be *given* the fact -- and it must be able to
        hold it, because it is the rung that wins."""
        facts = _utsname_facts(machine="i686")
        assert claim_from_utsname(facts).pae is None
        assert claim_from_utsname(facts, pae=True).pae is True

    def test_the_utsname_rung_still_names_the_singleton(self) -> None:
        """The claim carries the fact beside its architecture and never *in*
        it: `_contradicts` compares `arch` by identity, so a rung publishing
        the PAE instance would read as disagreeing with every rung that cannot
        see PAE."""
        claim = claim_from_utsname(_utsname_facts(machine="i686"), pae=True)
        assert claim.arch is X86_32
        assert claim.arch is not X86_32_PAE

    def test_a_decisive_token_binds_the_pae_instance_via_the_verdict(self) -> None:
        """The defect this closes, end to end through the combiner.

        The utsname rung wins on strength and cannot see PAE; the config rung
        can and does not win. Only an aggregation over the claims reaches the
        right instance, and `discovery_wave._discovery_wave` applies it at the one
        point an architecture stops being evidence and starts translating.
        """
        verdict = resolve_architecture(
            [_config_claim(_I386_PAE_CONFIG), claim_from_utsname(_utsname_facts(machine="i686"))]
        )
        assert verdict.arch is X86_32
        assert verdict.pae is True

    def test_the_two_rungs_are_not_recorded_as_disagreeing(self) -> None:
        """A rung silent on PAE is silent because its field cannot carry the
        fact. Publishing the PAE instance as the claim's `arch` would read as
        dissent here and empty the winner's `agreeing` list."""
        verdict = resolve_architecture(
            [_config_claim(_I386_PAE_CONFIG), claim_from_utsname(_utsname_facts(machine="i686"))]
        )
        assert verdict.conflicts == ()
        assert set(verdict.agreeing) == {KERNEL_CONFIG_RUNG, UTSNAME_RUNG}
