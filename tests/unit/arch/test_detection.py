"""Tests for architecture auto-detection from banner strings and dump headers."""

from __future__ import annotations

import struct
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.claims import claim_from_banner
from pakunoda.arch.detection import (
    _BANNER_RULES,
    _X86_32_PAE_FLAVOUR_SUFFIXES,
    DEBIAN_X86_32_FLAVOURS,
    RELEASE_FLAVOUR_ARCHITECTURES,
    _BannerFacts,
    _BannerRule,
    _first_reading,
    _has_x86_32_target_triple,
    _is_debian_x86_32_release,
    _is_x86_32_release,
    _mentions_x86_32_token,
    _release_flavour_arch,
    _release_flavour_pae,
    detect_android_gki,
    detect_arch_from_banner,
    detect_arch_from_dump_header,
    extract_release,
    read_banner_arch,
)
from pakunoda.arch.evidence import needs_escalation, resolve_architecture
from pakunoda.arch.registry import (
    AARCH64,
    ARM32,
    ARM32BE,
    MIPS32,
    MIPS32BE,
    MIPS64,
    MIPS64BE,
    X86_32,
    X86_64,
    get_arch,
)
from tests.unit.arch.banners import (
    CROSS_BUILT_GENERIC_ON_AMD64_BANNER,
    CROSS_BUILT_I386_ON_AMD64_BANNER,
)

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition

# ── helpers ──────────────────────────────────────────────────────────


def _write_temp_header(data: bytes) -> Path:
    """Write binary data to a temp file and return its path."""
    with tempfile.NamedTemporaryFile(delete=False, suffix=".dump") as f:
        f.write(data)
    return Path(f.name)


def _make_elf_header(
    ei_class: int,
    ei_data: int,
    e_machine: int,
) -> bytes:
    """Build a minimal 64-byte ELF header for arch detection."""
    endian = "<" if ei_data == 1 else ">"
    header = bytearray(64)
    header[0:4] = b"\x7fELF"
    header[4] = ei_class
    header[5] = ei_data
    header[6] = 1  # EV_CURRENT
    struct.pack_into(f"{endian}H", header, 18, e_machine)
    return bytes(header)


# ── detect_arch_from_banner ──────────────────────────────────────────


class TestDetectArchFromBanner:
    """Test banner-based architecture detection."""

    def test_x86_64_compiler_triple(self) -> None:
        banner = (
            "Linux version 6.14.0-37-generic "
            "(buildd@lcy02-amd64-116) "
            "(x86_64-linux-gnu-gcc-14 (Ubuntu 14.2.0-16ubuntu1) 14.2.0) "
            "#37-Ubuntu SMP PREEMPT_DYNAMIC"
        )
        assert detect_arch_from_banner(banner) is X86_64

    def test_x86_64_dash_notation(self) -> None:
        banner = "Linux version 6.1.0 (gcc) x86-64"
        assert detect_arch_from_banner(banner) is X86_64

    def test_amd64_release_flavour(self) -> None:
        """``cloud-amd64`` is a release flavour, so the anchored rule reads it.

        Named for the flavour and not for the ``amd64`` substring rule, which
        never runs on this banner: the release names the architecture outright.
        """
        banner = (
            "Linux version 5.10.0-39-cloud-amd64 "
            "(debian-kernel@lists.debian.org)"
        )
        assert detect_arch_from_banner(banner) is X86_64

    def test_aarch64_triple(self) -> None:
        banner = (
            "Linux version 6.8.0-106-generic "
            "(aarch64-linux-gnu-gcc-13) "
            "#106-Ubuntu SMP PREEMPT_DYNAMIC"
        )
        assert detect_arch_from_banner(banner) is AARCH64

    def test_arm64_keyword(self) -> None:
        banner = "Linux version 5.15.0-arm64 (gcc)"
        assert detect_arch_from_banner(banner) is AARCH64

    def test_aarch64_wins_over_amd64(self) -> None:
        """When both aarch64 and amd64 appear, aarch64 wins: it is anchored."""
        banner = (
            "Linux version 6.8.0-106-generic (buildd@bos03-amd64-013) "
            "(aarch64-linux-gnu-gcc-13) #106-Ubuntu"
        )
        assert detect_arch_from_banner(banner) is AARCH64

    def test_mips64(self) -> None:
        banner = "Linux version 5.4.0 (mips64-linux-gnu-gcc)"
        assert detect_arch_from_banner(banner) is MIPS64

    def test_i386(self) -> None:
        banner = "Linux version 4.19.0 (i386-linux-gnu-gcc)"
        assert detect_arch_from_banner(banner) is X86_32

    def test_i686(self) -> None:
        """An RPM-style release names its architecture, as ".x86_64" does."""
        banner = (
            "Linux version 2.6.18-1.2798.fc6.i686 "
            "(brewbuilder@hs20-bc1-7.build.redhat.com) "
            "(gcc version 4.1.1 20061011 (Red Hat 4.1.1-30)) #1 SMP"
        )
        assert detect_arch_from_banner(banner) is X86_32

    @pytest.mark.parametrize(
        "triple",
        ["i686-linux-gnu", "i686-pc-linux-gnu", "i686-unknown-linux-gnu",
         "i386-linux-gnu", "i386-pc-linux-gnu", "i486-linux-gnu"],
    )
    def test_compiler_target_triple_is_x86_32(self, triple: str) -> None:
        """A target triple is genuine 32-bit evidence wherever it appears."""
        banner = f"Linux version 4.15.0-212-generic (builder@host) ({triple}-gcc) #1"
        assert detect_arch_from_banner(banner) is X86_32

    @pytest.mark.parametrize(
        "release",
        ["2.6.18-1.2798.fc6.i686", "2.6.9-89.el4.i686", "2.4.21-4.el3.i386"],
    )
    def test_rpm_style_release_is_x86_32(self, release: str) -> None:
        banner = f"Linux version {release} (mockbuild@builder) (gcc version 3.4.6) #1"
        assert detect_arch_from_banner(banner) is X86_32

    def test_i686_in_build_host_alone_declines(self) -> None:
        """A hostname is not an architecture, and nothing else decides it."""
        banner = (
            "Linux version 4.15.0-212-generic (buildd@i686-builder-03) "
            "(gcc version 4.6.86 686) #1 SMP"
        )
        assert detect_arch_from_banner(banner) is None

    def test_bare_i686_token_declines(self) -> None:
        """An unanchored token could be a hostname; declining beats guessing."""
        banner = "Linux version 4.15.0 (gcc) i686"
        assert detect_arch_from_banner(banner) is None

    def test_i686_host_does_not_reach_arm_fallback(self) -> None:
        """Declining preempts the fallbacks; they cannot answer this either."""
        banner = "Linux version 4.15.0-212-generic (buildd@i686-arm-builder) #1"
        assert detect_arch_from_banner(banner) is None

    def test_i686_host_with_debian_flavour_release_still_x86_32(self) -> None:
        """A noisy hostname must not suppress the anchored release rule."""
        banner = (
            "Linux version 2.6.26-2-686 (Debian 2.6.26-26lenny1) "
            "(dannf@i686-builder-03) (gcc version 4.1.3) #1 SMP"
        )
        assert detect_arch_from_banner(banner) is X86_32

    def test_i686_host_on_x86_64_kernel_still_x86_64(self) -> None:
        """An anchored 64-bit triple outranks a 32-bit token in a hostname.

        Both are anchored rules and ``x86_64`` is the more specific, so it is
        tried first.  This is specificity within the anchored class, not a
        blanket precedence of 64-bit rules: an anchored 32-bit rule beats the
        unanchored ``amd64`` one, which is what A14 fixed.
        """
        banner = (
            "Linux version 6.5.0-41-generic (buildd@i686-builder-03) "
            "(x86_64-linux-gnu-gcc-12) #41-Ubuntu SMP"
        )
        assert detect_arch_from_banner(banner) is X86_64

    def test_debian_686_flavour_release(self) -> None:
        """Debian names 32-bit x86 kernels by CPU family, never 'i386'."""
        banner = (
            "Linux version 2.6.26-2-686 (Debian 2.6.26-26lenny1) "
            "(dannf@debian.org) (gcc version 4.1.3 20080704 (prerelease) "
            "(Debian 4.1.2-25)) #1 SMP Thu Nov 25 01:53:57 UTC 2010"
        )
        assert detect_arch_from_banner(banner) is X86_32

    def test_debian_686_pae_flavour_release(self) -> None:
        banner = (
            "Linux version 3.2.0-4-686-pae "
            "(debian-kernel@lists.debian.org) (gcc version 4.6.3) #1 SMP"
        )
        assert detect_arch_from_banner(banner) is X86_32

    def test_debian_486_flavour_release(self) -> None:
        banner = "Linux version 2.6.32-5-486 (Debian 2.6.32-48squeeze1) #1"
        assert detect_arch_from_banner(banner) is X86_32

    def test_debian_586_flavour_release(self) -> None:
        banner = "Linux version 2.6.32-5-586 (Debian 2.6.32-48squeeze1) #1"
        assert detect_arch_from_banner(banner) is X86_32

    def test_686_in_build_host_is_not_x86_32(self) -> None:
        """'686' outside the release token must not decide the architecture."""
        banner = (
            "Linux version 6.5.0-41-generic (buildd@i686-builder-03) "
            "(x86_64-linux-gnu-gcc-12 (Ubuntu 12.3.0-1ubuntu1) 12.3.0) "
            "#41-Ubuntu SMP PREEMPT_DYNAMIC"
        )
        assert detect_arch_from_banner(banner) is X86_64

    def test_686_in_gcc_version_is_not_x86_32(self) -> None:
        """A '686' inside a version string is in no position that anchors.

        It is not a release component, so `release-flavour` cannot see it.  The
        x86-64 answer here comes from the unanchored ``amd64`` build host and is
        marked WEAK accordingly -- pinned in
        `TestAnUnanchoredRuleIsMarkedUnanchored`.
        """
        banner = (
            "Linux version 5.4.0-216-generic (buildd@lcy02-amd64-014) "
            "(gcc version 4.6.86 686) #236-Ubuntu SMP"
        )
        assert detect_arch_from_banner(banner) is X86_64

    def test_686_outside_release_without_arch_token_stays_none(self) -> None:
        """With no arch token at all, a stray '686' still yields no guess."""
        banner = "Linux version 5.4.0-216-generic (builder@host) 686 #236"
        assert detect_arch_from_banner(banner) is None

    def test_debian_amd64_release_still_x86_64(self) -> None:
        """An amd64 flavour is read by the same anchored rule as a 686 one.

        The answer is unchanged, but the route is not.  ``amd64`` occupies a
        whole release component here, so the anchored `release-flavour` rule
        reaches it and the unanchored substring never gets a turn.
        """
        banner = (
            "Linux version 3.16.0-4-amd64 (debian-kernel@lists.debian.org) "
            "(gcc version 4.8.4 (Debian 4.8.4-1)) #1 SMP Debian 3.16.7"
        )
        assert detect_arch_from_banner(banner) is X86_64

    def test_debian_arm64_release_still_aarch64(self) -> None:
        """An arm64 flavour must not be dragged into an IA-32 rule."""
        banner = (
            "Linux version 6.1.0-44-cloud-arm64 "
            "(debian-kernel@lists.debian.org) (gcc-12) #1 SMP Debian"
        )
        assert detect_arch_from_banner(banner) is AARCH64

    def test_ubuntu_generic_release_stays_ambiguous(self) -> None:
        """Ubuntu names 32- and 64-bit kernels alike; do not guess."""
        banner = "Linux version 4.15.0-213-generic (builder@host) #224 SMP"
        assert detect_arch_from_banner(banner) is None

    def test_arm32_keyword(self) -> None:
        banner = "Linux version 5.10.0 (arm-linux-gnueabihf-gcc)"
        assert detect_arch_from_banner(banner) is ARM32

    def test_arm32_not_arm64(self) -> None:
        """'arm' without '64' should match ARM32, not AARCH64."""
        banner = "Linux version 5.4.0 (armv7l-linux-gnueabi-gcc)"
        assert detect_arch_from_banner(banner) is ARM32

    def test_mips32(self) -> None:
        banner = "Linux version 4.14.0 (mips-linux-gnu-gcc)"
        assert detect_arch_from_banner(banner) is MIPS32

    def test_intel_64_fallback(self) -> None:
        """'intel' + '64' fallback pattern."""
        banner = "Linux version 6.0.0 compiled for Intel 64-bit"
        assert detect_arch_from_banner(banner) is X86_64

    def test_unknown_returns_none(self) -> None:
        banner = "Linux version 6.1.0 (gcc) riscv64-linux-gnu"
        # 'riscv64' is not matched by any pattern
        assert detect_arch_from_banner(banner) is None

    def test_empty_banner_returns_none(self) -> None:
        assert detect_arch_from_banner("") is None

    def test_case_insensitive(self) -> None:
        banner = "Linux version 6.1.0 X86_64-LINUX-GNU-GCC"
        assert detect_arch_from_banner(banner) is X86_64


# ── detect_arch_from_dump_header ─────────────────────────────────────


class TestDetectArchFromDumpHeader:
    """Test architecture detection from ELF and binary headers."""

    def test_elf_x86_64(self) -> None:
        data = _make_elf_header(ei_class=2, ei_data=1, e_machine=62)
        path = _write_temp_header(data)
        try:
            assert detect_arch_from_dump_header(path) is X86_64
        finally:
            path.unlink()

    def test_elf_aarch64(self) -> None:
        data = _make_elf_header(ei_class=2, ei_data=1, e_machine=183)
        path = _write_temp_header(data)
        try:
            assert detect_arch_from_dump_header(path) is AARCH64
        finally:
            path.unlink()

    def test_elf_i386(self) -> None:
        data = _make_elf_header(ei_class=1, ei_data=1, e_machine=3)
        path = _write_temp_header(data)
        try:
            assert detect_arch_from_dump_header(path) is X86_32
        finally:
            path.unlink()

    def test_elf_arm_le(self) -> None:
        data = _make_elf_header(ei_class=1, ei_data=1, e_machine=40)
        path = _write_temp_header(data)
        try:
            assert detect_arch_from_dump_header(path) is ARM32
        finally:
            path.unlink()

    def test_elf_arm_be(self) -> None:
        data = _make_elf_header(ei_class=1, ei_data=2, e_machine=40)
        path = _write_temp_header(data)
        try:
            assert detect_arch_from_dump_header(path) is ARM32BE
        finally:
            path.unlink()

    def test_elf_mips32_le(self) -> None:
        data = _make_elf_header(ei_class=1, ei_data=1, e_machine=8)
        path = _write_temp_header(data)
        try:
            assert detect_arch_from_dump_header(path) is MIPS32
        finally:
            path.unlink()

    def test_elf_mips32_be(self) -> None:
        data = _make_elf_header(ei_class=1, ei_data=2, e_machine=8)
        path = _write_temp_header(data)
        try:
            assert detect_arch_from_dump_header(path) is MIPS32BE
        finally:
            path.unlink()

    def test_elf_mips64_le(self) -> None:
        data = _make_elf_header(ei_class=2, ei_data=1, e_machine=8)
        path = _write_temp_header(data)
        try:
            assert detect_arch_from_dump_header(path) is MIPS64
        finally:
            path.unlink()

    def test_elf_mips64_be(self) -> None:
        data = _make_elf_header(ei_class=2, ei_data=2, e_machine=8)
        path = _write_temp_header(data)
        try:
            assert detect_arch_from_dump_header(path) is MIPS64BE
        finally:
            path.unlink()

    def test_elf_unknown_machine(self) -> None:
        """Unrecognized e_machine returns None."""
        data = _make_elf_header(ei_class=2, ei_data=1, e_machine=999)
        path = _write_temp_header(data)
        try:
            assert detect_arch_from_dump_header(path) is None
        finally:
            path.unlink()

    def test_arm64_kernel_image_magic(self) -> None:
        """ARM64 kernel image has 'ARM\\x64' at offset 56."""
        data = bytearray(64)
        data[56:60] = b"ARM\x64"
        path = _write_temp_header(bytes(data))
        try:
            assert detect_arch_from_dump_header(path) is AARCH64
        finally:
            path.unlink()

    def test_too_short_returns_none(self) -> None:
        """File shorter than 64 bytes returns None."""
        data = b"\x00" * 32
        path = _write_temp_header(data)
        try:
            assert detect_arch_from_dump_header(path) is None
        finally:
            path.unlink()

    def test_nonexistent_file_returns_none(self) -> None:
        """Non-existent file returns None (OSError caught)."""
        path = Path("/tmp/nonexistent_pakunoda_header_test_xyz.dump")
        assert detect_arch_from_dump_header(path) is None

    def test_not_elf_not_arm64_returns_none(self) -> None:
        """Generic binary that is not ELF and has no ARM64 magic returns None."""
        data = b"\x00" * 64
        path = _write_temp_header(data)
        try:
            assert detect_arch_from_dump_header(path) is None
        finally:
            path.unlink()

    def test_elf_big_endian_x86_64(self) -> None:
        """Big-endian ELF with EM_X86_64 (unusual but valid)."""
        data = _make_elf_header(ei_class=2, ei_data=2, e_machine=62)
        path = _write_temp_header(data)
        try:
            assert detect_arch_from_dump_header(path) is X86_64
        finally:
            path.unlink()


# ── detect_android_gki ───────────────────────────────────────────────


class TestDetectAndroidGKI:
    """Test Android GKI detection (supplementary, extends test_arch.py)."""

    def test_android16_gki(self) -> None:
        banner = "Linux version 6.12.0-android16-1 (gcc)"
        result = detect_android_gki(banner)
        assert result is not None
        assert result["android_version"] == "16"
        assert result["gki_kernel_version"] == "6.12"

    def test_android17_gki(self) -> None:
        banner = "Linux version 6.18.0-android17-0 (gcc)"
        result = detect_android_gki(banner)
        assert result is not None
        assert result["android_version"] == "17"
        assert result["gki_kernel_version"] == "6.18"

    def test_unknown_android_version_no_gki_kernel(self) -> None:
        banner = "Linux version 5.0.0-android99-1 (gcc)"
        result = detect_android_gki(banner)
        assert result is not None
        assert result["android_version"] == "99"
        assert "gki_kernel_version" not in result

    def test_aosp_clang_compiler_detected(self) -> None:
        banner = (
            "Linux version 6.6.30-android15-8 "
            "(Android clang version 18.0.1) aarch64-linux-gnu"
        )
        result = detect_android_gki(banner)
        assert result is not None
        assert result["compiler"] == "aosp_clang"


# ── extract_release / anchored 32-bit helpers ──────────────────────


class TestExtractRelease:
    """Test release-token extraction from banner strings."""

    def test_extracts_debian_release(self) -> None:
        banner = "Linux version 2.6.26-2-686 (Debian 2.6.26-26lenny1)"
        assert extract_release(banner) == "2.6.26-2-686"

    def test_extracts_ubuntu_release(self) -> None:
        banner = "Linux version 6.14.0-37-generic (buildd@lcy02-amd64-116)"
        assert extract_release(banner) == "6.14.0-37-generic"

    def test_is_case_insensitive(self) -> None:
        assert extract_release("LINUX VERSION 5.10.0-39-amd64 (x)") == "5.10.0-39-amd64"

    def test_tolerates_extra_whitespace(self) -> None:
        assert extract_release("Linux version   4.9.0-8-686 (x)") == "4.9.0-8-686"

    def test_returns_none_without_prefix(self) -> None:
        assert extract_release("some unrelated string") is None

    def test_returns_none_for_empty_banner(self) -> None:
        assert extract_release("") is None


class TestIsDebianX8632Release:
    """The superseded IA-32-only predicate, pinned as the narrower thing it is.

    `_is_debian_x86_32_release` is no longer on any evaluation path: A19
    replaced it with `_release_flavour_arch`, which reads every architecture a
    release component can name rather than only Debian's 32-bit families.  The
    function is retained pending the owner's approval to remove it, and these
    tests describe *it* rather than the rule that ships.

    Read `test_rejects_other_flavours` with that in mind.  It asserts that
    ``3.16.0-4-amd64`` and ``6.1.0-44-cloud-arm64`` are not 32-bit flavours,
    which is all this predicate was ever asked; the live rule reads both as
    flavours and names x86-64 and AArch64 for them, asserted in
    `TestTheReleaseFlavourNamesEveryArchitectureAndNotOnlyIA32`.  The two are
    not in conflict -- they are two questions -- but nothing here should be
    read as a statement about what the reader currently does.
    """

    @pytest.mark.parametrize(
        "release",
        ["2.6.26-2-686", "3.2.0-4-686-pae", "2.6.32-5-486", "2.6.32-5-586",
         "2.6.18-6-386", "3.2.0-4-686-bigmem"],
    )
    def test_recognises_32_bit_flavours(self, release: str) -> None:
        assert _is_debian_x86_32_release(release) is True

    @pytest.mark.parametrize(
        "release",
        ["6.14.0-37-generic", "3.16.0-4-amd64", "6.1.0-44-cloud-arm64",
         "5.14.0-427.el9.x86_64", "6.8.5-301.fc40.aarch64", "686", ""],
    )
    def test_rejects_other_flavours(self, release: str) -> None:
        """Not "these name no architecture" -- only "these are not IA-32"."""
        assert _is_debian_x86_32_release(release) is False


class TestHasX8632TargetTriple:
    """Test the compiler-target-triple rule in isolation."""

    @pytest.mark.parametrize(
        "fragment",
        ["i686-linux-gnu-gcc", "(i686-pc-linux-gnu)", "i386-unknown-linux-gnu",
         "i486-linux-gnu", "i586-pc-linux-gnu-gcc-4"],
    )
    def test_recognises_target_triples(self, fragment: str) -> None:
        assert _has_x86_32_target_triple(fragment) is True

    @pytest.mark.parametrize(
        "fragment",
        ["buildd@i686-builder-03", "i686", "i686-pae", "x86_64-linux-gnu",
         "i686-arm-builder", "linux-i686", ""],
    )
    def test_rejects_non_triples(self, fragment: str) -> None:
        assert _has_x86_32_target_triple(fragment) is False


class TestIsX8632Release:
    """Test the RPM-style release-component rule in isolation."""

    @pytest.mark.parametrize(
        "release",
        ["2.6.18-1.2798.fc6.i686", "2.4.21-4.el3.i386", "2.6.9-89.el4.i586",
         "2.6.18-6-i486"],
    )
    def test_recognises_arch_components(self, release: str) -> None:
        assert _is_x86_32_release(release) is True

    @pytest.mark.parametrize(
        "release",
        ["5.14.0-427.el9.x86_64", "6.8.5-301.fc40.aarch64", "2.6.26-2-686",
         "4.15.0-212-generic", "3.10.0-1160.el7.i686x", ""],
    )
    def test_rejects_other_releases(self, release: str) -> None:
        assert _is_x86_32_release(release) is False


class TestMentionsX8632Token:
    """Test the presence probe that drives abstention."""

    @pytest.mark.parametrize(
        "banner",
        ["buildd@i686-builder-03", "i386-linux-gnu", "(gcc) i586", "xi486y"],
    )
    def test_finds_present_tokens(self, banner: str) -> None:
        assert _mentions_x86_32_token(banner) is True

    @pytest.mark.parametrize(
        "banner",
        ["Linux version 2.6.26-2-686 (Debian)", "x86_64-linux-gnu", "i786", ""],
    )
    def test_reports_absent_tokens(self, banner: str) -> None:
        assert _mentions_x86_32_token(banner) is False


# ── read_banner_arch: provenance ─────────────────────────────────────

#: Real banner shapes from the project's validation set, quoted at the length a
#: kernel actually carries them: a short fragment cannot exercise the positional
#: rules, because position is the entire question this reader answers.
UBUNTU_X86_64_BANNER = (
    "Linux version 6.5.0-41-generic (buildd@lcy02-amd64-081) "
    "(x86_64-linux-gnu-gcc-12 (Ubuntu 12.3.0-1ubuntu1~22.04) 12.3.0, "
    "GNU ld (GNU Binutils for Ubuntu) 2.38) "
    "#41~22.04.2-Ubuntu SMP PREEMPT_DYNAMIC Mon Jun 3 11:32:55 UTC 2024"
)

UBUNTU_AARCH64_BANNER = (
    "Linux version 6.8.0-106-generic (buildd@bos03-arm64-013) "
    "(aarch64-linux-gnu-gcc-13 (Ubuntu 13.3.0-6ubuntu2~24.04) 13.3.0, "
    "GNU ld (GNU Binutils for Ubuntu) 2.42) "
    "#106-Ubuntu SMP PREEMPT_DYNAMIC Thu Jul 3 09:12:03 UTC 2025"
)

CENTOS_7_BANNER = (
    "Linux version 3.10.0-1062.el7.x86_64 "
    "(mockbuild@kbuilder.bsys.centos.org) "
    "(gcc version 4.8.5 20150623 (Red Hat 4.8.5-36) (GCC) ) "
    "#1 SMP Wed Aug 7 18:08:02 UTC 2019"
)

DEBIAN_LENNY_I386_BANNER = (
    "Linux version 2.6.26-2-686 (Debian 2.6.26-26lenny1) (dannf@debian.org) "
    "(gcc version 4.1.3 20080704 (prerelease) (Debian 4.1.2-25)) "
    "#1 SMP Thu Nov 25 01:53:57 UTC 2010"
)


# The two cross-built banners this module pins the *reading* of, and
# `test_claims` pins the *claim* of, are defined once in `banners` and imported
# at the top of this file.  Their provenance lives there.


class TestAnAnchoredRuleReportsItsProvenance:
    """A rule that matched a position only an architecture can occupy."""

    @pytest.mark.parametrize(
        ("banner", "arch", "rule"),
        [
            (UBUNTU_AARCH64_BANNER, AARCH64, "aarch64"),
            (UBUNTU_X86_64_BANNER, X86_64, "x86_64"),
            (CENTOS_7_BANNER, X86_64, "x86_64"),
            ("Linux version 5.4.0 (mips64-linux-gnu-gcc)", MIPS64, "mips64"),
            (
                "Linux version 4.15.0-212-generic (builder@host) (i686-linux-gnu-gcc) #1",
                X86_32,
                "x86_32-target-triple",
            ),
            (
                "Linux version 2.6.18-1.2798.fc6.i686 (brewbuilder@hs20-bc1-7.redhat.com) "
                "(gcc version 4.1.1 20061011) #1 SMP",
                X86_32,
                "x86_32-release-component",
            ),
            (DEBIAN_LENNY_I386_BANNER, X86_32, "release-flavour"),
            (
                "Linux version 6.1.0-44-cloud-amd64 (debian-kernel@lists.debian.org) "
                "(gcc-12 (Debian 12.2.0-14)) #1 SMP PREEMPT_DYNAMIC Debian 6.1.129-1",
                X86_64,
                "release-flavour",
            ),
        ],
    )
    def test_names_the_arch_and_marks_itself_anchored(
        self, banner: str, arch: ArchDefinition, rule: str
    ) -> None:
        reading = read_banner_arch(banner)
        assert reading.arch is arch
        assert reading.anchored is True
        assert reading.rule == rule

    def test_leaves_the_note_empty_because_nothing_is_unstated(self) -> None:
        assert read_banner_arch(UBUNTU_X86_64_BANNER).note is None


class TestAnUnanchoredRuleIsMarkedUnanchored:
    """A bare substring answers, but must never end the cascade."""

    @pytest.mark.parametrize(
        ("banner", "arch", "rule"),
        [
            (CROSS_BUILT_GENERIC_ON_AMD64_BANNER, X86_64, "amd64"),
            ("Linux version 5.10.0 (arm-linux-gnueabihf-gcc)", ARM32, "arm-substring"),
            ("Linux version 4.14.0 (mips-linux-gnu-gcc)", MIPS32, "mips-substring"),
            (
                "Linux version 6.0.0 compiled for Intel 64-bit",
                X86_64,
                "intel-64-substring",
            ),
        ],
    )
    def test_names_the_arch_but_declares_the_rule_unanchored(
        self, banner: str, arch: ArchDefinition, rule: str
    ) -> None:
        reading = read_banner_arch(banner)
        assert reading.arch is arch
        assert reading.anchored is False
        assert reading.rule == rule

    def test_carries_a_note_saying_how_the_rule_is_known_to_fail(self) -> None:
        reading = read_banner_arch(CROSS_BUILT_GENERIC_ON_AMD64_BANNER)
        assert reading.note is not None
        assert "amd64" in reading.note


class TestACrossBuiltKernelIsAnsweredFromItsReleaseAndNotItsBuildHost:
    """The case the anchored-first evaluation exists for (defect A14).

    A 32-bit Debian kernel compiled on an ``amd64`` machine carries both an
    anchored flavour in its release and an unanchored package-arch token in its
    build host.  Whichever runs first decides the answer, and only one of the
    two is about the kernel.
    """

    def test_the_release_flavour_wins_over_the_amd64_build_host(self) -> None:
        """The anchored rule now runs first, so the answer is right, not weak."""
        reading = read_banner_arch(CROSS_BUILT_I386_ON_AMD64_BANNER)
        assert reading.arch is X86_32
        assert reading.rule == "release-flavour"
        assert reading.anchored is True

    def test_the_pae_variant_does_not_hide_the_flavour_behind_it(self) -> None:
        """``3.16.0-4-686-pae`` ends in ``pae``; the flavour is one earlier."""
        assert extract_release(CROSS_BUILT_I386_ON_AMD64_BANNER) == "3.16.0-4-686-pae"
        assert read_banner_arch(CROSS_BUILT_I386_ON_AMD64_BANNER).arch is X86_32

    def test_the_same_kernel_built_natively_reads_anchored(self) -> None:
        """Without the amd64 host, the release flavour decides it the same way."""
        reading = read_banner_arch(DEBIAN_LENNY_I386_BANNER)
        assert reading.arch is X86_32
        assert reading.anchored is True

    def test_a_release_with_no_flavour_still_falls_to_the_build_host(self) -> None:
        """Ubuntu's ``-generic`` anchors nothing, so the hazard survives there.

        This is the residue A14 cannot remove: the banner offers no position
        that means an architecture, so a weak answer marked weak is the most the
        rung can honestly produce.
        """
        reading = read_banner_arch(CROSS_BUILT_GENERIC_ON_AMD64_BANNER)
        assert reading.arch is X86_64
        assert reading.rule == "amd64"
        assert reading.anchored is False


class TestAPositionalRuleOutranksABareSubstringWithinTheAnchoredClass:
    """A14's other half: ordering *inside* the anchored class.

    Three rules in that class -- ``aarch64``, ``x86_64`` and ``mips64`` -- are
    bare substring tests over the whole lowered banner, and are anchored only
    because `_BannerRule.anchored` reads ``note is None``.  Ranked above the
    genuinely positional rules they reproduced, one class up, the same defect
    the ``amd64`` demotion fixed.  These are the two banners that were measured
    on the old order: the first is corrected by the new one, the second is not,
    and both are pinned so neither result can drift unnoticed.
    """

    #: A 32-bit Debian kernel whose *compiler* is an x86-64 cross-compiler.
    #: ``x86_64-linux-gnu-gcc`` names the build machine's toolchain, never the
    #: target; ``686-pae`` in the release names the target.
    CROSS_COMPILED_686_BANNER = (
        "Linux version 4.19.0-12-686-pae "
        "(... x86_64-linux-gnu-gcc (Debian 8.3.0)) #1 SMP"
    )

    #: A 32-bit ARM kernel built on one of Debian's arm64 buildds.  ``armmp``
    #: is not a flavour `RELEASE_FLAVOUR_ARCHITECTURES` names, so no positional
    #: rule fires and the substring still decides.
    ARM32_ON_ARM64_BUILDD_BANNER = (
        "Linux version 6.1.0-13-armmp (...) buildd@bos03-arm64-021"
    )

    def test_the_release_flavour_outranks_an_x86_64_compiler_triple(self) -> None:
        """Measured mis-read, now corrected: was ``(x86_64, True, 'x86_64')``."""
        reading = read_banner_arch(self.CROSS_COMPILED_686_BANNER)
        assert reading.arch is X86_32
        assert reading.anchored is True
        assert reading.rule == "release-flavour"

    def test_an_arm64_build_host_still_answers_for_a_32_bit_arm_kernel(self) -> None:
        """Measured mis-read the reorder does **not** reach, pinned as-is.

        Nothing in the release anchors ARM32, so the ``aarch64`` substring rule
        is the only one that fires and it is still nominally anchored.  Closing
        this needs the scheduled follow-up that demotes the three substring
        rules to the unanchored class, where the same answer survives as a weak
        claim and escalates to a rung that opens the dump.  Asserting the wrong
        answer deliberately is the point: when that lands, this test fails and
        names exactly what changed.
        """
        reading = read_banner_arch(self.ARM32_ON_ARM64_BUILDD_BANNER)
        assert reading.arch is AARCH64
        assert reading.anchored is True
        assert reading.rule == "aarch64"

    def test_every_positional_rule_precedes_every_substring_rule(self) -> None:
        """The property behind the fix, so a re-sort cannot silently undo it."""
        substring_rules = {"aarch64", "x86_64", "mips64"}
        # Deliberately two independent statements: the set above is written out
        # by hand so the expectation cannot be derived from the code it guards,
        # and this line is the mechanical link that stops the two drifting.
        # Naming a rule here without setting its flag, or clearing a flag
        # without editing this set, fails here rather than silently weakening
        # the ordering property below.
        assert {
            rule.name
            for rule in _BANNER_RULES
            if rule.anchored and not rule.positional
        } == substring_rules
        anchored = [rule.name for rule in _BANNER_RULES if rule.anchored]
        first_substring = min(
            index for index, name in enumerate(anchored) if name in substring_rules
        )
        last_positional = max(
            index
            for index, name in enumerate(anchored)
            if name not in substring_rules
        )
        assert last_positional < first_substring

    def test_a_positional_rule_appended_last_still_beats_a_firing_substring(
        self,
    ) -> None:
        """The precedence comes from `_BannerRule.positional`, not the order.

        `ARM32_ON_ARM64_BUILDD_BANNER` puts exactly one anchored rule in play,
        the ``aarch64`` substring, which is asserted here so the case cannot
        quietly become a two-rule one.  A positional rule that reads a
        different architecture is then *appended*, so it sits last in the table
        and loses every ordering tie-break there is -- and it must still take
        the reading, because a substring never outranks a position.  Crediting
        the first firing rule instead answers ``aarch64`` for this table, by
        table index alone and with no evidence behind the choice.
        """
        assert [
            rule.name
            for rule in _anchored_rules_that_fire(self.ARM32_ON_ARM64_BUILDD_BANNER)
        ] == ["aarch64"]
        appended = (
            *_BANNER_RULES,
            _BannerRule("late-positional-mips", lambda facts: MIPS32BE),
        )
        facts = _BannerFacts.of(self.ARM32_ON_ARM64_BUILDD_BANNER)
        reading = _first_reading(appended, facts, anchored=True)
        assert reading is not None
        assert reading.arch is MIPS32BE
        assert reading.rule == "late-positional-mips"


class TestAnUndecidableBannerDeclinesWithItsReason:
    """The token is present, but a build host is not an architecture."""

    def test_declines_and_says_why_rather_than_reaching_the_fallbacks(self) -> None:
        banner = (
            "Linux version 4.15.0-212-generic (buildd@i686-arm-builder) "
            "(gcc version 4.6.86 686) #1 SMP"
        )
        reading = read_banner_arch(banner)
        assert reading.arch is None
        assert reading.anchored is False
        assert reading.rule == "x86_32-token-unanchored"
        assert reading.note is not None

    def test_a_banner_naming_nothing_reports_no_rule_at_all(self) -> None:
        reading = read_banner_arch("Linux version 6.1.0 (gcc) riscv64-linux-gnu")
        assert reading.arch is None
        assert reading.rule is None
        assert reading.note is not None

    def test_an_empty_banner_is_read_without_raising(self) -> None:
        reading = read_banner_arch("")
        assert reading.arch is None
        assert reading.resolved is False


class TestResolvedTracksWhetherAnArchWasNamed:
    """The property the other readings in this package expose under one name."""

    def test_is_true_for_a_named_arch(self) -> None:
        assert read_banner_arch(UBUNTU_AARCH64_BANNER).resolved is True

    def test_is_true_even_when_the_naming_rule_was_unanchored(self) -> None:
        """Resolution and firmness are separate questions."""
        assert read_banner_arch(CROSS_BUILT_GENERIC_ON_AMD64_BANNER).resolved is True


class TestTheFlavourTableAgreesWithTheRegistry:
    """The half of this vocabulary the registry also spells must not drift.

    `RELEASE_FLAVOUR_ARCHITECTURES` is a Debian packaging vocabulary and the
    registry is a free-form one, so they are deliberately different token sets:
    the CPU families ``386``/``486``/``586``/``686`` are flavours and not
    registry names, while ``x86``, ``arm`` and ``armhf`` are registry names
    that must never be read as flavours.  Where the two *do* share a spelling
    they have to name the same architecture, and prose cannot pin that.
    """

    def test_every_value_is_a_registry_singleton(self) -> None:
        """Not merely equal to one -- the same object, so identity comparisons
        elsewhere in the cascade hold.

        The subset relation is asserted in both directions of emptiness.
        ``values() <= known`` is vacuously true of an empty mapping, so a table
        that had lost every entry -- and with it every anchored release-flavour
        reading -- passed this test unchanged. The keys are therefore pinned as
        well: the four Debian IA-32 families derived from
        `DEBIAN_X86_32_FLAVOURS`, plus the two 64-bit flavours spelled here.
        """
        known = {X86_32, X86_64, AARCH64, ARM32, MIPS32, MIPS64}
        assert set(RELEASE_FLAVOUR_ARCHITECTURES) == {
            "386",
            "486",
            "586",
            "686",
            "amd64",
            "arm64",
        }
        assert set(RELEASE_FLAVOUR_ARCHITECTURES.values()) == {X86_32, X86_64, AARCH64}
        assert set(RELEASE_FLAVOUR_ARCHITECTURES.values()) <= known

    @pytest.mark.parametrize("token", ["amd64", "arm64"])
    def test_a_shared_spelling_resolves_the_same_way_in_both(
        self, token: str
    ) -> None:
        assert RELEASE_FLAVOUR_ARCHITECTURES[token] is get_arch(token)

    def test_the_table_cannot_be_mutated_after_import(self) -> None:
        """An architecture lookup is not a monkeypatch surface."""
        with pytest.raises(TypeError):
            RELEASE_FLAVOUR_ARCHITECTURES["riscv64"] = X86_64  # type: ignore[index]


class TestTheReleaseFlavourNamesEveryArchitectureAndNotOnlyIA32:
    """The general form of the rule that used to know only Debian's ``686``."""

    @pytest.mark.parametrize(
        ("release", "arch"),
        [
            ("2.6.26-2-686", X86_32),
            ("2.6.18-6-386", X86_32),
            ("2.6.32-5-486", X86_32),
            ("2.6.32-5-586", X86_32),
            ("3.16.0-4-686-pae", X86_32),
            ("3.2.0-4-686-bigmem", X86_32),
            ("2.6.32-5-486-pae", X86_32),
            ("3.16.0-4-amd64", X86_64),
            ("6.1.0-28-amd64", X86_64),
            ("5.10.0-39-cloud-amd64", X86_64),
            ("4.19.0-27-rt-amd64", X86_64),
            ("6.1.0-28-arm64", AARCH64),
            ("6.1.0-44-cloud-arm64", AARCH64),
        ],
    )
    def test_a_component_naming_an_architecture_names_it(
        self, release: str, arch: ArchDefinition
    ) -> None:
        assert _release_flavour_arch(release) is arch

    @pytest.mark.parametrize(
        "release",
        [
            "5.15.0-173-generic",
            "6.8.0-52-generic",
            "4.15.0-213-generic",
            "5.4.0-216-lowlatency",
            "4.4.0-686-generic",
            "5.4.0-386-generic",
            "4.15.0-486-lowlatency",
            "6.8.0-586-generic",
            "6.19.10-arch1-1",
            "6.4.0-150600.23-default",
            "6.19.12-1-default",
            "6.11.4-301.fc41.x86_64",
            "3.10.0-1062.el7.x86_64",
            "5.14.0-427.el9.x86_64",
            "6.8.5-301.fc40.aarch64",
            "2.6.18-1.2798.fc6.i686",
            "4.19.0-6-marvell",
            "5.10.0-armmp-lpae",
            "5.4.0",
            "686",
            "amd64",
            "",
        ],
    )
    def test_a_release_outside_the_convention_names_nothing(
        self, release: str
    ) -> None:
        """Ubuntu, Arch, openSUSE and the RPM family must all fall through.

        The RPM releases are dot-delimited and are decided elsewhere -- the
        64-bit ones by the literal ``x86_64``/``aarch64`` rules, the Fedora
        ``.i686`` one by `x86_32-release-component` -- so this rule seeing
        nothing in them is what keeps their attribution unchanged.

        The four Ubuntu releases with an ABI of ``686``/``386``/``486``/``586``
        are the measured misfire this set now pins.  Ubuntu spells the release
        ``<version>-<ABI>-<flavour>`` with a numeric ABI, and those four numbers
        are also the IA-32 family names this rule keys on, so before the ABI
        component was excluded every one of them read ``x86_32`` at pointer size
        4, anchored, under rule ``release-flavour``.  Nothing to their right can
        undo it: ``generic`` and ``lowlatency`` are deliberately not in the
        table.  Verified this session that `x86_32-release-component`, which
        outranks this rule, does not fire on any of the four -- it matches only
        the ``i``-prefixed spellings -- so this rule is the whole of the answer.
        """
        assert _release_flavour_arch(release) is None

    def test_the_version_itself_is_never_read_as_a_flavour(self) -> None:
        """Only components after the version are candidates."""
        assert _release_flavour_arch("686") is None
        assert _release_flavour_arch("amd64") is None

    def test_the_rightmost_component_wins_because_the_flavour_is_the_tail(
        self,
    ) -> None:
        """A contrived release with two arch components resolves to the last.

        The claim this docstring used to make -- that "Debian's own ABI numbers
        never collide with a flavour name" -- was true of Debian and false of
        the rule, which is not Debian-scoped.  Ubuntu numbers the same field and
        does collide: ``4.4.0-686-generic`` is ABI 686, and it read ``x86_32`` at
        pointer size 4 until the ABI component was excluded from the scan.  The
        four Ubuntu reproductions are pinned in the "names nothing" set above.

        The assertion is kept, but note what it now proves and what it does not.
        ``4.19.0-686-amd64`` has a purely-numeric second component, so ``686`` is
        no longer a candidate at all and only ``amd64`` remains: this pins that
        excluding the ABI leaves a genuine tail flavour untouched, and it no
        longer exercises the scan direction.  The companion test below carries
        that half.
        """
        assert _release_flavour_arch("4.19.0-686-amd64") is X86_64

    def test_the_scan_direction_still_decides_when_the_abi_is_not_numeric(
        self,
    ) -> None:
        """The right-to-left half, on a release the ABI exclusion cannot reach.

        ``0.bpo.2`` is the shape Debian's backport ABIs really take -- measured
        in the 8,756-profile manifest as ``4.15.0-0.bpo.2-cloud-amd64`` -- and it
        is not purely numeric, so every component after the version stays a
        candidate.  Both ``686`` and ``amd64`` are therefore in the window, and
        only the direction separates them: left-to-right would answer x86-32.
        """
        assert _release_flavour_arch("4.19.0-0.bpo.2-686-amd64") is X86_64

    @pytest.mark.parametrize(
        ("banner", "arch", "anchored", "rule"),
        [
            (
                "Linux version 5.10.0-39-cloud-amd64 (debian-kernel@lists.debian.org) "
                "(gcc-10 (Debian 10.2.1-6) 10.2.1) #1 SMP Debian 5.10.216-1",
                X86_64,
                True,
                "release-flavour",
            ),
            (
                "Linux version 4.19.0-27-rt-amd64 (debian-kernel@lists.debian.org) "
                "(gcc 8.3.0 (Debian 8.3.0-6)) #1 SMP Debian 4.19.316-1",
                X86_64,
                True,
                "release-flavour",
            ),
            (
                "Linux version 5.15.0-173-generic (buildd@lcy02-amd64-034) "
                "(gcc (Ubuntu 11.4.0-1ubuntu1~22.04.3) 11.4.0) #183-Ubuntu SMP",
                X86_64,
                False,
                "amd64",
            ),
            (
                "Linux version 6.19.10-arch1-1 (linux@archlinux) "
                "(gcc (GCC) 15.2.1 20260209) #1 SMP PREEMPT_DYNAMIC",
                None,
                False,
                None,
            ),
            (
                "Linux version 6.4.0-150600.23-default (geeko@buildhost) "
                "(gcc (SUSE Linux) 7.5.0) #1 SMP PREEMPT_DYNAMIC",
                None,
                False,
                None,
            ),
            (CENTOS_7_BANNER, X86_64, True, "x86_64"),
            (
                "Linux version 6.11.4-301.fc41.x86_64 (mockbuild@9b6b614) "
                "(gcc (GCC) 14.2.1 20240912) #1 SMP PREEMPT_DYNAMIC",
                X86_64,
                True,
                "x86_64",
            ),
        ],
    )
    def test_whole_banners_land_where_the_flavour_rule_says_they_should(
        self, banner: str, arch: ArchDefinition | None, anchored: bool, rule: str | None
    ) -> None:
        reading = read_banner_arch(banner)
        assert reading.arch is arch
        assert reading.anchored is anchored
        assert reading.rule == rule


class TestThePaeFlavourSuffixesArePinned:
    """`_X86_32_PAE_FLAVOUR_SUFFIXES` stated as a set, not only exercised through it.

    The constant is *derived* -- it is the suffix of every hyphenated entry of
    `DEBIAN_X86_32_FLAVOURS` -- and until now its membership was checked only
    indirectly, through `_release_flavour_pae` on a handful of releases. That
    leaves the derivation itself unpinned: adding ``"686-rt"`` to the flavour
    table, which is a plausible edit for an unrelated reason, would silently
    enrol ``rt`` as a PAE suffix and make ``...-686-rt`` publish
    ``CONFIG_X86_PAE=y``. So the measured content is asserted directly.

    Measured content: exactly ``{"pae", "bigmem"}``, from the two hyphenated
    flavours ``686-pae``/``486-pae`` and ``686-bigmem``.

    Both members are correct on the merits, and the direction of doubt is
    settled by consequence rather than by taste. Debian's ``686-bigmem`` is the
    pre-rename ``686-pae``: the same PAE kernel under the name that described
    what users wanted it for. And per `_X86_32_PAE_FLAVOUR_SUFFIXES`'s own
    note, reading a PAE kernel as non-PAE is the dangerous error -- it hands
    `X86_32Arch.paging_format` a two-level 10/10/12 format with 4-byte
    descriptors for a 2/9/9/12 table of 8-byte ones -- whereas reading non-PAE
    as PAE merely publishes a caveat. An uncertain suffix therefore belongs
    *in* this set, which is why the set is the safe side to over-populate and
    the unsafe side to trim.
    """

    def test_the_measured_membership(self) -> None:
        """Exactly the two suffixes, spelled out."""
        assert sorted(_X86_32_PAE_FLAVOUR_SUFFIXES) == ["bigmem", "pae"]

    def test_it_stays_derived_from_the_flavour_table(self) -> None:
        """Every member is some flavour's suffix, and every suffix is a member.

        The equality above pins the content; this pins that the content is a
        *consequence* of `DEBIAN_X86_32_FLAVOURS` rather than a second list
        that happens to agree with it today.
        """
        suffixes = {
            flavour.split("-", 1)[1] for flavour in DEBIAN_X86_32_FLAVOURS if "-" in flavour
        }
        assert suffixes == set(_X86_32_PAE_FLAVOUR_SUFFIXES)

    @pytest.mark.parametrize(
        ("release", "expected"),
        [
            ("4.19.0-12-686-pae", True),
            ("3.2.0-4-686-bigmem", True),
            ("2.6.26-2-686", False),
            ("2.6.18-6-386", False),
            ("5.10.0-armmp-lpae", None),
        ],
        ids=["pae", "bigmem", "plain-686", "plain-386", "arm-lpae"],
    )
    def test_the_reading_each_member_produces(
        self, release: str, expected: bool | None
    ) -> None:
        """The consequence of membership, so the set is pinned at both ends.

        ``5.10.0-armmp-lpae`` is the negative that matters: it ends in a
        component *containing* ``pae`` and is an ARM kernel, so it must answer
        None -- not-stated -- rather than being scanned for a loose token.
        """
        assert _release_flavour_pae(release) is expected


class TestExcludingTheAbiComponentLeavesAGenuine686Flavour:
    """The two inputs the ABI exclusion must not cost, pinned end to end.

    Excluding the release's numeric ABI stops Ubuntu's ``4.4.0-686-generic``
    reading as IA-32.  It must not also stop a release where ``686`` really is
    the flavour, and there are exactly two such shapes: the family at the tail,
    and the family followed by a variant suffix.  Both are pinned on the whole
    reading rather than on the architecture alone, because a fix that kept the
    architecture while losing ``anchored`` would send the cascade to a different
    rung and no assertion on the architecture would notice.
    """

    #: A real corpus image: `victoria-v8.memdump.img`, Debian lenny on i386.
    #: ``2`` is the ABI and ``686`` the flavour, at the tail with nothing after.
    DEBIAN_LENNY_RELEASE = "2.6.26-2-686"

    #: The release of `CROSS_COMPILED_686_BANNER`: ``12`` is the ABI, ``686``
    #: the flavour and ``pae`` a variant suffix appended to it, so the family is
    #: neither the ABI nor the last component.
    DEBIAN_686_PAE_RELEASE = "4.19.0-12-686-pae"

    def test_the_tail_flavour_of_the_debian_lenny_corpus_image_survives(
        self,
    ) -> None:
        assert _release_flavour_arch(self.DEBIAN_LENNY_RELEASE) is X86_32

    def test_a_family_behind_a_variant_suffix_survives(self) -> None:
        assert _release_flavour_arch(self.DEBIAN_686_PAE_RELEASE) is X86_32

    def test_the_lenny_banner_still_reads_ia32_anchored_from_the_flavour(
        self,
    ) -> None:
        reading = read_banner_arch(DEBIAN_LENNY_I386_BANNER)
        assert reading.arch is X86_32
        assert reading.arch.pointer_size == 4
        assert reading.anchored is True
        assert reading.rule == "release-flavour"

    def test_an_ubuntu_abi_of_686_is_read_as_the_abi_and_not_as_a_flavour(
        self,
    ) -> None:
        """The measured misfire, at the level the pipeline actually consumes.

        Read this session rather than assumed: `pipeline` binds
        `detect_arch_from_banner`'s answer at the ``if arch is None`` that
        precedes its `_resolve_arch_evidence` call, and the evidence cascade
        fills in only where that left ``arch`` unset.  `detect_arch_from_banner`
        discards the anchoring, so whatever this reader names here sets the
        pointer size for the whole run.  That is why the misfire was not a
        metadata blemish: this banner read ``x86_32`` at pointer size 4 under
        rule ``release-flavour``, anchored, and an x86-64 kernel carrying such
        an ABI would have run the entire pipeline at pointer size 4.

        It is an Ubuntu build host and an Ubuntu ABI of 686 with no 32-bit
        evidence anywhere, so the only rule left to answer is the weak
        ``amd64`` one: the right architecture, marked unanchored, which is the
        whole of what this reader promises about it.
        """
        banner = (
            "Linux version 4.4.0-686-generic (buildd@lcy02-amd64-034) "
            "(gcc (Ubuntu 5.4.0-6ubuntu1~16.04.12) 5.4.0) #1 SMP"
        )
        reading = read_banner_arch(banner)
        assert reading.arch is X86_64
        assert reading.arch.pointer_size == 8
        assert reading.anchored is False
        assert reading.rule == "amd64"

    @pytest.mark.parametrize(
        ("release", "arch"),
        [
            # component[1] purely numeric: excluded, so only the tail is read.
            ("4.4.0-686-generic", None),
            ("2.6.26-2-686", X86_32),
            # component[1] not purely numeric: it stays a candidate.  Both
            # shapes are measured in the 8,756-profile manifest.
            ("6.7.9-amd64", X86_64),
            ("4.15.0-0.bpo.2-cloud-amd64", X86_64),
            # A two-component release whose second is an excluded ABI has no
            # candidate left at all.  No such release appears in the manifest;
            # this pins the accepted cost of the exclusion so it stays visible.
            ("2.6.26-686", None),
        ],
    )
    def test_only_a_purely_numeric_second_component_is_excluded(
        self, release: str, arch: ArchDefinition | None
    ) -> None:
        assert _release_flavour_arch(release) is arch


#: A spread of banner shapes wide enough to sweep the ordering property against
#: rather than checking it on a chosen one: both cross-build hazards, every
#: anchored rule, every unanchored rule, the undecidable case, an unmodelled
#: port and the empty string.  Not every banner in the file -- the distro
#: release shapes at `TestTheReleaseFlavourNamesEveryArchitectureAndNotOnlyIA32`
#: are parametrised there with their expected rule named, which is a stronger
#: check than this sweep makes.
ALL_SAMPLE_BANNERS = (
    UBUNTU_X86_64_BANNER,
    UBUNTU_AARCH64_BANNER,
    CENTOS_7_BANNER,
    DEBIAN_LENNY_I386_BANNER,
    CROSS_BUILT_I386_ON_AMD64_BANNER,
    CROSS_BUILT_GENERIC_ON_AMD64_BANNER,
    "Linux version 5.4.0 (mips64-linux-gnu-gcc)",
    "Linux version 4.14.0 (mips-linux-gnu-gcc)",
    "Linux version 5.10.0 (arm-linux-gnueabihf-gcc)",
    "Linux version 6.0.0 compiled for Intel 64-bit",
    "Linux version 4.15.0-212-generic (buildd@i686-builder-03) #1",
    "Linux version 6.1.0 (gcc) riscv64-linux-gnu",
    "Linux version 6.1.0-44-cloud-arm64 (debian-kernel) (gcc-12) #1 SMP",
    "Linux version 5.10.0-39-cloud-amd64 (debian-kernel) (gcc-10) #1 SMP",
    "",
)


def _anchored_rules_that_fire(banner: str) -> list[_BannerRule]:
    """Every anchored rule of `_BANNER_RULES` that reads an arch out of *banner*.

    In table order, and the whole class rather than the winner: `read_banner_arch`
    reports only the rule that answered, so *which* rules a banner puts in play is
    visible nowhere else.  Written once because more than one test asserts on that
    list, and two lists are comparable only if they are built the same way.
    """
    facts = _BannerFacts.of(banner)
    return [
        rule
        for rule in _BANNER_RULES
        if rule.anchored and rule.read_arch(facts) is not None
    ]


class TestAnchoredRulesAreEvaluatedBeforeUnanchoredOnes:
    """Defect A14, expressed as the property rather than as one banner.

    The guarantee has to come from how the table is *evaluated*, not from how it
    happens to be sorted, because a rule added later inherits only the former.
    """

    def test_the_class_filter_holds_on_a_table_sorted_the_wrong_way_round(
        self,
    ) -> None:
        """An unanchored rule placed first must still lose to an anchored one."""
        wrong_way_round = tuple(
            sorted(_BANNER_RULES, key=lambda rule: rule.anchored)
        )
        assert wrong_way_round[0].anchored is False
        facts = _BannerFacts.of(CROSS_BUILT_I386_ON_AMD64_BANNER)
        reading = _first_reading(wrong_way_round, facts, anchored=True)
        assert reading is not None
        assert reading.arch is X86_32
        assert reading.anchored is True

    def test_no_unanchored_rule_can_answer_the_anchored_pass(self) -> None:
        """The filter is on the rule's own class, so the pass cannot leak."""
        for banner in ALL_SAMPLE_BANNERS:
            reading = _first_reading(
                _BANNER_RULES, _BannerFacts.of(banner), anchored=True
            )
            assert reading is None or reading.anchored is True

    def test_no_anchored_rule_can_answer_the_unanchored_pass(self) -> None:
        for banner in ALL_SAMPLE_BANNERS:
            reading = _first_reading(
                _BANNER_RULES, _BannerFacts.of(banner), anchored=False
            )
            assert reading is None or reading.anchored is False

    def test_a_rules_strength_is_derived_from_its_note_and_cannot_disagree(
        self,
    ) -> None:
        """One field carries both, so an anchored rule with a caveat is
        unrepresentable rather than merely discouraged."""
        for rule in _BANNER_RULES:
            assert rule.anchored is (rule.note is None)

    @pytest.mark.parametrize(
        ("anchored_fragment", "expected"),
        [
            ("aarch64-linux-gnu-gcc-13", AARCH64),
            ("x86_64-linux-gnu-gcc-12", X86_64),
            ("mips64-linux-gnu-gcc", MIPS64),
            ("i686-linux-gnu-gcc-4.9", X86_32),
        ],
    )
    def test_an_anchored_token_beats_an_amd64_build_host_in_the_same_banner(
        self, anchored_fragment: str, expected: ArchDefinition
    ) -> None:
        """The concrete shape of the defect: both classes match, anchored wins."""
        banner = (
            f"Linux version 5.10.0-1 (buildd@lcy02-amd64-116) "
            f"({anchored_fragment}) #1 SMP"
        )
        reading = read_banner_arch(banner)
        assert reading.arch is expected
        assert reading.anchored is True

    def test_a_rule_added_to_the_table_inherits_the_ordering(self) -> None:
        """Appended after every unanchored rule, an anchored rule still wins."""
        appended = (
            *_BANNER_RULES,
            _BannerRule("late-anchored", lambda facts: MIPS32BE),
        )
        facts = _BannerFacts.of(CROSS_BUILT_GENERIC_ON_AMD64_BANNER)
        reading = _first_reading(appended, facts, anchored=True)
        assert reading is not None
        assert reading.arch is MIPS32BE
        assert reading.rule == "late-anchored"


class TestTwoPositionalRulesThatDisagreeAbstainInsteadOfRankingByPosition:
    """Defect A23: a class used to answer with whichever rule sat highest.

    The rules of a class are ordered by specificity, and that order is a
    tie-break between readings that *agree*.  Applied to readings that do not
    it silently promotes one position over another with no evidence for the
    choice, which is the single-signal mistake the cascade exists to remove.
    """

    #: The case `_BANNER_RULES`'s own ordering comment records.  The release
    #: flavour ``arm64`` and the target triple ``i686-linux-gnu`` are both
    #: positions that can only name the target, and they name different ones,
    #: so the banner is a contradiction rather than a ranking.  It read x86-32
    #: before this fix, purely because the triple rule sits first in the table.
    CONTRADICTORY_ARM64_RELEASE_I686_TRIPLE_BANNER = (
        "Linux version 6.1.0-44-cloud-arm64 (debian-kernel@lists.debian.org) "
        "(i686-linux-gnu-gcc-12 (Debian 12.2.0-14) 12.2.0) #1 SMP"
    )

    #: Two *positional* rules reading the same architecture: ``686`` is a whole
    #: release component and ``i686-linux-gnu`` is a target triple.  This is the
    #: path a conflict test gets wrong most easily, because both rules have a
    #: vote and both use them.
    #:
    #: The build host is one of Debian's amd64 buildds rather than a
    #: maintainer address, which is what makes the *unanchored* ``amd64`` rule
    #: fire on this banner too.  Without it no banner used by these tests fired
    #: a single unanchored rule, so the ``rule.anchored`` filter in
    #: `_anchored_rules_that_fire` was a promise nothing exercised (survivor
    #: N10).  Measured with the buildd host in place: every rule that fires is
    #: ``['x86_32-target-triple', 'release-flavour', 'amd64']`` while the
    #: anchored ones stay ``['x86_32-target-triple', 'release-flavour']``, and
    #: the reading is unchanged at ``(x86_32, anchored, 'x86_32-target-triple')``.
    AGREEING_POSITIONS_BANNER = (
        "Linux version 2.6.26-2-686 (buildd@lcy02-amd64-034) "
        "(i686-linux-gnu-gcc-4.1) #1 SMP"
    )

    #: A positional rule and a bare substring reading the same architecture: a
    #: native Debian arm64 build.  Agreement is the common case -- 384 of the
    #: 8,756 corpus banners fire more than one anchored rule and every one of
    #: them agrees -- so it must still answer.
    AGREEING_AARCH64_BANNER = (
        "Linux version 6.1.0-13-arm64 (debian-kernel@lists.debian.org) "
        "(aarch64-linux-gnu-gcc-12) #1 SMP Debian"
    )

    def test_the_contradicted_class_publishes_no_architecture(self) -> None:
        reading = read_banner_arch(
            self.CONTRADICTORY_ARM64_RELEASE_I686_TRIPLE_BANNER
        )
        assert reading.arch is None
        assert reading.anchored is False
        assert reading.rule == "anchored-rules-conflict"

    def test_the_note_names_every_position_that_fired_and_what_it_read(
        self,
    ) -> None:
        """The disagreement is the finding, so it is reported rather than
        summarised: both positions and both architectures, in table order."""
        reading = read_banner_arch(
            self.CONTRADICTORY_ARM64_RELEASE_I686_TRIPLE_BANNER
        )
        assert reading.note is not None
        # Both halves, with the prose half written out by hand rather than
        # imported.  The rule list alone left `_CONFLICTING_RULES_NOTE`
        # unpinned: replacing it with "" kept every test in this file green
        # (survivor N13, reproduced).  Asserting
        # ``startswith(_CONFLICTING_RULES_NOTE)`` does not close that, measured
        # rather than assumed -- with the constant emptied the assertion reads
        # ``startswith("")`` and is vacuously true, so N13 survives unchanged.
        # An expectation derived from the code under test goes vacuous exactly
        # where it is meant to guard, so the sentence is spelled out here.
        assert reading.note.startswith(
            "rules of one strength class read different architectures from "
            "this banner, so the class does not settle it and the order of "
            "the table must not be allowed to: "
        )
        assert reading.note.endswith(
            "x86_32-target-triple=x86_32, release-flavour=aarch64"
        )

    def test_the_abstention_is_terminal_and_the_fallbacks_never_run(
        self,
    ) -> None:
        """The banner carries an ``i686`` token, so both the undecidable-token
        abstention and the unanchored substrings would otherwise get a turn.
        Neither may: the conflict is the reason this banner is unreadable, and
        overwriting it with a vaguer one would lose the finding."""
        reading = read_banner_arch(
            self.CONTRADICTORY_ARM64_RELEASE_I686_TRIPLE_BANNER
        )
        assert reading.rule != "x86_32-token-unanchored"
        assert reading.rule not in {rule.name for rule in _BANNER_RULES}

    def test_the_cascade_abstains_and_escalates_on_the_contradiction(
        self,
    ) -> None:
        """The point of abstaining: the image reaches a rung that opens it."""
        claim = claim_from_banner(
            self.CONTRADICTORY_ARM64_RELEASE_I686_TRIPLE_BANNER
        )
        assert claim.arch is None
        assert needs_escalation(resolve_architecture([claim])) is True

    @pytest.mark.parametrize(
        ("banner_attribute", "expected_arch", "expected_rule"),
        [
            ("AGREEING_POSITIONS_BANNER", X86_32, "x86_32-target-triple"),
            ("AGREEING_AARCH64_BANNER", AARCH64, "release-flavour"),
        ],
    )
    def test_rules_that_agree_still_answer_with_the_most_specific_of_them(
        self, banner_attribute: str, expected_arch: ArchDefinition,
        expected_rule: str,
    ) -> None:
        """The other direction, without which the fix would be an outage."""
        reading = read_banner_arch(getattr(self, banner_attribute))
        assert reading.arch is expected_arch
        assert reading.anchored is True
        assert reading.rule == expected_rule

    def test_more_than_one_anchored_rule_really_does_fire_on_each_banner(
        self,
    ) -> None:
        """Guards the banners above against becoming single-rule cases, which
        would leave the tests passing while testing nothing."""
        for banner, expected in (
            (self.CONTRADICTORY_ARM64_RELEASE_I686_TRIPLE_BANNER,
             ["x86_32-target-triple", "release-flavour", "aarch64"]),
            (self.AGREEING_POSITIONS_BANNER,
             ["x86_32-target-triple", "release-flavour"]),
            (self.AGREEING_AARCH64_BANNER, ["release-flavour", "aarch64"]),
        ):
            fired = [rule.name for rule in _anchored_rules_that_fire(banner)]
            assert fired == expected, banner

    def test_a_bare_substring_gets_no_vote_in_whether_a_class_conflicts(
        self,
    ) -> None:
        """Why the conflict is between positions only.

        ``4.19.0-12-686-pae`` compiled by ``x86_64-linux-gnu-gcc`` is how
        Debian ordinarily cross-builds a 32-bit kernel, and the two anchored
        rules that fire on it read different architectures.  Treating that as a
        contradiction would abstain on a kernel that really is built and whose
        release states its target; the substring names the toolchain and is
        outranked, which is a ranking and not a tie.
        """
        banner = (
            "Linux version 4.19.0-12-686-pae "
            "(... x86_64-linux-gnu-gcc (Debian 8.3.0)) #1 SMP"
        )
        # Byte-identical to the constant it copies, and pinned as such: editing
        # one literal without the other would silently change what the two
        # tests are about while both stayed green.
        assert banner == (
            TestAPositionalRuleOutranksABareSubstringWithinTheAnchoredClass
            .CROSS_COMPILED_686_BANNER
        )
        fired = [
            (rule.name, rule.positional)
            for rule in _anchored_rules_that_fire(banner)
        ]
        assert fired == [("release-flavour", True), ("x86_64", False)]
        assert read_banner_arch(banner).arch is X86_32

    def test_the_conflict_test_reads_the_flag_and_not_a_list_of_rule_names(
        self,
    ) -> None:
        """A positional rule added later inherits the check, so the property is
        in `_BannerRule.positional` rather than in the shipped table."""
        appended = (
            *_BANNER_RULES,
            _BannerRule("late-positional-aarch64", lambda facts: AARCH64),
        )
        facts = _BannerFacts.of(DEBIAN_LENNY_I386_BANNER)
        assert _first_reading(_BANNER_RULES, facts, anchored=True) is not None
        reading = _first_reading(appended, facts, anchored=True)
        assert reading is not None
        assert reading.arch is None
        assert reading.rule == "anchored-rules-conflict"

    def test_the_same_rule_added_as_a_substring_is_outranked_instead(
        self,
    ) -> None:
        """The negative of the test above: identical reader, `positional`
        False, and the class answers as it did before."""
        appended = (
            *_BANNER_RULES,
            _BannerRule(
                "late-substring-aarch64", lambda facts: AARCH64, positional=False
            ),
        )
        facts = _BannerFacts.of(DEBIAN_LENNY_I386_BANNER)
        reading = _first_reading(appended, facts, anchored=True)
        assert reading is not None
        assert reading.arch is X86_32
        assert reading.rule == "release-flavour"

    def test_two_readings_of_one_architecture_agree_even_as_separate_objects(
        self,
    ) -> None:
        """The conflict test compares architectures by class, not by identity.

        `ArchDefinition` defines neither ``__eq__`` nor ``__hash__``, so a set
        of instances is an identity set, and agreement between two rules rests
        entirely on both closing over the `registry` singleton.  A port author
        who returned a freshly built definition of the architecture the table
        already names would otherwise manufacture a contradiction out of two
        rules that agree -- measured here: a fresh instance is neither the
        singleton nor equal to it.  `DEBIAN_LENNY_I386_BANNER` fires exactly
        one anchored rule of its own, ``release-flavour``, so the appended rule
        is the only other vote and the outcome is about nothing else.
        """
        fresh_x86_32 = type(X86_32)()
        assert fresh_x86_32 is not X86_32
        assert fresh_x86_32 != X86_32
        assert [
            rule.name for rule in _anchored_rules_that_fire(DEBIAN_LENNY_I386_BANNER)
        ] == ["release-flavour"]
        appended = (
            *_BANNER_RULES,
            _BannerRule("late-positional-fresh-x86-32", lambda facts: fresh_x86_32),
        )
        facts = _BannerFacts.of(DEBIAN_LENNY_I386_BANNER)
        reading = _first_reading(appended, facts, anchored=True)
        assert reading is not None
        assert reading.arch is X86_32
        assert reading.rule == "release-flavour"

    def test_two_ports_of_one_family_are_still_told_apart(self) -> None:
        """Comparing by class must not merge ports that differ only in byte
        order.  MIPS32 and MIPS32BE are separate classes, so two positional
        rules reading one each are still a contradiction; a coarser key --
        pointer size, or word width -- would silently answer instead.
        """
        assert type(MIPS32) is not type(MIPS32BE)
        silent_banner = "Linux version 4.9.0 (buildd@host) (gcc version 6.3.0) #1"
        assert _anchored_rules_that_fire(silent_banner) == []
        appended = (
            *_BANNER_RULES,
            _BannerRule("late-positional-mips32", lambda facts: MIPS32),
            _BannerRule("late-positional-mips32be", lambda facts: MIPS32BE),
        )
        facts = _BannerFacts.of(silent_banner)
        reading = _first_reading(appended, facts, anchored=True)
        assert reading is not None
        assert reading.arch is None
        assert reading.rule == "anchored-rules-conflict"

    def test_no_banner_that_should_still_answer_is_turned_into_an_abstention(
        self,
    ) -> None:
        """The fix is a no-op on every banner that is not a contradiction, which
        is the measured claim: 0 of 8,756 corpus banners change answer.

        The spread is `ALL_SAMPLE_BANNERS` *plus* the two agreeing banners
        above, because a sweep of samples alone would not exercise the check --
        no sample banner has two positional rules fire at once, so an
        arbitrarily over-broad conflict test could pass it.
        """
        for banner in (
            *ALL_SAMPLE_BANNERS,
            self.AGREEING_POSITIONS_BANNER,
            self.AGREEING_AARCH64_BANNER,
        ):
            rule = read_banner_arch(banner).rule
            assert rule != "anchored-rules-conflict", banner
            assert rule != "unanchored-rules-conflict", banner


class TestDetectArchFromBannerStillAnswersExactlyAsTheReadingDoes:
    """The legacy entry point is the reading with its provenance discarded."""

    @pytest.mark.parametrize(
        "banner",
        [
            UBUNTU_X86_64_BANNER,
            UBUNTU_AARCH64_BANNER,
            CENTOS_7_BANNER,
            DEBIAN_LENNY_I386_BANNER,
            CROSS_BUILT_I386_ON_AMD64_BANNER,
            CROSS_BUILT_GENERIC_ON_AMD64_BANNER,
            "Linux version 5.4.0 (mips64-linux-gnu-gcc)",
            "Linux version 4.14.0 (mips-linux-gnu-gcc)",
            "Linux version 5.10.0 (arm-linux-gnueabihf-gcc)",
            "Linux version 6.0.0 compiled for Intel 64-bit",
            "Linux version 4.15.0-212-generic (buildd@i686-builder-03) #1",
            "Linux version 6.1.0 (gcc) riscv64-linux-gnu",
            "Linux version 6.1.0 X86_64-LINUX-GNU-GCC",
            "",
        ],
    )
    def test_returns_the_readings_arch(self, banner: str) -> None:
        assert detect_arch_from_banner(banner) is read_banner_arch(banner).arch
