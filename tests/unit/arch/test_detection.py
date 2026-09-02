"""Tests for architecture auto-detection from banner strings and dump headers."""

from __future__ import annotations

import struct
import tempfile
from pathlib import Path

import pytest

from pakunoda.arch.base import ArchDefinition
from pakunoda.arch.detection import (
    _has_x86_32_target_triple,
    _is_debian_x86_32_release,
    _is_x86_32_release,
    _mentions_x86_32_token,
    detect_android_gki,
    detect_arch_from_banner,
    detect_arch_from_dump_header,
    extract_release,
    read_banner_arch,
)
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
)


# ── helpers ──────────────────────────────────────────────────────────


def _write_temp_header(data: bytes) -> Path:
    """Write binary data to a temp file and return its path."""
    f = tempfile.NamedTemporaryFile(delete=False, suffix=".dump")
    f.write(data)
    f.close()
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

    def test_amd64_keyword(self) -> None:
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
        """When both aarch64 and amd64 appear, aarch64 wins (checked first)."""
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
        """A noisy hostname must not suppress V-1a's anchored release rule."""
        banner = (
            "Linux version 2.6.26-2-686 (Debian 2.6.26-26lenny1) "
            "(dannf@i686-builder-03) (gcc version 4.1.3) #1 SMP"
        )
        assert detect_arch_from_banner(banner) is X86_32

    def test_i686_host_on_x86_64_kernel_still_x86_64(self) -> None:
        """The 64-bit checks keep precedence over every 32-bit rule."""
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
        """A '686' inside a version string must not reach the Debian rule."""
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
        """The amd64 check keeps precedence over the 32-bit flavour rule."""
        banner = (
            "Linux version 3.16.0-4-amd64 (debian-kernel@lists.debian.org) "
            "(gcc version 4.8.4 (Debian 4.8.4-1)) #1 SMP Debian 3.16.7"
        )
        assert detect_arch_from_banner(banner) is X86_64

    def test_debian_arm64_release_still_aarch64(self) -> None:
        """An arm64 flavour must not be dragged into the 32-bit branch."""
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
    """Test the Debian CPU-family flavour rule in isolation."""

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

#: A 32-bit kernel whose build host is an amd64 machine.  Constructed rather
#: than quoted: no image in the corpus is cross-built, which is exactly why the
#: WEAK marking cannot be validated by a corpus pass.
CROSS_BUILT_I386_ON_AMD64_BANNER = (
    "Linux version 3.16.0-4-686-pae (debian-kernel@lists.debian.org) "
    "(gcc version 4.8.4 (Debian 4.8.4-1)) "
    "#1 SMP Debian 3.16.7-ckt25-2 (2016-04-08) buildd@x86-csail-01-amd64"
)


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
            (DEBIAN_LENNY_I386_BANNER, X86_32, "debian-x86_32-flavour"),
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
            (
                "Linux version 5.10.0-39-cloud-amd64 (debian-kernel@lists.debian.org) "
                "(gcc-10) #1 SMP Debian 5.10.216-1",
                X86_64,
                "amd64",
            ),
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
        reading = read_banner_arch(CROSS_BUILT_I386_ON_AMD64_BANNER)
        assert reading.note is not None
        assert "amd64" in reading.note


class TestACrossBuiltKernelIsAnsweredWeakly:
    """The case the split exists for, and the one no corpus image covers."""

    def test_the_amd64_build_host_answers_for_a_32_bit_kernel(self) -> None:
        """The answer is wrong; only the marking lets the cascade catch it."""
        reading = read_banner_arch(CROSS_BUILT_I386_ON_AMD64_BANNER)
        assert reading.arch is X86_64
        assert reading.rule == "amd64"
        assert reading.anchored is False

    def test_the_same_kernel_built_natively_reads_anchored(self) -> None:
        """Without the amd64 host, the release flavour decides it correctly."""
        reading = read_banner_arch(DEBIAN_LENNY_I386_BANNER)
        assert reading.arch is X86_32
        assert reading.anchored is True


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
        assert read_banner_arch(CROSS_BUILT_I386_ON_AMD64_BANNER).resolved is True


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
