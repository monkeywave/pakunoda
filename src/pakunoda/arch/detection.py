"""Architecture auto-detection from banner strings and dump headers.

The banner is the cheapest architecture evidence a Linux image carries and the
weakest. ``Linux version %s (%s@%s) (%s) %s`` splices the release, the build
user, the build *host* and the compiler into one free-text string, so the same
token means an architecture in one position and a machine name in another.
`read_banner_arch` therefore reports not only *what* it read but *where from*,
because the cascade in `evidence` ranks a rung by how hard its answer is:

* An **anchored** rule matched a position that can only mean an architecture --
  a compiler target triple, a whole dot-delimited release component, or a
  spelling like ``aarch64`` that appears nowhere else. That is
  `ClaimStrength.MODERATE`, and it may be the reason the cascade stops.
* An **unanchored** rule matched a bare substring, and is known to fire both
  ways. ``amd64`` is the case that matters: it is a Debian package-arch token
  that also names Debian's build hosts, so a 32-bit kernel cross-built on
  ``buildd@lcy02-amd64-116`` carries it while being nothing of the sort. That is
  `ClaimStrength.WEAK`, and it must escalate to a rung that opens the dump.

Collapsing the two would re-create the single-signal defect it is here to
remove, and would do so invisibly: every banner in the validation corpus is a
native x86_64 or aarch64 build, where the two classes agree. The cross-built and
the 32-bit images -- exactly the ones needing the expensive rung -- are the ones
a corpus pass cannot warn about.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from pakunoda.arch.base import ArchDefinition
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

# Debian names its binary kernel packages "linux-image-<version>-<flavour>",
# where the flavour of a 32-bit x86 kernel is the CPU family it targets
# (486, 586, 686) rather than a package-arch token such as "amd64".
# A release of "2.6.26-2-686" therefore implies i386 even though the banner
# never says "i386" or "i686" anywhere.  "-pae" and "-bigmem" are variant
# suffixes appended to the same flavours.
DEBIAN_X86_32_FLAVOURS: frozenset[str] = frozenset(
    {"386", "486", "586", "686", "686-pae", "686-bigmem", "486-pae"}
)

# The release is the whitespace-delimited word right after "Linux version ".
_RELEASE_RE = re.compile(r"linux version\s+(\S+)", re.IGNORECASE)

# The IA-32 CPU-family names as they are spelled in a target triple or in an
# RPM-style release suffix.  Debian spells the same families without the "i"
# (see DEBIAN_X86_32_FLAVOURS above).
X86_32_ARCH_TOKENS: frozenset[str] = frozenset({"i386", "i486", "i586", "i686"})

# "Linux version %s (%s@%s) (%s) %s" puts release, build user, build host and
# compiler in one string, so an "i686" substring can mean three different
# things: a compiler target triple ("i686-linux-gnu") and an RPM-style release
# component ("2.6.18-1.2798.fc6.i686") are genuine 32-bit evidence, while a
# build host ("buildd@i686-builder-03") is noise.  A bare substring test cannot
# tell them apart, so each genuine form gets its own anchored pattern.
_X86_32_TOKEN_RE = re.compile(r"i[3-6]86")

# A target triple always names an OS component, so "linux" follows the CPU
# family after one or more hyphen-separated vendor fields: "i686-linux-gnu",
# "i686-pc-linux-gnu", "i386-unknown-linux-gnu".  A hostname does not.
_X86_32_TRIPLE_RE = re.compile(r"i[3-6]86-(?:[a-z0-9_]+-)*linux\b")

# Release components are delimited by dots or hyphens, the shape Fedora and
# RHEL already use for their ".x86_64" and ".aarch64" releases.
_RELEASE_COMPONENT_RE = re.compile(r"[.\-]")


def extract_release(banner: str) -> str | None:
    """Return the release token of a Linux banner, or None if absent.

    The release is the single whitespace-delimited word that follows
    ``Linux version ``, e.g. ``2.6.26-2-686`` or ``6.14.0-37-generic``.
    """
    match = _RELEASE_RE.search(banner)
    return match.group(1) if match else None


def _is_debian_x86_32_release(release: str) -> bool:
    """Test whether a release's flavour marks it a Debian 32-bit x86 kernel.

    The flavour is everything after the ABI number, so ``2.6.26-2-686``
    has flavour ``686`` and ``3.2.0-4-686-pae`` has flavour ``686-pae``.
    Matching walks the hyphen-separated suffixes so both shapes are found
    without hardcoding how many components precede the flavour.
    """
    parts = release.split("-")
    return any(
        "-".join(parts[start:]) in DEBIAN_X86_32_FLAVOURS
        for start in range(1, len(parts))
    )


def _has_x86_32_target_triple(banner_lower: str) -> bool:
    """Test whether the banner names an IA-32 compiler target triple.

    ``i686-linux-gnu-gcc`` and ``i386-unknown-linux-gnu`` qualify; the build
    host ``buildd@i686-builder-03`` does not, because no ``linux`` component
    follows the CPU family.
    """
    return _X86_32_TRIPLE_RE.search(banner_lower) is not None


def _is_x86_32_release(release: str) -> bool:
    """Test whether a release carries an IA-32 arch component, RPM style.

    ``2.6.18-1.2798.fc6.i686`` qualifies, the same way ``5.14.0-427.el9.x86_64``
    names its architecture.  Matching is on whole dot- or hyphen-delimited
    components so a release cannot match on a substring of one.
    """
    return any(
        component in X86_32_ARCH_TOKENS
        for component in _RELEASE_COMPONENT_RE.split(release)
    )


def _mentions_x86_32_token(banner_lower: str) -> bool:
    """Test whether ``i386``/``i686`` and friends appear anywhere at all."""
    return _X86_32_TOKEN_RE.search(banner_lower) is not None


@dataclass(frozen=True)
class BannerReading:
    """What a banner establishes, and how firmly it establishes it.

    Shaped like `machine.MachineReading` and `kernel_config.KernelConfigReading`
    on purpose: all three are pure readings of one piece of kernel
    self-description, and a caller that has learned one should not have to learn
    the others.

    `anchored` is the field the other two have no use for. A ``uname -m`` token
    and a ``.config`` option each live in a field that means nothing else, so
    every reading of them is equally firm. A banner offers no such guarantee, and
    a reading of it is worth exactly what the *position* of the token was worth.
    False therefore means "this named an architecture and is known to fire on
    kernels that are not it", which is a different state from naming none at all
    -- and the two must stay distinguishable, because they send the cascade to
    different places.

    There is no `support` field, unlike the other two. Every architecture
    reachable from here is one this build defines, and a banner naming a port
    that is not -- ``riscv64-linux-gnu`` -- matches no rule and yields an
    unresolved reading rather than an UNIMPLEMENTED one. Naming an unmodelled
    port is the `machine` rung's job, where the kernel's own word for itself
    makes the refusal actionable.
    """

    arch: ArchDefinition | None
    #: Whether the rule that fired matched a position that can only mean an
    #: architecture.  False whenever nothing fired.
    anchored: bool = False
    #: Which rule fired, for the claim's evidence.  None when none did.
    rule: str | None = None
    #: Why this reading is not firm, or why it is empty.  None when the rule
    #: that fired settles the question by itself.
    note: str | None = None

    @property
    def resolved(self) -> bool:
        return self.arch is not None


#: Debian's package-arch token, which names the *build host* as readily as the
#: target: every Ubuntu banner in the corpus carries ``buildd@lcy02-amd64-116``.
#: A 32-bit or cross-built kernel compiled on such a machine says ``amd64`` while
#: being nothing of the sort, which is the whole reason this rung can be wrong.
_AMD64_NOTE = (
    "'amd64' is a distro package-arch token that also names Debian and Ubuntu "
    "build hosts, so it appears on kernels cross-built on an amd64 machine "
    "whatever they were built for"
)

#: ``arm`` is a substring of ordinary English and of unrelated identifiers, and
#: the absence of ``64`` is a proxy for 32-bit rather than a statement of it.
_ARM_NOTE = (
    "'arm' with no '64' anywhere is a substring test, not a position: it reads "
    "32-bit from the absence of evidence rather than from evidence"
)

#: Same shape as `_ARM_NOTE`, one family over.  The 64-bit spelling has already
#: been ruled out by the time this fires, so this is the residue.
_MIPS_NOTE = (
    "'mips' is a substring test that has only ruled out the 64-bit spelling; it "
    "does not establish the width, and MIPS never states its byte order"
)

#: The vaguest rule in the file: two common words, in any position, in any order.
_INTEL_NOTE = (
    "'intel' near '64' is a free-text guess over a vendor name, reached only "
    "after every spelling of an architecture has failed to match"
)

#: The token is present but in none of the positions that would make it
#: evidence, so the banner is undecidable.  Declining is terminal here: the
#: unanchored fallbacks would otherwise answer a question these bytes do not.
_UNANCHORED_X86_32_NOTE = (
    "an i386/i686 token appears but in no position that makes it an "
    "architecture -- a build host is not one -- so this banner is undecidable "
    "and the unanchored rules must not be allowed to answer for it"
)

_SILENT_NOTE = "the banner names no architecture in any form this reader knows"


def _anchored(arch: ArchDefinition, rule: str) -> BannerReading:
    """A reading from a position that can only mean an architecture."""
    return BannerReading(arch=arch, anchored=True, rule=rule)


def _unanchored(arch: ArchDefinition, rule: str, note: str) -> BannerReading:
    """A reading from a bare substring, carrying the way it is known to fail."""
    return BannerReading(arch=arch, anchored=False, rule=rule, note=note)


def _read_64_bit(banner_lower: str) -> BannerReading | None:
    """The 64-bit spellings, tested first because they are the most specific.

    ``amd64`` sits among them for *ordering* and not for strength. It has to
    lose to ``aarch64`` on an ARM64 kernel built by ``buildd@bos03-amd64-013``,
    which puts it here; it is still the one rule in this group that a build host
    can satisfy on its own, which keeps it unanchored.
    """
    if "aarch64" in banner_lower or "arm64" in banner_lower:
        return _anchored(AARCH64, "aarch64")
    if "x86_64" in banner_lower or "x86-64" in banner_lower:
        return _anchored(X86_64, "x86_64")
    if "amd64" in banner_lower:
        return _unanchored(X86_64, "amd64", _AMD64_NOTE)
    if "mips64" in banner_lower:
        return _anchored(MIPS64, "mips64")
    return None


def _read_x86_32(banner_lower: str) -> BannerReading | None:
    """The IA-32 rules, every one anchored, and the abstention that follows them.

    Each genuine form of ``i686`` is a position rather than a substring, so each
    gets its own rule: a compiler target triple, an RPM-style release component,
    or a Debian CPU-family flavour -- ``2.6.26-2-686`` names a 32-bit x86 kernel
    without ever spelling ``i386``. A token in none of those positions is a build
    host, and the reading declines rather than falling through to the unanchored
    rules, which cannot answer this banner either.
    """
    release = extract_release(banner_lower)
    if _has_x86_32_target_triple(banner_lower):
        return _anchored(X86_32, "x86_32-target-triple")
    if release is not None and _is_x86_32_release(release):
        return _anchored(X86_32, "x86_32-release-component")
    if release is not None and _is_debian_x86_32_release(release):
        return _anchored(X86_32, "debian-x86_32-flavour")
    if _mentions_x86_32_token(banner_lower):
        return BannerReading(
            arch=None,
            rule="x86_32-token-unanchored",
            note=_UNANCHORED_X86_32_NOTE,
        )
    return None


def _read_unanchored(banner_lower: str) -> BannerReading:
    """The bare-substring fallbacks, and the silence when none of them fires."""
    if "arm" in banner_lower and "64" not in banner_lower:
        return _unanchored(ARM32, "arm-substring", _ARM_NOTE)
    if "mips" in banner_lower:
        return _unanchored(MIPS32, "mips-substring", _MIPS_NOTE)
    if "intel" in banner_lower and "64" in banner_lower:
        return _unanchored(X86_64, "intel-64-substring", _INTEL_NOTE)
    return BannerReading(arch=None, note=_SILENT_NOTE)


def read_banner_arch(banner: str) -> BannerReading:
    """Read the architecture a Linux banner names, and say where it read it.

    Never raises and never guesses -- with one qualification a banner forces and
    the other readers in this package do not need. Three of these rules *are*
    guesses by construction, and the discipline is that they are labelled rather
    than withheld: an unanchored reading is still worth having, and what would be
    unsafe is a caller unable to tell it from an anchored one.

    Rule order is by specificity and is unchanged from when this returned a bare
    architecture, so ``aarch64`` still beats ``amd64`` on a banner carrying both.
    Order and strength are independent: a rule tested early can still be weak.
    """
    banner_lower = banner.lower()
    return (
        _read_64_bit(banner_lower)
        or _read_x86_32(banner_lower)
        or _read_unanchored(banner_lower)
    )


def detect_arch_from_banner(banner: str) -> ArchDefinition | None:
    """Detect architecture from a Linux kernel banner string.

    The same rules as `read_banner_arch`, with the provenance discarded. Kept
    for the callers that predate the evidence cascade and only ever wanted the
    answer; anything deciding whether to escalate wants the reading instead,
    because the two classes of answer are indistinguishable here.
    """
    return read_banner_arch(banner).arch


def detect_android_gki(banner: str) -> dict[str, str] | None:
    """Detect Android GKI (Generic Kernel Image) from banner.

    Returns metadata dict with android_version, kmi_generation, and
    gki_kernel_version if detected, or None if not an Android GKI kernel.

    GKI banner pattern: 'Linux version W.X.Y-androidNN-K-...'
    GKI version mapping: android12=5.10, android13=5.15, android14=6.1,
                         android15=6.6, android16=6.12
    """
    match = re.search(r"-android(\d+)-(\d+)", banner)
    if not match:
        return None

    android_version = match.group(1)
    kmi_generation = match.group(2)

    gki_map: dict[str, str] = {
        "12": "5.10",
        "13": "5.15",
        "14": "6.1",
        "15": "6.6",
        "16": "6.12",
        "17": "6.18",
    }

    result: dict[str, str] = {
        "android_version": android_version,
        "kmi_generation": kmi_generation,
        "is_gki": "true",
    }

    if android_version in gki_map:
        result["gki_kernel_version"] = gki_map[android_version]

    # Check for AOSP Clang compiler
    if "android" in banner.lower() and "clang" in banner.lower():
        result["compiler"] = "aosp_clang"

    return result


def detect_arch_from_dump_header(path: Path) -> ArchDefinition | None:
    """Detect architecture from the first bytes of a memory dump.

    Checks for:
    - ELF header e_machine field
    - ARM64 kernel image magic at offset 56
    """
    try:
        with open(path, "rb") as f:
            header = f.read(64)
    except OSError:
        return None

    if len(header) < 64:
        return None

    # ELF header: check e_machine at offset 18
    if header[:4] == b"\x7fELF":
        ei_class = header[4]  # 1=32bit, 2=64bit
        ei_data = header[5]   # 1=LE, 2=BE
        byteorder: Literal["little", "big"] = "big" if ei_data == 2 else "little"
        e_machine = int.from_bytes(header[18:20], byteorder=byteorder)

        if e_machine == 62:  # EM_X86_64
            return X86_64
        if e_machine == 183:  # EM_AARCH64
            return AARCH64
        if e_machine == 3:  # EM_386
            return X86_32
        if e_machine == 40:  # EM_ARM
            return ARM32BE if ei_data == 2 else ARM32
        if e_machine == 8:  # EM_MIPS
            if ei_class == 2:  # ELFCLASS64
                return MIPS64BE if ei_data == 2 else MIPS64
            return MIPS32BE if ei_data == 2 else MIPS32

    # ARM64 kernel image magic "ARM\x64" at offset 56
    if header[56:60] == b"ARM\x64":
        return AARCH64

    return None
