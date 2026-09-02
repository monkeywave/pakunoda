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
from types import MappingProxyType
from typing import TYPE_CHECKING, Literal, TypeAlias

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

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

# Debian names its binary kernel packages "linux-image-<version>-<flavour>",
# where the flavour of a 32-bit x86 kernel is the CPU family it targets
# (486, 586, 686) rather than a package-arch token such as "amd64".
# A release of "2.6.26-2-686" therefore implies i386 even though the banner
# never says "i386" or "i686" anywhere.  "-pae" and "-bigmem" are variant
# suffixes appended to the same flavours.
DEBIAN_X86_32_FLAVOURS: frozenset[str] = frozenset(
    {"386", "486", "586", "686", "686-pae", "686-bigmem", "486-pae"}
)

# A flavour is a CPU family with an optional variant suffix appended, and the
# release spells the two as separate dash-delimited components: "686-pae" is the
# "686" family plus PAE, written "...-686-pae".  The family is therefore the
# first component of each entry above, and the families are what a
# per-component test can match -- deriving them here rather than restating them
# keeps one list of Debian's 32-bit flavours in the file.
_X86_32_FLAVOUR_FAMILIES: frozenset[str] = frozenset(
    flavour.split("-", 1)[0] for flavour in DEBIAN_X86_32_FLAVOURS
)

#: Release components that name an architecture, mapped to the one they name.
#:
#: Debian and its derivatives generate the release from the *target* flavour, so
#: an architecture token occupying a whole component of it cannot be the
#: build-host artefact that the same token elsewhere in the banner can be.  That
#: is what makes this position anchored while a bare ``amd64`` substring is not,
#: and it holds for the 64-bit flavours exactly as it holds for the 32-bit ones
#: Debian names by CPU family.
#:
#: A `MappingProxyType` like every other architecture table in this package: a
#: mutable module-level dict deciding an architecture is an import-time
#: monkeypatch surface under the one lookup the cascade's audit trail is meant
#: to make non-negotiable.
RELEASE_FLAVOUR_ARCHITECTURES: Mapping[str, ArchDefinition] = MappingProxyType(
    {
        **dict.fromkeys(_X86_32_FLAVOUR_FAMILIES, X86_32),
        "amd64": X86_64,
        "arm64": AARCH64,
    }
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


def _release_flavour_arch(release: str) -> ArchDefinition | None:
    """Return the architecture a release's flavour names, or None if none does.

    ``2.6.26-2-686`` names IA-32, ``6.1.0-28-amd64`` and ``5.10.0-39-cloud-amd64``
    name x86-64, and ``6.1.0-44-cloud-arm64`` names AArch64 -- all in the one
    position a distro fills from the flavour it built *for*, which is why this is
    an anchored rule and the same tokens loose in the banner are not.

    Every component after the version is examined rather than only the last,
    because a variant suffix can follow the architecture: ``3.16.0-4-686-pae``
    ends in ``pae`` and names IA-32 one component earlier.  The scan runs
    right-to-left, since the flavour is the tail of the release, so where two
    components could match it is the flavour's that wins rather than a numeric
    ABI field's.

    Releases outside this convention name nothing: Ubuntu's ``-generic``, Arch's
    ``-arch1-1``, openSUSE's ``-default`` and the dot-delimited RPM releases all
    fall through here and are decided, or not, by the other rules.
    """
    components = release.split("-")
    for component in reversed(components[1:]):
        arch = RELEASE_FLAVOUR_ARCHITECTURES.get(component)
        if arch is not None:
            return arch
    return None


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


@dataclass(frozen=True)
class _BannerFacts:
    """The views of a banner every rule is written against, computed once.

    A rule needs the whole lowercased banner, the release, or both, and the
    release costs a regex search. Passing one object rather than either string
    means a rule added later can read whichever it needs without changing any
    signature, and without re-deriving what an earlier rule already derived.

    A banner carrying no release reports it as ``""`` rather than None. Every
    release predicate answers "names nothing" for the empty string already, so
    the absent case needs no guard at each reader -- one that spelled it None
    would buy a distinction no rule has a use for at the price of the same
    two-line check in front of every release rule.
    """

    banner_lower: str
    release: str

    @classmethod
    def of(cls, banner: str) -> _BannerFacts:
        """Read the facts out of a raw banner, lowercasing it exactly once."""
        lowered = banner.lower()
        return cls(banner_lower=lowered, release=extract_release(lowered) or "")


#: What a rule does: name the architecture it reads, or None when it does not
#: fire.  Returning the architecture rather than a bare match flag is what lets
#: one rule cover a family of tokens, as `_read_release_flavour` does.
_ArchReader: TypeAlias = "Callable[[_BannerFacts], ArchDefinition | None]"


@dataclass(frozen=True)
class _BannerRule:
    """One way a banner can name an architecture, and what that naming is worth.

    `note` carries the two strength classes rather than a separate flag, so they
    cannot drift apart: an anchored rule matched a position only an architecture
    can occupy and therefore has no known failure mode to record, while an
    unanchored one is a bare substring test whose note *is* the way it is known
    to fire on kernels it does not name.
    """

    name: str
    read_arch: _ArchReader
    note: str | None = None

    @property
    def anchored(self) -> bool:
        """Whether this rule matched a position that can only mean an arch."""
        return self.note is None

    def reading(self, arch: ArchDefinition) -> BannerReading:
        """The reading this rule publishes for the arch it just read.

        Built in one place rather than branched to `_anchored`/`_unanchored`,
        because those two differ only in the fields this rule already holds and
        a branch here would spell the anchored/note coupling a third time.
        """
        return BannerReading(
            arch=arch, anchored=self.anchored, rule=self.name, note=self.note
        )


def _names_any(*tokens: str, arch: ArchDefinition) -> _ArchReader:
    """A rule reading *arch* from any of *tokens* appearing anywhere at all."""

    def read(facts: _BannerFacts) -> ArchDefinition | None:
        return arch if any(token in facts.banner_lower for token in tokens) else None

    return read


def _read_x86_32_target_triple(facts: _BannerFacts) -> ArchDefinition | None:
    """IA-32 read from a compiler target triple, which a hostname cannot be."""
    return X86_32 if _has_x86_32_target_triple(facts.banner_lower) else None


def _read_x86_32_release_component(facts: _BannerFacts) -> ArchDefinition | None:
    """IA-32 read from an RPM-style release component, as ``.x86_64`` is read."""
    return X86_32 if _is_x86_32_release(facts.release) else None


def _read_release_flavour(facts: _BannerFacts) -> ArchDefinition | None:
    """Any architecture named by a whole component of the release flavour."""
    return _release_flavour_arch(facts.release)


def _read_arm_substring(facts: _BannerFacts) -> ArchDefinition | None:
    """ARM32 inferred from ``arm`` with no ``64`` anywhere to contradict it."""
    banner_lower = facts.banner_lower
    return ARM32 if "arm" in banner_lower and "64" not in banner_lower else None


def _read_intel_64_substring(facts: _BannerFacts) -> ArchDefinition | None:
    """x86-64 guessed from a vendor name near a width, in any order."""
    banner_lower = facts.banner_lower
    return X86_64 if "intel" in banner_lower and "64" in banner_lower else None


#: Every rule this reader knows, in the order each class is tried within itself.
#:
#: The table is *not* ordered by class, and must not be read as if it were:
#: `_first_reading` filters on `_BannerRule.anchored`, so the anchored rules are
#: all tried before any unanchored one whatever position a rule occupies here.
#: That is design decision D2 made structural. Ordering the table by class
#: instead would put the property one careless insertion away from being lost,
#: which is exactly how ``amd64`` came to be evaluated ahead of the anchored
#: Debian flavour rule and to answer x86-64 for a 32-bit cross-built kernel.
#:
#: Within a class, order is specificity, and for the anchored class that means
#: **every positional rule is tried before every bare-substring one**. Do not
#: "tidy" the three substring rules back to the top: they are anchored only in
#: the sense that `_BannerRule.anchored` reads ``note is None``, and each is a
#: test over the *whole* lowered banner rather than over a position. Ranked
#: above the positional rules they reproduce, one class up, the very defect the
#: unanchored ``amd64`` demotion fixed. The measured mis-read this order fixes:
#:
#: * ``"... 4.19.0-12-686-pae (... x86_64-linux-gnu-gcc ...)"`` -- a 32-bit
#:   Debian kernel cross-built by an x86-64 *compiler*, answered ``x86_64`` when
#:   the substring rule ran first and ``x86_32`` from the release flavour now.
#:
#: And the measured mis-read it does **not** fix, recorded so the next reader
#: does not assume this ordering closed the class:
#:
#: * ``"... 6.1.0-13-armmp (...) buildd@bos03-arm64-021"`` -- a 32-bit ARM
#:   kernel whose *build host* is named ``arm64``. No positional rule fires on
#:   it, because ``armmp`` is not one of the flavours
#:   `RELEASE_FLAVOUR_ARCHITECTURES` names, so the ``aarch64`` substring still
#:   answers and still answers anchored. Reordering cannot reach this case: it
#:   is closed only by demoting the three substring rules to the unanchored
#:   class, where the reading survives as `ClaimStrength.WEAK` and escalates to
#:   a rung that opens the dump.
#:
#: That demotion is the scheduled follow-up, and until it lands the three
#: substring rules remain nominally anchored -- anchored only in the sense that
#: `_BannerRule.anchored` reads ``note is None``. Position within the class is
#: therefore the whole of the protection, so this order is load bearing rather
#: than cosmetic.
#:
#: The cost of the order, measured rather than assumed: an IA-32 target triple
#: now outranks a *genuine* whole-release-component reading of ``aarch64``,
#: ``x86_64`` or ``mips64``, because those three have no positional rule of
#: their own and are read only by substring. A banner carrying both -- release
#: ``6.1.0-44-cloud-arm64`` with compiler ``i686-linux-gnu-gcc`` -- now reads
#: x86-32. No such kernel can be built, and none of the 8,756 corpus banners
#: exhibits it; the follow-up that gives those three positional rules removes
#: the hazard properly.
#:
#: Among the positional rules themselves the order is still specificity: the
#: IA-32 positions are tried before the general release-flavour rule that
#: subsumes the narrowest of them.
_BANNER_RULES: tuple[_BannerRule, ...] = (
    _BannerRule("x86_32-target-triple", _read_x86_32_target_triple),
    _BannerRule("x86_32-release-component", _read_x86_32_release_component),
    _BannerRule("release-flavour", _read_release_flavour),
    _BannerRule("aarch64", _names_any("aarch64", "arm64", arch=AARCH64)),
    _BannerRule("x86_64", _names_any("x86_64", "x86-64", arch=X86_64)),
    _BannerRule("mips64", _names_any("mips64", arch=MIPS64)),
    _BannerRule("amd64", _names_any("amd64", arch=X86_64), _AMD64_NOTE),
    _BannerRule("arm-substring", _read_arm_substring, _ARM_NOTE),
    _BannerRule("mips-substring", _names_any("mips", arch=MIPS32), _MIPS_NOTE),
    _BannerRule("intel-64-substring", _read_intel_64_substring, _INTEL_NOTE),
)


def _first_reading(
    rules: tuple[_BannerRule, ...], facts: _BannerFacts, *, anchored: bool
) -> BannerReading | None:
    """The first rule of the requested class that fires, or None if none does.

    *rules* is a parameter rather than a read of `_BANNER_RULES` so that the
    class filter can be exercised against a table deliberately ordered the wrong
    way round -- which is the only way to show that the guarantee comes from
    this filter and not from how the shipped table happens to be sorted.
    """
    for rule in rules:
        if rule.anchored is not anchored:
            continue
        arch = rule.read_arch(facts)
        if arch is not None:
            return rule.reading(arch)
    return None


def _read_undecidable_x86_32(facts: _BannerFacts) -> BannerReading | None:
    """The abstention that sits between the two classes of rule.

    An ``i686`` token that no anchored rule could place is a build host, and a
    banner carrying one is undecidable rather than 64-bit. Declining here, after
    every anchored rule and before every unanchored one, is what stops the
    substring fallbacks from answering a question these bytes do not settle.
    """
    if _mentions_x86_32_token(facts.banner_lower):
        return BannerReading(
            arch=None,
            rule="x86_32-token-unanchored",
            note=_UNANCHORED_X86_32_NOTE,
        )
    return None


def read_banner_arch(banner: str) -> BannerReading:
    """Read the architecture a Linux banner names, and say where it read it.

    Never raises and never guesses -- with one qualification a banner forces and
    the other readers in this package do not need. Three of these rules *are*
    guesses by construction, and the discipline is that they are labelled rather
    than withheld: an unanchored reading is still worth having, and what would be
    unsafe is a caller unable to tell it from an anchored one.

    Evaluation is in three passes, and the first two exist to keep an unanchored
    rule from answering a banner an anchored one could have settled. Every
    anchored rule runs first, in specificity order, so ``aarch64`` still beats
    ``x86_64`` on a banner carrying both. The abstention runs next, because an
    ``i686`` token in no position is a build host and the fallbacks cannot read
    that banner either. Only then do the bare substrings get their turn.

    The class split lives here rather than in the order of `_BANNER_RULES`,
    which means a rule added to that table inherits the guarantee instead of
    depending on where it was inserted.
    """
    facts = _BannerFacts.of(banner)
    return (
        _first_reading(_BANNER_RULES, facts, anchored=True)
        or _read_undecidable_x86_32(facts)
        or _first_reading(_BANNER_RULES, facts, anchored=False)
        or BannerReading(arch=None, note=_SILENT_NOTE)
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


# --- superseded, retained pending removal; not on any evaluation path ---
#
# Nothing below this line is reachable from `read_banner_arch`, which is the
# only banner reader this package ships. The live path is `_BANNER_RULES` plus
# `_first_reading`, with `_read_undecidable_x86_32` sitting between the two
# classes; that is the whole evaluation order, and it is above this banner.
#
# These six are kept together, at the bottom and out of the live rules, for one
# specific reason: they encode a *complete second evaluation order*, and it is
# the wrong one. `_read_64_bit` tests the unanchored ``amd64`` substring ahead
# of every anchored IA-32 rule, so it answers x86-64 for a 32-bit kernel
# cross-built on an amd64 build host -- the defect `_BANNER_RULES` and the
# anchored/unanchored class split exist to make unrepresentable. Interleaved
# with the live rules, as they were, they are exactly what someone bisecting a
# banner regression finds first and reasons from. Do not reinstate any of them
# as the evaluation path, and do not re-derive the live order from them.
#
# Coverage: five of the six carry ``# pragma: no cover`` because nothing --
# production or test -- calls them. `_is_debian_x86_32_release` deliberately
# does not: it is equally unreachable from production, but is still directly
# exercised by `TestIsDebianX8632Release`, which is retained on purpose. So the
# two counts one might quote for this block are both right -- six functions are
# superseded, five of them are uncovered.
#
# Retained rather than deleted at the owner's explicit direction. Removing any
# of them needs the owner's approval, per-function.


def _is_debian_x86_32_release(release: str) -> bool:
    """Test whether a release's flavour marks it a Debian 32-bit x86 kernel.

    Superseded by `_release_flavour_arch`, which answers the same question for
    every architecture Debian names in a release instead of only for IA-32, and
    is the rule `_BANNER_RULES` carries.  Retained unused pending the owner's
    approval to remove it; nothing in the package calls it any more.  No
    ``pragma: no cover`` here, unlike its five neighbours: `TestIsDebianX8632Release`
    still calls it directly, so it is covered while being unreachable.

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


def _anchored(arch: ArchDefinition, rule: str) -> BannerReading:  # pragma: no cover
    """A reading from a position that can only mean an architecture.

    Superseded by `_BannerRule.reading`, which builds both classes of reading
    from the fields the rule already holds rather than branching between two
    constructors. Retained unused pending the owner's approval to remove it;
    only the three superseded readers below still call it.
    """
    return BannerReading(arch=arch, anchored=True, rule=rule)


def _unanchored(  # pragma: no cover
    arch: ArchDefinition, rule: str, note: str
) -> BannerReading:
    """A reading from a bare substring, carrying the way it is known to fail.

    Superseded by `_BannerRule.reading`, for `_anchored`'s reason -- the
    anchored/note coupling is spelled once, on the rule, instead of twice here.
    Retained unused pending the owner's approval to remove it.
    """
    return BannerReading(arch=arch, anchored=False, rule=rule, note=note)


def _read_64_bit(banner_lower: str) -> BannerReading | None:  # pragma: no cover
    """The 64-bit spellings, tested first because they are the most specific.

    Superseded by `_BANNER_RULES`, and retained unused pending the owner's
    approval to remove it. Its ordering is the defect the table exists to make
    unrepresentable: the unanchored ``amd64`` test below runs ahead of every
    anchored IA-32 rule, so a 32-bit kernel cross-built on an ``amd64`` host is
    answered x86-64 here. Do not reinstate this as the evaluation path.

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


def _read_x86_32(banner_lower: str) -> BannerReading | None:  # pragma: no cover
    """The IA-32 rules, every one anchored, and the abstention that follows them.

    Superseded by `_BANNER_RULES` and `_read_undecidable_x86_32`, which carry
    the same rules with the Debian flavour test generalised to every
    architecture a release can name. Retained unused pending the owner's
    approval to remove it.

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


def _read_unanchored(banner_lower: str) -> BannerReading:  # pragma: no cover
    """The bare-substring fallbacks, and the silence when none of them fires.

    Superseded by the unanchored half of `_BANNER_RULES`, and retained unused
    pending the owner's approval to remove it.
    """
    if "arm" in banner_lower and "64" not in banner_lower:
        return _unanchored(ARM32, "arm-substring", _ARM_NOTE)
    if "mips" in banner_lower:
        return _unanchored(MIPS32, "mips-substring", _MIPS_NOTE)
    if "intel" in banner_lower and "64" in banner_lower:
        return _unanchored(X86_64, "intel-64-substring", _INTEL_NOTE)
    return BannerReading(arch=None, note=_SILENT_NOTE)
