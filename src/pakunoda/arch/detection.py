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

The two classes must stay separate: on a native build they agree, so only a
cross-built or 32-bit image -- the ones needing the expensive rung -- shows the
difference.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import TYPE_CHECKING, Literal, TypeAlias

from pakunoda.arch.base import Endianness
from pakunoda.arch.registry import (
    AARCH64,
    ARM32,
    MIPS32,
    MIPS64,
    X86_32,
    X86_64,
    registered_archs,
)
from pakunoda.arch.x86_32 import X86_32Arch

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence
    from pathlib import Path

    from pakunoda.arch.base import ArchDefinition

# Debian names its binary kernel packages "linux-image-<version>-<flavour>",
# where the flavour of a 32-bit x86 kernel is the CPU family it targets
# (486, 586, 686) rather than a package-arch token such as "amd64".
# A release of "2.6.26-2-686" therefore implies i386 even though the banner
# never says "i386" or "i686" anywhere.  "-pae" and "-bigmem" are variant
# suffixes appended to the same flavours.
DEBIAN_X86_32_FLAVOURS: frozenset[str] = frozenset(
    {"386", "486", "586", "686", "686-pae", "686-bigmem", "486-pae"}
)

# The CPU families of the flavours above ("686-pae" is family "686" plus PAE),
# derived so there is one list of Debian's 32-bit flavours in the file. The
# release spells family and suffix as separate dash-delimited components, so the
# families are what a per-component test can match.
_X86_32_FLAVOUR_FAMILIES: frozenset[str] = frozenset(
    flavour.split("-", 1)[0] for flavour in DEBIAN_X86_32_FLAVOURS
)

#: The variant suffixes above that mean ``CONFIG_X86_PAE=y``: ``pae`` and
#: ``bigmem`` (the same configuration's name before wheezy), both built with
#: ``CONFIG_HIGHMEM64G``. Bare families read non-PAE.
#:
#: Derived from `DEBIAN_X86_32_FLAVOURS` so a newly listed suffix defaults to
#: PAE, which is the safe direction: reading a PAE kernel as non-PAE walks a
#: 2/9/9/12 table as 10/10/12 with a profile claiming no caveat, while reading a
#: non-PAE kernel as PAE only publishes a caveat and declines the walk.
_X86_32_PAE_FLAVOUR_SUFFIXES: frozenset[str] = frozenset(
    flavour.split("-", 1)[1] for flavour in DEBIAN_X86_32_FLAVOURS if "-" in flavour
)


def _release_flavour_table() -> Mapping[str, ArchDefinition]:
    """Each registered port's `ArchDefinition.release_flavours`, refusing a shared one."""
    table: dict[str, ArchDefinition] = {}
    for arch in registered_archs():
        for component in arch.release_flavours:
            if table.setdefault(component, arch) is not arch:
                raise ValueError(f"release flavour {component!r} is claimed by two ports")
    return MappingProxyType(table)


#: Release components that name an architecture, mapped to the one they name.
#:
#: Debian and its derivatives generate the release from the *target* flavour, so
#: an architecture token occupying a whole component of it cannot be a
#: build-host artefact; that is what makes this position anchored while a bare
#: ``amd64`` substring is not. Read-only so the table cannot be patched at
#: import time.
#:
#: Derived from each port's `ArchDefinition.release_flavours`, so a new port declares
#: its components there rather than editing this module.
RELEASE_FLAVOUR_ARCHITECTURES: Mapping[str, ArchDefinition] = _release_flavour_table()

#: The PAE-configured counterpart of `arch.registry.X86_32`.
#:
#: An instance rather than a flag, because `ArchDefinition.capability_gaps` is
#: what publishes the PAE caveat and only an instance carries the fact that far.
#: Never returned by `detect_arch_from_banner`, whose answer callers compare by
#: identity against the registry singleton; it is reached through
#: `configured_arch_for` and `BannerReading.configured_arch`.
X86_32_PAE: ArchDefinition = X86_32Arch(pae=True)


def configured_arch_for(
    arch: ArchDefinition | None, *, pae: bool | None = None
) -> ArchDefinition | None:
    """*arch*, carrying the ``CONFIG_`` facts a rung established about it.

    `X86_32_PAE` when *pae* is True and *arch* is IA-32; otherwise *arch* itself,
    the same object, so identity comparisons hold (None for None). False and None
    both keep the non-PAE instance, which `PageTableWalker.self_test` guards. Every
    rung that binds an architecture uses this, so they agree on the instance.
    """
    if pae and isinstance(arch, X86_32Arch):
        return X86_32_PAE
    return arch


# The release is the whitespace-delimited word right after "Linux version ".
_RELEASE_RE = re.compile(r"linux version\s+(\S+)", re.IGNORECASE)

# The IA-32 CPU-family names as they are spelled in a target triple or in an
# RPM-style release suffix.  Debian spells the same families without the "i"
# (see DEBIAN_X86_32_FLAVOURS above).
X86_32_ARCH_TOKENS: frozenset[str] = X86_32Arch.uname_machines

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


def _flavour_components(release: str) -> list[str]:
    """The release's dash-delimited components from the flavour onward.

    ``6.1.0-50-686-pae`` gives ``["686", "pae"]``: the version is dropped, and so
    is a purely numeric ABI counter (see `_release_flavour_arch`). Shared by the
    architecture and PAE readings so they agree on which components are the flavour.
    """
    components = release.split("-")
    first_candidate = 2 if len(components) > 1 and components[1].isdigit() else 1
    return components[first_candidate:]


def _release_flavour_arch(release: str) -> ArchDefinition | None:
    """The architecture a release's Debian/Ubuntu flavour names, or None.

    ``2.6.26-2-686`` names IA-32, ``6.1.0-28-amd64`` x86-64, ``6.1.0-44-cloud-arm64``
    AArch64. A numeric ABI is skipped, since Ubuntu's ``4.4.0-686-generic`` (ABI
    686) is not IA-32; components are scanned right-to-left so ``-686-pae`` still
    names IA-32. Accepted cost: a two-component ``2.6.26-686`` names nothing.
    """
    for component in reversed(_flavour_components(release)):
        arch = RELEASE_FLAVOUR_ARCHITECTURES.get(component)
        if arch is not None:
            return arch
    return None


def _release_flavour_pae(release: str) -> bool | None:
    """Whether a release's Debian flavour states ``CONFIG_X86_PAE``, or None.

    True for ``6.1.0-50-686-pae``, False for ``2.6.26-2-686``, None when no IA-32
    family is named. A suffix counts only after an IA-32 family, so the ARM kernel
    ``5.10.0-armmp-lpae`` answers None. False (stated) and None must stay distinct.
    """
    tail = _flavour_components(release)
    for index, component in reversed(list(enumerate(tail))):
        if component in _X86_32_FLAVOUR_FAMILIES:
            return any(later in _X86_32_PAE_FLAVOUR_SUFFIXES for later in tail[index + 1 :])
        if component in RELEASE_FLAVOUR_ARCHITECTURES:
            return None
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
        component in X86_32_ARCH_TOKENS for component in _RELEASE_COMPONENT_RE.split(release)
    )


def _mentions_x86_32_token(banner_lower: str) -> bool:
    """Test whether ``i386``/``i686`` and friends appear anywhere at all."""
    return _X86_32_TOKEN_RE.search(banner_lower) is not None


@dataclass(frozen=True)
class BannerReading:
    """What a banner establishes, and how firmly it establishes it.

    Shaped like `machine.MachineReading` and `kernel_config.KernelConfigReading`:
    all three are pure readings of one piece of kernel self-description.

    `anchored` is specific to banners: a ``uname -m`` token or a ``.config``
    option lives in a field that means nothing else, while a banner token is
    worth what its *position* is worth. False with an `arch` means "named an
    architecture by a rule known to fire on other kernels", which the cascade
    treats differently from naming none.

    There is no `support` field: a banner naming an unmodelled port
    (``riscv64-linux-gnu``) matches no rule and yields an unresolved reading;
    naming such a port is the `machine` rung's job.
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
    #: Whether the release's Debian flavour states ``CONFIG_X86_PAE``, or None
    #: where it said nothing -- every non-IA-32 banner, and every IA-32 one
    #: that does not spell a Debian flavour. Read by `_release_flavour_pae` from
    #: the same release components the architecture rules read, and set even
    #: when the architecture itself is undecidable.
    pae: bool | None = None

    @property
    def resolved(self) -> bool:
        return self.arch is not None

    @property
    def configured_arch(self) -> ArchDefinition | None:
        """`arch`, carrying the config facts this same banner established.

        `arch` stays the registry singleton for identity comparisons; this is the
        instance to bind and translate with. The only such fact today is `pae`, which
        decides whether `capability_gaps` publishes `Capability.PAGE_TABLE_WALK`.
        """
        return configured_arch_for(self.arch, pae=self.pae)


#: Debian's package-arch token, which names the *build host* as readily as the
#: target (Ubuntu builders are named like ``buildd@lcy02-amd64-116``). A 32-bit
#: or cross-built kernel compiled on such a machine says ``amd64`` while being
#: nothing of the sort, which is the whole reason this rung can be wrong.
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

#: Prefix of the note published when two positional rules of one strength class
#: read different architectures. Table order ranks agreeing readings and is not
#: evidence between disagreeing ones, so the class abstains; the note is
#: completed with every conflicting ``rule=arch`` pair in table order.
_CONFLICTING_RULES_NOTE = (
    "rules of one strength class read different architectures from this "
    "banner, so the class does not settle it and the order of the table must "
    "not be allowed to: "
)


@dataclass(frozen=True)
class _BannerFacts:
    """The views of a banner every rule is written against, computed once.

    A banner with no release reports it as ``""`` rather than None; every
    release predicate already answers "names nothing" for the empty string.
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

    `note` doubles as the strength class: an anchored rule has no known failure
    mode to record, while an unanchored one's note *is* how it is known to fire
    on kernels it does not name.

    `positional` distinguishes, within a class, rules that test a position from
    rules that test the whole banner. ``aarch64``, ``x86_64`` and ``mips64`` are
    anchored (no note) but positional False, so they fire on a build host as
    readily as on a target; `_first_reading` uses the field to tell a real
    contradiction between positions from a position outranking a substring.

    Do not fold `positional` into `anchored`: `anchored` is published and sets
    the claim's strength, while `positional` never leaves this module. Unifying
    them would demote those three rules to WEAK, a separate behaviour change
    that `test_an_arm64_build_host_still_answers_for_a_32_bit_arm_kernel` pins.
    """

    name: str
    read_arch: _ArchReader
    note: str | None = None
    #: Whether the rule tests a *position* in the banner -- a compiler target
    #: triple, a whole release component -- rather than the whole string.
    positional: bool = True

    @property
    def anchored(self) -> bool:
        """Whether this rule matched a position that can only mean an arch."""
        return self.note is None

    def reading(self, arch: ArchDefinition) -> BannerReading:
        """The reading this rule publishes for the arch it just read."""
        return BannerReading(arch=arch, anchored=self.anchored, rule=self.name, note=self.note)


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
#: The table is not ordered by class: `_first_reading` filters on
#: `_BannerRule.anchored`, so every anchored rule is tried before any unanchored
#: one wherever it sits here. That keeps ``amd64`` from answering x86-64 for a
#: 32-bit kernel cross-built on an amd64 host.
#:
#: Within a class the order is specificity: positional rules first, and the two
#: narrow IA-32 position rules before the general release-flavour rule (their
#: key sets are disjoint -- ``i``-prefixed tokens versus bare-digit families).
#: `_first_reading` credits a positional rule over a substring regardless of
#: order, and abstains when positional rules disagree, so the order decides only
#: which of two agreeing rules is credited and which of two disagreeing
#: substrings answers (``aarch64`` over ``x86_64``, ``amd64`` over ``mips``).
#:
#: Known residual risk: a 32-bit ARM kernel built on a host named ``arm64``
#: (``6.1.0-13-armmp ... buildd@bos03-arm64-021``) fires no positional rule, so
#: the nominally anchored ``aarch64`` substring answers it. Only demoting the
#: three substring rules to the unanchored class would close that.
_BANNER_RULES: tuple[_BannerRule, ...] = (
    _BannerRule("x86_32-target-triple", _read_x86_32_target_triple),
    _BannerRule("x86_32-release-component", _read_x86_32_release_component),
    _BannerRule("release-flavour", _read_release_flavour),
    _BannerRule("aarch64", _names_any("aarch64", "arm64", arch=AARCH64), positional=False),
    _BannerRule("x86_64", _names_any("x86_64", "x86-64", arch=X86_64), positional=False),
    _BannerRule("mips64", _names_any("mips64", arch=MIPS64), positional=False),
    _BannerRule("amd64", _names_any("amd64", arch=X86_64), _AMD64_NOTE, positional=False),
    _BannerRule("arm-substring", _read_arm_substring, _ARM_NOTE, positional=False),
    _BannerRule("mips-substring", _names_any("mips", arch=MIPS32), _MIPS_NOTE, positional=False),
    _BannerRule("intel-64-substring", _read_intel_64_substring, _INTEL_NOTE, positional=False),
)


def _conflicted_reading(
    conflicting: Sequence[tuple[_BannerRule, ArchDefinition]], *, anchored: bool
) -> BannerReading:
    """The abstention a class that contradicts itself publishes.

    The note lists every conflicting positional rule and its architecture in
    table order. The ``anchored=False`` arm is unreachable with the shipped
    table, which has no positional unanchored rule, but keeps the function
    class-generic; branch coverage does not see the ternary's False side.
    """
    strength = "anchored" if anchored else "unanchored"
    return BannerReading(
        arch=None,
        rule=f"{strength}-rules-conflict",
        note=_CONFLICTING_RULES_NOTE
        + ", ".join(f"{rule.name}={arch.name}" for rule, arch in conflicting),
    )


def _first_reading(
    rules: tuple[_BannerRule, ...], facts: _BannerFacts, *, anchored: bool
) -> BannerReading | None:
    """What the requested class of rules reads, or None if none of it fires.

    *rules* is a parameter so tests can show the class filter holds against a
    misordered table. Every rule of the class is evaluated. If the positional rules
    that fired disagree (release ``6.1.0-44-cloud-arm64``, compiler
    ``i686-linux-gnu-gcc``) the class abstains via `_conflicted_reading`; substring
    rules get no vote, so ``4.19.0-12-686-pae`` cross-built by
    ``x86_64-linux-gnu-gcc`` still reads IA-32 from its release.

    Otherwise the first positional rule that fired is credited, else the first
    firing rule. The abstention is a truthy `BannerReading`, so in
    `read_banner_arch` it is terminal and the cascade escalates.
    """
    fired = _fired_rules(rules, facts, anchored=anchored)
    if not fired:
        return None
    positional = [(rule, arch) for rule, arch in fired if rule.positional]
    if _positions_disagree(positional):
        return _conflicted_reading(positional, anchored=anchored)
    rule, arch = positional[0] if positional else fired[0]
    return rule.reading(arch)


def _fired_rules(
    rules: tuple[_BannerRule, ...], facts: _BannerFacts, *, anchored: bool
) -> list[tuple[_BannerRule, ArchDefinition]]:
    """Every rule of the requested class that read an architecture, in order."""
    fired: list[tuple[_BannerRule, ArchDefinition]] = []
    for rule in rules:
        if rule.anchored is not anchored:
            continue
        arch = rule.read_arch(facts)
        if arch is not None:
            fired.append((rule, arch))
    return fired


def _positions_disagree(
    positional: Sequence[tuple[_BannerRule, ArchDefinition]],
) -> bool:
    """Whether the positional rules that fired read more than one architecture.

    Compared by class, not identity: `ArchDefinition` defines no `__eq__`, so a
    fresh instance of the same port would otherwise look like a conflict. Every
    registry definition is its own class (MIPS32 and MIPS32BE included), so no
    distinction is lost.
    """
    return len({type(arch) for _, arch in positional}) > 1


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

    Never raises. Three passes: anchored rules (abstaining when positional rules
    disagree, see `_first_reading`), then the undecidable-``i686`` abstention, then
    the unanchored substrings, which are labelled rather than withheld. The class
    split is enforced here, not by the order of `_BANNER_RULES`. The PAE reading is
    attached afterwards since it depends only on the release.
    """
    facts = _BannerFacts.of(banner)
    reading = (
        _first_reading(_BANNER_RULES, facts, anchored=True)
        or _read_undecidable_x86_32(facts)
        or _first_reading(_BANNER_RULES, facts, anchored=False)
        or BannerReading(arch=None, note=_SILENT_NOTE)
    )
    pae = _release_flavour_pae(facts.release)
    return reading if pae is None else replace(reading, pae=pae)


def detect_arch_from_banner(banner: str) -> ArchDefinition | None:
    """Detect architecture from a Linux kernel banner string.

    The same rules as `read_banner_arch`, with the provenance discarded. Kept
    for callers that only want the answer; anything deciding whether to
    escalate needs the reading, because anchored and unanchored answers are
    indistinguishable here.
    """
    return read_banner_arch(banner).arch


def detect_configured_arch_from_banner(banner: str) -> ArchDefinition | None:
    """`detect_arch_from_banner`, carrying the config facts the banner stated.

    A Debian ``-pae`` flavour yields `X86_32_PAE`, whose `capability_gaps` publishes
    `Capability.PAGE_TABLE_WALK`. Use this before binding an architecture to
    translate with; `detect_arch_from_banner` returns the registry singleton.
    """
    return read_banner_arch(banner).configured_arch


#: `detect_android_gki`'s Android release -> GKI kernel version mapping.
_GKI_KERNEL_VERSIONS: dict[str, str] = {
    "12": "5.10",
    "13": "5.15",
    "14": "6.1",
    "15": "6.6",
    "16": "6.12",
    "17": "6.18",
}


def detect_android_gki(banner: str) -> dict[str, str] | None:
    """Detect Android GKI (Generic Kernel Image) from banner.

    Returns metadata dict with android_version, kmi_generation, and
    gki_kernel_version if detected, or None if not an Android GKI kernel.

    GKI banner pattern: 'Linux version W.X.Y-androidNN-K-...'
    GKI version mapping: see `_GKI_KERNEL_VERSIONS` (android12=5.10 ...
    android17=6.18).
    """
    match = re.search(r"-android(\d+)-(\d+)", banner)
    if not match:
        return None

    result = _gki_metadata(match.group(1), match.group(2))

    # Check for AOSP Clang compiler
    if "android" in banner.lower() and "clang" in banner.lower():
        result["compiler"] = "aosp_clang"

    return result


def _gki_metadata(android_version: str, kmi_generation: str) -> dict[str, str]:
    """`detect_android_gki`'s result before the compiler check is applied."""
    result: dict[str, str] = {
        "android_version": android_version,
        "kmi_generation": kmi_generation,
        "is_gki": "true",
    }

    if android_version in _GKI_KERNEL_VERSIONS:
        result["gki_kernel_version"] = _GKI_KERNEL_VERSIONS[android_version]
    return result


def detect_arch_from_dump_header(path: Path) -> ArchDefinition | None:
    """Detect architecture from the first bytes of a memory dump.

    Checks, in order, the ELF header's ``e_machine`` against every registered
    port's `ArchDefinition.elf_machines`, then each port's
    `ArchDefinition.image_header_magics` (arm64's ``Image`` header).
    """
    header = _read_dump_header(path)
    if header is None:
        return None

    if header[:4] == b"\x7fELF":
        elf_arch = _arch_from_elf_header(header)
        if elf_arch is not None:
            return elf_arch

    return _arch_from_image_magic(header)


def _read_dump_header(path: Path) -> bytes | None:
    """The first 64 bytes of *path*, or None if unreadable or shorter."""
    try:
        with open(path, "rb") as f:
            header = f.read(64)
    except OSError:
        return None

    if len(header) < 64:
        return None
    return header


def _arch_from_elf_header(header: bytes) -> ArchDefinition | None:
    """The architecture an ELF header's ``e_machine`` names, or None.

    The ports declaring the value in `ArchDefinition.elf_machines` are narrowed by
    ``EI_CLASS`` and then ``EI_DATA``, each only where those ports differ in it, so a
    value one port declares names it whatever the header's class or byte order say.
    """
    big_endian = header[5] == 2  # EI_DATA: ELFDATA2MSB
    byteorder: Literal["little", "big"] = "big" if big_endian else "little"
    e_machine = int.from_bytes(header[18:20], byteorder=byteorder)
    candidates = [arch for arch in registered_archs() if e_machine in arch.elf_machines]
    width = 8 if header[4] == 2 else 4  # EI_CLASS: ELFCLASS64
    candidates = _narrowed(candidates, lambda arch: arch.pointer_size, width)
    order = Endianness.BIG if big_endian else Endianness.LITTLE
    candidates = _narrowed(candidates, lambda arch: arch.endianness, order)
    return candidates[0] if len(candidates) == 1 else None


def _narrowed(
    archs: list[ArchDefinition], key: Callable[[ArchDefinition], object], wanted: object
) -> list[ArchDefinition]:
    """*archs* whose *key* is *wanted*, or all of them when they agree on *key*."""
    if len({key(arch) for arch in archs}) <= 1:
        return archs
    return [arch for arch in archs if key(arch) == wanted]


def _arch_from_image_magic(header: bytes) -> ArchDefinition | None:
    """The port whose `ArchDefinition.image_header_magics` *header* carries, or None."""
    for arch in registered_archs():
        for offset, magic in arch.image_header_magics:
            if header[offset : offset + len(magic)] == magic:
                return arch
    return None


# --- superseded, retained pending removal; not on any evaluation path ---
#
# Nothing below is reachable from `read_banner_arch`; the live path is
# `_BANNER_RULES` plus `_first_reading`. `_read_64_bit` encodes the wrong order
# (unanchored ``amd64`` ahead of the IA-32 rules), so do not reinstate it or
# derive the live order from it. `_is_debian_x86_32_release` stays covered by
# `TestIsDebianX8632Release`; the other three carry ``# pragma: no cover`` because nothing --
# production or test -- calls them.
# Retained at the owner's direction; removing any needs the owner's approval.


def _is_debian_x86_32_release(release: str) -> bool:
    """Test whether a release's flavour marks it a Debian 32-bit x86 kernel.

    Superseded by `_release_flavour_arch`; unused in the package. The flavour is
    everything after the ABI number (``686``, ``686-pae``), found by trying every
    hyphen-separated suffix.
    """
    parts = release.split("-")
    return any("-".join(parts[start:]) in DEBIAN_X86_32_FLAVOURS for start in range(1, len(parts)))


def _anchored(arch: ArchDefinition, rule: str) -> BannerReading:  # pragma: no cover
    """A reading from a position that can only mean an architecture.

    Superseded by `_BannerRule.reading`; only `_read_64_bit` calls it.
    """
    return BannerReading(arch=arch, anchored=True, rule=rule)


def _unanchored(  # pragma: no cover
    arch: ArchDefinition, rule: str, note: str
) -> BannerReading:
    """A reading from a bare substring; superseded by `_BannerRule.reading`."""
    return BannerReading(arch=arch, anchored=False, rule=rule, note=note)


def _read_64_bit(banner_lower: str) -> BannerReading | None:  # pragma: no cover
    """The 64-bit spellings in the superseded evaluation order.

    Superseded by `_BANNER_RULES`. Its unanchored ``amd64`` test runs ahead of
    every anchored IA-32 rule, so a 32-bit kernel cross-built on an ``amd64``
    host is answered x86-64 here.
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
