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
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import TYPE_CHECKING, Literal, TypeAlias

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

# A flavour is a CPU family with an optional variant suffix appended, and the
# release spells the two as separate dash-delimited components: "686-pae" is the
# "686" family plus PAE, written "...-686-pae".  The family is therefore the
# first component of each entry above, and the families are what a
# per-component test can match -- deriving them here rather than restating them
# keeps one list of Debian's 32-bit flavours in the file.
_X86_32_FLAVOUR_FAMILIES: frozenset[str] = frozenset(
    flavour.split("-", 1)[0] for flavour in DEBIAN_X86_32_FLAVOURS
)

#: The variant suffixes above that mean ``CONFIG_X86_PAE=y``.
#:
#: Derived from `DEBIAN_X86_32_FLAVOURS` by taking the suffix of every entry
#: that has one, rather than restated, so a flavour added there cannot acquire
#: a non-PAE reading by omission. Today that yields ``pae`` and ``bigmem``:
#: ``pae`` is Debian's current name and ``bigmem`` is the name the same
#: configuration carried before wheezy renamed it, and both build with PAE and
#: ``CONFIG_HIGHMEM64G``, which is what needs the third level. Every bare
#: family -- ``386``, ``486``, ``586``, ``686`` -- has no suffix and so reads
#: non-PAE, which is what both corpus non-PAE images are.
#:
#: Deriving rather than enumerating makes the *default for a new suffix* PAE,
#: and that is the intended direction rather than an accident of the
#: comprehension: a suffix Debian adds later is a variant of the base flavour,
#: variants on this architecture have historically been memory-size variants,
#: and the asymmetry below says which way to fail.
#:
#: Both directions of an error here are wrong, but only one is dangerous.
#: Reading a PAE kernel as non-PAE hands `X86_32Arch.paging_format` a
#: two-level 10/10/12 format with 4-byte descriptors for a 2/9/9/12 table of
#: 8-byte ones, and `capability_gaps` then reports a clean walk. Measured on
#: ``debian-12_6.1.0-50-686-pae``: the non-PAE walk declines on 8 of 8 symbols
#: rather than returning a wrong address, and `PageTableWalker.self_test` is
#: False -- so the failure is caught, but only after a profile has been emitted
#: claiming no caveat. Reading a non-PAE kernel as PAE merely publishes a
#: caveat and declines the walk. Where a suffix's meaning is uncertain it
#: therefore belongs in this set.
_X86_32_PAE_FLAVOUR_SUFFIXES: frozenset[str] = frozenset(
    flavour.split("-", 1)[1] for flavour in DEBIAN_X86_32_FLAVOURS if "-" in flavour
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

#: The PAE-configured counterpart of `arch.registry.X86_32`.
#:
#: A second instance rather than a flag threaded through every call, because
#: the mechanism that publishes a capability gap --
#: `arch.evidence.resolve_architecture` calling
#: `ArchDefinition.capability_gaps` -- takes no arguments, so only an instance
#: can carry the fact that far. `X86_32Arch.__init__` documents why PAE is the
#: one config reading that needs carrying.
#:
#: Deliberately **not** returned by `_release_flavour_arch` and so not by
#: `detect_arch_from_banner`: that function's answer is compared by identity
#: against the registry singleton in existing callers and tests, and a PAE
#: banner naming a different object would break them while changing nothing
#: about the architecture, which is `X86_32Arch` either way. It is reached
#: through `BannerReading.configured_arch`, which is the reading that also
#: knows the PAE fact.
X86_32_PAE: ArchDefinition = X86_32Arch(pae=True)


def configured_arch_for(
    arch: ArchDefinition | None, *, pae: bool | None = None
) -> ArchDefinition | None:
    """*arch*, carrying the ``CONFIG_`` facts a rung established about it.

    The one place the step from "an architecture plus a config reading" to "the
    instance that answers for it" is written down. It lives beside `X86_32_PAE`
    because that instance is the whole content of the mapping, and it is a
    module-level function rather than a method on `BannerReading` because
    **four** rungs bind an architecture and every one of them has to be able to
    carry the fact: this module's banner reading, `machine.MachineReading`,
    `kernel_config.KernelConfigReading`, and -- through `evidence.ArchClaim.pae`
    -- the cascade's own verdict.

    Before it existed the conditional sat inside `BannerReading.configured_arch`
    alone, and `pipeline` was its only consumer, so the fail-open it was written
    to close was still reachable by three routes: a PAE i386 image whose banner
    is unreadable, one bound from ``uname -m`` (which cannot state PAE at all),
    and one bound from ``CONFIG_X86_PAE`` itself -- the strongest witness there
    is -- all bound the non-PAE instance and published no caveat.

    *pae* is three-valued and only True changes the answer. False is a positive
    non-PAE reading and None is silence; `X86_32Arch.__init__` answers both with
    the non-PAE instance, which is the measured case for every i386 image in the
    corpus, and the assumption is gated where that constructor says --
    `core.pagetable.PageTableWalker.self_test`, which a non-PAE walk of a PAE
    kernel cannot pass.

    Returns *arch* itself -- the same object, not an equal one -- on every
    architecture but IA-32, so x86_64 and AArch64 pass through untouched and the
    ``is X86_64`` comparisons elsewhere in the tree keep working. None in, None
    out: a rung that resolved no architecture has nothing to configure, and
    answering with an instance would invent one.
    """
    if pae and isinstance(arch, X86_32Arch):
        return X86_32_PAE
    return arch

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


def _flavour_components(release: str) -> list[str]:
    """The release's dash-delimited components from the flavour onward.

    ``2.6.26-2-686`` gives ``["686"]`` and ``6.1.0-50-686-pae`` gives
    ``["686", "pae"]``: the version is dropped, and so is a purely numeric ABI
    counter in the second position. `_release_flavour_arch` documents at length
    why that ABI skip exists and what it costs -- Ubuntu's ``4.4.0-686-generic``
    is ABI 686 with flavour ``generic`` and must not read as IA-32.

    Extracted because two readings are taken off this same token list --
    `_release_flavour_arch` for the architecture and `_release_flavour_pae` for
    ``CONFIG_X86_PAE`` -- and they have to agree about which components *are*
    the flavour. Naming the rule once makes that structural rather than a
    promise in a docstring; two copies of the ABI guard could come to disagree,
    and the disagreement would be silent.
    """
    components = release.split("-")
    first_candidate = 2 if len(components) > 1 and components[1].isdigit() else 1
    return components[first_candidate:]


def _release_flavour_arch(release: str) -> ArchDefinition | None:
    """Return the architecture a release's flavour names, or None if none does.

    ``2.6.26-2-686`` names IA-32, ``6.1.0-28-amd64`` and ``5.10.0-39-cloud-amd64``
    name x86-64, and ``6.1.0-44-cloud-arm64`` names AArch64 -- all in the one
    position a distro fills from the flavour it built *for*, which is why this is
    an anchored rule and the same tokens loose in the banner are not.

    Debian and Ubuntu both spell the release ``<version>-<ABI>-<flavour>``, and
    the ABI is a build counter rather than anything about the target.  It is
    skipped when it is purely numeric, because the four IA-32 families this
    table keys on are *also* bare digit strings: without the skip, Ubuntu's
    ``4.4.0-686-generic`` -- ABI 686, flavour ``generic`` -- reads as IA-32, and
    an x86-64 kernel with such an ABI would run the whole pipeline at pointer
    size 4.  Right-to-left order alone does not save it, since ``generic`` and
    ``lowlatency`` are deliberately absent from the table and so nothing to the
    right of the ABI matches.  A non-numeric second component is not an ABI in
    the shape this guard recognises and stays a candidate: Debian's
    ``6.7.9-amd64`` and ``4.15.0-0.bpo.2-cloud-amd64`` both still read x86-64.

    The cost of that skip, accepted rather than overlooked: a *two*-component
    release whose second component is one of the bare-digit IA-32 families --
    ``2.6.26-686`` -- is now read as version-plus-ABI and names nothing, where
    it previously named IA-32. Measured on the corpus: 0 of the 6,250 distinct
    releases in the 8,756-entry profile manifest have that shape, so the trade
    is a hypothetical loss against Ubuntu's real ``4.4.0-686-generic``.

    Everything from the flavour onward is examined rather than only the last
    component, because a variant suffix can follow the architecture:
    ``3.16.0-4-686-pae`` ends in ``pae`` and names IA-32 one component earlier.
    The scan runs right-to-left, since the flavour is the tail of the release,
    so where two components could match it is the rightmost that wins.

    Releases outside this convention name nothing: Ubuntu's ``-generic``, Arch's
    ``-arch1-1``, openSUSE's ``-default`` and the dot-delimited RPM releases all
    fall through here and are decided, or not, by the other rules.
    """
    for component in reversed(_flavour_components(release)):
        arch = RELEASE_FLAVOUR_ARCHITECTURES.get(component)
        if arch is not None:
            return arch
    return None


def _release_flavour_pae(release: str) -> bool | None:
    """Whether a release's Debian flavour states ``CONFIG_X86_PAE``, or None.

    True for ``6.1.0-50-686-pae`` and ``3.2.0-4-686-bigmem``, False for
    ``2.6.26-2-686`` and ``4.19.0-12-686``, None for every release whose
    flavour names no IA-32 family at all -- ``6.14.0-37-generic``,
    ``6.1.0-28-amd64``. The three values are three different states and the
    middle one is not the same as the last: False is a Debian i386 kernel
    positively read as non-PAE, None is a banner that said nothing about
    paging, and `X86_32Arch.__init__` treats them alike only because its own
    default happens to be non-PAE.

    Reads the same position `_release_flavour_arch` reads and by the same rule,
    because it is the same token: Debian writes the flavour as a CPU family
    plus an optional variant suffix in separate dash-delimited components, so
    ``...-686-pae`` is the ``686`` family with PAE. Both functions take their
    components from `_flavour_components`, so "which components are the
    flavour" is decided in one place, and this one then walks that list
    right-to-left exactly as that function does, answering off the first
    component either table recognises -- so a family and
    the suffix that follows it are read as the one flavour they are, and a
    release with no family answers None rather than being scanned for a loose
    ``pae`` token. ``5.10.0-armmp-lpae`` is the reason that matters: it ends in
    a component containing ``pae`` and is an ARM kernel.

    None rather than False for a non-IA-32 release, because PAE is a question
    only this architecture answers and a caller must be able to tell "not
    stated" from "stated non-PAE" -- an aarch64 banner has not said its kernel
    is non-PAE, it has said nothing on the subject.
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
    #: Whether the release's Debian flavour states ``CONFIG_X86_PAE``, or None
    #: where it said nothing -- every non-IA-32 banner, and every IA-32 one
    #: that does not spell a Debian flavour. Read by `_release_flavour_pae`
    #: off the same release component `_read_release_flavour` reads the
    #: architecture from, so the two cannot disagree about which token is the
    #: flavour.
    #:
    #: A field on the reading rather than a separate function's return value
    #: because it is a fact about *this banner*, established by the same pass,
    #: and a caller that has the reading should not have to re-derive it. It is
    #: also the only reading here that survives the architecture being
    #: undecidable: a banner may fail every arch rule and still name a flavour.
    pae: bool | None = None

    @property
    def resolved(self) -> bool:
        return self.arch is not None

    @property
    def configured_arch(self) -> ArchDefinition | None:
        """`arch`, carrying the config facts this same banner established.

        `arch` stays whatever the rules read, which on IA-32 is the
        `arch.registry.X86_32` singleton, so identity comparisons against the
        registry keep working. This property is where a caller that wants the
        architecture *as this dump configured it* looks, and today there is one
        such fact: `pae`, which decides whether `X86_32Arch.paging_format` can
        describe the page tables at all and therefore whether
        `capability_gaps` publishes `Capability.PAGE_TABLE_WALK`.

        Returns `arch` unchanged wherever the banner stated no PAE reading or
        read a different architecture, so x86_64 and AArch64 pass through
        untouched and `X86_32Arch` keeps its non-PAE instance unless the
        flavour positively says otherwise. The single conditional is on the
        architecture rather than dispatched through it because there is exactly
        one architecture on which the word means anything; a second such fact
        belongs on `ArchDefinition` rather than as a second branch here.

        The conditional itself now lives in `configured_arch_for`, which this
        property delegates to unchanged: three further rungs bind an
        architecture and each needs the same mapping, and three copies of it
        could come to disagree about which instance a fact selects.
        """
        return configured_arch_for(self.arch, pae=self.pae)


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

#: Two rules of one strength class read different architectures from the same
#: banner, so the class has not settled it.
#:
#: Answering anyway would be answering by table position, which is not evidence:
#: the rules of a class are ranked by specificity within the class, and that
#: ranking is a tie-break between readings that *agree*, never a verdict between
#: readings that do not.  The prefix is completed with every rule that fired and
#: what it read, in table order, because "the class disagrees" is not actionable
#: on its own and the disagreement is the whole of the finding.
_CONFLICTING_RULES_NOTE = (
    "rules of one strength class read different architectures from this "
    "banner, so the class does not settle it and the order of the table must "
    "not be allowed to: "
)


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

    `positional` is the distinction *within* a class that `note` cannot carry,
    and it exists because three rules in the anchored class are anchored only
    nominally. ``aarch64``, ``x86_64`` and ``mips64`` test the whole lowered
    banner rather than a position in it, so each fires on a build host as
    readily as on a target, and each is anchored solely because
    `_BannerRule.anchored` reads ``note is None``. Writing that down as a field
    is what lets `_first_reading` tell a real contradiction between two
    positions from a positional rule simply outranking a substring, which is
    the ordering the table already documents. It is the state A14b's scheduled
    substring demotion will consume; until then the three keep their nominal
    anchoring and this field records what it is worth.

    Do **not** fold `positional` into `anchored`. The two look like one idea
    and are not: `anchored` is published on the `BannerReading`, where it sets
    the claim's strength and decides whether the cascade escalates, whereas
    `positional` is consumed only inside `_first_reading` and never leaves this
    module. Unifying them would demote ``aarch64``, ``x86_64`` and ``mips64``
    to the unanchored class as a side effect -- that is A14b, a scheduled
    change with its own measurement -- and it would flip
    `test_an_arm64_build_host_still_answers_for_a_32_bit_arm_kernel`, which
    asserts the pre-A14b answer deliberately so that landing A14b is loud
    rather than silent.

    A derived form was considered and rejected, so that it is not re-litigated.
    `anchored` can be derived from `note` because a caveat and a known failure
    mode are one fact; `positional` has no such source and every candidate is
    worse. From `anchored`: collapses the tripwire above. From the rule's index
    in `_BANNER_RULES`: answers "does this read a position?" with "where was it
    put?", which is the question this field exists to stop being asked. From
    the rule's name: fragile, and the three offenders carry no suffix to key
    on. From the reader factory: neither necessary nor sufficient, since
    ``amd64`` and ``mips-substring`` are also built by `_names_any` while two
    of the substring readers are hand-written. So this one field is declared,
    and the drift hazard is accepted rather than designed away.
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
#: outranks a *genuine* whole-release-component reading of ``aarch64``,
#: ``x86_64`` or ``mips64``, because those three have no positional rule of
#: their own and are read only by substring. A banner carrying both -- release
#: ``6.1.0-44-cloud-arm64`` with compiler ``i686-linux-gnu-gcc`` -- used to read
#: x86-32 for that reason alone. `_first_reading` no longer lets it: the target
#: triple and the release flavour are both `_BannerRule.positional`, they read
#: different architectures, and two positions that cannot both be the target is
#: a contradiction rather than a ranking, so the class abstains and the cascade
#: escalates. What the order still decides, stated exactly rather than
#: generally: it picks which of two *agreeing* rules is credited with the
#: reading, and it picks the architecture when two rules of the *same* kind
#: disagree with no rule of the other kind present to outrank them. Two
#: disagreeing substrings therefore still answer by table position -- a banner
#: naming both ``aarch64`` and ``x86_64`` with no positional rule firing reads
#: ``aarch64``, and one naming both ``amd64`` and ``mips`` reads ``amd64``,
#: both measured -- because a substring is not a position and there is nothing
#: to arbitrate between two of them. What the order no longer decides is a
#: positional rule against a substring: `_first_reading` credits the first
#: positional rule of the class whenever one fired, so that precedence comes
#: from `_BannerRule.positional` rather than from where a rule was inserted
#: here. The follow-up that
#: gives ``aarch64``, ``x86_64`` and ``mips64`` positional rules of their own is
#: still worth having -- it would turn this abstention back into an answer --
#: but the hazard itself is closed.
#:
#: Among the positional rules themselves the order is still specificity: the
#: two IA-32 position rules are tried before the general release-flavour rule.
#: That is narrow-before-broad and *not* subsumption -- an earlier version of
#: this comment claimed the flavour rule "subsumes the narrowest of them",
#: which is measurably false and was a fossil of the deleted
#: ``debian-x86_32-flavour`` rule that now survives only in the superseded
#: block above. The two are mutually exclusive by construction:
#: `_is_x86_32_release` matches only the ``i``-prefixed spellings of
#: `X86_32_ARCH_TOKENS`, split on ``[.-]``, while `RELEASE_FLAVOUR_ARCHITECTURES`
#: keys only the bare-digit families, split on ``-``, and the two key sets
#: intersect in nothing. Measured on the corpus: of the 6,250 distinct releases
#: in the 8,756-entry profile manifest, 0 have `_is_x86_32_release` true *and*
#: `_release_flavour_arch` non-None.
_BANNER_RULES: tuple[_BannerRule, ...] = (
    _BannerRule("x86_32-target-triple", _read_x86_32_target_triple),
    _BannerRule("x86_32-release-component", _read_x86_32_release_component),
    _BannerRule("release-flavour", _read_release_flavour),
    _BannerRule(
        "aarch64", _names_any("aarch64", "arm64", arch=AARCH64), positional=False
    ),
    _BannerRule(
        "x86_64", _names_any("x86_64", "x86-64", arch=X86_64), positional=False
    ),
    _BannerRule("mips64", _names_any("mips64", arch=MIPS64), positional=False),
    _BannerRule(
        "amd64", _names_any("amd64", arch=X86_64), _AMD64_NOTE, positional=False
    ),
    _BannerRule("arm-substring", _read_arm_substring, _ARM_NOTE, positional=False),
    _BannerRule(
        "mips-substring", _names_any("mips", arch=MIPS32), _MIPS_NOTE, positional=False
    ),
    _BannerRule(
        "intel-64-substring", _read_intel_64_substring, _INTEL_NOTE, positional=False
    ),
)


def _conflicted_reading(
    conflicting: Sequence[tuple[_BannerRule, ArchDefinition]], *, anchored: bool
) -> BannerReading:
    """The abstention a class that contradicts itself publishes.

    Named for what happened rather than for one of the architectures involved,
    and it carries every positional rule that fired so a reader can see the
    disagreement rather than being told one exists. Order is table order, which
    makes the note reproducible for a test to assert on.

    The ``anchored=False`` arm is unreachable with the shipped `_BANNER_RULES`:
    every unanchored rule in that table is `_BannerRule.positional` False, so
    the unanchored class can never put two positions against each other and
    `_first_reading` never reaches here with False. It stays because this
    function is class-generic, and the first positional unanchored rule -- the
    A14b demotion is one route to one -- makes it live, at which point a
    ``rule`` hardcoded to ``"anchored-rules-conflict"`` would be a lie. Do not
    delete it as dead code on the strength of a coverage report: coverage.py
    does not treat the ternary below as a branch arc, so the branch coverage
    this function reports is blind to the False side. Rewriting that ternary as
    a statement-level if/else is what surfaces the deadness, as a missed
    statement and a partial branch.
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

    *rules* is a parameter rather than a read of `_BANNER_RULES` so that the
    class filter can be exercised against a table deliberately ordered the wrong
    way round -- which is the only way to show that the guarantee comes from
    this filter and not from how the shipped table happens to be sorted.

    Every rule of the class is evaluated, not just the rules up to the first
    hit, because a class answers only when its *positional* rules agree. One
    positional rule firing, or several firing on the same architecture, is the
    first firing rule's reading exactly as before -- 384 of the 8,756 corpus
    banners have more than one anchored rule fire and every one of them agrees,
    so that is the common path rather than a corner.

    Two positional rules reading *different* architectures is a banner the class
    has not settled, and crediting the higher one would be settling it by table
    position. That is the defect `_BANNER_RULES`'s own ordering comment records:
    release ``6.1.0-44-cloud-arm64`` with compiler ``i686-linux-gnu-gcc`` puts
    the release flavour against the target triple, two positions that cannot
    both be the target, and the answer used to be whichever rule sat first.

    The conflict is between positions only, and excluding the bare-substring
    rules is what keeps the fix from breaking a kernel that really is built.
    ``4.19.0-12-686-pae`` compiled by ``x86_64-linux-gnu-gcc`` is the ordinary
    way Debian cross-builds a 32-bit kernel: the release names the target and
    the ``x86_64`` substring names the toolchain, so the positional rule
    outranking the substring is the correct reading rather than a tie, and it
    stays the answer. Only rules that read a position get a vote in whether the
    class contradicts itself.

    A class that has not contradicted itself is credited to its first
    *positional* rule, and falls back to its first firing rule only when no
    positional rule fired at all. Publishing ``fired[0]`` instead would leave
    table position deciding the architecture whenever a positional rule and a
    substring rule disagree, which is exactly the ``4.19.0-12-686-pae`` case
    above: it answers x86-32 only because ``release-flavour`` happens to sit
    above ``x86_64`` in `_BANNER_RULES`, and moving one line would flip it.
    Selecting the positional rule explicitly states the reason it wins. This is
    a no-op on the shipped table, measured rather than argued: across all 8,756
    banners of the profile manifest, zero readings differ between the two
    selections, because every positional rule already precedes every substring
    rule in the anchored class and the unanchored class holds no positional
    rule at all.

    The abstention is terminal in `read_banner_arch` -- a `BannerReading` is
    truthy whatever its `arch` -- so a contradicted anchored class cannot fall
    through to the substrings either, and `claim_from_banner` publishes no
    architecture, which is what makes `needs_escalation` fire and send the image
    to a rung that opens the dump.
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

    Compared by *class* rather than by identity.  `ArchDefinition` defines
    neither `__eq__` nor `__hash__`, so a set of instances is an identity
    set, and that is correct only for as long as every reader closes over the
    `registry` singleton -- a port author who returned a fresh `MIPS32Arch()`
    instead would manufacture a conflict against the singleton for the same
    architecture.  `arch.claims` already reasons by class for this package.
    Measured: the nine registry definitions are nine distinct classes, so
    `type` loses no distinction the identity set was making; MIPS32 and
    MIPS32BE stay apart as `MIPS32Arch` and `MIPS32BEArch`, as do ARM32 and
    ARM32BE, and MIPS64 and MIPS64BE.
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

    Never raises and never guesses -- with one qualification a banner forces and
    the other readers in this package do not need. Three of these rules *are*
    guesses by construction, and the discipline is that they are labelled rather
    than withheld: an unanchored reading is still worth having, and what would be
    unsafe is a caller unable to tell it from an anchored one.

    Evaluation is in three passes, and the first two exist to keep an unanchored
    rule from answering a banner an anchored one could have settled. Every
    anchored rule runs first, in specificity order, so ``aarch64`` still beats
    ``amd64`` on a banner carrying both -- and where two *anchored* rules read
    different architectures the pass abstains instead, because specificity
    ranks agreeing readings and cannot arbitrate contradictory ones. The
    abstention runs next, because an ``i686`` token in no position is a build
    host and the fallbacks cannot read that banner either. Only then do the bare
    substrings get their turn.

    The class split lives here rather than in the order of `_BANNER_RULES`,
    and `_first_reading` credits the first *positional* rule of whichever class
    it is handed, so a rule added to that table inherits both of those
    guarantees wherever it is inserted: it cannot answer ahead of a stronger
    class, and it cannot outrank a position merely by being a substring that
    sits higher up. What remains a property of *where* a rule was inserted is
    specificity within one kind -- which of two agreeing positional rules is
    credited with the reading, and which of two disagreeing substrings answers.
    `_BANNER_RULES`'s own ordering comment records that residue.

    The PAE reading is attached afterwards rather than by any rule, because it
    is a different question with a different answer space: the rules choose
    *one* architecture and abstain where they disagree, while
    ``CONFIG_X86_PAE`` is a property of the release token alone and stays
    readable even where the architecture is undecidable. Attaching it here
    rather than inside each rule also means all three passes and the silent
    fallback carry it without each having to remember to.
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
    for the callers that predate the evidence cascade and only ever wanted the
    answer; anything deciding whether to escalate wants the reading instead,
    because the two classes of answer are indistinguishable here.
    """
    return read_banner_arch(banner).arch


def detect_configured_arch_from_banner(banner: str) -> ArchDefinition | None:
    """`detect_arch_from_banner`, carrying the config facts the banner stated.

    The same rules and the same provenance-discarding shape, reading
    `BannerReading.configured_arch` instead of `BannerReading.arch` -- so a
    Debian ``-pae`` flavour yields the `X86_32_PAE` instance whose
    `X86_32Arch.paging_format` declines and whose `capability_gaps` therefore
    publishes `arch.base.Capability.PAGE_TABLE_WALK`.

    A second function rather than a change to `detect_arch_from_banner`,
    because that one's answer is compared by identity against the registry
    singletons by existing callers and tests; see the note on `X86_32_PAE`.
    This is what a caller that is about to *bind* an architecture and translate
    with it should call, and `detect_arch_from_banner` remains right for a
    caller that only wants the architecture's identity -- the banner scanner
    reporting a name, or the ISF validator picking base-type widths.

    Identical to `detect_arch_from_banner` on every banner that states no PAE
    reading, which is every non-IA-32 banner and every IA-32 one without a
    Debian flavour token, and returns the very same object there.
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
    GKI version mapping: android12=5.10, android13=5.15, android14=6.1,
                         android15=6.6, android16=6.12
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

    Checks for:
    - ELF header e_machine field
    - ARM64 kernel image magic at offset 56
    """
    header = _read_dump_header(path)
    if header is None:
        return None

    # ELF header: check e_machine at offset 18
    if header[:4] == b"\x7fELF":
        elf_arch = _arch_from_elf_header(header)
        if elf_arch is not None:
            return elf_arch

    # ARM64 kernel image magic "ARM\x64" at offset 56
    if header[56:60] == b"ARM\x64":
        return AARCH64

    return None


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
    """The architecture an ELF header's ``e_machine`` names, or None."""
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
