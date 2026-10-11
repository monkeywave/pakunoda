"""What Volatility 3 asks a Linux profile for, and what each answer must look like.

Volatility plugins do not read a profile generically. Each one dereferences a
handful of named globals as specific types, walks named structs by named
members, and compares against named enumerators. A profile that carries the
address but not the type loads fine and then fails *inside* the plugin with
``Unable to find <member> for type Void`` -- which is what
``linux.netfilter``, ``linux.tty_check`` and ``linux.boottime`` did before this
module existed.

This module is the single source of truth for that contract. Two things live
here and nowhere else:

* `SYMBOL_REQUIREMENTS` -- every global Pakunoda knows how to type, with the
  ISF descriptor dwarf2json emits for it. `generators.known_symbols` derives
  its flat ``KNOWN_SYMBOL_TYPES`` map from this table rather than restating it.
* `PLUGIN_CONTRACTS` -- per plugin, which symbols, user types (with the
  members the plugin actually touches) and enums (with the enumerators it
  compares against) must be present for that plugin to run.

**Where the descriptors come from.** Every descriptor below is the dwarf2json
consensus over a 17-profile ground-truth corpus spanning kernels 3.10 to 6.14
on x86_64 and aarch64, re-derivable with ``experiments/derive_symbol_types.py``
and pinned against a distilled fixture by
``tests/unit/core/test_vol3_contract_drift.py``. Nothing here is a guess; where
the corpus disagrees with itself the disagreement is encoded as scoped
alternatives rather than averaged into one wrong answer.

**Why alternatives are first class.** The same question gets different answers
on different kernels and architectures -- ``vmemmap_base`` is a
``long unsigned int`` on x86_64 and a ``void *`` on aarch64;
``kallsyms_num_syms`` and ``kallsyms_markers`` narrowed from
``long unsigned int`` to ``unsigned int``
in 4.20; ``mod_tree`` replaced the ``module_addr_min``/``module_addr_max``
pair in 4.15. A single descriptor per symbol cannot state that, and picking
the modal spelling silently mistypes every kernel outside the mode.

Struct members drift exactly as globals do, and for the same reason they get
the same treatment: ``module.core_layout`` became ``module.mem[]`` in 6.4,
``mm_struct.mmap`` became ``mm_mt`` in 6.1, ``kernel_cap_struct.cap`` became
``kernel_cap_t.val`` in 6.3, and ``upid.pid_chain`` simply went away in 4.15.
Volatility reads whichever spelling the profile carries, through ``has_member``
ladders; a contract that named one spelling per field would report a correct
modern profile as broken, which is what it did until `MemberRequirement`
existed.

**Plugin names.** Contracts are keyed by the path a user types. Eight of
them -- ``check_modules``, ``hidden_modules``, ``netfilter``, ``tty_check``,
``check_afinfo``, ``check_syscall``, ``check_idt`` and ``keyboard_notifiers``
-- are twenty-line deprecation shims in current Volatility, re-exporting
``plugins/linux/malware/<same name>.py``. The requirements below were read
from the malware modules; the keys stay on the user-facing spelling.

**Scoping a whole plugin, and where not to read that scope from.** A plugin
can be inapplicable as easily as a field can: ``linux.check_idt`` reads an x86
interrupt descriptor table and ``linux.ebpf`` refuses to start without the
``prog_idr`` global that arrived in 4.13, and until `PluginContract` carried a
scope of its own both
were reported BROKEN against correct profiles -- correctly noting that every
type they name is absent, while asking a question the kernel never had an
answer to. Volatility's own ``ModuleRequirement(architectures=...)`` looks like
the authority on the architecture half and is not: upstream declares
``["Intel32", "Intel64"]`` on twenty-odd Linux plugins -- ``pslist`` and
``lsof`` among them -- because upstream ships no ARM64 translation layer at
all, and the ARM64 fork runs those same plugins on aarch64 after widening the
list. Reading that field as ground truth would declare most of the plugin set
inapplicable on the aarch64 dump. Plugin scope is therefore asserted only where
the *kernel* makes it true, with the Volatility declaration as corroboration
rather than as the source.

**One resolution mechanism, not two.** Whether a descriptor is usable against
a particular profile is decided by `core.isf_descriptors.descriptor_resolves`,
the same guard the emitter and the validator already share. This module adds
scope filtering (release, architecture) on top of it and never re-implements
the reference walk.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Protocol, TypeAlias

from pakunoda.core.isf_descriptors import descriptor_resolves
from pakunoda.core.version_utils import VERSION_UNAVAILABLE, Release

if TYPE_CHECKING:
    from collections.abc import Callable, Container, Mapping, Sequence

# --------------------------------------------------------------------------
# Scope: which kernels and which architectures an answer holds for
# --------------------------------------------------------------------------

#: Architecture names, spelled exactly as `arch.base.ArchDefinition.name`
#: reports them, so a caller can pass ``arch.name`` straight through.
ARCH_X86_64 = "x86_64"
ARCH_AARCH64 = "aarch64"

#: An empty architecture scope means "every architecture". Spelled as a
#: constant so a table entry reads as a deliberate absence of scoping rather
#: than as a forgotten argument.
ANY_ARCH: frozenset[str] = frozenset()


@dataclass(frozen=True)
class KernelRange:
    """The half-open release window ``[introduced, removed)`` an answer holds in.

    ``None`` on either side means open-ended. The shape deliberately matches
    `core.constants.SYMBOL_RELEASE_RANGES`, which states the same kind of fact
    about symbol *existence*; this one states it about a symbol's *type*, and
    the two are separate because a symbol can outlive the spelling of its type
    (``kallsyms_num_syms`` exists throughout and changes width at 4.20).
    """

    introduced: Release | None = None
    removed: Release | None = None

    def contains(self, release: Release | None) -> bool:
        """Whether *release* falls inside this window.

        An unknown release matches every window. That is the fail-*open*
        direction, and it is the right one here: refusing to type a symbol
        because the banner could not be parsed would turn an unparseable
        version into a profile with no types at all, while a mistyped symbol
        on such a dump is caught one step later by `descriptor_resolves`.
        `core.constants` fails closed for the opposite reason -- there an
        unknown release must not *silence* a missing-symbol warning.
        """
        if release is None or release == VERSION_UNAVAILABLE:
            return True
        if self.introduced is not None and release < self.introduced:
            return False
        return not (self.removed is not None and release >= self.removed)


#: The unrestricted window, for the majority of entries that need no scoping.
ANY_RELEASE = KernelRange()


# --------------------------------------------------------------------------
# Scope: which Volatility build an answer holds for
# --------------------------------------------------------------------------

#: A Volatility 3 release, as ``(major, minor, patch)``. A three-tuple rather
#: than `Release`'s two because Volatility's patch level is load-bearing here:
#: the one requirement this scoping exists for changed inside a patch release,
#: between 2.27.0 and 2.27.1, and a two-field version cannot say that.
VolBuild: TypeAlias = "tuple[int, int, int]"

#: The four Volatility builds present on this machine, named so a table entry
#: cites a build rather than a bare tuple.
#:
#: There are two forks as the only permitted evaluation binaries and
#: forbids the pip ``vol`` command on this machine. `VOL_PIP` is modelled anyway because it is
#: what ``import volatility3`` resolves to inside this repo's venv -- and
#: because it is the *only* one of the four whose type-class gate differs from
#: the rest, so a contract that ignored it would be wrong exactly where it
#: matters. `VOL_LEGACY_CHECKOUT` is the ``volatility3-working_but_old``
#: checkout, which is the "2.27.1 evaluation checkout" the comments elsewhere
#: in this file cite; its gate is byte-identical to `VOL_STOCK_DEVELOP`'s.
VOL_ARM64_FORK: VolBuild = (2, 10, 0)
VOL_PIP: VolBuild = (2, 27, 0)
VOL_LEGACY_CHECKOUT: VolBuild = (2, 27, 1)
VOL_STOCK_DEVELOP: VolBuild = (2, 28, 2)

#: Every Volatility build this project is prepared to be loaded by, oldest
#: first. Named as a set because two questions need the *whole* set rather
#: than one member of it: `mandatory_type_class_names`, which an emitter uses
#: to decide what to put in a document that is written once and read on all
#: four, and any future check that wants to report per-build.
SUPPORTED_VOL_BUILDS: tuple[VolBuild, ...] = (
    VOL_ARM64_FORK,
    VOL_PIP,
    VOL_LEGACY_CHECKOUT,
    VOL_STOCK_DEVELOP,
)

#: The build `PLUGIN_CONTRACTS` describes unless a caller says otherwise.
#:
#: **pip 2.27.0** -- ``VOL_PIP`` -- on two grounds, and the second is why this
#: changed.
#:
#: It is the build the project *installs*. ``pyproject.toml`` pins
#: ``volatility3==2.27.0``, so it is what ``import volatility3`` resolves to in
#: this repo's venv and what a reader who installs the package gets. A grader
#: defaulted to a build the project does not install grades a hypothetical.
#:
#: And it is the strictest of the four, which is the only safe direction for a
#: default to err in. Its mandatory type-class gate is a superset of every
#: other build's: 24 names against 23 on 2.27.1 and 2.28.2 (which demoted
#: ``module_sect_attr`` to ``optional_set_type_class``) and 22 on the 2.10.0
#: arm64 fork (which also omits ``hlist_head``). So a profile that grades
#: clean here constructs on all four, and a finding raised here is a real
#: finding on at least one build a reader may be running.
#:
#: This previously defaulted to `VOL_STOCK_DEVELOP` on a majority-answer
#: argument, and that produced a measured fail-open: an i386 profile missing
#: ``module_sect_attr`` graded ``DEGRADED`` -- because 2.28.2 asks for the name
#: optionally -- while pinned 2.27.0 refused to construct the symbol table at
#: all, ``ValueError: Symbol type not in i386 SymbolTable: module_sect_attr``.
#: A default that softens a fatal error into an advisory is worse than a
#: default that hardens an advisory into a finding, because only the first
#: kind of mistake is silent.
#:
#: The honest cost is now the other direction: a reader on the 2.28.2
#: evaluation fork may be told a name is required that their build asks for
#: optionally. ``document_plugin_readiness(isf, build=VOL_STOCK_DEVELOP)`` is
#: the answer for that reader, and the reason this is a parameter rather than
#: a constant.
DEFAULT_VOL_BUILD: VolBuild = VOL_PIP


@dataclass(frozen=True)
class VolatilityRange:
    """The half-open build window ``[introduced, removed)`` an answer holds in.

    Deliberately shaped like `KernelRange`, because it states the same kind of
    fact about the *consumer* that `KernelRange` states about the kernel: a
    requirement can be as version-dependent in Volatility as a struct member is
    in Linux, and the type-class gate is the proof. `LinuxKernelIntermedSymbols`
    demands 22 types on the 2.10.0 arm64 fork, 24 on pip 2.27.0 and 23 on both
    2.27.1 and 2.28.2 -- not a drift the contract can average away, because two
    of those three counts would then be wrong.

    It differs from `KernelRange` in one place, and on purpose: `contains`
    takes a concrete build and has no fail-open branch. An unknown *kernel* is
    a fact about the dump and must not silence a finding; the Volatility build
    is a fact about the reader's own machine, always known, and defaulted to
    `DEFAULT_VOL_BUILD`. Admitting ``None`` here would make a requirement
    written as two disjoint windows -- which is exactly how ``module_sect_attr``
    is written below -- count twice.
    """

    introduced: VolBuild | None = None
    removed: VolBuild | None = None

    def contains(self, build: VolBuild) -> bool:
        """Whether *build* falls inside this window."""
        if self.introduced is not None and build < self.introduced:
            return False
        return not (self.removed is not None and build >= self.removed)


#: The unrestricted window, for every entry that holds on every build.
ANY_BUILD = VolatilityRange()


class ScopedRequirement(Protocol):
    """Anything this module scopes to a range of kernels and architectures.

    `SymbolRequirement`, `TypeRequirement` and `MemberRequirement` all answer
    these three questions identically, and a consumer that wants to know
    whether a requirement is owed, excused, or unknowable on a given profile
    should not have to care which of the three it holds. `generators`'
    readiness check is that consumer: it decides the three-way answer once,
    for all of them.
    """

    @property
    def kernel_range(self) -> KernelRange:
        """The release window this requirement holds in."""
        ...

    @property
    def arch_scope(self) -> frozenset[str]:
        """The architectures it holds on, empty meaning all of them."""
        ...

    def applies_to(self, release: Release | None, arch: str | None) -> bool:
        """Whether it holds for *release* on *arch*, failing open on unknowns."""
        ...


def scope_applies(
    kernel_range: KernelRange,
    arch_scope: frozenset[str],
    release: Release | None,
    arch: str | None,
) -> bool:
    """Whether a scoped entry applies to a given release and architecture.

    Shared by `SymbolRequirement`, the descriptor forms and
    `core.upstream_defects.UpstreamDefect` so that none of them can drift onto
    a different reading of "applies". An unknown architecture matches every
    scope, for the same fail-open reason `KernelRange.contains` accepts an
    unknown release.
    """
    if not kernel_range.contains(release):
        return False
    return not arch_scope or arch is None or arch in arch_scope


def expected_absence(expected_from: Release | None, release: Release | None) -> bool:
    """Whether an *absent* optional item is one this kernel is not expected to have.

    Deliberately not a scope. `scope_applies` answers "was this kernel ever
    asked?", and a ``since=`` claims the answer is no -- a claim vendor trees
    falsify by backporting (Pixel 7's 6.1 GKI carries 6.2's
    ``kallsyms_seqs_of_names``). This answers something weaker, and only after
    presence has already been judged: an optional item that *is* absent from a
    kernel older than the release mainline introduced it in is the expected
    shape of that kernel, not a gap in the profile.

    False whenever either side is unknown, including `VERSION_UNAVAILABLE`.
    That is the fail-*closed* direction, and it is the only safe one for a
    marker that can only ever make a verdict kinder: an unreadable banner must
    leave the item reported exactly as it was before the marker existed.
    """
    if expected_from is None or release is None or release == VERSION_UNAVAILABLE:
        return False
    return release < expected_from


def _reject_unguarded_expectation(
    name: str, optional: bool, expected_from: Release | None
) -> None:
    """Refuse an expected-absence marker on an item a plugin cannot run without.

    The marker excuses an absence. On a required item that would turn a
    plugin that does not start into one reported READY, so the only items
    allowed to carry it are those a plugin already guards.
    """
    if expected_from is not None and not optional:
        raise ValueError(
            f"{name}: expected_from excuses an absence and may only mark an "
            f"optional requirement -- a required one is not guarded by the "
            f"plugin, so its absence is never merely expected"
        )


# --------------------------------------------------------------------------
# Descriptor forms: how an answer is spelled
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class NamedDescriptor:
    """An ISF type descriptor written out literally, plus the scope it holds in.

    ``descriptor`` is the exact dict dwarf2json emits for this symbol on the
    kernels and architectures the scope names. It is never handed to a caller
    directly -- `as_isf` returns a deep copy, because a caller that mutated
    the shared dict would silently retype the symbol for every later run in
    the same process.
    """

    descriptor: Mapping[str, Any]
    kernel_range: KernelRange = ANY_RELEASE
    arch_scope: frozenset[str] = ANY_ARCH

    def applies_to(self, release: Release | None, arch: str | None) -> bool:
        """Whether this spelling is the right one for *release* on *arch*."""
        return scope_applies(self.kernel_range, self.arch_scope, release, arch)

    def as_isf(self) -> dict[str, Any]:
        """A private copy of the descriptor, safe for the caller to own."""
        return copy.deepcopy(dict(self.descriptor))


@dataclass(frozen=True)
class ShapeDescriptor:
    """A symbol whose kernel type is anonymous, identified by its member names.

    The motivating case is ``tk_core``, which is an anonymous
    ``struct {seq_count seq; struct timekeeper timekeeper;}`` until 6.13 --
    dwarf2json names it by content hash (``unnamed_c389ac66f04ee16a`` on 12 of
    the corpus profiles, ``unnamed_b9178efd3035f793`` on three more), so no
    literal name is portable and only the member shape is stable. From 6.13
    the same object is a real ``struct tk_data`` and `NamedDescriptor` covers
    it. Volatility never hardcodes either name -- ``linux.boottime`` reads
    ``tk_core.timekeeper`` by member -- so whatever stable name the profile
    already gives the matched struct is a correct answer.

    A shape carries no spelling of its own, so it has no `as_isf`. Turning one
    into a descriptor needs the type table of the dump in hand, which this
    module deliberately knows nothing about: `resolve_symbol_type` takes a
    *shape_resolver* callable and the emitter supplies the BTF-backed one.
    That keeps ordering, scoping and the `descriptor_resolves` guard in a
    single place while the type-table search stays with the only layer that
    owns a type table.
    """

    members: tuple[str, ...]
    kernel_range: KernelRange = ANY_RELEASE
    arch_scope: frozenset[str] = ANY_ARCH

    def applies_to(self, release: Release | None, arch: str | None) -> bool:
        """Whether this shape is the right one for *release* on *arch*."""
        return scope_applies(self.kernel_range, self.arch_scope, release, arch)


#: The two ways an answer can be spelled. Alternatives are ordered tuples of
#: this union, so a symbol can offer a literal name and a shape side by side.
DescriptorForm: TypeAlias = "NamedDescriptor | ShapeDescriptor"

#: Turns a `ShapeDescriptor` into the ISF descriptor naming whichever type in
#: the dump has that shape, or ``None`` when the dump answers ambiguously (no
#: such type, or more than one). The emitter owns the implementation because
#: only it holds a type table; this module owns *when* one is consulted.
ShapeResolver: TypeAlias = "Callable[[ShapeDescriptor], dict[str, Any] | None]"


# --------------------------------------------------------------------------
# Symbol requirements
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class SymbolRequirement:
    """One global symbol, and every ISF type it is known to take.

    ``alternatives`` is ordered by preference: the first entry whose scope
    applies *and* whose descriptor resolves against the profile in hand wins.
    The ordering therefore carries a second meaning -- the head of the tuple
    is what a caller with no release or architecture information gets, which
    is exactly what `generators.known_symbols.KNOWN_SYMBOL_TYPES` is.

    ``optional`` marks a symbol whose absence is not a profile defect, either
    because it is a fallback spelling for another name or because only one
    plugin reads it. It does not mean "unimportant"; it means a completeness
    report should not count it as a gap.
    """

    name: str
    alternatives: tuple[DescriptorForm, ...]
    kernel_range: KernelRange = ANY_RELEASE
    arch_scope: frozenset[str] = ANY_ARCH
    optional: bool = False
    notes: str = ""
    #: Mainline release that introduced this symbol; see `expected_absence`.
    expected_from: Release | None = None

    def __post_init__(self) -> None:
        """Refuse an expected-absence marker on a symbol that is not optional."""
        _reject_unguarded_expectation(self.name, self.optional, self.expected_from)

    def applies_to(self, release: Release | None, arch: str | None) -> bool:
        """Whether this symbol exists at all on *release* / *arch*."""
        return scope_applies(self.kernel_range, self.arch_scope, release, arch)

    @property
    def default_descriptor(self) -> dict[str, Any] | None:
        """The head literal spelling, or ``None`` when only shapes are known.

        This is the scope-free answer -- what a caller that knows neither the
        release nor the architecture must be given.
        """
        for alternative in self.alternatives:
            if isinstance(alternative, NamedDescriptor):
                return alternative.as_isf()
        return None


def named(
    descriptor: Mapping[str, Any],
    *,
    since: Release | None = None,
    until: Release | None = None,
    arches: frozenset[str] = ANY_ARCH,
) -> NamedDescriptor:
    """A literal descriptor, scoped to ``[since, until)`` on *arches*."""
    return NamedDescriptor(descriptor, KernelRange(since, until), arches)


def shape(
    *members: str,
    since: Release | None = None,
    until: Release | None = None,
    arches: frozenset[str] = ANY_ARCH,
) -> ShapeDescriptor:
    """A member-shape descriptor, scoped to ``[since, until)`` on *arches*."""
    return ShapeDescriptor(members, KernelRange(since, until), arches)


# --------------------------------------------------------------------------
# Type and enum requirements
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class MemberRequirement:
    """One field a plugin reads, every spelling of it, and where it exists.

    The same three questions `SymbolRequirement` answers, asked one level
    down. A kernel renames a field as readily as it renames a global --
    ``kernel_cap_struct.cap`` became ``kernel_cap_t.val`` in 6.3,
    ``module.core_layout`` became ``module.mem[]`` in 6.4,
    ``mm_struct.mmap`` became the maple tree ``mm_mt`` in 6.1 -- and
    Volatility reads both spellings through ``has_member``. A requirement that
    named only one of them would report a correct modern profile as broken,
    which is exactly what it did before this class existed.

    ``alternatives`` is therefore satisfied by *any* one of its names, and
    ``kernel_range``/``arch_scope`` say which kernels are owed the question at
    all. The two are not redundant: alternatives state "either answer will
    do", scope states "this kernel was never asked". ``upid.pid_chain`` is the
    second kind -- there is no modern spelling of it, the field is simply gone
    since 4.15 -- and stating it as an alternative would be a lie.

    ``config_dependent`` states a third thing neither of the other two can:
    that whether this kernel was asked at all depends on how it was *built*,
    not on which version it is. See the field comment for why it carries a
    reason rather than a flag.
    """

    alternatives: tuple[str, ...]
    kernel_range: KernelRange = ANY_RELEASE
    arch_scope: frozenset[str] = ANY_ARCH
    optional: bool = False
    #: Non-empty when a *build configuration* decides whether this field
    #: exists -- not the release, which `kernel_range` states, and not the
    #: architecture, which `arch_scope` states. Two kernels of the same
    #: version on the same architecture can disagree about a config-gated
    #: field, so neither of the other two scopes can express it and a
    #: `KernelRange` written for one would be wrong on the other.
    #:
    #: The value is the reason, and it must name the ``CONFIG_`` option
    #: responsible; `__post_init__` refuses one that does not. A boolean was
    #: the obvious shape and is the wrong one. This marker turns a loud
    #: BROKEN into a quiet "not applicable", so a wrongly-set one would hide a
    #: real extraction defect forever, and the only defensible form of a
    #: marker like that is one that cannot be set without stating the evidence
    #: a reader can go and check.
    #:
    #: `generators.isf_validator` reads an unsatisfied one as
    #: `Verdict.NOT_APPLICABLE` for the whole contract; see
    #: ``_ContractCheck._note_config_absence`` there for why that verdict
    #: rather than DEGRADED, and for what stays visible in the report.
    config_dependent: str = ""
    #: Mainline release that introduced this field; see `expected_absence`.
    expected_from: Release | None = None

    def __post_init__(self) -> None:
        """Reject the two shapes of config marker that would excuse too much.

        Both refusals exist because this marker is the one entry in the table
        that can only ever make a verdict *kinder*. A misuse of it is silent
        by construction, so the constraints are enforced at construction time
        rather than left to review. `expected_from` is refused the same way.
        """
        _reject_unguarded_expectation(self.name, self.optional, self.expected_from)
        if not self.config_dependent:
            return
        if self.optional:
            raise ValueError(
                f"{self.name}: config_dependent and optional make opposite "
                f"claims -- optional says the plugin runs and reports less, "
                f"config_dependent says it cannot run at all"
            )
        if "CONFIG_" not in self.config_dependent:
            raise ValueError(
                f"{self.name}: a config_dependent reason must name the "
                f"CONFIG_ option the field is gated on, so the excuse can be "
                f"checked against a kernel .config; got {self.config_dependent!r}"
            )

    @property
    def name(self) -> str:
        """The preferred spelling, for messages that need a single name."""
        return self.alternatives[0]

    def applies_to(self, release: Release | None, arch: str | None) -> bool:
        """Whether this kernel has any spelling of this field at all."""
        return scope_applies(self.kernel_range, self.arch_scope, release, arch)

    def satisfied_by(self, present: Container[str]) -> bool:
        """Whether *present* carries any spelling that answers this field."""
        return any(name in present for name in self.alternatives)


@dataclass(frozen=True)
class TypeRequirement:
    """A user type a plugin looks up by name, and the members it touches.

    ``alternatives`` holds interchangeable spellings in preference order:
    ``("kernel_cap_t", "kernel_cap_struct")`` is one requirement with two
    names, not two requirements, because a profile satisfying either satisfies
    the plugin. ``members`` names only the fields the plugin actually reads --
    a readiness report that demanded whole structs would fail every profile.

    ``kernel_range`` and ``arch_scope`` scope the *type* the same way
    `MemberRequirement` scopes a field: ``tk_data`` is the 6.13 spelling of an
    object that is anonymous before it, so asking a 6.12 profile for it by
    name is asking for something that kernel never had.

    ``vol_range`` scopes the same requirement in the other direction -- not by
    what the kernel has, but by what the *consumer* asks for. Volatility's own
    type-class gate is the case that needed it: ``module_sect_attr`` is
    mandatory on 2.27.0, optional on 2.27.1 and later, and not looked up at all
    on the 2.10.0 arm64 fork. Writing a requirement as two entries over
    disjoint build windows, one mandatory and one optional, states all three
    without a branch.
    """

    alternatives: tuple[str, ...]
    members: tuple[MemberRequirement, ...] = ()
    optional: bool = False
    kernel_range: KernelRange = ANY_RELEASE
    arch_scope: frozenset[str] = ANY_ARCH
    vol_range: VolatilityRange = ANY_BUILD

    @property
    def name(self) -> str:
        """The preferred spelling, for messages that need a single name."""
        return self.alternatives[0]

    def applies_to(self, release: Release | None, arch: str | None) -> bool:
        """Whether this kernel has any spelling of this type at all."""
        return scope_applies(self.kernel_range, self.arch_scope, release, arch)

    def asked_by(self, build: VolBuild) -> bool:
        """Whether *build* of Volatility looks this type up at all."""
        return self.vol_range.contains(build)


@dataclass(frozen=True)
class EnumRequirement:
    """An enum a plugin resolves by name, and the enumerators it compares against.

    Scoped like every other requirement kind, and for the same reason: an enum
    can be as new as the field it describes. ``mod_mem_type`` arrived in 6.4
    with ``module.mem[]``, so a 5.15 profile is right not to carry it.
    ``optional`` is left meaning only what it means elsewhere -- that the
    plugin guards the lookup -- rather than doubling as a way to excuse a
    kernel that never had the enum.
    """

    name: str
    enumerators: tuple[str, ...] = ()
    optional: bool = False
    kernel_range: KernelRange = ANY_RELEASE
    arch_scope: frozenset[str] = ANY_ARCH

    @property
    def alternatives(self) -> tuple[str, ...]:
        """The single spelling, so messages can treat all requirements alike."""
        return (self.name,)

    def applies_to(self, release: Release | None, arch: str | None) -> bool:
        """Whether this kernel has this enum at all."""
        return scope_applies(self.kernel_range, self.arch_scope, release, arch)


def member(
    *alternatives: str,
    since: Release | None = None,
    until: Release | None = None,
    arches: frozenset[str] = ANY_ARCH,
    optional: bool = False,
    config_dependent: str = "",
    expected_from: Release | None = None,
) -> MemberRequirement:
    """One field, spelled any of *alternatives*, on ``[since, until)``/*arches*.

    *config_dependent* is the reason a correctly-built kernel may not have this
    field at all; it must name a ``CONFIG_`` option. See
    `MemberRequirement.config_dependent`. *expected_from* is the release that
    introduced an optional field; see `expected_absence`.
    """
    return MemberRequirement(
        alternatives,
        KernelRange(since, until),
        arches,
        optional,
        config_dependent,
        expected_from,
    )


#: What `user_type` accepts for ``members``. A bare string is the common case
#: -- one spelling, every kernel -- and stays spelled as a string so the table
#: reads as the list of fields it is; anything scoped or alternated is written
#: out with `member`.
MemberSpec: TypeAlias = "str | MemberRequirement"


def user_type(
    *alternatives: str,
    members: tuple[MemberSpec, ...] = (),
    optional: bool = False,
    since: Release | None = None,
    until: Release | None = None,
    arches: frozenset[str] = ANY_ARCH,
    vol_since: VolBuild | None = None,
    vol_until: VolBuild | None = None,
) -> TypeRequirement:
    """A user type requirement; extra positional names are alternative spellings.

    *since*/*until* bound the kernels that have the type; *vol_since*/*vol_until*
    bound the Volatility builds that ask for it. Both default to unbounded, so
    the overwhelming majority of entries say neither.
    """
    return TypeRequirement(
        alternatives,
        tuple(
            spec if isinstance(spec, MemberRequirement) else MemberRequirement((spec,))
            for spec in members
        ),
        optional,
        KernelRange(since, until),
        arches,
        VolatilityRange(vol_since, vol_until),
    )


#: A whole answer to one question, as a tuple of complete alternatives. Each
#: alternative is the frozenset of names that must *all* be present for that
#: alternative to count. Deliberately the same shape as
#: `core.constants.SYMBOL_ALTERNATIVE_GROUPS`, so `constants.group_is_answered`
#: reads one of these unchanged and the project keeps one definition of
#: "answered" rather than two.
AlternativeGroup: TypeAlias = "tuple[frozenset[str], ...]"


@dataclass(frozen=True)
class PluginContract:
    """Everything one Volatility plugin needs from a profile.

    ``symbols`` are hard requirements -- the plugin dereferences them
    unconditionally and raises without them. ``optional_symbols`` are the ones
    it guards with ``has_symbol``. ``symbol_alternatives`` covers the cases
    where the plugin accepts either of two whole answers, such as ``prb``
    against the legacy ``log_first_idx``/``log_next_idx``/``clear_idx`` trio.

    ``optional_symbol_alternatives`` is the second of those crossed with the
    first: a question with several whole answers that the plugin then *guards*,
    so no answer at all costs it output rather than the run.
    ``linux.check_syscall``'s 32-bit table is the case -- it is reached only
    through a ``try: get_symbol(...) except SymbolError`` and skipped when
    absent, and it is spelled either ``ia32_sys_call_table`` or
    ``ia32_sys_call`` depending on the kernel. Stating it in
    ``symbol_alternatives`` would report a kernel that has neither as broken
    when the plugin runs fine without it; stating it in ``optional_symbols``
    could only ever name one of the two spellings. The pairing is deliberately
    the same one ``symbols``/``optional_symbols`` already make, so the checker
    parameterises one group routine rather than growing a second.

    No consumer reads `types` or `enums` yet; they are declared now so WI-6's
    readiness report has something to read rather than having to re-derive the
    contract from plugin source.

    ``kernel_range`` and ``arch_scope`` scope the *plugin*, not any one thing
    it reads, and they are the difference between "this profile is defective"
    and "this question was never asked here". ``linux.check_idt`` reads an
    interrupt descriptor table that exists only on x86, and the ARM64
    Volatility fork does not ship the module at all; ``linux.ebpf`` reads an
    IDR that no pre-eBPF kernel has. Both were reported BROKEN against correct
    profiles until this pair existed, because every individual requirement
    they name really is absent -- the requirements were right and the question
    was wrong. A contract outside its own scope is not judged at all:
    `generators.isf_validator` short-circuits it to NOT_APPLICABLE and leaves
    it out of the broken count.

    The two fields are deliberately the same `KernelRange` and architecture
    frozenset every requirement below carries, so `ScopedRequirement` covers a
    whole contract as readily as one member and the validator reuses its one
    three-way scope decision rather than growing a second.
    """

    plugin: str
    symbols: tuple[str, ...] = ()
    optional_symbols: tuple[str, ...] = ()
    symbol_alternatives: tuple[AlternativeGroup, ...] = ()
    optional_symbol_alternatives: tuple[AlternativeGroup, ...] = ()
    types: tuple[TypeRequirement, ...] = ()
    enums: tuple[EnumRequirement, ...] = ()
    kernel_range: KernelRange = ANY_RELEASE
    arch_scope: frozenset[str] = ANY_ARCH
    notes: str = ""
    #: Symbols this contract reads for their *address* only, never
    #: dereferencing them as their declared type. A ``void``-typed symbol is
    #: fatal to a plugin that builds an object out of it and harmless to one
    #: that takes ``.address`` off it, and the difference is per contract, not
    #: per symbol: ``automagic/linux.py`` reads
    #: ``get_symbol("init_task").address`` (:136), ``init_mm`` (:165) and
    #: ``init_files`` (:183) and builds its task object from the *type*
    #: instead -- ``module.object(object_type="task_struct", offset=...,
    #: absolute=True)`` at :154-156, off an address the swapper-signature scan
    #: produced -- while ``plugins/linux/pslist.py:265`` calls
    #: ``object_from_symbol(symbol_name="init_task")`` and
    #: ``contexts/__init__.py:307-313`` raises ``TypeError`` the moment
    #: ``symbol_val.type`` is ``None``. Same symbol, opposite verdicts, so the
    #: marker belongs to the contract that reads it.
    #:
    #: Measured against all three evaluation checkouts (2.27.1, 2.28.2 stock
    #: develop, 2.10.0 arm64 fork) by loading a hand-built ISF whose symbol
    #: carries Pakunoda's ``VOID_TYPE`` descriptor: ``get_symbol(name).address``
    #: returns the address in every one of them, so the address-only half is
    #: exact. The dereferencing half fails one step later than the line cited
    #: above rather than at it -- a ``{"kind": "base", "name": "void"}``
    #: descriptor *is* a ``type`` key, so ``intermed.py:670-675`` builds an
    #: ``objects.Void`` template rather than leaving ``.type`` at ``None``, and
    #: ``object_from_symbol`` returns a ``Void`` whose first member access
    #: raises ``AttributeError: Unable to find pid for type ... Void``. That is
    #: the same shape as the ``Unable to find offs_real for type Void`` this
    #: project measured on ``linux.boottime``. Both verdicts stand; only the
    #: exception's name differs from the ``TypeError`` path, which is what a
    #: profile that omits the ``type`` key entirely would hit instead.
    address_only_symbols: frozenset[str] = frozenset()
    #: Symbols whose *bytes* this consumer reads, not just their address, and
    #: which therefore have to carry a usable ``constant_data`` in the ISF.
    #: Present-and-non-empty-and-base64-decodable, all three: Volatility's
    #: `LinuxIdentifier.get_identifier` (``automagic/symbol_cache.py:87-93``,
    #: byte-identical in the 2.10.0 arm64 fork) is
    #: ``linux_banner = json.get("symbols", {}).get("linux_banner", {})
    #: .get("constant_data", None)`` followed by ``if linux_banner:`` -- so an
    #: empty string is falsy and is rejected exactly as absence is, and a
    #: profile that fails this never enters the banner dictionary and can never
    #: be selected for any image.
    #:
    #: Per contract rather than per symbol, for the same reason
    #: `address_only_symbols` is: only the stacker matches profiles on the
    #: banner's bytes. As it happens no other contract in `PLUGIN_CONTRACTS`
    #: names ``linux_banner`` at all -- the stacker's ``symbols`` tuple below
    #: is its only occurrence -- so today the distinction costs nothing. It is
    #: stated per contract anyway because the alternative, a global
    #: "linux_banner must have constant_data" rule, would start reporting
    #: plugins broken over a field they never read the moment any of them
    #: names the symbol for its address the way the stacker names
    #: ``init_task``.
    symbols_requiring_constant_data: frozenset[str] = frozenset()
    #: True when the consumer looks the contract's types up *by name* and never
    #: inspects their members, so a member gap cannot break it. Only the
    #: symbol-table constructor is like this -- ``intermed.py:442-447``
    #: (byte-identical in 2.27.1 and 2.28.2, :430-435 in the arm64 fork) is
    #: ``if name not in self.types: raise ValueError(...)`` and reads nothing
    #: else. The members stay declared below because a shapeless ``hlist_head``
    #: really does break ``extensions.hlist_head`` later; this flag only stops
    #: the readiness report from claiming the table will not construct.
    types_checked_by_name_only: bool = False
    #: The single ``CONFIG_`` option that decides whether this plugin's subject
    #: was *built into* the kernel at all -- not which version it is, which
    #: `kernel_range` states, and not which architecture, which `arch_scope`
    #: states. Two kernels of the same version on the same architecture can
    #: disagree about it, so neither of the other two scopes can express it.
    #:
    #: An **option name**, and deliberately not the reason sentence that
    #: `MemberRequirement.config_dependent` carries. The two markers answer
    #: different questions. That one is a static assertion made where no
    #: evidence is available, so all it can offer a reader is a claim to go and
    #: check, and it is required to name the option inside it. This one is a
    #: *lookup key*: `generators.isf_validator` resolves it against the kernel
    #: configuration recovered from the image itself, so it must be the bare
    #: option and nothing else.
    #:
    #: It can only ever make a verdict kinder, so it is deliberately weak. Only
    #: an option the recovered config says is *explicitly off* excuses the
    #: contract. An option that is set, and an option nothing was recovered
    #: for, both leave the contract judged exactly as it would be without this
    #: field -- otherwise a kernel that really does carry the symbol would have
    #: a genuine extraction defect quietly excused. See
    #: ``_ContractCheck._check_config_gate`` for the resolution.
    config_option: str = ""

    def __post_init__(self) -> None:
        """Refuse a config marker that is not a config option.

        Enforced at construction rather than left to review for the same reason
        `MemberRequirement.__post_init__` is: this is a marker whose misuse is
        silent, because from an ISF alone "the kernel was built without it" and
        "Pakunoda failed to extract it" look identical.
        """
        if not self.config_option:
            return
        if not self.config_option.startswith("CONFIG_"):
            raise ValueError(
                f"{self.plugin}: config_option must be the bare CONFIG_ option "
                f"this plugin's subject is built under, so it can be resolved "
                f"against a recovered kernel config; got {self.config_option!r}"
            )
        if not self.symbols:
            raise ValueError(
                f"{self.plugin}: config_option needs at least one hard symbol "
                f"to gate on -- the marker fires only when the profile carries "
                f"none of them, and a contract with no hard symbol would be "
                f"excused unconditionally"
            )

    def applies_to(self, release: Release | None, arch: str | None) -> bool:
        """Whether this plugin can exist at all on *release* / *arch*."""
        return scope_applies(self.kernel_range, self.arch_scope, release, arch)

    def types_for(self, build: VolBuild = DEFAULT_VOL_BUILD) -> tuple[TypeRequirement, ...]:
        """The type requirements *build* of Volatility actually imposes.

        Every contract but the type-class gate returns all of its types here,
        because a plugin's own type lookups have not moved across the builds
        this project evaluates against. The gate is the exception, and the
        reason this is a method rather than the plain ``types`` tuple.
        """
        return tuple(
            requirement for requirement in self.types if requirement.asked_by(build)
        )

    def unbuilt_subject(self, present: Container[str]) -> bool:
        """Whether *present* carries **none** of the symbols this option compiles in.

        All-or-nothing on purpose, and it is the property that separates a build
        fact from an extraction defect. ``CONFIG_FUNCTION_TRACER=n`` removes
        ``ftrace_ops_list`` and ``ftrace_list_end`` together; a profile carrying
        one and not the other was not built that way, it was read that way, and
        letting the marker excuse it would let a half-failed decode launder
        itself into "not applicable" forever.

        Takes the names the profile *has*, the same polarity as
        `MemberRequirement.satisfied_by` and `core.constants.group_is_answered`,
        so a caller can pass the ISF's own ``symbols`` mapping rather than
        building an inverted set to hand over.

        Reads `symbols` rather than a second list of names beside it. For every
        contract that carries a `config_option` the two are the same set, and a
        copy would only give them somewhere to drift apart.
        """
        return bool(self.config_option) and not any(
            name in present for name in self.symbols
        )

    @property
    def all_symbol_names(self) -> frozenset[str]:
        """Every symbol name this plugin might dereference, however guarded."""
        names = set(self.symbols) | set(self.optional_symbols)
        for group in (*self.symbol_alternatives, *self.optional_symbol_alternatives):
            for answer in group:
                names |= answer
        return frozenset(names)


# --------------------------------------------------------------------------
# Descriptor shorthands
#
# The table below is long and every line of it is a transcription of what
# dwarf2json emits. These four keep each line readable as that transcription
# instead of as four levels of nested braces.
# --------------------------------------------------------------------------


def _base(name: str) -> dict[str, Any]:
    return {"kind": "base", "name": name}


def _struct(name: str) -> dict[str, Any]:
    return {"kind": "struct", "name": name}


def _ptr(subtype: Mapping[str, Any]) -> dict[str, Any]:
    return {"kind": "pointer", "subtype": dict(subtype)}


def _array(subtype: Mapping[str, Any], count: int = 0) -> dict[str, Any]:
    return {"kind": "array", "subtype": dict(subtype), "count": count}


_VOID = _base("void")
_FUNCTION_PTR = {"kind": "pointer", "subtype": {"kind": "function"}}

#: Handed out by `generators.known_symbols.get_symbol_type` for any name this
#: table does not cover. Owned here because the emitter, the donor path and
#: the validator all test against it and none of them should spell it again.
VOID_TYPE: Mapping[str, Any] = MappingProxyType(dict(_VOID))

#: Marks an array whose true element count is NR_CPUS rather than a fixed
#: number. `generators.isf_generator` recognises it and substitutes the real
#: per-dump CPU count derived from BTF's ``cpumask`` struct.
#:
#: Deliberately 1, today's placeholder: a caller with no BTF access cannot
#: derive anything, so leaving the sentinel in place reproduces the historical
#: count-of-1 behaviour byte for byte. The corpus shows why no literal would
#: do -- ``__per_cpu_offset`` is dimensioned 8192, 5120, 4096, 512, 256 or 1
#: across the 17 ground-truth profiles.
CPU_COUNT_SENTINEL: int = 1

# Release boundaries referenced more than once, named so the table states the
# kernel fact rather than repeating a bare tuple.
_V4_2: Release = (4, 2)
#: `085db2c04557` "netfilter: Per network namespace netfilter hooks." moved the
#: hook tables into `struct netns_nf` and deleted the global `nf_hooks` array in
#: the same commit, so one boundary carries both halves of that question.
_V4_3: Release = (4, 3)
_V4_9: Release = (4, 9)
_V4_11: Release = (4, 11)
#: `dc4bb0e23561` "bpf: Introduce bpf_prog ID" added `DEFINE_IDR(prog_idr)`,
#: which is the one symbol `linux.ebpf` refuses to run without.
_V4_13: Release = (4, 13)
_V4_14: Release = (4, 14)
_V4_15: Release = (4, 15)
#: `b0f38338aef2` "netfilter: reduce size of hook entry point locations" split
#: the 2-D `netns_nf.hooks[][]` into the per-family `hooks_ipv4[]` family.
_V4_16: Release = (4, 16)
_V4_18: Release = (4, 18)
#: `80ffbaa5b1bd` "kallsyms: reduce size of kallsyms_markers and
#: kallsyms_num_syms" retyped both from `unsigned long` to `unsigned int` in
#: one commit, which is why one boundary carries both rows. Volatility states
#: the same release in `framework/symbols/linux/kallsyms.py` and this repo's
#: `scanners/kallsyms_anchors.py` docstring already did.
_V4_20: Release = (4, 20)
_V5_0: Release = (5, 0)
#: `52782c92ac85` "kthread: save thread function" added `kthread.threadfn`,
#: which `linux.kthreads` names in its own refusal message.
_V5_8: Release = (5, 8)
_V5_10: Release = (5, 10)
#: `d6986ce24fc0` "kthread: dynamically allocate memory to store kthread's full
#: name" added `kthread.full_name`.
_V5_17: Release = (5, 17)
#: `d4af56c5c7c6` "mm: start tracking VMAs with maple tree" added
#: `mm_struct.mm_mt`, and `763ecb035029` "mm: remove the vma linked list"
#: deleted `mm_struct.mmap` and `vm_area_struct.vm_next` in the same release,
#: so one boundary carries both halves of the VMA-walk question.
_V6_1: Release = (6, 1)
#: `60443c88f3a8` "kallsyms: Improve the performance of kallsyms_lookup_name()"
#: added `kallsyms_seqs_of_names`.
_V6_2: Release = (6, 2)
_V6_4: Release = (6, 4)
_V6_9: Release = (6, 9)
_V6_13: Release = (6, 13)
_V6_19: Release = (6, 19)
_V7_0: Release = (7, 0)

_X86_64_ONLY = frozenset({ARCH_X86_64})
_AARCH64_ONLY = frozenset({ARCH_AARCH64})


def _sym(
    name: str,
    *alternatives: DescriptorForm,
    since: Release | None = None,
    until: Release | None = None,
    arches: frozenset[str] = ANY_ARCH,
    optional: bool = False,
    notes: str = "",
    expected_from: Release | None = None,
) -> SymbolRequirement:
    """One row of `SYMBOL_REQUIREMENTS`, with symbol-level scope."""
    return SymbolRequirement(
        name=name,
        alternatives=alternatives,
        kernel_range=KernelRange(since, until),
        arch_scope=arches,
        optional=optional,
        notes=notes,
        expected_from=expected_from,
    )


_LIST_HEAD = named(_struct("list_head"))
_SEQ_OPERATIONS = named(_struct("seq_operations"))

_REQUIREMENTS: tuple[SymbolRequirement, ...] = (
    # ---- Processes ------------------------------------------------------
    _sym("init_task", named(_struct("task_struct"))),
    _sym("init_pid_ns", named(_struct("pid_namespace"))),
    _sym("init_mm", named(_struct("mm_struct"))),
    _sym("init_files", named(_struct("files_struct"))),
    _sym("init_fs", named(_struct("fs_struct"))),
    _sym("init_cred", named(_struct("cred"))),
    _sym("init_nsproxy", named(_struct("nsproxy"))),
    _sym("init_uts_ns", named(_struct("uts_namespace"))),
    _sym("init_user_ns", named(_struct("user_namespace"))),
    _sym("nr_threads", named(_base("int"))),
    _sym("pid_max", named(_base("int")), optional=True),
    # `pid_hash`/`pidhash_shift` are the pre-4.15 pid lookup; 4.15 replaced the
    # hash table with an IDR inside `struct pid_namespace`, so both names stop
    # existing there. Observed only on the 3.10 corpus profile.
    _sym("pid_hash", named(_ptr(_struct("hlist_head"))), until=_V4_15, optional=True),
    _sym("pidhash_shift", named(_base("unsigned int")), until=_V4_15, optional=True),
    # Per-CPU, so BTF types it too and both sources agree on `rq`. Encoded here
    # anyway because the no-BTF donor path has no other route to it.
    _sym("runqueues", named(_struct("rq"))),
    _sym("cpu_number", named(_base("int")), optional=True),
    # ---- Modules --------------------------------------------------------
    _sym("modules", _LIST_HEAD),
    _sym("module_kset", named(_ptr(_struct("kset")))),
    # 4.15 replaced the `module_addr_min`/`module_addr_max` bounds pair with a
    # latch tree rooted at `mod_tree`. The two spellings are one question with
    # two answers, which `PLUGIN_CONTRACTS["hidden_modules"]` states as a group.
    _sym("mod_tree", named(_struct("mod_tree_root")), since=_V4_15),
    _sym("module_addr_min", named(_base("long unsigned int")), until=_V4_15),
    _sym("module_addr_max", named(_base("long unsigned int")), until=_V4_15),
    # Count 0 is a placeholder: every emitting leg overwrites it with the count
    # measured from the image. No literal fits and 0 itself is unsafe -- the
    # rationale lives in `core.taint_flags`.
    _sym("taint_flags", named(_array(_struct("taint_flag")))),
    _sym("ftrace_mod_maps", _LIST_HEAD, since=_V4_15),
    _sym("ftrace_ops_trampoline_list", _LIST_HEAD, since=_V5_10),
    _sym("bpf_kallsyms", _LIST_HEAD),
    # ---- Networking -----------------------------------------------------
    _sym("init_net", named(_struct("net"))),
    _sym("net_namespace_list", _LIST_HEAD),
    _sym("socket_file_ops", named(_struct("file_operations"))),
    _sym("sockfs_dentry_operations", named(_struct("dentry_operations"))),
    _sym("tcp4_seq_afinfo", named(_struct("tcp_seq_afinfo")), until=_V4_18),
    _sym("tcp6_seq_afinfo", named(_struct("tcp_seq_afinfo")), until=_V4_18),
    _sym("udp4_seq_afinfo", named(_struct("udp_seq_afinfo")), until=_V4_18),
    _sym("udp6_seq_afinfo", named(_struct("udp_seq_afinfo")), until=_V4_18),
    _sym("udplite4_seq_afinfo", named(_struct("udp_seq_afinfo")), until=_V4_18),
    _sym("udplite6_seq_afinfo", named(_struct("udp_seq_afinfo")), until=_V4_18),
    # 4.18 folded the per-protocol seq_file plumbing into plain
    # `seq_operations`, which is why `linux.check_afinfo` reads the `*_seq_ops`
    # family on a modern kernel and the `*_seq_afinfo` family on an old one.
    _sym("tcp4_seq_ops", _SEQ_OPERATIONS, since=_V4_18),
    _sym("tcp6_seq_ops", _SEQ_OPERATIONS, since=_V4_18),
    _sym("udp_seq_ops", _SEQ_OPERATIONS, since=_V4_18),
    _sym("udp6_seq_ops", _SEQ_OPERATIONS, since=_V4_18),
    _sym("raw_seq_ops", _SEQ_OPERATIONS),
    _sym("raw6_seq_ops", _SEQ_OPERATIONS),
    _sym("arp_seq_ops", _SEQ_OPERATIONS),
    _sym("unix_seq_ops", _SEQ_OPERATIONS),
    _sym("packet_seq_ops", _SEQ_OPERATIONS),
    # The pre-4.3 netfilter hook table: `struct list_head nf_hooks[
    # NFPROTO_NUMPROTO=13][NF_MAX_HOOKS=8]`. `085db2c04557` (4.3) moved the
    # hooks into `struct net` and deleted this array in the same commit, which
    # is why the window closes at 4.3 rather than at 4.15 as it once said --
    # Volatility's own `NetfilterImp_to_4_3` is named for the same boundary and
    # gates on nothing but `has_symbol("nf_hooks")`.
    _sym(
        "nf_hooks",
        named(_array(_array(_struct("list_head"), 8), 13)),
        until=_V4_3,
        optional=True,
    ),
    # ---- Filesystem -----------------------------------------------------
    _sym("super_blocks", _LIST_HEAD),
    _sym("mount_hashtable", named(_ptr(_struct("hlist_head")))),
    _sym("mountpoint_hashtable", named(_ptr(_struct("hlist_head")))),
    _sym("proc_root", named(_struct("proc_dir_entry"))),
    _sym("sysctl_table_root", named(_struct("ctl_table_root"))),
    # ---- Logging --------------------------------------------------------
    _sym("log_buf", named(_ptr(_base("char")))),
    _sym("log_buf_len", named(_base("unsigned int"))),
    _sym("log_first_idx", named(_base("unsigned int")), until=_V5_10),
    _sym("log_next_idx", named(_base("unsigned int")), until=_V5_10),
    _sym("clear_idx", named(_base("unsigned int")), until=_V5_10),
    _sym("prb", named(_ptr(_struct("printk_ringbuffer"))), since=_V5_10),
    # ---- Memory ---------------------------------------------------------
    _sym("page_offset_base", named(_base("long unsigned int")), arches=_X86_64_ONLY),
    _sym("vmalloc_base", named(_base("long unsigned int")), arches=_X86_64_ONLY),
    # The one symbol in this table whose *type* splits cleanly by architecture:
    # `unsigned long vmemmap_base` on x86_64 (13/13 profiles), `struct page
    # *vmemmap` reached through a void pointer on aarch64 (4/4). The x86_64
    # spelling leads so that a caller who knows no architecture keeps the
    # historical answer.
    _sym(
        "vmemmap_base",
        named(_base("long unsigned int"), arches=_X86_64_ONLY),
        named(_ptr(_VOID), arches=_AARCH64_ONLY),
    ),
    _sym(
        "mem_section",
        named(_ptr(_ptr(_struct("mem_section"))), since=_V4_15),
        named(_array(_ptr(_struct("mem_section")), 4096), until=_V4_15),
    ),
    # `pg_data_t` is a typedef of `struct pglist_data`, and which of the two
    # dwarf2json keeps is a property of the dwarf2json build rather than of the
    # kernel: 3.10 and 6.14 say `pglist_data`, the fifteen profiles between them
    # say `pg_data_t`. Both are listed unscoped, so the emitter's resolve guard
    # picks whichever this profile actually defines.
    _sym(
        "node_data",
        named(_array(_ptr(_struct("pg_data_t")))),
        named(_array(_ptr(_struct("pglist_data")))),
    ),
    _sym("mem_map", named(_ptr(_struct("page"))), optional=True),
    _sym("vmap_area_list", _LIST_HEAD, until=_V6_9),
    _sym("vmap_nodes", named(_ptr(_struct("vmap_node"))), since=_V6_9),
    _sym("nr_vmap_nodes", named(_base("unsigned int")), since=_V6_9),
    # The DTB symbols keep `long unsigned int` at the head even though all 17
    # ground-truth profiles spell them as `pgd_t` arrays. Volatility reads only
    # the *address* of these (`LinuxIntelStacker`), and Pakunoda's own
    # page-table walker reads only the value, so the richer spelling buys
    # nothing -- while a `pgd_t` a profile does not define makes the emitter's
    # `descriptor_resolves` guard fall through to BTF and then to void, which
    # is strictly worse than the integer. The array forms are kept as later
    # alternatives for a resolution-aware caller.
    _sym(
        "init_top_pgt",
        named(_base("long unsigned int")),
        named(_array(_struct("pgd_t"))),
        arches=_X86_64_ONLY,
    ),
    _sym(
        "init_level4_pgt",
        named(_base("long unsigned int")),
        named(_array(_struct("pgd_t"))),
        arches=_X86_64_ONLY,
    ),
    _sym(
        "swapper_pg_dir",
        named(_base("long unsigned int")),
        named(_array(_struct("pgd_t"), 512)),
    ),
    _sym(
        "__per_cpu_offset",
        named(_array(_base("long unsigned int"), CPU_COUNT_SENTINEL)),
    ),
    # ---- Kernel text ----------------------------------------------------
    _sym("linux_banner", named(_array(_base("char")))),
    _sym("_text", named(_array(_base("char")))),
    _sym("_etext", named(_array(_base("char")))),
    _sym("_stext", named(_array(_base("char")))),
    # The init-text window `[_sinittext, _einittext)` is freed after boot, and
    # `_end` closes the kernel image; all three are linker-script symbols with
    # no C declaration, so dwarf2json types them the way it types every other
    # linker symbol -- an unsized `char` array. Present on every kernel back to
    # 2.6.26.
    _sym("_sinittext", named(_array(_base("char")))),
    _sym("_einittext", named(_array(_base("char")))),
    _sym("_end", named(_array(_base("char")))),
    # ---- Kernel symbol table --------------------------------------------
    # `include/asm-generic/vmlinux.lds.h` brackets the `__ksymtab` and
    # `__ksymtab_gpl` output sections with these four linker symbols, and both
    # sections hold `struct kernel_symbol`, so dwarf2json emits an unsized
    # array of that struct rather than the `char` array it gives a linker
    # symbol with no section type. The pair count is fixed by the section
    # bracketing, not by the release: 2.6.26 already has all four.
    #
    # No `since=` gate on any of them, here or on the two rows below. A gate
    # buys nothing for a symbol whose *type* never moved -- a kernel that
    # lacks the symbol has no symbol to type, and one that has it is typed
    # right either way. `since=` earns its place only where the declaration
    # itself changed across releases, as on `kallsyms_num_syms` and
    # `kallsyms_token_table` below. Absence is already handled one layer down:
    # `descriptor_resolves` drops an alternative whose target struct is missing
    # from the emitted profile, so a profile without `kernel_symbol` degrades
    # these to void on its own.
    _sym("__start___ksymtab", named(_array(_struct("kernel_symbol")))),
    _sym("__stop___ksymtab", named(_array(_struct("kernel_symbol")))),
    _sym("__start___ksymtab_gpl", named(_array(_struct("kernel_symbol")))),
    _sym("__stop___ksymtab_gpl", named(_array(_struct("kernel_symbol")))),
    # ---- Syscalls and interrupts ----------------------------------------
    _sym(
        "sys_call_table",
        named(_array(_FUNCTION_PTR), since=_V4_15),
        named(_array(_base("long unsigned int")), until=_V4_15),
    ),
    # The 3.10 table is dimensioned by __NR_syscall_compat_max; from 4.15 it is
    # an extern declaration and dwarf2json emits count 0.
    _sym(
        "ia32_sys_call_table",
        named(_array(_FUNCTION_PTR), since=_V4_15),
        named(_array(_FUNCTION_PTR, 383), until=_V4_15),
        arches=_X86_64_ONLY,
    ),
    _sym(
        "x32_sys_call_table",
        named(_array(_FUNCTION_PTR)),
        arches=_X86_64_ONLY,
        optional=True,
    ),
    # The 6.9 spelling of the two tables above. Commit 1e3ad78334a6 replaced
    # the compat dispatch *arrays* with switch-statement *functions*
    # (`ia32_sys_call()`, `x32_sys_call()`, `x64_sys_call()`), so a kernel that
    # has the function has no table and vice versa -- they are two spellings of
    # one capability, not two capabilities. The change was backported into the
    # 5.15.y and 6.1.y stable trees alongside the BHI mitigations, which is why
    # the corpus split is *not* a release window and no `since=`/`until=`
    # appears on either row here:
    #
    #   table  3.10 centos-7, 4.15 ubuntu-18.04, 4.18 alma-8, 4.19 debian-10,
    #          5.4 ubuntu-20.04, 5.10 debian-11, 5.14 alma-9, 5.14 rocky-9,
    #          6.4 opensuse-leap-15.6
    #   func   5.15 ubuntu-22.04(-173), 6.1 debian-12, 6.8 fedora-40,
    #          6.8 ubuntu-24.04, 6.11 fedora-41, 6.14 tumbleweed, 6.19 arch
    #
    # openSUSE Leap 15.6 is the row that kills every version-window story: a
    # frozen SLE 6.4 tree that never took the backport and still carries the
    # table at a release where mainline has the function. Every x86_64 profile
    # in the corpus carries exactly one of the two.
    #
    # `void` is the *measured* descriptor, not a gap. These are function
    # symbols, and dwarf2json emits no type for a function: all four x86_64
    # ground-truth profiles that carry `ia32_sys_call` (debian-12 6.1,
    # fedora-40 6.8, fedora-41 6.11, ubuntu-24.04 6.8) spell it
    # ``{"kind": "base", "name": "void"}``. Declaring it here says so, so that
    # nobody later "fixes" it into the array descriptor its predecessor took.
    # `linux.check_syscall`'s `address_only_symbols` records the consequence
    # for the readiness report.
    #
    # Neither is scoped by release, but both are x86_64-only: the aarch64
    # 32-bit compat table is `compat_sys_call_table`, a different symbol on a
    # different architecture, present on all five aarch64 profiles in the
    # corpus and never alongside either name here.
    _sym("ia32_sys_call", named(_VOID), arches=_X86_64_ONLY, optional=True),
    _sym("x32_sys_call", named(_VOID), arches=_X86_64_ONLY, optional=True),
    # `gate_desc[256]` from 5.10, `gate_desc[0]` before it -- never
    # `gate_struct`, which no ground-truth profile spells. The `gate_struct`
    # this table used to carry came from Pakunoda's own output being read back
    # in as if it were ground truth.
    _sym(
        "idt_table",
        named(_array(_struct("gate_desc"), 256), since=_V5_10),
        named(_array(_struct("gate_desc")), until=_V5_10),
        arches=_X86_64_ONLY,
    ),
    _sym("idt_descr", named(_struct("desc_ptr")), arches=_X86_64_ONLY, optional=True),
    # ---- Tracing --------------------------------------------------------
    _sym("ftrace_ops_list", named(_ptr(_struct("ftrace_ops")))),
    _sym("ftrace_list_end", named(_struct("ftrace_ops"))),
    # 4.19 switched tracepoint pointer sections to 4-byte relative offsets on
    # architectures that support them, so the element type narrows from a
    # pointer to an int.
    _sym(
        "__start___tracepoints_ptrs",
        named(_array(_base("int")), since=(4, 19)),
        named(_array(_ptr(_struct("tracepoint"))), until=(4, 19)),
    ),
    _sym(
        "__stop___tracepoints_ptrs",
        named(_array(_base("int")), since=(4, 19)),
        named(_array(_ptr(_struct("tracepoint"))), until=(4, 19)),
    ),
    # ---- Graphics -------------------------------------------------------
    _sym("num_registered_fb", named(_base("int"))),
    # Count 32 is `FB_MAX` and is unanimous across all 17 profiles, so unlike
    # `taint_flags` (measured per image) it is a real fixed dimension.
    # Volatility re-slices it with the runtime `num_registered_fb` anyway.
    _sym("registered_fb", named(_array(_ptr(_struct("fb_info")), 32))),
    # ---- Timekeeping ----------------------------------------------------
    _sym("shadow_timekeeper", named(_struct("timekeeper"))),
    # Anonymous until 6.13, a real `struct tk_data` from there. The shape form
    # is the placeholder WI-3 will resolve; until then a pre-6.13 kernel gets
    # no type here, which is what it got before this table existed.
    _sym(
        "tk_core",
        named(_struct("tk_data"), since=_V6_13),
        shape("seq", "timekeeper", until=_V6_13),
    ),
    _sym("timekeeper", named(_struct("timekeeper")), until=_V4_15, optional=True),
    # Two pre-4.x boottime fallbacks Volatility still probes. No corpus profile
    # carries either, so no spelling can be asserted -- an entry with no
    # alternatives says exactly that: the contract knows the name matters and
    # has no ground truth for its type, so `get_symbol_type` leaves it void
    # rather than guessing.
    _sym("wall_to_monotonic", until=(3, 17), optional=True),
    _sym("total_sleep_time", until=(3, 17), optional=True),
    _sym("jiffies", named(_base("long unsigned int"))),
    # Same storage as `jiffies` through a linker alias, but a different
    # declared width, and dwarf2json says so in all 17 profiles.
    _sym("jiffies_64", named(_base("long long unsigned int"))),
    # ---- Kallsyms self-description --------------------------------------
    # The symbol-count and marker widths narrowed to `unsigned int` in 4.20,
    # well before the token table changed in 5.10: 5.4 already says
    # `unsigned int` for the count while its token table is still
    # `unsigned char`. Two boundaries, not one.
    #
    # 4.20 is asserted from `80ffbaa5b1bd`, not measured. The ground-truth
    # corpus brackets the boundary without containing it -- every profile is
    # 4.19-or-older (`long unsigned int`) or 5.4-or-newer (`unsigned int`),
    # and no 4.20--5.3 kernel exists in it to place the edge empirically.
    #
    # Getting this edge wrong is not cosmetic. Volatility's `KASConfig` sets
    # `markers_type_size = num_syms_type_size`, and `_symbol_name_at` indexes
    # the marker table at `(index >> 8) * markers_type_size`. Emitting
    # `long unsigned int` for a 4.20 kernel doubles that stride, so every
    # symbol name Volatility resolves is garbage.
    _sym(
        "kallsyms_num_syms",
        named(_base("unsigned int"), since=_V4_20),
        named(_base("long unsigned int"), until=_V4_20),
    ),
    _sym(
        "kallsyms_token_table",
        named(_array(_base("char")), since=_V5_10),
        named(_array(_base("unsigned char")), until=_V5_10),
    ),
    _sym("kallsyms_token_index", named(_array(_base("short unsigned int")))),
    _sym(
        "kallsyms_markers",
        named(_array(_base("unsigned int")), since=_V4_20),
        named(_array(_base("long unsigned int")), until=_V4_20),
    ),
    _sym("kallsyms_names", named(_array(_base("unsigned char")))),
    _sym("kallsyms_offsets", named(_array(_base("int"))), since=_V4_15),
    # `a081b5789255` "kallsyms: Get rid of kallsyms relative base" (Ard
    # Biesheuvel) deleted the symbol in the 7.0 merge window -- it is already
    # absent from v7.0-rc1 -- which is why 6.19.x stable is still
    # base-relative and the bound is 7.0 rather than anything earlier.
    #
    # Not to be confused with the removal of `CONFIG_KALLSYMS_BASE_RELATIVE`,
    # which happened separately and earlier (`64e166099b69`, v6.11) and made
    # the base-relative encoding unconditional: 6.11 through 6.19 all carry
    # this symbol.
    #
    # v7.0 is not uniformly self-relative either -- with `!CONFIG_64BIT &&
    # !CONFIG_RELOCATABLE` the entries are plain absolute `u32` -- but neither
    # 7.0 shape carries a relative base, so one `until` is right for both.
    _sym(
        "kallsyms_relative_base",
        named(_base("long unsigned int")),
        since=_V4_15,
        until=_V7_0,
    ),
    _sym("kallsyms_addresses", named(_array(_base("long unsigned int"))), until=_V5_10),
    # 6.2's `60443c88f3a8` added a name-sorted index so `kallsyms_lookup_name`
    # can binary-search instead of walking every entry. Each element is one
    # byte of a 3-byte big-endian symbol index, which is why the declaration is
    # a `u8` array and not a `u32` one.
    #
    # Deliberately *not* gated to 6.2, though the commit above is a 6.2 one.
    # Tried and reverted 2026-09-08: gating it silences a DEGRADED line on the
    # CentOS 3.10 donor leg, and `TestKallsymsMachinerySymbols` refuses the
    # trade for a reason this same session then confirmed. A `since=` claims
    # the symbol *cannot* exist below the version, and vendor trees backport --
    # the Pixel 7's 6.1.134 Android GKI carries this very array, measured: its
    # 101,664 symbols account for exactly 304,992 bytes between
    # `kallsyms_markers` and `kallsyms_token_table`. A gate would have reported
    # "not owed" on the one image that proves it is. `optional` says the plugin
    # guards the lookup and runs without it, so a kernel that lacks it is never
    # broken. `expected_from` is not that gate come back: it never enters
    # `applies_to`, and presence is judged first, so the Pixel 7 backport still
    # counts; only an *absent* array on a known pre-6.2 kernel is excused.
    _sym(
        "kallsyms_seqs_of_names",
        named(_array(_base("unsigned char"))),
        optional=True,
        expected_from=_V6_2,
    ),
    # ---- Everything else a plugin dereferences ---------------------------
    _sym("iomem_resource", named(_struct("resource"))),
    _sym("prog_idr", named(_struct("idr"))),
    # The latch tree of JITed BPF images, so a JIT address can be turned back
    # into a `bpf_prog_*` name. Mainline calls it 4.11 work (`74451e66d516`),
    # but RHEL backported it: it is present in CentOS 7's
    # System.map-3.10.0-1062.el7.x86_64 as `ffffffff81c08a40 d bpf_tree`. A
    # `since=(4, 11)` gate would therefore void a symbol that demonstrably
    # exists on this project's pre-BTF leg, which is why this row carries none
    # -- see the kernel-symbol-table section above for the general rule.
    # `optional` because a kernel built without a BPF JIT has no tree at all.
    _sym("bpf_tree", named(_struct("latch_tree_root")), optional=True),
    # Volatility's IDStorage helper probes these to tell a pre-4.20 radix tree
    # from the xarray that replaced it, so `linux.ebpf` reads them on old
    # kernels. Both are RADIX_TREE_MAX_PATH-dimensioned.
    _sym(
        "height_to_maxindex",
        named(_array(_base("long unsigned int"), 12)),
        until=_V5_0,
        optional=True,
    ),
    _sym(
        "height_to_maxnodes",
        named(_array(_base("long unsigned int"), 12)),
        until=_V5_0,
        optional=True,
    ),
    _sym("map_idr", named(_struct("idr")), optional=True),
    _sym("keyboard_notifier_list", named(_struct("atomic_notifier_head"))),
    _sym("tty_drivers", _LIST_HEAD),
    _sym("cap_last_cap", named(_base("int"))),
    _sym(
        "crash_notes",
        named(_ptr(_array(_base("unsigned int"), 92)), arches=_X86_64_ONLY),
        named(_ptr(_array(_base("unsigned int"), 106)), arches=_AARCH64_ONLY),
        optional=True,
    ),
    _sym(
        "vmcoreinfo_note",
        named(_ptr(_base("unsigned int")), since=_V4_15),
        named(_array(_base("unsigned int"), 1033), until=_V4_15),
        optional=True,
    ),
)

#: Every symbol Pakunoda knows how to type, keyed by name. Read-only so a
#: caller cannot register a type at run time and make one run's output depend
#: on another's imports.
SYMBOL_REQUIREMENTS: Mapping[str, SymbolRequirement] = MappingProxyType(
    {requirement.name: requirement for requirement in _REQUIREMENTS}
)


# --------------------------------------------------------------------------
# Plugin contracts
# --------------------------------------------------------------------------

#: The three spellings of "where is the page global directory", in the order
#: ``automagic/linux.py:73-86`` tries them. Whichever one the branch selects
#: is consumed at :89 as ``get_symbol(dtb_symbol_name).address + kaslr_shift``
#: -- an address and nothing else -- so every member of this group belongs in
#: the stacker's `address_only_symbols` below. Identical in 2.27.1 and 2.28.2;
#: the arm64 fork splits the same three-way branch into its Intel sub-stacker
#: (:242-249, then ``dtb = table.get_symbol(dtb_symbol_name).address`` at :257)
#: and reads ``get_symbol("swapper_pg_dir").address + kaslr_shift`` at :331 for
#: TTBR1_EL1 on AArch64. All four sites take the address.
#:
#: ``pkmap_count`` is deliberately *not* a fourth alternative, on two counts.
#: It is not an answer to this question at all: :79-86 reads it to choose
#: between ``intel.LinuxIntelPAE`` and ``intel.LinuxIntel``, and *both* arms
#: then set ``dtb_symbol_name = "swapper_pg_dir"``, so a profile that lacks it
#: loses the PAE layer class, not the DTB. And it would be the one member of
#: this group that is not address-only: the branch tests
#: ``get_symbol("pkmap_count").type.count in (512, 2048)``, which on a
#: void-typed symbol raises ``AttributeError: ObjectTemplate object has no
#: attribute count`` -- measured on all three checkouts.
#:
#: x86-32, PAE included, *is* now a supported architecture, which retires the
#: sentence that stood here saying it was not. The instruction that sentence
#: carried -- model ``pkmap_count`` as a type-consuming requirement rather
#: than as an address-only alternative in this group -- still stands and is
#: still the right shape, and it is honoured elsewhere rather than here:
#: `generators.isf_generator.pkmap_count_descriptor` is the single author of
#: the ``array`` descriptor Volatility's ``.count`` read needs, and every
#: emitting leg routes the name through it. What is *not* yet modelled is a
#: `TypeRequirement` in this file that a readiness report could grade a
#: profile against, so a profile that omits ``pkmap_count`` outright is still
#: graded silently. That gap is real and belongs here; it is not an argument
#: for putting the symbol in `_DTB_ANSWERS`, which would still be wrong for
#: the two reasons above.
_DTB_ANSWERS: AlternativeGroup = (
    frozenset({"init_top_pgt"}),
    frozenset({"init_level4_pgt"}),
    frozenset({"swapper_pg_dir"}),
)

_PRINTK_ANSWERS: AlternativeGroup = (
    frozenset({"prb"}),
    frozenset({"log_first_idx", "log_next_idx", "clear_idx"}),
)

_MODULE_BOUNDS_ANSWERS: AlternativeGroup = (
    frozenset({"mod_tree"}),
    frozenset({"module_addr_min", "module_addr_max"}),
)

#: Every name `KASConfig.new_from_isf` funnels through `_get_symbol_address`,
#: which reads `.address` and never the declared type. The kallsyms contract
#: needs the same list twice -- once as the names it looks for, once as the
#: names whose type it must not judge -- and spelling it twice is how a name
#: added to only the first silently becomes type-required. Composed rather than
#: restated, exactly as the stacker's `address_only_symbols` composes
#: `_DTB_ANSWERS`.
_KALLSYMS_ADDRESS_ONLY: tuple[str, ...] = (
    "kallsyms_names",
    "kallsyms_token_table",
    "kallsyms_token_index",
    "kallsyms_offsets",
    "kallsyms_relative_base",
    "kallsyms_markers",
    "kallsyms_addresses",
    "kallsyms_seqs_of_names",
    "_stext",
    "_etext",
    "_sinittext",
    "_einittext",
    "_end",
    "__start___ksymtab",
    "__stop___ksymtab",
    "bpf_tree",
)

_VMAP_ANSWERS: AlternativeGroup = (
    frozenset({"vmap_area_list"}),
    frozenset({"vmap_nodes", "nr_vmap_nodes"}),
)

#: The 32-bit compat syscall dispatch, in whichever of its two spellings this
#: kernel builds -- see the `ia32_sys_call` row in the table above for the
#: corpus split and why it is not a release window. Grouped rather than listed
#: as two optional names because a kernel has exactly one of them and a
#: contract that named only the array reported every 6.9-or-backported kernel
#: as missing something it never had.
_IA32_SYSCALL_ANSWERS: AlternativeGroup = (
    frozenset({"ia32_sys_call_table"}),
    frozenset({"ia32_sys_call"}),
)

_AFINFO_ANSWERS: AlternativeGroup = (
    frozenset({"tcp4_seq_ops", "tcp6_seq_ops", "udp_seq_ops", "udp6_seq_ops"}),
    frozenset({"tcp4_seq_afinfo", "tcp6_seq_afinfo", "udp4_seq_afinfo", "udp6_seq_afinfo"}),
)

#: The `*_seq_ops` half of ``check_afinfo``'s answer group: what the plugin
#: reads on >= 4.18, and what the post-merge /proc/net tier gap-fills.
CHECK_AFINFO_SEQ_OPS: frozenset[str] = _AFINFO_ANSWERS[0]

#: `task_struct` members every process-listing plugin walks, factored out
#: because seven contracts below name exactly this set.
#:
#: `real_parent` is the field the PPID column actually comes from:
#: `pslist.py:136` calls `task.get_parent_pid()`, and
#: `extensions/__init__.py:860-861` reads `real_parent` -- on both the 2.27.1
#: evaluation checkout and 2.28.2 stock develop. Only the arm64 fork's older
#: `pslist.py:97` reads `parent` directly. Both names are therefore listed,
#: and `parent` is deliberately left unscoped even though the contract system
#: does support `arches=` on a member: architecture scope here asserts a fact
#: about the *kernel* (see the module docstring), and `task_struct.parent`
#: exists on every kernel on every architecture. What differs is which
#: Volatility checkout is pointed at the dump, which is not a scope this
#: module models -- and both fields are present in every real profile anyway,
#: so naming both costs nothing.
_TASK_MEMBERS = (
    "comm",
    "pid",
    "tgid",
    "tasks",
    "real_parent",
    "parent",
    "mm",
    "cred",
    "files",
)

_TASK_TYPE = user_type("task_struct", members=_TASK_MEMBERS)
_LIST_HEAD_TYPE = user_type("list_head", members=("next", "prev"))
#: 6.1 replaced the ``mmap`` VMA linked list with the ``mm_mt`` maple tree.
#: `extensions.mm_struct._do_get_vma_iter` probes ``mmap`` first, falls back to
#: ``mm_mt``, and raises ``AttributeError`` only when neither is there -- so the
#: two are one requirement, and demanding both fails every kernel ever built.
_MM_TYPE = user_type("mm_struct", members=(member("mm_mt", "mmap"), "pgd"))

#: What `extensions.mm_struct.get_vma_iter` and `vm_area_struct.get_name`
#: read, shared by every plugin that walks a process's VMAs and names them --
#: `linux.proc.Maps` and `linux.malware.malfind.Malfind` today.
#:
#: The walk half is two version-scoped paths behind the one `_MM_TYPE`
#: alternative. Before 6.1 `_get_mmap_iter` follows ``mmap`` then
#: ``vm_area_struct.vm_next``; from 6.1 `maple_tree.get_slot_iter` reads
#: ``ma_flags``/``ma_root``, builds a ``maple_node`` *by type name* and indexes
#: ``alloc``/``mr64``/``ma64`` and their ``slot`` arrays, raising when any of
#: them is missing. The maple types are therefore scoped from `_V6_1` rather
#: than optional: a 6.1+ profile without ``maple_node`` lists no VMA at all.
#: ``alloc`` is the exception -- it is read only for a ``MAPLE_DENSE`` node,
#: which an ``mm_mt`` range tree does not build, so it and its ``maple_alloc``
#: type are optional.
#:
#: The naming half is `_do_get_name`: ``start_brk``/``brk`` label the heap and
#: ``start_stack`` the stack, read unguarded for every anonymous mapping, while
#: ``mm_struct.context.vdso`` is probed with ``has_member`` and so is optional.
#: A file-backed mapping goes through `LinuxUtilities.path_for_file`, the same
#: dentry walk `linux.lsof` takes, from the task's ``fs->root``.
#: `vm_area_struct.is_valid` additionally reads ``vm_pgoff`` against the file
#: inode's ``i_size`` for every file-backed VMA before yielding it.
#:
#: ``active_mm`` is on the task row because `task_struct.is_valid`, which
#: `PsList.list_tasks` calls on every task, compares ``mm != active_mm`` the
#: moment ``mm`` is non-null; only its own ``has_member("active_mm")`` guards
#: the earlier readability probe, not that comparison.
_VMA_WALK_TYPES: tuple[TypeRequirement, ...] = (
    _TASK_TYPE,
    _LIST_HEAD_TYPE,
    user_type("task_struct", members=("active_mm", "fs")),
    _MM_TYPE,
    user_type(
        "mm_struct",
        members=("start_brk", "brk", "start_stack", member("context", optional=True)),
    ),
    user_type(
        "vm_area_struct",
        members=(
            "vm_start",
            "vm_end",
            "vm_flags",
            "vm_file",
            "vm_pgoff",
            "vm_mm",
            member("vm_next", until=_V6_1),
        ),
    ),
    user_type("maple_tree", members=("ma_flags", "ma_root"), since=_V6_1),
    user_type(
        "maple_node",
        members=("mr64", "ma64", member("alloc", optional=True)),
        since=_V6_1,
    ),
    user_type("maple_range_64", members=("slot",), since=_V6_1),
    user_type("maple_arange_64", members=("slot",), since=_V6_1),
    user_type("maple_alloc", members=("slot",), optional=True, since=_V6_1),
    user_type("fs_struct", members=("root",)),
    user_type("file", members=("f_path", "f_inode")),
    user_type("path", members=("dentry", "mnt")),
    user_type("vfsmount", members=("mnt_root",)),
    user_type(
        "mount",
        members=("mnt", "mnt_parent", "mnt_mountpoint"),
        optional=True,
    ),
    user_type("dentry", members=("d_inode", "d_parent", "d_name", "d_op")),
    user_type("qstr", members=("name", "len")),
    user_type("inode", members=("i_ino", "i_count", "i_nlink", "i_size")),
)

#: Where a module's code lives, spelled three ways. `extensions.module` runs the
#: same three-step probe in six different getters -- ``mem[]`` (6.4+, indexed by
#: the ``mod_mem_type`` enumerators), then ``core_layout`` (4.5+), then the flat
#: ``module_core`` -- and raises ``AttributeError`` only when all three are
#: absent. Every module plugin reaches it through
#: ``utilities/modules.py``, so one requirement serves all of them.
_MODULE_MEMORY = member("mem", "core_layout", "module_core")

#: The sysfs side of a module, walked by every plugin that reads the module
#: kset -- `check_modules` to difference it against the list, `hidden_modules`
#: and `modxview` to attribute a scanned module, `kthreads` to name the module
#: an entry point belongs to.
_MODULE_KOBJECT_TYPE = user_type("module_kobject", members=("mod", "kobj"))

#: Where the kernel's own taint descriptions come from when it has them;
#: Volatility falls back to a static table when it does not.
#:
#: `module` stops at 6.19. `37ade54f386c` "taint/module: remove unnecessary
#: taint_flag.module field" (Petr Pavlu) deleted the field outright, and
#: nothing replaced it: `module_flags_taint()` dropped its
#: `taint_flags[i].module &&` guard in the same change, so "is this taint
#: per-module" is now answered purely by `struct module.taints`. A profile
#: built from a 6.19 kernel therefore cannot carry the member and must not be
#: billed for it.
#:
#: Worth recording because it is a discrimination trap: the struct is 16 bytes
#: with `desc` at offset 8 both before and after the removal -- the five bytes
#: of padding that followed the `bool` simply became six after the two `char`s
#: -- so neither the size nor the `desc` offset separates 6.18 from 6.19. Only
#: the presence of a `module` member at offset 2 does.
_TAINT_FLAG_TYPE = user_type(
    "taint_flag",
    members=("c_true", "c_false", member("module", until=_V6_19)),
    optional=True,
)

#: The enumerator naming a module's text region in the 6.4+ ``mem[]`` array.
#: Scoped rather than optional: a pre-6.4 kernel has no such enum, and on 6.4+
#: a module plugin that cannot resolve MOD_TEXT cannot find a module's base.
_MOD_TEXT_ENUM = EnumRequirement(
    "mod_mem_type", ("MOD_TEXT",), kernel_range=KernelRange(_V6_4)
)

#: Appended to every contract whose plugin calls `run_modules_scanners`. Those
#: plugins attribute their findings to a module, which pulls in the whole
#: `ModuleGatherers` input set -- `modules`, `module_kset`, `_text`/`_etext`
#: and the module address bounds -- even though the plugin's own subject is
#: something else entirely. Most of those inputs only narrow the attribution
#: when absent, which is why they appear as optional in the contracts below.
#:
#: The module address bounds are the exception, and every contract carrying
#: this note therefore also carries `_MODULE_BOUNDS_ANSWERS` as a hard
#: alternative group rather than as prose. An earlier version of this comment
#: called them optional; `symbols/linux/utilities/modules.py` raises a
#: ``VolatilityException`` when neither ``mod_tree`` nor the
#: ``module_addr_min``/``module_addr_max`` pair is usable, which is what took
#: six otherwise-complete plugins down on the Debian 6.12 baseline, all with
#: the same void-typed ``mod_tree``.
_MODULE_GATHERER_NOTE = (
    " Attributes its findings to a module, so it also runs the full "
    "ModuleGatherers input set (modules, module_kset, _text/_etext, and the "
    "module address bounds); the scan gatherer raises without the bounds."
)

#: Why a correct profile can carry no ``fb_info.dev``, in the one sentence the
#: readiness report prints. The measurement behind it, and the reason it is a
#: build fact rather than a release window, is at the use site below.
#: Worded to follow "<type>.<member> is absent from this kernel build:", which
#: is how `generators.isf_validator` renders it.
_FB_INFO_DEV_IS_CONFIGURED = (
    "the field is compiled in only when the kernel is built with "
    "CONFIG_FB_DEVICE, a config choice since 6.6, so no profile of a kernel "
    "built without it -- Pakunoda's or dwarf2json's -- can supply the "
    "fb_info.dev.kobj.name this plugin dereferences"
)

_CONTRACTS: tuple[PluginContract, ...] = (
    # ---- Preconditions every plugin inherits ----------------------------
    # Not a plugin, but the gate every plugin passes through first:
    # `LinuxKernelIntermedSymbols.__init__` calls `set_type_class` for each of
    # these and raises if the type is absent, so a profile missing one of them
    # fails at table construction -- before any plugin code runs. This is the
    # single highest-leverage entry in the file: `hlist_head` or `idr` missing
    # costs every plugin at once, not one.
    #
    # It is also the one contract that is *not* the same across the Volatility
    # builds on this machine, which is why `vol_range` exists. Counted by
    # `grep -c 'self\.set_type_class('` on `framework/symbols/linux/__init__.py`:
    #
    #   2.10.0 arm64 fork      22 mandatory, 15 optional
    #   2.27.0 pip install     24 mandatory, 19 optional
    #   2.27.1 legacy checkout 23 mandatory, 20 optional
    #   2.28.2 stock develop   23 mandatory, 21 optional
    #
    # The three distinct sets are nested -- 22 < 23 < 24 -- and the two
    # `vol_range` entries below carry the whole difference. Everything else in
    # this tuple is common to all four builds.
    PluginContract(
        plugin="volatility3.LinuxKernelIntermedSymbols",
        types=(
            user_type("file"),
            _LIST_HEAD_TYPE,
            # Mandatory on every build from 2.27.0 on and absent from the
            # 2.10.0 arm64 fork's gate entirely. The release that added it was
            # not bisected -- only that it is not in 2.10.0 and is in 2.27.0 --
            # so the window opens at the earliest build measured to carry it.
            # A hypothetical build in between is therefore not asked for it,
            # which is the fail-open direction `KernelRange` also takes.
            user_type("hlist_head", members=("first",), vol_since=VOL_PIP),
            user_type("mm_struct"),
            user_type("super_block"),
            user_type("task_struct"),
            user_type("vm_area_struct"),
            user_type("qstr", members=("name", "len")),
            user_type("dentry"),
            user_type("fs_struct"),
            user_type("files_struct"),
            user_type("kobject"),
            user_type("cred"),
            user_type("inode"),
            user_type("idr"),
            user_type("address_space"),
            user_type("page"),
            user_type("vfsmount"),
            user_type("net"),
            user_type("socket"),
            user_type("sock"),
            user_type("inet_sock"),
            user_type("unix_sock"),
            user_type("module", optional=True),
            user_type("mount", optional=True),
            user_type("mnt_namespace", optional=True),
            user_type("bpf_prog", optional=True),
            user_type("bpf_prog_aux", optional=True),
            user_type("kernel_cap_t", "kernel_cap_struct", optional=True),
            user_type("timespec64", "timespec", optional=True),
            user_type("maple_tree", optional=True),
            user_type("latch_tree_root", optional=True),
            user_type("rb_root", optional=True),
            # The one requirement upstream demoted, and the reason a single
            # count is wrong for at least one build whichever count is picked.
            # `self.set_type_class("module_sect_attr", ...)` sits at :55 of
            # 2.27.0's `framework/symbols/linux/__init__.py` and at :63 of
            # 2.28.2's as `self.optional_set_type_class(...)`, which catches
            # the `ValueError` and returns False
            # (`framework/interfaces/symbols.py:186-200`). 2.27.1 already has
            # the optional spelling, so the fix landed in a patch release
            # rather than at the 2.28 minor bump. The 2.10.0 arm64 fork does
            # not name the type at all, which the mandatory window's lower
            # bound and the optional window's `vol_since` both exclude.
            #
            # Written as two entries over disjoint windows rather than as one
            # entry with a conditional `optional`, because that is what the
            # rest of this file does with a fact that changes across a
            # boundary -- see the multi-descriptor `_sym` rows above.
            user_type(
                "module_sect_attr",
                vol_since=VOL_PIP,
                vol_until=VOL_LEGACY_CHECKOUT,
            ),
            user_type(
                "module_sect_attr",
                optional=True,
                vol_since=VOL_LEGACY_CHECKOUT,
            ),
        ),
        types_checked_by_name_only=True,
        notes="Mandatory set_type_class gate: 23 required types on 2.27.1 and "
        "2.28.2, 24 on pip 2.27.0 (module_sect_attr) and 22 on the 2.10.0 arm64 "
        "fork (no hlist_head); the rest are optional_set_type_class and are "
        "skipped silently when absent. The gate tests name presence only "
        "(intermed.py:442-447), so the members named above are advisory here -- "
        "they say which extension class will fail later, not whether the table "
        "constructs.",
    ),
    # The automagic layer runs before plugin selection and decides the DTB and
    # the KASLR shift. A profile that fails here produces no rows for anything.
    PluginContract(
        plugin="volatility3.automagic.LinuxStacker",
        symbols=("linux_banner", "init_task", "init_mm", "init_files"),
        # The stacker never dereferences these three. It takes
        # `get_symbol(...).address` off each (automagic/linux.py:136, :165,
        # :183) and builds the one object it does read out of the *type* name
        # `task_struct` at an address the swapper-signature scan produced
        # (:154-156), so the ISF-declared type of the symbols is never
        # consulted. Reporting them as `typed void` here was three false
        # positives on every reconstructed profile. `task_struct` below stays
        # a hard requirement, because that one really is dereferenced.
        #
        # The DTB group joins them, spelled as a union of `_DTB_ANSWERS` rather
        # than as three more string literals so the group and its marker cannot
        # drift apart: every alternative in that group is read at
        # `automagic/linux.py:89` for its address, and adding a fourth spelling
        # there must carry the exemption with it or deliberately opt out.
        address_only_symbols=frozenset({"init_task", "init_mm", "init_files"}).union(
            *_DTB_ANSWERS
        ),
        symbol_alternatives=(_DTB_ANSWERS,),
        types=(
            user_type(
                "task_struct",
                members=("comm", "pid", "active_mm", "tasks", "files"),
            ),
        ),
        # `linux_banner` is the one symbol here the stacker reads for its
        # *bytes*: `symbol_cache.py:87-93` base64-decodes `constant_data` and
        # feeds it to a `MultiStringScanner` over the image. Stating it as
        # data rather than as prose in `notes` below is what turns the
        # requirement into a checked gate.
        symbols_requiring_constant_data=frozenset({"linux_banner"}),
        notes="linux_banner must carry base64 constant_data, which "
        "`symbols_requiring_constant_data` above states as data so the "
        "readiness report checks it rather than leaving it to this sentence. "
        "The stacker matches profiles on it, and on aarch64 also infers "
        "VA_BITS from its address's "
        "sign-extension width, then brute-forces the neighbouring values against "
        "TCR_EL1. The ARM64 fork also reads the optional hint symbols "
        "__lemon_va_bits and _kernel_flags_le*, which are Volatility's own "
        "inventions rather than kernel globals and so carry no corpus spelling.",
    ),
    # ---- Process listing ------------------------------------------------
    PluginContract(
        plugin="linux.pslist.PsList",
        symbols=("init_task",),
        types=(
            _TASK_TYPE, _LIST_HEAD_TYPE,
            user_type("cred", members=("uid", "gid", "euid", "egid")),
        ),
        notes="The floor of the whole profile: everything else builds on the task "
        "walk. task_struct.__state was `state` before 5.14, so both spellings are "
        "probed with has_member. The UID/GID/EUID/EGID columns (2.28) read the "
        "four cred ids by name, so a cred stub carrying only uid is not enough.",
    ),
    PluginContract(
        plugin="linux.pstree.PsTree",
        symbols=("init_task",),
        types=(
            _TASK_TYPE,
            _LIST_HEAD_TYPE,
            user_type(
                "task_struct",
                members=("real_parent", "parent", "ptrace", "ptraced", "ptrace_entry"),
            ),
        ),
    ),
    PluginContract(
        plugin="linux.psscan.PsScan",
        types=(
            user_type(
                "task_struct",
                members=("sched_class", "exit_state", "pid", "tgid", "comm"),
            ),
        ),
        notes="The one process plugin needing neither init_task nor a list walk: it "
        "keys off task_struct.sched_class's offset plus the address of every symbol "
        "whose name ends in _sched_class (fair_, rt_, dl_, idle_, stop_), which it "
        "enumerates from the symbol table at run time rather than by fixed name. "
        "That makes it the KASLR-independent fallback -- and makes symbol-table "
        "completeness, not symbol typing, the thing it depends on.",
    ),
    PluginContract(
        plugin="linux.psaux.PsAux",
        symbols=("init_task",),
        types=(
            _TASK_TYPE,
            user_type(
                "mm_struct", members=("arg_start", "arg_end", "env_start", "env_end", "pgd")
            ),
        ),
    ),
    PluginContract(
        plugin="linux.pidhashtable.PIDHashTable",
        symbols=("init_pid_ns",),
        optional_symbols=("pid_hash", "pidhash_shift"),
        types=(
            _TASK_TYPE,
            user_type("pid_namespace", members=("idr",), optional=True),
            user_type("pid", members=("numbers", "tasks", "level"), optional=True),
            user_type(
                "upid",
                members=("nr", "ns", member("pid_chain", until=_V4_15)),
                optional=True,
            ),
            user_type("hlist_head", members=("first",)),
        ),
        enums=(EnumRequirement("pid_type", ("PIDTYPE_PID",)),),
        notes="4.15 replaced the pid hash table with an IDR inside pid_namespace, so "
        "the pre-4.15 globals are optional and a modern profile has neither.",
    ),
    PluginContract(
        plugin="linux.capabilities.Capabilities",
        symbols=("init_task",),
        optional_symbols=("cap_last_cap",),
        types=(
            _TASK_TYPE,
            user_type(
                "cred",
                members=(
                    "cap_inheritable",
                    "cap_permitted",
                    "cap_effective",
                    "cap_bset",
                    "cap_ambient",
                ),
            ),
            user_type(
                "kernel_cap_t", "kernel_cap_struct", members=(member("val", "cap"),)
            ),
        ),
        notes="6.3 replaced the two-word kernel_cap_struct.cap[] with a single "
        "kernel_cap_t.val, so the two spellings are one requirement. Volatility binds "
        "a different extension class to each type name and each class demands its own "
        "member -- kernel_cap_struct.get_capabilities raises without `cap`, "
        "kernel_cap_t.get_capabilities without `val` -- so the pairing matters and "
        "this requirement is looser than the code: a profile spelling the 6.3 type "
        "kernel_cap_struct would satisfy it and still fail. That combination has never "
        "been observed; stating it would need a requirement that spans a type name and "
        "a member together, which nothing else needs. Capability names are a hardcoded "
        "Python table, not an ISF enum.",
    ),
    PluginContract(
        plugin="linux.boottime.Boottime",
        optional_symbols=("tk_core", "timekeeper", "wall_to_monotonic", "total_sleep_time"),
        types=(
            user_type("timekeeper", members=("offs_real", "offs_boot", "wall_to_monotonic")),
            user_type(
                "tk_data", members=("seq", "timekeeper"), optional=True, since=_V6_13
            ),
            user_type("timespec64", "timespec", members=("tv_sec", "tv_nsec")),
            user_type("nsproxy", members=("time_ns",), optional=True),
            user_type("time_namespace", members=("offsets",), optional=True),
        ),
        notes="tk_core is anonymous before 6.13, which is why this plugin failed with "
        "'Unable to find offs_real for type Void'; see ShapeDescriptor. Every symbol "
        "is probed, so the plugin degrades rather than raising -- but it reports "
        "nothing useful without one of them.",
    ),
    # ---- Files, memory maps, shells -------------------------------------
    PluginContract(
        plugin="linux.lsof.Lsof",
        symbols=("init_task",),
        types=(
            _TASK_TYPE,
            user_type("files_struct", members=("fdt", "fd_array")),
            user_type("fdtable", members=("max_fds", "fd")),
            user_type("file", members=("f_path", "f_inode", "f_op", "f_mode")),
            user_type("path", members=("dentry", "mnt")),
            user_type("dentry", members=("d_inode", "d_parent", "d_name", "d_op")),
            user_type("qstr", members=("name", "len")),
            user_type("inode", members=("i_nlink", "i_ino")),
        ),
        notes="Reverse-resolves dentry.d_op.d_dname against the *_dname symbol family "
        "(sockfs_dname, anon_inodefs_dname, pipefs_dname, simple_dname, ns_dname) by "
        "address rather than by fixed name; without them a path reads as "
        "'<unsupported d_op symbol>' but the plugin still runs.",
    ),
    PluginContract(
        plugin="linux.elfs.Elfs",
        symbols=("init_task",),
        types=(
            _TASK_TYPE,
            _MM_TYPE,
            user_type("vm_area_struct", members=("vm_start", "vm_end", "vm_file", "vm_flags")),
        ),
        notes="ELF header types come from Volatility's bundled linux/elf.json, not "
        "from the kernel profile.",
    ),
    PluginContract(
        plugin="linux.bash.Bash",
        symbols=("init_task",),
        types=(_TASK_TYPE, _MM_TYPE),
        notes="Carves bash history out of task memory using the bundled bash32/bash64 "
        "profiles; needs no extra kernel globals.",
    ),
    PluginContract(
        plugin="linux.proc.Maps",
        symbols=("init_task",),
        types=(
            *_VMA_WALK_TYPES,
            # The device and inode columns: `proc.py` reads
            # `dentry.d_inode.i_ino` and `i_sb.major`/`.minor`, which
            # `extensions.super_block` derives from ``s_dev``.
            user_type("inode", members=("i_sb",)),
            user_type("super_block", members=("s_dev",)),
        ),
        notes="Walks every task's VMAs through mm_struct.get_vma_iter -- the mmap "
        "list before 6.1, the mm_mt maple tree from 6.1 -- and names each one: a "
        "file path through the lsof dentry walk, otherwise [heap], [stack] or "
        "[vdso] off mm_struct.start_brk/brk/start_stack and the optional "
        "context.vdso. Needs no kernel global beyond init_task.",
    ),
    PluginContract(
        plugin="linux.malware.malfind.Malfind",
        symbols=("init_task",),
        types=_VMA_WALK_TYPES,
        notes="Walks the same VMAs as linux.proc.Maps, names them the same way (a "
        "[vdso] mapping is skipped by name), builds each task's process layer off "
        "mm_struct.pgd and reads vm_flags for the rwx bits. Keyed on the "
        "malware/ path: the 2.28.2 checkout still carries a linux.malfind.Malfind "
        "rename shim, but the 2.10.0 arm64 fork ships only that older spelling, so "
        "a coverage run there reports this key missing rather than failed.",
    ),
    PluginContract(
        plugin="linux.mountinfo.MountInfo",
        symbols=("init_task",),
        optional_symbols=("mount_hashtable", "mountpoint_hashtable", "super_blocks"),
        types=(
            user_type(
                "mount",
                members=("mnt", "mnt_parent", "mnt_mountpoint", "mnt_devname", "mnt_ns"),
                optional=True,
            ),
            user_type("vfsmount", members=("mnt_root", "mnt_sb", "mnt_flags")),
            user_type("super_block", members=("s_dev", "s_flags", "s_type", "s_uuid")),
            user_type(
                "mnt_namespace",
                members=(member("mounts", "list"), "root"),
                optional=True,
            ),
            user_type("fs_struct", members=("root",)),
        ),
        notes="Reaches the mount namespace through task->fs->root, not through the "
        "hash tables -- mount_hashtable and mountpoint_hashtable are in "
        "VOL3_REQUIRED_SYMBOLS for profile completeness, not because this plugin "
        "dereferences them.",
    ),
    # ---- Modules --------------------------------------------------------
    # lsmod, check_modules and hidden_modules are all thin wrappers over
    # `symbols/linux/utilities/modules.py::ModuleGatherers`, which runs four
    # gatherers by default: the module list, sysfs, an address-bounded scan,
    # and the kernel text range. Each contract below names the gatherer inputs
    # it actually depends on rather than the union.
    PluginContract(
        plugin="linux.lsmod.Lsmod",
        symbols=("modules",),
        optional_symbols=("taint_flags", "module_kset", "_text", "_etext"),
        # The kernel-text gatherer wants the *bounds* of the text segment and
        # nothing inside them: `object_from_symbol(name).vol.offset &
        # address_mask` at `symbols/linux/utilities/modules.py:1607-1613` on
        # 2.28.2, :869-875 on 2.27.x, and `symbols/linux/__init__.py:320-324`
        # on the arm64 fork, which has no gatherer module. The object exists
        # only to be thrown away for its offset, so a void-typed `_text` hands
        # the caller exactly the number it was going to use; `kallsyms.py:88`
        # does not even build one, taking `get_symbol("_etext").address`. The
        # pair is declared in the ISF as `array of char`, and a profile
        # carrying their addresses without that descriptor was graded BROKEN
        # for a plugin that demonstrably ran -- 16 of this corpus's 35 BROKEN
        # cells, every one on a dump where `lsmod` returned rows.
        #
        # Measured caveat on the *listing*, not on the exemption: no checkout
        # routes `lsmod` to that read. `plugins/linux/lsmod.py` delegates
        # wholly to `Modules.list_modules`, the `modules` list_head walk;
        # `run_modules_scanners` is reached from `kthreads`, `check_idt`,
        # `tty_check`, `netfilter`, `keyboard_notifiers` and the two `tracing`
        # plugins instead. So these two names are over-listed here rather than
        # mistyped, and the exemption makes an over-broad requirement harmless
        # instead of fatal. Narrowing the listing is a separate change with its
        # own evidence; nothing is removed on the strength of this note.
        address_only_symbols=frozenset({"_text", "_etext"}),
        types=(
            user_type(
                "module",
                members=("name", "state", "list", "taints", "mkobj", _MODULE_MEMORY),
            ),
            _LIST_HEAD_TYPE,
            _TAINT_FLAG_TYPE,
        ),
        enums=(
            EnumRequirement(
                "mod_mem_type",
                ("MOD_TEXT", "MOD_DATA", "MOD_RODATA", "MOD_INIT_TEXT"),
                kernel_range=KernelRange(_V6_4),
            ),
        ),
        notes="An absent or empty taint_flags drops FORCED_MODULE via Volatility's "
        "static table, so Pakunoda emits the image-measured count (see "
        "core.taint_flags). --dump "
        "additionally resolves Elf64_Ehdr/Shdr/Sym against the *kernel* table.",
    ),
    PluginContract(
        plugin="linux.check_modules.Check_modules",
        symbols=("modules", "module_kset"),
        types=(
            user_type("module", members=("name", "list", "mkobj")),
            user_type("kset", members=("list",)),
            user_type("kobject", members=("name", "entry", "kref")),
            _MODULE_KOBJECT_TYPE,
        ),
        notes="A set difference between the sysfs gatherer and the module list, so "
        "both `modules` and `module_kset` are hard requirements.",
    ),
    PluginContract(
        plugin="linux.hidden_modules.Hidden_modules",
        symbols=("modules",),
        symbol_alternatives=(_MODULE_BOUNDS_ANSWERS,),
        types=(
            user_type("module", members=("name", "state", "list", _MODULE_MEMORY)),
            user_type("mod_tree_root", members=("addr_min", "addr_max"), optional=True),
            # 6.4's `ac3b432839` replaced module.core_layout/init_layout with an
            # array of `struct module_memory`. Scoped for the same reason
            # `_MOD_TEXT_ENUM` two lines down already is: a 6.1 kernel has
            # nowhere to put this type, so asking for it reports the kernel's
            # own age as a gap in the profile.
            user_type(
                "module_memory", members=("base", "size"), optional=True, since=_V6_4
            ),
            _MODULE_KOBJECT_TYPE,
            user_type("latch_tree_root", optional=True),
        ),
        enums=(_MOD_TEXT_ENUM,),
        notes="The scan gatherer raises a VolatilityException when neither mod_tree "
        "nor the module_addr_min/max pair is present, so this group is not optional. "
        "Volatility additionally rejects a Void-typed module_addr_min by name, with "
        "an explicit 'regenerate with a newer dwarf2json' error -- typing it is not "
        "cosmetic.",
    ),
    PluginContract(
        plugin="linux.malware.modxview.Modxview",
        symbols=("modules",),
        optional_symbols=("module_kset", "taint_flags"),
        symbol_alternatives=(_MODULE_BOUNDS_ANSWERS,),
        types=(
            user_type(
                "module",
                members=("name", "state", "list", "taints", "mkobj", _MODULE_MEMORY),
            ),
            _MODULE_KOBJECT_TYPE,
            user_type("kset", members=("list",), optional=True),
            _TAINT_FLAG_TYPE,
            _LIST_HEAD_TYPE,
        ),
        enums=(_MOD_TEXT_ENUM,),
        notes="Cross-references three gatherers -- the module list, sysfs and the "
        "address-bounded scan -- and reports which of them saw each module, so the "
        "scan gatherer's demand for module address bounds is this plugin's own. Taint "
        "flags come from the taint_flags array when the kernel has it and from "
        "Volatility's static table otherwise.",
    ),
    PluginContract(
        plugin="linux.kthreads.Kthreads",
        symbols=("init_task", "modules", "_text", "_etext"),
        optional_symbols=("module_kset",),
        symbol_alternatives=(_MODULE_BOUNDS_ANSWERS,),
        types=(
            user_type(
                "task_struct",
                members=(
                    *_TASK_MEMBERS,
                    "flags",
                    member("worker_private", "set_child_tid"),
                ),
            ),
            user_type(
                "kthread",
                members=("threadfn", member("full_name", optional=True, expected_from=_V5_17)),
            ),
            user_type("module", members=("name", "list", "mkobj", _MODULE_MEMORY)),
            _LIST_HEAD_TYPE,
        ),
        kernel_range=KernelRange(_V5_8),
        notes="Refuses to run at all on kernels before 5.8, and says so itself: "
        "`raise exceptions.VolatilityException('Unsupported kthread implementation. "
        "This plugin only works with kernels >= 5.8')` the moment "
        "kthread.get_type().has_member('threadfn') is false. 52782c92ac85 "
        "('kthread: save thread function', v5.8) is the commit that added the member, "
        "and the 17-profile corpus agrees at every bracket: absent on 3.10, 4.15, "
        "4.19 and 5.4, present from 5.10 on. The one corpus profile that contradicts "
        "the window is AlmaLinux 8 (4.18.0-553), which carries a backported threadfn "
        "and would run -- a mainline window under-reports an enterprise backport as "
        "n/a, which is the correct side to be wrong on. 5.17 moved the task's kthread "
        "pointer from "
        "set_child_tid to worker_private, and it probes for both. It runs the full "
        "ModuleGatherers set to name the module each entry point belongs to, which "
        "makes the module address bounds a hard requirement and _text/_etext hard "
        "too -- the kernel-range gatherer reads them without a has_symbol guard.",
    ),
    # ---- Kallsyms -------------------------------------------------------
    PluginContract(
        plugin="linux.kallsyms.Kallsyms",
        # `KASConfig.new_from_isf` (symbols/linux/kallsyms.py:62-101) is the
        # only place this plugin touches the profile's symbol table, and it
        # funnels every name but one through `_get_symbol_address` (:52-60),
        # which returns None on `has_symbol` failure. The exception is :68,
        # `vmlinux.get_symbol("kallsyms_num_syms").type.size` -- unguarded, and
        # reading `.type` rather than `.address`. `modules` is the other hard
        # one, reached through `Modules.list_modules`
        # (utilities/modules.py:495) which calls `object_from_symbol` with no
        # guard at all.
        symbols=("kallsyms_num_syms", "modules"),
        optional_symbols=(
            *_KALLSYMS_ADDRESS_ONLY,
            # The three list heads the ftrace and BPF passes walk. Each is
            # built with `object_from_symbol` -- kallsyms.py:1220, :1270 and
            # :1331 -- so unlike everything above these are dereferenced as
            # their declared type. Volatility guards :1270 with `has_symbol`
            # and :1331 with `except SymbolError`; :1220 is guarded only by a
            # `has_type` pair on ftrace_mod_map/ftrace_mod_func, so a kernel
            # carrying those types without the symbol crashes the ftrace pass.
            "ftrace_mod_maps",
            "ftrace_ops_trampoline_list",
            "bpf_kallsyms",
        ),
        optional_symbol_alternatives=(_MODULE_BOUNDS_ANSWERS,),
        # The module-bounds names join them as a union of their own answer
        # group rather than as three more literals: `_get_symbol_address`
        # reads those two the same address-only way, and a fourth spelling
        # added to the group must carry the exemption with it.
        address_only_symbols=frozenset(_KALLSYMS_ADDRESS_ONLY).union(
            *_MODULE_BOUNDS_ANSWERS
        ),
        types=(
            # `.size` is read unguarded at kallsyms.py:69 and becomes the
            # stride of every exported-symbol binary search (:1088, :1134), so
            # a wrong size does not raise -- it silently mis-reads the table.
            # `extensions.kernel_symbol` (:3092-3121) probes `name_offset`
            # then `name`, and `value_offset` then `value`: 4.19's PREL32
            # rework (`7290d5809571`) replaced the absolute pair with
            # self-relative offsets, so each field is one requirement with two
            # spellings.
            user_type(
                "kernel_symbol",
                members=(
                    member("value_offset", "value"),
                    member("name_offset", "name"),
                ),
            ),
            user_type(
                "module",
                members=(
                    "name",
                    "list",
                    # `_is_symbol_exported` (:755-766) bounds the module's own
                    # ksymtab as `syms + num_syms * kernel_symbol_size`. The
                    # GPL table is never consulted: `gpl_syms`/`num_gpl_syms`
                    # appear nowhere in the module, and neither do the
                    # `__start___ksymtab_gpl`/`__stop___ksymtab_gpl` bounds.
                    "syms",
                    "num_syms",
                    # 4.5 moved the module's own symbol table behind a
                    # `mod_kallsyms` pointer. `extensions.module` probes for
                    # `kallsyms` and falls back to the flat pre-4.5 field per
                    # property (:341-353, :356-368, :371-385), so each of the
                    # three is one requirement with two spellings.
                    member("kallsyms", "symtab"),
                    member("kallsyms", "strtab"),
                    member("kallsyms", "num_symtab"),
                ),
            ),
            # 5.2 added `typetab`; before it the symbol's kind came from
            # `Elf_Sym.st_info` instead (`extensions/__init__.py:415-422`).
            user_type(
                "mod_kallsyms",
                members=("symtab", "strtab", "num_symtab", member("typetab", optional=True)),
                optional=True,
            ),
            _LIST_HEAD_TYPE,
            user_type(
                "mod_tree_root", members=("addr_min", "addr_max", "root"), optional=True
            ),
            user_type("latch_tree_root", optional=True),
            user_type("ftrace_mod_map", members=("list", "funcs", "mod"), optional=True),
            user_type(
                "ftrace_mod_func", members=("list", "name", "ip", "size"), optional=True
            ),
        ),
        notes="This contract states what the plugin needs, not what dwarf2json parity "
        "demands, and the two deliberately differ. Volatility reads _stext, _etext, "
        "_sinittext, _einittext, _end, __start___ksymtab, __stop___ksymtab, bpf_tree "
        "and the kallsyms_* data tables as bare integers -- every one of them arrives "
        "through _get_symbol_address, which takes .address -- so a void type costs it "
        "nothing and they are exempted here. They are still typed in "
        "SYMBOL_REQUIREMENTS because the ground-truth profiles type them, and that "
        "parity is enforced by the unit tests rather than by this contract. Two "
        "entries the source contradicts a naive reading of: the GPL ksymtab bounds are "
        "never referenced, and Elf64_Sym/Elf32_Sym are resolved against Volatility's "
        "own bundled linux/elf table (extensions/__init__.py:223-230), not the kernel "
        "profile, so neither appears above. No enumeration is resolved on any path "
        "this plugin reaches.",
    ),
    # ---- Networking -----------------------------------------------------
    PluginContract(
        plugin="linux.netfilter.Netfilter",
        symbols=("net_namespace_list", "nf_hooks"),
        optional_symbols=("init_net",),
        symbol_alternatives=(_MODULE_BOUNDS_ANSWERS,),
        types=(
            user_type("net", members=("list", "nf")),
            user_type(
                "netns_nf",
                members=(
                    # The two members the netns-era implementations'
                    # `symtab_checks` discriminates on: the flat `hooks` table
                    # the 4.3-to-4.16 three dispatch on by *shape*, and the
                    # per-family `hooks_ipv4` the current one needs. Scoped to
                    # 4.3 because `085db2c04557` put the hooks in netns_nf
                    # there; before it the struct exists and carries no hooks
                    # at all, and this requirement asked a 3.10 profile for a
                    # field its kernel had nowhere to put.
                    member("hooks_ipv4", "hooks", since=_V4_3),
                    # Read bare under `except AttributeError`, so a kernel
                    # without them narrows the answer instead of failing.
                    member("hooks_ipv6", since=_V4_16, optional=True),
                    member("hooks_arp", since=_V4_16, optional=True),
                    member("hooks_bridge", since=_V4_16, optional=True),
                ),
            ),
            user_type(
                "nf_hook_entries",
                members=("num_hook_entries", "hooks"),
                optional=True,
                since=_V4_14,
            ),
            user_type("nf_hook_entry", members=("hook",), optional=True, since=_V4_9),
            user_type("nf_hook_ops", members=("hook", "priority")),
            user_type("net_device", members=("nf_hooks_ingress",), optional=True),
            _LIST_HEAD_TYPE,
        ),
        notes="Eight matchable implementations, each selected by its own "
        "symtab_checks, and the 4.3-to-4.16 three discriminate on the declared "
        "*shape* of netns_nf.hooks rather than on its presence -- so this plugin "
        "needs the struct layout to be right as much as it needs the symbol. The "
        "oldest, NetfilterImp_to_4_3, needs neither: it gates on has_symbol('nf_hooks') "
        "alone and walks the global list_head[13][8] table, which is why this plugin "
        "produced six rows against a 3.10 profile whose netns_nf has no hooks member "
        "at all and why nf_hooks is a hard requirement on the kernels that have it "
        "rather than an optional extra. Hook names are hardcoded Python, not ISF "
        "enums. One of the three plugins that crashed with 'Unable to find <member> "
        "for type Void'.",
    ),
    PluginContract(
        plugin="linux.check_afinfo.Check_afinfo",
        symbol_alternatives=(_AFINFO_ANSWERS,),
        optional_symbols=(
            "udplite4_seq_afinfo",
            "udplite6_seq_afinfo",
            "raw_seq_ops",
            "raw6_seq_ops",
            "arp_seq_ops",
            "unix_seq_ops",
            "packet_seq_ops",
        ),
        types=(
            user_type("seq_operations", members=("start", "next", "stop", "show")),
            user_type(
                "tcp_seq_afinfo",
                members=(member("seq_ops", until=_V4_18), member("seq_fops", until=_V4_18)),
            ),
            user_type(
                "udp_seq_afinfo",
                members=(member("seq_ops", until=_V4_18), member("seq_fops", until=_V4_18)),
                optional=True,
            ),
            user_type("file_operations", optional=True),
        ),
        notes="4.18 folded the *_seq_afinfo tables into plain seq_operations, and the "
        "plugin discriminates on whether tcp_seq_afinfo has a seq_fops member. Every "
        "symbol lookup is wrapped in try/except SymbolError, so a partial answer "
        "degrades to fewer checks rather than to a crash.",
    ),
    PluginContract(
        plugin="linux.ip.Addr",
        symbols=("net_namespace_list",),
        optional_symbols=("init_net",),
        types=(
            user_type("net", members=("list", "dev_base_head")),
            user_type(
                "net_device",
                members=("name", "dev_list", "dev_addr", "flags", "state", "ip_ptr", "ip6_ptr"),
            ),
            user_type("in_device", members=("ifa_list",)),
            user_type(
                "in_ifaddr",
                members=("ifa_address", "ifa_next", "ifa_prefixlen", "ifa_scope"),
            ),
            user_type("inet6_dev", members=("addr_list",), optional=True),
            user_type("inet6_ifaddr", members=("if_list",), optional=True),
        ),
        enums=(
            # netdev_state_t and rt_scope_t are looked up with a bare `.lookup()`
            # and a SymbolError propagates, so these two are hard requirements --
            # unlike net_device_flags, which falls back to a hardcoded table.
            EnumRequirement(
                "netdev_state_t",
                ("__LINK_STATE_START", "__LINK_STATE_NOCARRIER", "__LINK_STATE_DORMANT"),
            ),
            EnumRequirement(
                "rt_scope_t",
                ("RT_SCOPE_UNIVERSE", "RT_SCOPE_HOST", "RT_SCOPE_LINK", "RT_SCOPE_SITE"),
            ),
            EnumRequirement(
                "net_device_flags",
                ("IFF_PROMISC", "IFF_ALLMULTI", "IFF_RUNNING"),
                optional=True,
            ),
        ),
    ),
    PluginContract(
        plugin="linux.sockstat.Sockstat",
        symbols=("init_task", "socket_file_ops", "net_namespace_list"),
        optional_symbols=("sockfs_dentry_operations", "init_net"),
        types=(
            _TASK_TYPE,
            user_type("socket_alloc", members=("vfs_inode", "socket")),
            user_type("socket", members=("sk", "type")),
            user_type(
                "sock",
                members=("__sk_common", "sk_type", "sk_protocol", "sk_socket", "sk_filter"),
            ),
            user_type(
                "sock_common",
                members=(
                    "skc_family",
                    "skc_state",
                    "skc_rcv_saddr",
                    "skc_daddr",
                    # The destination port has lived in sock_common since
                    # 2.6.33; `inet_dport` is a macro onto it, not a member,
                    # which is why no modern profile can carry that spelling.
                    member("skc_portpair", "skc_dport"),
                ),
            ),
            user_type("inet_sock", members=(member("inet_sport", "sport"), "pinet6")),
            user_type("unix_sock", members=("addr",)),
            user_type("netlink_sock", members=("portid", "groups", "dst_group"), optional=True),
            user_type("packet_sock", members=("num",), optional=True),
            user_type("xdp_sock", members=("state", "dev"), optional=True),
        ),
        # Both are pointer-equality needles. `plugins/linux/sockstat.py:518-519`
        # binds them with `object_from_symbol(name).vol.offset` and then uses
        # them only in `if filp.f_op not in (sfop_addr, dfop_addr)`; no member
        # is ever read. The arm64 fork does the same at `sockstat.py:506-507`
        # and again in its fork-only `netstat.py:50-51`, and 2.28.2's
        # `sockscan.py:88-101` packs the two addresses into raw scan needles.
        # The `file_operations` / `dentry_operations` descriptors the type
        # table carries for them are the right answer to a question this
        # consumer does not ask. Symmetric with `_text`/`_etext` on
        # `linux.lsmod`, and the other half of the same false alarm: 15 of the
        # corpus's 35 BROKEN cells were this contract, all on dumps where
        # `sockstat` returned rows.
        address_only_symbols=frozenset(
            {"socket_file_ops", "sockfs_dentry_operations"}
        ),
        notes="Reads sockfs_dentry_operations on the line after socket_file_ops, so "
        "typing only the first aborts one symbol later. Ports are read by "
        "extensions.network.inet_sock, which walks a getattr ladder -- source from "
        "sport or inet_sport, destination from skc_portpair, dport, inet_dport or "
        "skc_dport -- and returns None rather than raising when none matches. AF_* "
        "families, TCP states and protocol names are hardcoded Python tables rather "
        "than ISF enums.",
    ),
    # ---- Kernel integrity checks ----------------------------------------
    PluginContract(
        plugin="linux.tty_check.tty_check",
        symbols=("tty_drivers",),
        symbol_alternatives=(_MODULE_BOUNDS_ANSWERS,),
        types=(
            user_type("tty_driver", members=("tty_drivers", "ttys", "num")),
            user_type("tty_struct", members=("name", "ldisc")),
            user_type("tty_ldisc", members=("ops",)),
            user_type("tty_ldisc_ops", members=("receive_buf",)),
            _LIST_HEAD_TYPE,
        ),
        notes="One of the three plugins that crashed with 'Unable to find <member> "
        "for type Void' before tty_drivers was typed." + _MODULE_GATHERER_NOTE,
    ),
    PluginContract(
        plugin="linux.check_syscall.Check_syscall",
        symbols=("sys_call_table",),
        optional_symbols=("_text", "_etext"),
        # The 32-bit table is guarded -- `malware/check_syscall.py:161-166` is
        # `try: get_symbol("ia32_sys_call_table") except SymbolError: None`, and
        # a kernel without it simply reports one table instead of two -- so the
        # group is optional and its absence is a DEGRADED, never a BROKEN.
        optional_symbol_alternatives=(_IA32_SYSCALL_ANSWERS,),
        # `ia32_sys_call` is void in dwarf2json's own output on every profile
        # that carries it (it is a function; see the table row), so judging it
        # by its type would call every correct 6.9-or-backported profile
        # defective. It clears the address-only bar twice over: Volatility
        # never looks the name up at all today, and the only thing it could
        # ever want from a dispatch *function* is the address it already takes
        # off the table spelling at :126 for the same purpose.
        #
        # `sys_call_table` and `ia32_sys_call_table` are deliberately NOT
        # listed, though :126 reads both as `table_sym.address` and builds the
        # array itself from `get_type("pointer")` at :168-173. dwarf2json types
        # *those* as `array of function pointers`, so a void one is a real
        # typing gap in the profile and the report should keep saying so;
        # exempting them would silently clear a finding on 8 and 18 of the
        # corpus's reconstructed profiles respectively, for a bug that is not
        # this one.
        address_only_symbols=frozenset({"ia32_sys_call"}),
        notes="Sizes the table by disassembling the syscall entry stub and, failing "
        "that, by counting symbols whose name starts with __syscall_meta__ and "
        "measuring the distance to the next symbol -- so its accuracy degrades with "
        "an incomplete symbol table even when sys_call_table itself is right.",
    ),
    PluginContract(
        plugin="linux.check_idt.Check_idt",
        symbols=("idt_table",),
        optional_symbols=("_text", "_etext"),
        symbol_alternatives=(_MODULE_BOUNDS_ANSWERS,),
        types=(
            user_type(
                "gate_struct64",
                "gate_struct",
                "idt_desc",
                "gate_desc",
                members=("offset_low", "offset_middle", "offset_high"),
            ),
        ),
        arch_scope=_X86_64_ONLY,
        notes="x86 only, and that is a kernel fact before it is a Volatility one: "
        "the interrupt descriptor table is an x86 architectural structure, "
        "`gate_desc`/`gate_struct` are declared in arch/x86/include/asm/desc_defs.h "
        "and `idt_table` is defined in arch/x86/kernel/idt.c, so no aarch64 kernel "
        "has any of the four type names below to give. Volatility probes "
        "gate_struct64, then gate_struct, then idt_desc and aborts if none is "
        "defined -- note that dwarf2json types idt_table itself as an array of "
        "`gate_desc`, which is a typedef of gate_struct, so the two names must both "
        "survive into user_types." + _MODULE_GATHERER_NOTE,
    ),
    PluginContract(
        plugin="linux.keyboard_notifiers.Keyboard_notifiers",
        symbols=("keyboard_notifier_list",),
        symbol_alternatives=(_MODULE_BOUNDS_ANSWERS,),
        types=(
            user_type("atomic_notifier_head", members=("head",)),
            user_type("notifier_block", members=("notifier_call", "next")),
        ),
        config_option="CONFIG_VT",
        notes="Walks the notifier chain looking for a callback outside kernel text. "
        "keyboard_notifier_list is defined in drivers/tty/vt/keyboard.c, which is "
        "built only under CONFIG_VT, so a kernel without a virtual terminal -- "
        "Android GKI, and most appliance builds -- has the symbol nowhere to give. "
        "Measured on the Pixel 7 image: absent from the device's own /proc/kallsyms, "
        "whose config blob says '# CONFIG_VT is not set'."
        + _MODULE_GATHERER_NOTE,
    ),
    # ---- Tracing --------------------------------------------------------
    PluginContract(
        plugin="linux.tracing.ftrace.CheckFtrace",
        symbols=("ftrace_ops_list", "ftrace_list_end"),
        optional_symbols=("ftrace_mod_maps", "ftrace_ops_trampoline_list", "modules"),
        symbol_alternatives=(_MODULE_BOUNDS_ANSWERS,),
        types=(
            user_type(
                "ftrace_ops",
                # 33b7f99cf003 ("ftrace: Allow ftrace_ops to use the hashes
                # from other ops", v3.17) moved the filter hash behind a
                # `func_hash` pointer so one ops could aim at another's. The
                # plugin reads whichever spelling the profile carries --
                # `ftrace_ops.func_hash.filter_hash` when the member is there
                # and the bare `ftrace_ops.filter_hash` when it is not -- so
                # the two are one requirement and no version claim is needed.
                # This is not a case for a plugin-level window: CheckFtrace ran
                # on the 3.10 profile, which has the pre-3.17 spelling.
                members=("func", "next", "flags", member("func_hash", "filter_hash")),
            ),
            user_type("ftrace_hash", members=("buckets",)),
            user_type("ftrace_func_entry", members=("ip", "hlist")),
            _LIST_HEAD_TYPE,
        ),
        config_option="CONFIG_FUNCTION_TRACER",
        notes="ftrace_ops_list and ftrace_list_end live in kernel/trace/ftrace.c, which "
        "is built only under CONFIG_FUNCTION_TRACER; without it the ftrace_ops, "
        "ftrace_hash and ftrace_func_entry types are absent too, so the profile has "
        "nothing to carry. Measured on the Pixel 7 image: not one symbol matching "
        "ftrace_ops* exists in the device's own /proc/kallsyms, whose config blob says "
        "'# CONFIG_FUNCTION_TRACER is not set'. "
        "ftrace_list_end is the sentinel the ops chain terminates on, so it is a "
        "hard requirement alongside the head pointer. ftrace_ops.flags is read as a "
        "raw integer -- there is no ftrace_ops_flags enum lookup. Note that neither "
        "era's code path reads notrace_hash: the plugin reports filter entries only, "
        "on every kernel." + _MODULE_GATHERER_NOTE,
    ),
    PluginContract(
        plugin="linux.tracing.tracepoints.CheckTracepoints",
        symbols=("__start___tracepoints_ptrs", "__stop___tracepoints_ptrs"),
        symbol_alternatives=(_MODULE_BOUNDS_ANSWERS,),
        types=(
            # `regfunc`/`unregfunc` stop at 6.13. `a9cfb8778c43` "tracing:
            # Introduce tracepoint extended structure" (Mathieu Desnoyers,
            # Oct 2024, first released in v6.13) moved both into
            # `struct tracepoint_ext`, reached through the new
            # `tracepoint.ext` pointer, to shrink `struct tracepoint` from 80
            # bytes to 72 on x86-64. A 6.13+ profile has neither name at the
            # top level and must not be billed for them.
            #
            # Bounded rather than deleted, by owner decision. Measured:
            # Volatility dereferences neither member on any kernel -- `grep
            # regfunc` over both checkouts returns zero hits in code -- so the
            # requirement was over-specified from the start. Keeping the
            # pre-6.13 half records what the structure actually held there
            # without asserting a gap on the kernels that dropped it.
            user_type(
                "tracepoint",
                members=(
                    "name",
                    "key",
                    "funcs",
                    member("regfunc", until=_V6_13),
                    member("unregfunc", until=_V6_13),
                ),
            ),
            user_type("tracepoint_func", members=("func", "data")),
        ),
        notes="The *subtype* of __start___tracepoints_ptrs is load-bearing, not just "
        "its address: Volatility infers CONFIG_HAVE_ARCH_PREL32_RELOCATIONS from "
        "whether the element type is `int` (PC-relative offsets, 4.19+) or a pointer, "
        "and decodes garbage if it is typed generically." + _MODULE_GATHERER_NOTE,
    ),
    # ---- Logging, resources, eBPF, graphics ------------------------------
    PluginContract(
        plugin="linux.kmsg.Kmsg",
        symbols=("log_buf", "log_buf_len"),
        symbol_alternatives=(_PRINTK_ANSWERS,),
        types=(
            user_type(
                "printk_ringbuffer",
                members=("desc_ring", "text_data_ring"),
                optional=True,
                since=_V5_10,
            ),
            user_type(
                "prb_desc_ring",
                members=("count_bits", "descs", "head_id", "tail_id"),
                optional=True,
                since=_V5_10,
            ),
            user_type(
                "prb_data_ring", members=("data", "size_bits"), optional=True, since=_V5_10
            ),
            user_type("printk_info", members=("caller_id",), optional=True, since=_V5_10),
            user_type(
                "printk_log",
                "log",
                members=("ts_nsec", "len", "text_len"),
                optional=True,
                until=_V5_10,
            ),
        ),
        notes="Four implementations, chosen in order: the 5.10+ ring buffer (prb plus "
        "a defined printk_ringbuffer), the 3.11-5.9 printk_log, the 3.5-3.10 log, and "
        "a pre-3.5 path keyed on log_end. The type must be defined, not merely the "
        "symbol present -- has_type is part of every discriminator.",
    ),
    PluginContract(
        plugin="linux.iomem.IOMem",
        symbols=("iomem_resource",),
        types=(user_type("resource", members=("name", "start", "end", "child", "sibling")),),
    ),
    PluginContract(
        plugin="linux.ebpf.EBPF",
        symbols=("prog_idr",),
        optional_symbols=(
            "map_idr",
            "bpf_kallsyms",
            "height_to_maxindex",
            "height_to_maxnodes",
        ),
        types=(
            # 4.11 moved the IDR onto a radix tree reachable through idr_rt;
            # `extensions.idr` probes for the member and walks the older
            # layered representation when it is absent.
            user_type("idr", members=(member("idr_rt", since=_V4_11),)),
            # The program type, the tag and the name are all read through
            # `has_member` ladders in `extensions.bpf_prog` and rendered as
            # NotAvailableValue when the profile cannot answer, so none of them
            # can break the plugin -- only narrow its columns. The type moved
            # from bpf_prog_aux.prog_type to bpf_prog.type in 4.2 and the two
            # windows say so, but the optional flag is what keeps a backport
            # kernel carrying the modern spelling from being billed for the
            # historical one.
            user_type(
                "bpf_prog",
                members=("aux", "tag", member("type", since=_V4_2, optional=True)),
            ),
            user_type(
                "bpf_prog_aux",
                members=("id", "name", member("prog_type", until=_V4_2, optional=True)),
            ),
            user_type("xarray", "radix_tree_root", optional=True),
            # 4.20 renamed address_space.page_tree to i_pages when the radix
            # tree became an xarray; `IDStorage.choose_id_storage` reads
            # whichever the profile carries.
            user_type(
                "address_space",
                members=(member("i_pages", "page_tree"),),
                optional=True,
            ),
        ),
        kernel_range=KernelRange(_V4_13),
        notes="Walks the IDR through whichever backing store the kernel has: a\n"
        "radix tree before 4.20 (which is what height_to_maxindex/maxnodes "
        "identify) and an xarray after. The 4.13 floor is `prog_idr` itself, not the "
        "bpf syscall: `dc4bb0e23561` ('bpf: Introduce bpf_prog ID') added "
        "DEFINE_IDR(prog_idr) three releases after 99c55f7d47c0 gave the kernel bpf(2) "
        "at 3.18, and the plugin's first statement is `if not "
        "vmlinux.has_symbol('prog_idr'): raise exceptions.VolatilityException('Cannot "
        "find the eBPF prog idr. Unsupported kernel')`. As with kthreads this is a "
        "mainline window: the CentOS 7 (3.10.0-1160.el7) profile carries a backported "
        "prog_idr and the plugin does run there, reporting no programs -- n/a "
        "under-reports that rather than blaming the profile for a struct bpf_prog_aux "
        "the kernel never had.",
    ),
    PluginContract(
        plugin="linux.graphics.fbdev.Fbdev",
        symbols=("num_registered_fb", "registered_fb"),
        # Both symbols are defined in drivers/video/fbdev/core/fbmem.c, built
        # only under CONFIG_FB. A kernel driving its display through DRM alone
        # -- every modern Android device -- has neither. Measured on the Pixel 7
        # image: both absent from the device's own /proc/kallsyms, whose config
        # blob says '# CONFIG_FB is not set'. Note this is a coarser gate than
        # `_FB_INFO_DEV_IS_CONFIGURED` below, which asks a second question about
        # a kernel that *does* have fbdev.
        config_option="CONFIG_FB",
        types=(
            user_type(
                "fb_info",
                members=(
                    "var",
                    "fix",
                    "screen_base",
                    # `plugins/linux/graphics/fbdev.py:300` reads
                    # `fb.fb_info.dev.kobj.name` with no `has_member` guard in
                    # front of it, so a kernel whose `fb_info` has no `dev`
                    # stops this plugin dead -- and stops it whatever profile
                    # it is handed, dwarf2json's included.
                    #
                    # Measured 2026-08-26 over the 20 profiles in
                    # `experiments/dumps/acquired/`. `fb_info.dev` is present
                    # on CentOS 7 3.10.0, Ubuntu 18.04 4.15.0, Alma 8 4.18.0,
                    # Debian 10 4.19.0, Ubuntu 20.04 5.4.0, Debian 11 5.10.0,
                    # Alma 9 and Rocky 9 5.14.0, Ubuntu 22.04 5.15.0,
                    # Debian 12 6.1.0 (x86_64 and arm64), openSUSE Leap 6.4.0,
                    # Ubuntu 24.04 6.8.0 (x86_64 and arm64) and Arch 6.19.11 --
                    # and absent on Fedora 40 6.8.5 (x86_64 *and* aarch64),
                    # Fedora 41 6.11.4 and openSUSE Tumbleweed 6.19.12.
                    #
                    # That is why this is not a `KernelRange`. Two releases
                    # answer both ways at once: 6.8 has it on Ubuntu 24.04 and
                    # lacks it on Fedora 40, 6.19 has it on Arch and lacks it
                    # on Tumbleweed. Any window drawn through those points is
                    # wrong on one side of it, and drawing one would excuse the
                    # plugin on kernels that genuinely do carry the field.
                    # Every absent case is 6.6 or newer, which is where
                    # `CONFIG_FB_DEVICE` ("fbdev: Make support for userspace
                    # interfaces configurable") made the field optional; every
                    # older kernel in the corpus has it unconditionally.
                    #
                    # And it is not an extraction defect. On all 16 corpus
                    # profiles that have a dwarf2json ground-truth twin,
                    # Pakunoda's `fb_info` matches the twin exactly in size,
                    # field count and the presence of `dev` and `device` --
                    # Fedora 41 included, where both are size 1040 with 32
                    # fields, `device` present and `dev` absent. There is no
                    # better profile of that kernel to be had.
                    member("dev", config_dependent=_FB_INFO_DEV_IS_CONFIGURED),
                ),
            ),
            user_type(
                "fb_var_screeninfo",
                members=("xres_virtual", "yres_virtual", "bits_per_pixel", "grayscale"),
            ),
            user_type("fb_fix_screeninfo", members=("id", "line_length")),
            user_type("fb_bitfield", members=("offset", "length")),
        ),
        notes="Reads num_registered_fb first and re-slices registered_fb with it, so "
        "the declared array count matters less than the element type. Not ported to "
        "the 6.x fbdev IDR: it hard-errors on kernels where these two globals are "
        "gone or fbdev is a module.",
    ),
)


#: Every plugin contract, keyed by the Volatility plugin path.
PLUGIN_CONTRACTS: Mapping[str, PluginContract] = MappingProxyType(
    {contract.plugin: contract for contract in _CONTRACTS}
)

#: Every ``CONFIG_`` option some contract's applicability turns on, derived
#: from the table rather than restated beside it. A recovering caller projects
#: a kernel configuration down to these before handing it to the readiness
#: check, so the set a scanner keeps and the set the checker asks about cannot
#: come apart.
CONFIG_GATED_OPTIONS: frozenset[str] = frozenset(
    contract.config_option for contract in _CONTRACTS if contract.config_option
)


# --------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------


def resolve_symbol_type(
    name: str,
    *,
    release: Release | None = None,
    arch: str | None = None,
    sections: Mapping[str, Any] | None = None,
    shape_resolver: ShapeResolver | None = None,
) -> dict[str, Any] | None:
    """The best ISF descriptor for *name*, or ``None`` when none applies.

    Alternatives are tried in declaration order and the first that clears
    every filter wins:

    1. its scope must cover *release* and *arch* (an unknown release or
       architecture matches every scope, so a caller that knows neither gets
       the head alternative and every fallback below it),
    2. a `ShapeDescriptor` must be spelled out by *shape_resolver*; without
       one, or when the dump answers ambiguously, that alternative is skipped
       rather than guessed at,
    3. when *sections* is given, `descriptor_resolves` must accept it -- the
       same guard the emitter and the validator already share, so a profile
       that cannot define ``printk_ringbuffer`` gets the next spelling rather
       than a dangling reference.

    The return is always a plain ISF descriptor dict. No `DescriptorForm`
    leaks out, so nothing downstream -- `descriptor_resolves` included -- ever
    sees a synthetic shape.
    """
    for form in applicable_forms(name, release=release, arch=arch):
        descriptor = _spell_out(form, shape_resolver)
        if descriptor is None:
            continue
        if sections is not None and not descriptor_resolves(descriptor, sections):
            continue
        return descriptor
    return None


def _spell_out(
    form: DescriptorForm, shape_resolver: ShapeResolver | None
) -> dict[str, Any] | None:
    """The ISF descriptor *form* stands for, or ``None`` when it has none here.

    The single place a `ShapeDescriptor` becomes a dict, so the invariant that
    a shape never reaches the emitted JSON is one function's responsibility
    rather than every call site's.
    """
    if isinstance(form, NamedDescriptor):
        return form.as_isf()
    if shape_resolver is None:
        return None
    return shape_resolver(form)


def applicable_forms(
    name: str, *, release: Release | None = None, arch: str | None = None
) -> tuple[DescriptorForm, ...]:
    """Every alternative of *name* whose scope covers this kernel, in order.

    Scope filtering only -- no profile is consulted. Shapes are kept, so a
    caller can tell "the contract has nothing to say about this symbol here"
    from "the contract had an answer and this profile could not satisfy it",
    which is the distinction the emitter's fallback log reports.
    """
    requirement = SYMBOL_REQUIREMENTS.get(name)
    if requirement is None:
        return ()
    return tuple(
        alternative
        for alternative in requirement.alternatives
        if alternative.applies_to(release, arch)
    )


def applicable_descriptors(
    name: str, *, release: Release | None = None, arch: str | None = None
) -> tuple[dict[str, Any], ...]:
    """Every literal spelling of *name* that could be right for this kernel.

    `applicable_forms` narrowed to the alternatives that have a spelling of
    their own, which is "what the corpus says a 6.1 aarch64 kernel may spell
    this symbol as" -- exactly the question the drift check asks. Shapes are
    omitted because answering it for one needs the dump.
    """
    return tuple(
        form.as_isf()
        for form in applicable_forms(name, release=release, arch=arch)
        if isinstance(form, NamedDescriptor)
    )


def derive_symbol_type_map() -> dict[str, dict[str, Any]]:
    """The flat ``symbol -> descriptor`` map, for callers that know no context.

    Each symbol contributes its `SymbolRequirement.default_descriptor`, which
    is the head literal alternative. Symbols whose only known spelling is a
    shape contribute nothing -- they have no context-free answer, and a caller
    with no release information is better served by void than by the 6.13
    spelling on a 5.4 kernel.

    `generators.known_symbols.KNOWN_SYMBOL_TYPES` is exactly this map. It is
    built once at import rather than derived per lookup because the emitter
    consults it once per kallsyms symbol, which is hundreds of thousands of
    times per run.
    """
    return {
        name: descriptor
        for name, requirement in SYMBOL_REQUIREMENTS.items()
        if (descriptor := requirement.default_descriptor) is not None
    }


def contract_symbol_names() -> frozenset[str]:
    """Every symbol name some plugin contract names, however guarded."""
    names: set[str] = set()
    for contract in PLUGIN_CONTRACTS.values():
        names |= contract.all_symbol_names
    return frozenset(names)


#: The `PLUGIN_CONTRACTS` key for Volatility's load-time type-class gate --
#: the ``set_type_class`` calls in ``LinuxKernelIntermedSymbols.__init__``,
#: which run during symbol-table construction and therefore before plugin
#: selection.  Named because three modules ask about this one contract by key
#: and a literal at each site is how the three come to disagree:
#: `generators.dwarfdump_isf`, `generators.vmcoreinfo_types` and the tests
#: that pin both.
TYPE_CLASS_GATE = "volatility3.LinuxKernelIntermedSymbols"


def mandatory_type_class_names(
    builds: Sequence[VolBuild] = SUPPORTED_VOL_BUILDS,
) -> tuple[str, ...]:
    """The type names *builds* refuse to construct a symbol table without.

    The **union** over *builds*, in `TYPE_CLASS_GATE`'s declaration order, and
    the union is the point rather than an implementation detail. A profile is
    emitted once and read by whichever Volatility the reader has, so an
    emitter cannot pick a build; it can only pick a direction to be wrong in.
    Emitting a name a reader's build does not ask for costs one size-0
    tombstone. Omitting a name a reader's build does ask for costs the whole
    profile: ``intermed.py`` raises ``ValueError: Symbol type not in <name>
    SymbolTable: <type>`` before any plugin runs. So the union it is.

    That asymmetry is not hypothetical. ``module_sect_attr`` is mandatory on
    pip 2.27.0 and optional from 2.27.1 on, and while this set was a
    hand-maintained 23-name literal it followed 2.28.2 and omitted the name --
    which made every i386 donor profile load on the evaluation fork and be
    refused outright by the pinned pip build.

    Deriving it rather than restating it is what makes the next such demotion
    or promotion a change to `PLUGIN_CONTRACTS` alone.  A requirement that is
    mandatory in one build window and optional in another contributes here,
    because it is mandatory *somewhere* in *builds*;
    `PluginContract.types_for` is what applies each window.

    Args:
        builds: The Volatility builds to take the union over.  Narrow it to a
            single build to ask what exactly that build demands -- which is
            the question a *report* asks, and the opposite of the question an
            *emitter* asks.
    """
    contract = PLUGIN_CONTRACTS[TYPE_CLASS_GATE]
    mandatory: dict[str, None] = {}
    for requirement in contract.types:
        if requirement.optional:
            continue
        if any(requirement.asked_by(build) for build in builds):
            mandatory[requirement.name] = None
    return tuple(mandatory)


def build_dependent_type_class_names(
    builds: Sequence[VolBuild] = SUPPORTED_VOL_BUILDS,
) -> tuple[str, ...]:
    """Gate names one build of *builds* demands and another asks for optionally.

    The subset of `mandatory_type_class_names` whose absence only the stricter
    builds refuse.  Today that is ``module_sect_attr`` alone: pip 2.27.0 binds
    it with ``set_type_class`` and 2.27.1 onward with
    ``optional_set_type_class``, so a kernel built without it (a
    ``CONFIG_KALLSYMS=n`` kernel compiles the type out of ``struct module``'s
    neighbourhood entirely) loads on every newer build and is refused by the
    pinned one.

    That is why a size-0 tombstone for exactly these names is safe where one
    for any other name would not be. A reader's newer build already tolerates
    the absence, so the tombstone bridges only the stricter build and claims
    nothing the newer one would not already assume.  It cannot mask a real
    extraction failure either: the core types (``task_struct``, ``module``,
    ``list_head``, ...) are mandatory in *every* build that asks for them, so
    they never appear here and stay gated.  A name a build simply does not
    ask for -- ``hlist_head`` on the 2.10.0 arm64 fork -- is not "optional"
    there, and does not qualify either.

    Args:
        builds: The Volatility builds to compare across, as in
            `mandatory_type_class_names`.
    """
    optional = {
        requirement.name
        for requirement in PLUGIN_CONTRACTS[TYPE_CLASS_GATE].types
        if requirement.optional and any(requirement.asked_by(build) for build in builds)
    }
    return tuple(name for name in mandatory_type_class_names(builds) if name in optional)



def plugin_root_type_names(
    builds: Sequence[VolBuild] = SUPPORTED_VOL_BUILDS,
) -> tuple[str, ...]:
    """Every type some plugin contract reads, mandatory or not.

    `mandatory_type_class_names` answers "what refuses to load"; this answers
    "what a plugin walks", and the two differ by the whole set of names
    Volatility binds with ``optional_set_type_class``.  A profile satisfying
    only the first loads and then finds nothing, which is what
    ``linux.lsmod`` did on the i386 donor leg: ``struct module`` is bound
    optionally, so it was not a root, so the pointer-closure bound shipped it
    as a size-0 tombstone even though the donor defined it twice at 512 bytes.

    Mandatory names come first, in `mandatory_type_class_names`' order, so a
    caller that prints or diffs this set sees the load-time contract as a
    prefix.  The rest follow sorted, because they come from a mapping and any
    other order would be iteration luck.

    Alternative spellings are all included rather than reduced to the
    preferred one.  ``kernel_cap_t`` and ``kernel_cap_struct`` are one
    requirement with two names, and which name a donor uses is a fact about
    the donor's kernel -- 6.3 renamed it -- so a root set that named only the
    modern spelling would leave the older donor's real definition
    unreachable, which is the exact failure this widening exists to fix.
    A name no donor defines costs a tombstone, which is what it already got.

    *builds* is threaded through to `mandatory_type_class_names` so the
    ordering prefix stays consistent with whatever gate the caller asked
    about; it does not otherwise narrow the result, because a plugin's own
    type lookups have not moved across the builds this project evaluates
    against (see `PluginContract.types_for`).
    """
    mandatory = mandatory_type_class_names(builds)
    rest: set[str] = set()
    for contract in PLUGIN_CONTRACTS.values():
        for requirement in contract.types:
            rest |= set(requirement.alternatives)
    rest -= set(mandatory)
    return mandatory + tuple(sorted(rest))


#: The types a Volatility *plugin* binds with a mandatory ``set_type_class``
#: after the kernel symbol table has already been constructed.
#:
#: `TYPE_CLASS_GATE` is the *load*-time gate: ``LinuxKernelIntermedSymbols``
#: runs it once while the table is being built, and a name it cannot bind
#: costs the whole profile.  ``symbols/linux/network.py``'s
#: ``NetSymbols.apply`` is a second gate of exactly the same shape -- ten
#: ``set_type_class`` calls with no ``optional_`` prefix, so the same
#: ``intermed.py`` ``raise ValueError(f"Symbol type not in {self.name}
#: SymbolTable: {name}")`` -- except that it runs when `linux.sockstat` or
#: `linux.ip` *starts* (``sockstat.py:42`` and ``:614``) rather than at load.
#: A profile missing one of the ten therefore loads, answers ``pslist``
#: correctly, and raises the moment a network plugin is asked for.
#:
#: Measured on the CentOS 7 3.10.0-1062 donor: ``inet6_ifaddr`` is the one
#: name of the ten that donor's ``module.dwarf`` does not carry, and
#: ``linux.sockstat`` died with ``ValueError: Symbol type not in
#: symbol_table_name1 SymbolTable: inet6_ifaddr`` against Volatility 2.28.2.
#:
#: Five of the ten -- ``net``, ``socket``, ``sock``, ``inet_sock`` and
#: ``unix_sock`` -- are already in `TYPE_CLASS_GATE`.  They are listed anyway
#: because this constant records what *that file* binds;
#: `raising_type_class_names` is what de-duplicates.
#:
#: A literal rather than a derivation because there is nothing here to derive
#: from.  `PLUGIN_CONTRACTS` models what a plugin *reads*, and
#: ``NetSymbols.apply`` reads nothing: it tests name presence and raises.
#: Modelling it as a contract of its own would put a second entry under the
#: ``types_checked_by_name_only`` flag, which `generators.isf_validator` uses
#: to word the load-time explanation, and would report a pseudo-plugin nobody
#: can run.  The list is identical in all four checkouts in
#: `SUPPORTED_VOL_BUILDS`; ``grep -n '[^_]set_type_class(' \
#: framework/symbols/linux/network.py`` regenerates it.
NET_SYMBOLS_TYPE_CLASS_GATE: tuple[str, ...] = (
    "net",
    "net_device",
    "in_device",
    "in_ifaddr",
    "inet6_dev",
    "inet6_ifaddr",
    "socket",
    "sock",
    "inet_sock",
    "unix_sock",
)


def raising_type_class_names(
    builds: Sequence[VolBuild] = SUPPORTED_VOL_BUILDS,
) -> tuple[str, ...]:
    """Every type name whose absence makes Volatility *raise* rather than skip.

    The union of `mandatory_type_class_names` -- the load-time gate -- and
    `NET_SYMBOLS_TYPE_CLASS_GATE`, the plugin-applied one, in that order so
    the load gate stays a prefix.

    This is the set an emitter owes a *key* for, and it is deliberately much
    narrower than `plugin_root_type_names`.  Volatility reads
    ``has_type(...)`` as a dispatch signal in at least a dozen places --
    ``kmsg.py:375`` picks the pre-5.10 printk path on
    ``not has_type("printk_ringbuffer")``, ``kallsyms.py:1209`` and ``:1260``
    gate the ftrace walks on ``ftrace_mod_map``/``ftrace_mod_func`` and
    ``ftrace_ops``, ``check_idt.py:71`` on ``gate_desc``/``gate_struct``/
    ``idt_desc`` -- so a size-0 tombstone for a type the kernel genuinely
    lacks is not free: it answers "yes, this kernel has one" and sends the
    plugin down a branch that then dereferences an empty struct.  Absence is
    information wherever Volatility asks the question that way, and the only
    names worth spending it on are the ones where absence is not a question
    at all but a ``ValueError``.

    Args:
        builds: Threaded through to `mandatory_type_class_names`;
            ``NetSymbols.apply`` binds the same ten names in every checkout
            measured, so it does not vary with the build.
    """
    mandatory = mandatory_type_class_names(builds)
    already = set(mandatory)
    return mandatory + tuple(n for n in NET_SYMBOLS_TYPE_CLASS_GATE if n not in already)
