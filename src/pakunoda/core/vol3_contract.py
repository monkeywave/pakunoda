"""What Volatility 3 asks a Linux profile for, and what each answer must look like.

Plugins dereference named globals as specific types, walk named structs by named members
and compare against named enumerators; a profile with an address but no type fails
inside the plugin with ``Unable to find <member> for type Void``. Single source of truth:

* `SYMBOL_REQUIREMENTS` -- every global Pakunoda knows how to type, with the ISF
  descriptor dwarf2json emits for it (`generators.known_symbols` derives from it).
* `PLUGIN_CONTRACTS` -- per plugin, the symbols, user types (with the members it
  touches) and enums (with the enumerators it compares against) it needs to run.

The descriptors are the dwarf2json consensus over a ground-truth corpus of kernels 3.10
to 6.14 on x86_64 and aarch64 (``experiments/derive_symbol_types.py``). Where the corpus
disagrees with itself (``vmemmap_base`` per architecture, ``kallsyms_num_syms`` at 4.20)
the answers are scoped alternatives, since the modal spelling mistypes other kernels.

Contracts are keyed by the plugin path a user types; the deprecation shims' requirements
were read from the ``plugins/linux/malware/`` modules they re-export. A plugin's scope
is asserted only where the *kernel* makes it true, not from Volatility's
``ModuleRequirement(architectures=...)``, which the ARM64 fork widens.

Usability against a profile is decided by `core.isf_descriptors.descriptor_resolves`,
the guard the emitter and validator share; this module adds scope filtering on top.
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

    ``None`` on either side means open-ended. Same shape as
    `core.constants.SYMBOL_RELEASE_RANGES`, which scopes symbol *existence*;
    this scopes a *type*, because a symbol can outlive the spelling of its type
    (``kallsyms_num_syms`` changes width at 4.20).
    """

    introduced: Release | None = None
    removed: Release | None = None

    def contains(self, release: Release | None) -> bool:
        """Whether *release* falls inside this window.

        An unknown release matches every window (fail-open): refusing to type
        symbols on an unparseable banner would leave a profile with no types,
        while a mistyped symbol is caught later by `descriptor_resolves`.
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

#: A Volatility 3 release, as ``(major, minor, patch)``. Three fields because the
#: ``module_sect_attr`` gate changed inside a patch release (2.27.0 -> 2.27.1).
VolBuild: TypeAlias = "tuple[int, int, int]"

#: The four Volatility builds the contract models. `VOL_PIP` is what
#: ``import volatility3`` resolves to in the venv (``pyproject.toml`` pins it) and
#: is the only build whose type-class gate requires ``module_sect_attr``.
#: `VOL_LEGACY_CHECKOUT` is the 2.27.1 evaluation checkout; its gate matches
#: `VOL_STOCK_DEVELOP`'s.
VOL_ARM64_FORK: VolBuild = (2, 10, 0)
VOL_PIP: VolBuild = (2, 27, 0)
VOL_LEGACY_CHECKOUT: VolBuild = (2, 27, 1)
VOL_STOCK_DEVELOP: VolBuild = (2, 28, 2)

#: Every Volatility build a profile may be loaded by, oldest first. An emitter
#: takes `mandatory_type_class_names` over the whole set, because one document
#: is read on all four.
SUPPORTED_VOL_BUILDS: tuple[VolBuild, ...] = (
    VOL_ARM64_FORK,
    VOL_PIP,
    VOL_LEGACY_CHECKOUT,
    VOL_STOCK_DEVELOP,
)

#: The build `PLUGIN_CONTRACTS` describes unless a caller says otherwise: pip
#: 2.27.0, the build the project installs and the strictest of the four. Its
#: mandatory type-class gate is a superset of every other build's (2.27.1+ demote
#: ``module_sect_attr`` to optional; the 2.10.0 arm64 fork also omits
#: ``hlist_head``), so a profile that grades clean here constructs on all four.
#: Erring strict hardens an advisory into a finding; erring lax would hide a fatal
#: ``ValueError`` at table construction. A 2.28.2 reader can pass
#: ``document_plugin_readiness(isf, build=VOL_STOCK_DEVELOP)``.
DEFAULT_VOL_BUILD: VolBuild = VOL_PIP


@dataclass(frozen=True)
class VolatilityRange:
    """The half-open build window ``[introduced, removed)`` an answer holds in.

    The consumer-side twin of `KernelRange`: `LinuxKernelIntermedSymbols`
    demands a different set of types on different Volatility builds.

    Unlike `KernelRange.contains`, `contains` takes a concrete build and has no
    fail-open branch. The build is always known (defaulted to
    `DEFAULT_VOL_BUILD`), and admitting ``None`` would make a requirement
    written as two disjoint windows, as ``module_sect_attr`` is, count twice.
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

    Lets the readiness check in `generators.isf_validator` decide "owed,
    excused or unknowable" once for symbols, types, members and contracts alike.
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

    The one reading of "applies" shared by every scoped entry here and by
    `core.upstream_defects.UpstreamDefect`. An unknown architecture matches
    every scope, as an unknown release does in `KernelRange.contains`.
    """
    if not kernel_range.contains(release):
        return False
    return not arch_scope or arch is None or arch in arch_scope


def expected_absence(expected_from: Release | None, release: Release | None) -> bool:
    """Whether an *absent* optional item is one this kernel is not expected to have.

    Judged after presence, not a scope (vendor backports falsify ``since=``):
    absence below the introducing mainline release is expected, not a gap.
    False when either side is unknown, since it only makes a verdict kinder.
    """
    if expected_from is None or release is None or release == VERSION_UNAVAILABLE:
        return False
    return release < expected_from


def _reject_unguarded_expectation(name: str, optional: bool, expected_from: Release | None) -> None:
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

    ``descriptor`` is the exact dict dwarf2json emits for this symbol within the
    scope. `as_isf` hands out a deep copy so a caller cannot retype the symbol
    for every later run in the process.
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

    ``tk_core`` is an anonymous ``struct {seq_count seq; struct timekeeper
    timekeeper;}`` before 6.13, which dwarf2json names by content hash, so only
    its member shape is portable. Volatility reads ``tk_core.timekeeper`` by
    member, so whatever name the profile gives the matched struct is correct.

    A shape has no spelling of its own and so no `as_isf`: `resolve_symbol_type`
    takes a *shape_resolver* callable, which the emitter backs with its type
    table, while ordering, scoping and the `descriptor_resolves` guard stay here.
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

#: Turns a `ShapeDescriptor` into the ISF descriptor naming the one type in the
#: dump with that shape, or ``None`` when there is no such type or more than one.
ShapeResolver: TypeAlias = "Callable[[ShapeDescriptor], dict[str, Any] | None]"


# --------------------------------------------------------------------------
# Symbol requirements
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class SymbolRequirement:
    """One global symbol, and every ISF type it is known to take.

    ``alternatives`` is ordered by preference: the first whose scope applies and
    whose descriptor resolves against the profile wins. The head literal is
    the context-free answer, which is what
    `generators.known_symbols.KNOWN_SYMBOL_TYPES` holds.

    ``optional`` marks a symbol whose absence is not a profile defect (a
    fallback spelling, or read by only one plugin); a completeness report
    does not count it as a gap.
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
        """The head literal spelling (the scope-free answer), or ``None`` for shapes only."""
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

    Kernels rename fields (``kernel_cap_struct.cap`` -> ``kernel_cap_t.val`` in
    6.3, ``mm_struct.mmap`` -> ``mm_mt`` in 6.1) and Volatility reads either
    spelling through ``has_member``, so ``alternatives`` is satisfied by *any*
    one of its names. ``kernel_range``/``arch_scope`` say which kernels are owed
    the question at all: ``upid.pid_chain`` has no modern spelling, it is gone
    since 4.15. ``config_dependent`` says the answer depends on how the kernel
    was built rather than its version.
    """

    alternatives: tuple[str, ...]
    kernel_range: KernelRange = ANY_RELEASE
    arch_scope: frozenset[str] = ANY_ARCH
    optional: bool = False
    #: Non-empty when a build configuration, not the release or architecture,
    #: decides whether this field exists. The value is the reason and must name
    #: the ``CONFIG_`` option (enforced by `__post_init__`): the marker turns
    #: BROKEN into "not applicable", so it must carry checkable evidence.
    #: `generators.isf_validator` reads an unsatisfied one as
    #: `Verdict.NOT_APPLICABLE` for the whole contract
    #: (``_ContractCheck._note_config_absence``).
    config_dependent: str = ""
    #: Mainline release that introduced this field; see `expected_absence`.
    expected_from: Release | None = None

    def __post_init__(self) -> None:
        """Reject a marker set where it would excuse a real defect.

        `config_dependent` and `expected_from` only ever make a verdict kinder,
        so their misuse is silent and is refused at construction.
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

    ``alternatives`` holds interchangeable spellings in preference order
    (``("kernel_cap_t", "kernel_cap_struct")`` is one requirement). ``members``
    names only the fields the plugin reads, not whole structs.

    ``kernel_range``/``arch_scope`` scope the type as `MemberRequirement`
    scopes a field (``tk_data`` exists from 6.13). ``vol_range`` scopes it by
    which Volatility build asks: ``module_sect_attr`` is mandatory on 2.27.0,
    optional from 2.27.1 and not asked by the 2.10.0 arm64 fork, written as two
    entries over disjoint build windows.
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

    Scoped like the other requirement kinds (``mod_mem_type`` arrived in 6.4
    with ``module.mem[]``); ``optional`` means only that the plugin guards the
    lookup.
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


#: What `user_type` accepts for ``members``: a bare string for one spelling on
#: every kernel, or a `member` for anything scoped or alternated.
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
    bound the Volatility builds that ask for it. All default to unbounded.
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


#: Complete alternative answers to one question; each frozenset names symbols
#: that must *all* be present. Same shape as
#: `core.constants.SYMBOL_ALTERNATIVE_GROUPS`, so `constants.group_is_answered`
#: reads it unchanged.
AlternativeGroup: TypeAlias = "tuple[frozenset[str], ...]"


@dataclass(frozen=True)
class PluginContract:
    """Everything one Volatility plugin needs from a profile.

    ``symbols`` are dereferenced unconditionally; ``optional_symbols`` are
    guarded with ``has_symbol``. ``symbol_alternatives`` holds questions with
    several whole answers (``prb`` or the ``log_first_idx``/``log_next_idx``/
    ``clear_idx`` trio). ``optional_symbol_alternatives`` holds such questions
    that the plugin guards, so no answer costs output rather than the run --
    e.g., ``linux.check_syscall``'s 32-bit table, spelled
    ``ia32_sys_call_table`` or ``ia32_sys_call`` and skipped when absent.

    ``kernel_range``/``arch_scope`` scope the *plugin* (``linux.check_idt`` is
    x86-only, ``linux.ebpf`` needs 4.13's ``prog_idr``). A contract outside its
    scope is not judged: `generators.isf_validator` reports it NOT_APPLICABLE
    and leaves it out of the broken count. The fields share the requirement
    types' shapes, so `ScopedRequirement` covers a whole contract too.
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
    #: Symbols this contract reads for their *address* only, never as their
    #: declared type, so a void type does not break it. Per contract, not per
    #: symbol: the stacker takes ``get_symbol("init_task").address``
    #: (``automagic/linux.py``) while ``linux.pslist`` calls
    #: ``object_from_symbol("init_task")``, which on a void-typed symbol
    #: yields an ``objects.Void`` whose first member access raises
    #: ``AttributeError``.
    address_only_symbols: frozenset[str] = frozenset()
    #: Symbols whose *bytes* this consumer reads, so they must carry a present,
    #: non-empty, base64-decodable ``constant_data``. The stacker's
    #: ``LinuxIdentifier.get_identifier`` (``automagic/symbol_cache.py``) tests
    #: ``linux_banner``'s ``constant_data`` for truthiness, so a profile failing
    #: this is never matched to any image. Per contract, like
    #: `address_only_symbols`, so a plugin that reads only the address is not
    #: billed for the bytes.
    symbols_requiring_constant_data: frozenset[str] = frozenset()
    #: True when the consumer looks the contract's types up *by name* only
    #: (the symbol-table constructor's ``if name not in self.types: raise``
    #: in ``intermed.py``), so a member gap cannot stop the table constructing.
    #: Members stay declared because a shapeless type still breaks the
    #: extension class that reads it later.
    types_checked_by_name_only: bool = False
    #: The bare ``CONFIG_`` option that decides whether this plugin's subject
    #: was built into the kernel at all. A lookup key, unlike
    #: `MemberRequirement.config_dependent`'s reason sentence:
    #: `generators.isf_validator` resolves it against the configuration
    #: recovered from the image. Only an option recovered as *explicitly off*,
    #: on a profile carrying none of `symbols`, excuses the contract; set or
    #: unrecovered leaves it judged as usual (``_ContractCheck._check_config_gate``).
    config_option: str = ""

    def __post_init__(self) -> None:
        """Refuse a config marker that is not a bare option or has nothing to gate on.

        Misuse would be silent: from an ISF alone "built without it" and
        "failed to extract it" look identical.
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

        Only the type-class gate has build-scoped entries; every other contract
        returns all of its types.
        """
        return tuple(requirement for requirement in self.types if requirement.asked_by(build))

    def unbuilt_subject(self, present: Container[str]) -> bool:
        """Whether *present* carries **none** of the symbols this option compiles in.

        All-or-nothing: a config option removes its symbols together, so a
        profile with only some of them was mis-read, not built that way.
        *present* is the names the profile has (an ISF ``symbols`` mapping works).
        """
        return bool(self.config_option) and not any(name in present for name in self.symbols)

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
# Each table row transcribes what dwarf2json emits; these keep it readable.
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
#: table does not cover; the emitter, donor path and validator test against it.
VOID_TYPE: Mapping[str, Any] = MappingProxyType(dict(_VOID))

#: Marks an array whose element count is NR_CPUS. `generators.isf_generator`
#: substitutes the per-dump CPU count derived from BTF's ``cpumask``; a caller
#: without BTF keeps a count of 1. No literal fits: ``__per_cpu_offset`` is
#: dimensioned anywhere from 1 to 8192 across the ground-truth corpus.
CPU_COUNT_SENTINEL: int = 1

# Release boundaries, named so the table states the kernel fact.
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
#: one commit; Volatility's `framework/symbols/linux/kallsyms.py` uses the same
#: boundary.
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
    # hash table with an IDR inside `struct pid_namespace`.
    _sym("pid_hash", named(_ptr(_struct("hlist_head"))), until=_V4_15, optional=True),
    _sym("pidhash_shift", named(_base("unsigned int")), until=_V4_15, optional=True),
    # Per-CPU, so BTF types it too; listed for the no-BTF donor path.
    _sym("runqueues", named(_struct("rq"))),
    _sym("cpu_number", named(_base("int")), optional=True),
    # ---- Modules --------------------------------------------------------
    _sym("modules", _LIST_HEAD),
    _sym("module_kset", named(_ptr(_struct("kset")))),
    # 4.15 replaced the `module_addr_min`/`module_addr_max` bounds pair with a
    # latch tree rooted at `mod_tree`; contracts state the two as one group.
    _sym("mod_tree", named(_struct("mod_tree_root")), since=_V4_15),
    _sym("module_addr_min", named(_base("long unsigned int")), until=_V4_15),
    _sym("module_addr_max", named(_base("long unsigned int")), until=_V4_15),
    # Count 0 is a placeholder each emitting leg overwrites with the count read
    # from the image; see `core.taint_flags`.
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
    # hooks into `struct net` and deleted this array; Volatility's
    # `NetfilterImp_to_4_3` gates on `has_symbol("nf_hooks")` alone.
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
    # Typed by architecture: `unsigned long vmemmap_base` on x86_64, a void
    # pointer on aarch64. The x86_64 spelling leads, so it is the scope-free
    # answer.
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
    # `pg_data_t` is a typedef of `struct pglist_data`; which one dwarf2json
    # keeps depends on the dwarf2json build, not the kernel. Both are unscoped,
    # so the resolve guard picks whichever this profile defines.
    _sym(
        "node_data",
        named(_array(_ptr(_struct("pg_data_t")))),
        named(_array(_ptr(_struct("pglist_data")))),
    ),
    _sym("mem_map", named(_ptr(_struct("page"))), optional=True),
    _sym("vmap_area_list", _LIST_HEAD, until=_V6_9),
    _sym("vmap_nodes", named(_ptr(_struct("vmap_node"))), since=_V6_9),
    _sym("nr_vmap_nodes", named(_base("unsigned int")), since=_V6_9),
    # The DTB symbols lead with `long unsigned int` although dwarf2json spells
    # them as `pgd_t` arrays: Volatility reads only their address, and an
    # undefined `pgd_t` would make `descriptor_resolves` fall through to void.
    # The array forms remain as later alternatives.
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
    # no C declaration, so dwarf2json types them as an unsized `char` array.
    # Present on every kernel back to 2.6.26.
    _sym("_sinittext", named(_array(_base("char")))),
    _sym("_einittext", named(_array(_base("char")))),
    _sym("_end", named(_array(_base("char")))),
    # ---- Kernel symbol table --------------------------------------------
    # `include/asm-generic/vmlinux.lds.h` brackets the `__ksymtab` and
    # `__ksymtab_gpl` output sections with these four linker symbols, and both
    # sections hold `struct kernel_symbol`, so dwarf2json emits an unsized
    # array of that struct. 2.6.26 already has all four.
    #
    # No `since=` gate here: `since=` is for declarations that changed across
    # releases, and these never did. A profile without `kernel_symbol` degrades
    # them to void through `descriptor_resolves`.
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
    # The 6.9 spelling of the two tables above: 1e3ad78334a6 replaced the
    # compat dispatch arrays with switch-statement functions, so a kernel has
    # the function or the table, never both. It was backported to the 5.15.y,
    # 6.1.y, 6.6.y and 6.8.y stable trees with the BHI mitigations while frozen
    # vendor trees kept the table, so neither row carries a release window.
    #
    # `void` is dwarf2json's own descriptor for these function symbols, not a
    # gap; `linux.check_syscall` lists `ia32_sys_call` as address-only. Both
    # are x86_64-only (aarch64's compat table is `compat_sys_call_table`).
    _sym("ia32_sys_call", named(_VOID), arches=_X86_64_ONLY, optional=True),
    _sym("x32_sys_call", named(_VOID), arches=_X86_64_ONLY, optional=True),
    # `gate_desc[256]` from 5.10, `gate_desc[0]` before it; no ground-truth
    # profile spells it `gate_struct`.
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
    # Count 32 is `FB_MAX`, a fixed dimension; Volatility re-slices it with the
    # runtime `num_registered_fb` anyway.
    _sym("registered_fb", named(_array(_ptr(_struct("fb_info")), 32))),
    # ---- Timekeeping ----------------------------------------------------
    _sym("shadow_timekeeper", named(_struct("timekeeper"))),
    # Anonymous until 6.13, a real `struct tk_data` from there. The pre-6.13
    # shape is resolved by the caller's *shape_resolver*; without one it is void.
    _sym(
        "tk_core",
        named(_struct("tk_data"), since=_V6_13),
        shape("seq", "timekeeper", until=_V6_13),
    ),
    _sym("timekeeper", named(_struct("timekeeper")), until=_V4_15, optional=True),
    # Two old boottime fallbacks Volatility still probes. No ground truth types
    # them, so they have no alternatives and `get_symbol_type` leaves them void.
    _sym("wall_to_monotonic", until=(3, 17), optional=True),
    _sym("total_sleep_time", until=(3, 17), optional=True),
    _sym("jiffies", named(_base("long unsigned int"))),
    # Same storage as `jiffies` through a linker alias, with a wider type.
    _sym("jiffies_64", named(_base("long long unsigned int"))),
    # ---- Kallsyms self-description --------------------------------------
    # The symbol-count and marker widths narrowed to `unsigned int` in 4.20
    # (`80ffbaa5b1bd`); the token table changed separately in 5.10.
    # The width matters: Volatility's `KASConfig` strides the marker table by
    # `num_syms`'s size, so a wrong width garbles every resolved name.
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
    # `a081b5789255` "kallsyms: Get rid of kallsyms relative base" deleted the
    # symbol in the 7.0 merge window; 6.19.x is still base-relative. (The
    # earlier removal of `CONFIG_KALLSYMS_BASE_RELATIVE`, `64e166099b69` in
    # v6.11, made the base-relative encoding unconditional.) Neither 7.0
    # encoding, self-relative or absolute `u32`, has a relative base.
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
    # Not gated `since=` 6.2: vendor trees backport it (Android 6.1 GKI carries
    # it), and a gate would call it "not owed" there. `optional` because the
    # plugin guards the lookup; `expected_from` only excuses an *absent* array
    # on a known pre-6.2 kernel and never enters `applies_to`.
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
    # into a `bpf_prog_*` name. Mainline 4.11 (`74451e66d516`), but RHEL 7's
    # 3.10 backports it, so there is no `since=` gate. `optional` because a
    # kernel built without a BPF JIT has no tree.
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

#: The three spellings of the page global directory, in the order
#: ``automagic/linux.py`` tries them. Every site, in every checkout, takes only
#: ``get_symbol(name).address``, so the group is address-only for the stacker.
#:
#: ``pkmap_count`` is not a fourth alternative: the stacker reads its
#: ``.type.count`` to choose between the PAE and non-PAE Intel layers (both
#: then use ``swapper_pg_dir``), so it is type-consuming, not an address.
#: `generators.isf_generator.pkmap_count_descriptor` authors its descriptor;
#: no contract here grades a profile that omits it.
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

#: Every name `KASConfig.new_from_isf` reads through `_get_symbol_address`,
#: which takes `.address` only. The kallsyms contract uses this list both as
#: optional symbols and as address-only ones, so the two cannot drift apart.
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

#: The 32-bit compat syscall dispatch, in whichever of its two spellings the
#: kernel builds (see the `ia32_sys_call` row above). A kernel has exactly one.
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

#: `task_struct` members every process-listing plugin walks. The PPID column
#: reads `real_parent` (via `task.get_parent_pid()`) on 2.27.1 and 2.28.2 but
#: `parent` on the arm64 fork, so both are listed; both exist on every kernel.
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
#: `extensions.mm_struct._do_get_vma_iter` probes ``mmap`` then ``mm_mt`` and
#: raises only when neither is there, so the two are one requirement.
_MM_TYPE = user_type("mm_struct", members=(member("mm_mt", "mmap"), "pgd"))

#: What `extensions.mm_struct.get_vma_iter` and `vm_area_struct.get_name` read,
#: shared by `linux.proc.Maps` and `linux.malware.malfind.Malfind`.
#:
#: Walk: before 6.1 ``mmap`` then ``vm_next``; from 6.1 the maple tree, whose
#: types are scoped (not optional) because a 6.1+ profile without them lists
#: no VMA. ``alloc``/``maple_alloc`` are optional: only ``MAPLE_DENSE`` nodes
#: read them, which ``mm_mt`` does not build. Naming: ``start_brk``/``brk``/
#: ``start_stack`` are read unguarded, ``context`` (vdso) is probed, and
#: file-backed mappings take the `linux.lsof` dentry walk plus ``vm_pgoff``
#: against ``i_size``. ``active_mm`` is there because `task_struct.is_valid`
#: compares it with ``mm`` unguarded.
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

#: Where a module's code lives: ``mem[]`` (6.4+), ``core_layout`` (4.5+) or the
#: flat ``module_core``. `extensions.module` probes them in that order and
#: raises only when all three are absent.
_MODULE_MEMORY = member("mem", "core_layout", "module_core")

#: The sysfs side of a module, walked by every plugin that reads the module
#: kset -- `check_modules` to difference it against the list, `hidden_modules`
#: and `modxview` to attribute a scanned module, `kthreads` to name the module
#: an entry point belongs to.
_MODULE_KOBJECT_TYPE = user_type("module_kobject", members=("mod", "kobj"))

#: The kernel's own taint descriptions; Volatility falls back to a static table
#: without them. `module` stops at 6.19: `37ade54f386c` "taint/module: remove
#: unnecessary taint_flag.module field" deleted it. The struct keeps its size
#: and `desc` offset across that change, so only the `module` member itself
#: separates 6.18 from 6.19.
_TAINT_FLAG_TYPE = user_type(
    "taint_flag",
    members=("c_true", "c_false", member("module", until=_V6_19)),
    optional=True,
)

#: The enumerator naming a module's text region in the 6.4+ ``mem[]`` array.
#: Scoped rather than optional: a pre-6.4 kernel has no such enum, and on 6.4+
#: a module plugin that cannot resolve MOD_TEXT cannot find a module's base.
_MOD_TEXT_ENUM = EnumRequirement("mod_mem_type", ("MOD_TEXT",), kernel_range=KernelRange(_V6_4))

#: Appended to every contract whose plugin calls `run_modules_scanners`, which
#: pulls in the whole `ModuleGatherers` input set to attribute findings to a
#: module. Most inputs only narrow attribution when absent and are optional;
#: the module address bounds are not -- ``symbols/linux/utilities/modules.py``
#: raises without them -- so those contracts carry `_MODULE_BOUNDS_ANSWERS`
#: as a hard group.
_MODULE_GATHERER_NOTE = (
    " Attributes its findings to a module, so it also runs the full "
    "ModuleGatherers input set (modules, module_kset, _text/_etext, and the "
    "module address bounds); the scan gatherer raises without the bounds."
)

#: Why a correct profile can lack ``fb_info.dev``, as the readiness report
#: prints it after "<type>.<member> is absent from this kernel build:".
_FB_INFO_DEV_IS_CONFIGURED = (
    "the field is compiled in only when the kernel is built with "
    "CONFIG_FB_DEVICE, a config choice since 6.6, so no profile of a kernel "
    "built without it -- Pakunoda's or dwarf2json's -- can supply the "
    "fb_info.dev.kobj.name this plugin dereferences"
)

_CONTRACTS: tuple[PluginContract, ...] = (
    # ---- Preconditions every plugin inherits ----------------------------
    # Not a plugin but the gate every plugin passes first:
    # `LinuxKernelIntermedSymbols.__init__` calls `set_type_class` for each of
    # these and raises if a mandatory type is absent, before any plugin runs.
    # The only contract that differs across Volatility builds: the mandatory
    # sets are nested (arm64 fork < 2.27.1 = 2.28.2 < pip 2.27.0), and the
    # `vol_since`/`vol_until` entries below carry the whole difference.
    PluginContract(
        plugin="volatility3.LinuxKernelIntermedSymbols",
        types=(
            user_type("file"),
            _LIST_HEAD_TYPE,
            # Mandatory from 2.27.0, absent from the 2.10.0 arm64 fork's gate;
            # the window opens at the earliest modelled build that asks for it.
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
            # Mandatory (`set_type_class`) on pip 2.27.0, optional
            # (`optional_set_type_class`) from 2.27.1, not named by the 2.10.0
            # arm64 fork: two entries over disjoint build windows.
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
        # The stacker takes only `get_symbol(...).address` off these three and
        # builds its task object from the `task_struct` type at a scanned
        # address, so their declared types are never consulted. The DTB group
        # joins them as a union of `_DTB_ANSWERS`, so a new spelling there
        # carries the exemption with it.
        address_only_symbols=frozenset({"init_task", "init_mm", "init_files"}).union(*_DTB_ANSWERS),
        symbol_alternatives=(_DTB_ANSWERS,),
        types=(
            user_type(
                "task_struct",
                members=("comm", "pid", "active_mm", "tasks", "files"),
            ),
        ),
        # The stacker reads `linux_banner`'s *bytes*: `symbol_cache.py`
        # base64-decodes `constant_data` and scans the image for it.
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
            _TASK_TYPE,
            _LIST_HEAD_TYPE,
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
            user_type("mm_struct", members=("arg_start", "arg_end", "env_start", "env_end", "pgd")),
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
            user_type("kernel_cap_t", "kernel_cap_struct", members=(member("val", "cap"),)),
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
            user_type("tk_data", members=("seq", "timekeeper"), optional=True, since=_V6_13),
            user_type("timespec64", "timespec", members=("tv_sec", "tv_nsec")),
            user_type("nsproxy", members=("time_ns",), optional=True),
            user_type("time_namespace", members=("offsets",), optional=True),
        ),
        notes="tk_core is anonymous before 6.13, so its type must be emitted as a "
        "named shape or the plugin cannot resolve offs_real (it reads the member off "
        "a Void); see ShapeDescriptor. Every symbol "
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
    # These build on `symbols/linux/utilities/modules.py::ModuleGatherers`
    # (module list, sysfs, address-bounded scan, kernel text range); each
    # contract names only the gatherer inputs it depends on.
    PluginContract(
        plugin="linux.lsmod.Lsmod",
        symbols=("modules",),
        optional_symbols=("taint_flags", "module_kset", "_text", "_etext"),
        # The kernel-text gatherer takes only `object_from_symbol(name).vol
        # .offset` off `_text`/`_etext`, so a void type yields the same number.
        # `lsmod` itself only walks the `modules` list and never reaches that
        # gatherer, so these two are over-listed; the exemption keeps that
        # harmless.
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
            # array of `struct module_memory`; scoped like `_MOD_TEXT_ENUM`.
            user_type("module_memory", members=("base", "size"), optional=True, since=_V6_4),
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
        "and dwarf2json profiles agree: absent on 3.10, 4.15, 4.19 and 5.4, present "
        "from 5.10 on. An enterprise kernel that backports threadfn below 5.8 would "
        "run -- a mainline window under-reports such a backport as n/a, which is the "
        "correct side to be wrong on. 5.17 moved the task's kthread "
        "pointer from "
        "set_child_tid to worker_private, and it probes for both. It runs the full "
        "ModuleGatherers set to name the module each entry point belongs to, which "
        "makes the module address bounds a hard requirement and _text/_etext hard "
        "too -- the kernel-range gatherer reads them without a has_symbol guard.",
    ),
    # ---- Kallsyms -------------------------------------------------------
    PluginContract(
        plugin="linux.kallsyms.Kallsyms",
        # `KASConfig.new_from_isf` reads every name through the guarded,
        # address-only `_get_symbol_address` except `kallsyms_num_syms`, whose
        # `.type.size` it reads unguarded. `modules` is reached through
        # `Modules.list_modules`, an unguarded `object_from_symbol`.
        symbols=("kallsyms_num_syms", "modules"),
        optional_symbols=(
            *_KALLSYMS_ADDRESS_ONLY,
            # The list heads the ftrace and BPF passes walk, dereferenced as
            # their declared type. The `ftrace_mod_maps` read is guarded only by
            # `has_type` on ftrace_mod_map/ftrace_mod_func, so those types
            # without the symbol crash the ftrace pass.
            "ftrace_mod_maps",
            "ftrace_ops_trampoline_list",
            "bpf_kallsyms",
        ),
        optional_symbol_alternatives=(_MODULE_BOUNDS_ANSWERS,),
        # The module-bounds names are read the same address-only way; joined as
        # a union of their group so a new spelling carries the exemption.
        address_only_symbols=frozenset(_KALLSYMS_ADDRESS_ONLY).union(*_MODULE_BOUNDS_ANSWERS),
        types=(
            # `.size` strides every exported-symbol binary search, so a wrong
            # size silently mis-reads the table. 4.19's PREL32 rework
            # (`7290d5809571`) replaced `value`/`name` with self-relative
            # `value_offset`/`name_offset`; `extensions.kernel_symbol` probes
            # both spellings.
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
                    # `_is_symbol_exported` bounds the module's own ksymtab as
                    # `syms + num_syms * kernel_symbol_size`; the GPL table is
                    # never consulted.
                    "syms",
                    "num_syms",
                    # 4.5 moved the module's symbol table behind a
                    # `mod_kallsyms` pointer; `extensions.module` probes
                    # `kallsyms` and falls back to the flat pre-4.5 field.
                    member("kallsyms", "symtab"),
                    member("kallsyms", "strtab"),
                    member("kallsyms", "num_symtab"),
                ),
            ),
            # 5.2 added `typetab`; before it the symbol's kind came from
            # `Elf_Sym.st_info`.
            user_type(
                "mod_kallsyms",
                members=("symtab", "strtab", "num_symtab", member("typetab", optional=True)),
                optional=True,
            ),
            _LIST_HEAD_TYPE,
            user_type("mod_tree_root", members=("addr_min", "addr_max", "root"), optional=True),
            user_type("latch_tree_root", optional=True),
            user_type("ftrace_mod_map", members=("list", "funcs", "mod"), optional=True),
            user_type("ftrace_mod_func", members=("list", "name", "ip", "size"), optional=True),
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
                    # The flat `hooks` table (4.3 to 4.16, dispatched on by
                    # shape) or per-family `hooks_ipv4` (4.16+). Scoped from
                    # 4.3, when `085db2c04557` put the hooks in netns_nf.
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
        "runs on a 3.10 kernel whose netns_nf has no hooks member at all and why "
        "nf_hooks is a hard requirement on the kernels that have it rather than an "
        "optional extra. Hook names are hardcoded Python, not ISF enums. Every symbol "
        "it reads must carry its real type: an untyped (Void) symbol fails member "
        "lookup with 'Unable to find <member> for type Void'.",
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
                    # 2.6.33; `inet_dport` is a macro onto it, not a member.
                    member("skc_portpair", "skc_dport"),
                ),
            ),
            user_type("inet_sock", members=(member("inet_sport", "sport"), "pinet6")),
            user_type("unix_sock", members=("addr",)),
            user_type("netlink_sock", members=("portid", "groups", "dst_group"), optional=True),
            user_type("packet_sock", members=("num",), optional=True),
            user_type("xdp_sock", members=("state", "dev"), optional=True),
        ),
        # Both are pointer-equality needles: `sockstat.py` takes
        # `object_from_symbol(name).vol.offset` and only compares `f_op`
        # against them, in every checkout; no member is ever read.
        address_only_symbols=frozenset({"socket_file_ops", "sockfs_dentry_operations"}),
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
        notes="tty_drivers must carry its real type: an untyped (Void) symbol fails "
        "member lookup with 'Unable to find <member> for type Void'." + _MODULE_GATHERER_NOTE,
    ),
    PluginContract(
        plugin="linux.check_syscall.Check_syscall",
        symbols=("sys_call_table",),
        optional_symbols=("_text", "_etext"),
        # The 32-bit table is read under `try: ... except SymbolError`, so its
        # absence is DEGRADED, never BROKEN.
        optional_symbol_alternatives=(_IA32_SYSCALL_ANSWERS,),
        # `ia32_sys_call` is a function, void in dwarf2json's own output, and
        # Volatility does not look it up. `sys_call_table` and
        # `ia32_sys_call_table` are deliberately not exempt: although read by
        # address, dwarf2json types them as function-pointer arrays, so a void
        # one is a real typing gap the report should keep showing.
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
        "A '# CONFIG_VT is not set' kernel lists no keyboard_notifier_list in its "
        "own /proc/kallsyms." + _MODULE_GATHERER_NOTE,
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
                # 33b7f99cf003 (v3.17) moved the filter hash behind a
                # `func_hash` pointer; the plugin reads whichever spelling the
                # profile carries, so the two are one requirement.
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
        "nothing to carry: a '# CONFIG_FUNCTION_TRACER is not set' kernel lists no "
        "ftrace_ops* symbol in its own /proc/kallsyms. "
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
            # `regfunc`/`unregfunc` stop at 6.13: `a9cfb8778c43` "tracing:
            # Introduce tracepoint extended structure" moved both into
            # `struct tracepoint_ext`. Volatility reads neither; they are kept
            # bounded as a record of the pre-6.13 layout.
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
            user_type("prb_data_ring", members=("data", "size_bits"), optional=True, since=_V5_10),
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
            # `extensions.idr` walks the older layout when it is absent.
            user_type("idr", members=(member("idr_rt", since=_V4_11),)),
            # Program type, tag and name are read through `has_member` ladders
            # and rendered NotAvailableValue when absent. The type moved from
            # bpf_prog_aux.prog_type to bpf_prog.type in 4.2; optional so a
            # backport kernel is not billed for the other spelling.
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
        "mainline window: an enterprise kernel that backports prog_idr below 4.13 "
        "runs the plugin, reporting no programs -- n/a under-reports that rather "
        "than blaming the profile for a struct bpf_prog_aux the kernel never had.",
    ),
    PluginContract(
        plugin="linux.graphics.fbdev.Fbdev",
        symbols=("num_registered_fb", "registered_fb"),
        # Both symbols are defined in drivers/video/fbdev/core/fbmem.c, built
        # only under CONFIG_FB; a DRM-only kernel (e.g., Android) has neither.
        # `_FB_INFO_DEV_IS_CONFIGURED` below is a finer gate within fbdev.
        config_option="CONFIG_FB",
        types=(
            user_type(
                "fb_info",
                members=(
                    "var",
                    "fix",
                    "screen_base",
                    # `fbdev.py` reads `fb_info.dev.kobj.name` unguarded, so a
                    # kernel without `dev` stops the plugin whatever the
                    # profile. Since 6.6 `dev` exists only under
                    # CONFIG_FB_DEVICE, so one release can answer both ways
                    # across distributions and no `KernelRange` fits; the
                    # dwarf2json profiles of such kernels lack it too.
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

#: Every ``CONFIG_`` option some contract's applicability turns on, derived from
#: the table. A recovering caller projects a kernel configuration down to these
#: before the readiness check.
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

    The first alternative, in order, whose scope covers *release*/*arch*
    (unknowns match), whose shape *shape_resolver* resolves unambiguously, and
    which `descriptor_resolves` accepts against *sections* when given.
    """
    for form in applicable_forms(name, release=release, arch=arch):
        descriptor = _spell_out(form, shape_resolver)
        if descriptor is None:
            continue
        if sections is not None and not descriptor_resolves(descriptor, sections):
            continue
        return descriptor
    return None


def _spell_out(form: DescriptorForm, shape_resolver: ShapeResolver | None) -> dict[str, Any] | None:
    """The ISF descriptor *form* stands for, or ``None``; the one place a shape becomes a dict."""
    if isinstance(form, NamedDescriptor):
        return form.as_isf()
    if shape_resolver is None:
        return None
    return shape_resolver(form)


def applicable_forms(
    name: str, *, release: Release | None = None, arch: str | None = None
) -> tuple[DescriptorForm, ...]:
    """Every alternative of *name* whose scope covers this kernel, in order.

    Scope filtering only; no profile is consulted. Shapes are kept so a caller
    can tell "no answer here" from "an answer this profile could not satisfy".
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

    `applicable_forms` without shapes, which need the dump to spell out.
    """
    return tuple(
        form.as_isf()
        for form in applicable_forms(name, release=release, arch=arch)
        if isinstance(form, NamedDescriptor)
    )


def derive_symbol_type_map() -> dict[str, dict[str, Any]]:
    """The flat ``symbol -> descriptor`` map, for callers that know no context.

    Each symbol contributes its `SymbolRequirement.default_descriptor`; symbols
    with only shapes contribute nothing. This is
    `generators.known_symbols.KNOWN_SYMBOL_TYPES`, built once at import because
    the emitter consults it per kallsyms symbol.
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


#: The `PLUGIN_CONTRACTS` key for Volatility's load-time type-class gate, the
#: ``set_type_class`` calls in ``LinuxKernelIntermedSymbols.__init__`` that run
#: during symbol-table construction, before plugin selection.
TYPE_CLASS_GATE = "volatility3.LinuxKernelIntermedSymbols"


def mandatory_type_class_names(
    builds: Sequence[VolBuild] = SUPPORTED_VOL_BUILDS,
) -> tuple[str, ...]:
    """The type names *builds* refuse to construct a symbol table without.

    The union over *builds*, in declaration order: a profile is read by any
    build, and a missing name makes ``intermed.py`` raise before any plugin.

    Args:
        builds: The Volatility builds to take the union over; pass one build
            to ask what exactly it demands.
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

    Today ``module_sect_attr``, absent on ``CONFIG_KALLSYMS=n`` kernels. A
    size-0 tombstone is safe only for these: newer builds tolerate the absence.
    *builds* is as in `mandatory_type_class_names`.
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

    A superset of `mandatory_type_class_names` ("what refuses to load") by the
    optionally bound names a plugin still walks, e.g., ``struct module``.
    Mandatory names come first in their own order, the rest sorted. Every
    alternative spelling is included, because which one a donor kernel uses
    (``kernel_cap_t`` vs ``kernel_cap_struct``) is a fact about that kernel.
    *builds* only shapes the mandatory prefix.
    """
    mandatory = mandatory_type_class_names(builds)
    rest: set[str] = set()
    for contract in PLUGIN_CONTRACTS.values():
        for requirement in contract.types:
            rest |= set(requirement.alternatives)
    rest -= set(mandatory)
    return mandatory + tuple(sorted(rest))


#: The types ``NetSymbols.apply`` (``symbols/linux/network.py``) binds with a
#: mandatory ``set_type_class`` when `linux.sockstat` or `linux.ip` starts. A
#: profile missing one loads and lists processes, then raises ``ValueError`` in
#: a network plugin. Five names overlap `TYPE_CLASS_GATE`; this records what
#: that file binds and `raising_type_class_names` de-duplicates. A literal, as
#: there is no contract to derive it from; identical across
#: `SUPPORTED_VOL_BUILDS` (``grep -n '[^_]set_type_class(' network.py``).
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

    The load-time gate over *builds*, then the rest of
    `NET_SYMBOLS_TYPE_CLASS_GATE`: the keys an emitter owes. Narrower than
    `plugin_root_type_names` because Volatility dispatches on ``has_type``, so
    a needless tombstone misleads it.
    """
    mandatory = mandatory_type_class_names(builds)
    already = set(mandatory)
    return mandatory + tuple(n for n in NET_SYMBOLS_TYPE_CLASS_GATE if n not in already)
