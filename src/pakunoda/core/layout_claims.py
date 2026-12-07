"""Value objects for a struct layout recovered from evidence rather than metadata.

The vmcoreinfo leg reads ``OFFSET()``/``SIZE()`` lines the kernel printed about
itself, and `core.vmcoreinfo.VMCoreinfoFacts` is the shape it hands to the
minimal-ISF emitter. The layout-recovery legs (anchors, population invariants,
code displacements, a CRC-certified donor) arrive at the same kind of answer --
"``task_struct.pid`` is at 0x9a0, ``task_struct`` is 9088 bytes" -- by other
means, and each answer carries a provenance and a confidence the note never
needed. This module names that answer once, as a `LayoutClaim`, and the bundle
of them a leg hands on, as a `RecoveredLayout`.

`LayoutOracle` is the read-side shape the emitter actually consumes -- two
lookups and a symbol table -- stated as a `Protocol` so `VMCoreinfoFacts`
satisfies it unchanged and `RecoveredLayout` satisfies it by construction.
The emitter (`generators.vmcoreinfo_types`) is written against the Protocol and
nothing else, which is what lets every leg share one output path.

A `RecoveredLayout` is **not** where conflicts are resolved. Two claims for one
member at different offsets are a contradiction the merge step must have
settled already, so construction refuses them rather than picking one; the
first claim for a member is the one the oracle answers with, which makes the
caller's ordering the only tie-break and keeps it visible in the tuple.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import TYPE_CHECKING, Protocol

#: Size of ``task_struct.comm`` (``TASK_COMM_LEN``, fixed since 2.6). The one
#: home for every solver and emitter that reads or claims the member.
TASK_COMM_LEN = 16

#: What ``init_task.comm`` reads, the one home for every spelling of the idle
#: task's name: ``"swapper/0"`` once the boot CPU's idle task is named per CPU,
#: bare ``"swapper"`` (the static ``INIT_TASK`` initialiser, never renamed) on
#: older kernels such as 2.6.26.
IDLE_TASK_COMMS: tuple[str, ...] = ("swapper/0", "swapper")

#: `IDLE_TASK_COMMS` as the bytes a ``comm`` search looks for, in the same
#: order, and the one byte spelling every such search starts from. The
#: terminating NUL is part of each needle so bare ``"swapper"`` never matches as
#: the prefix of ``"swapper/0"``, ``"swapper/1"`` or ``"swapper_pg_dir"``.
IDLE_COMM_NEEDLES: tuple[bytes, ...] = tuple(c.encode() + b"\x00" for c in IDLE_TASK_COMMS)

#: The running idle task's ``comm``, terminator included. ``init_task`` renames
#: itself from the compiled-in ``swapper`` to ``swapper/0`` once SMP boot runs,
#: so a copy of ``init_task`` whose comm is still bare ``swapper`` belongs to a
#: kernel image that never booted. The first of `IDLE_COMM_NEEDLES`.
RUNNING_IDLE_COMM: bytes = IDLE_COMM_NEEDLES[0]

#: ``swapper/``, the start of every per-CPU idle task's ``comm``. Deliberately a
#: prefix, not a needle, so any CPU number counts.
IDLE_COMM_CPU_PREFIX: bytes = IDLE_TASK_COMMS[1].encode() + b"/"

#: Widest window scanned past an instance's base (``init_task`` and the other
#: anchored instances) when kallsyms has no closer neighbour. The one home for
#: the layout solvers, the layout leg's placement and the banner-copy check.
WINDOW_CAP = 16 * 1024

#: The eight ``kuid_t``/``kgid_t`` members at the head of ``struct cred``'s id
#: block, in declaration order: what the population solver pins as one octet
#: and what the emitter publishes for the pslist contract.
CRED_ID_MEMBERS: tuple[str, ...] = (
    "uid",
    "gid",
    "suid",
    "sgid",
    "euid",
    "egid",
    "fsuid",
    "fsgid",
)

if TYPE_CHECKING:
    from collections.abc import Mapping


class LayoutTier(Enum):
    """How a `LayoutClaim` was established, from strongest to weakest.

    ``EXACT``
        A unique anchor, an interior pointer, or a ring-consistency check
        pinned the value to one possibility -- for instance the one word in
        ``init_task`` whose value equals ``&init_mm``.
    ``ORDINAL``
        The candidate set is exact but the assignment within it follows a
        member-order rule: two self-pointing ``list_head`` members are
        ``ptraced``/``ptrace_entry`` in declaration order, say.
    ``POPULATION``
        Typed-slot invariants held over at least N instances and exactly one
        slot survived -- the ``pid``/``tgid`` pair across the task ring.
    ``CODE``
        A displacement immediate read from a named kernel function.
    ``CRC_CERTIFIED``
        A donor struct whose modversions CRC equals the target's; equal CRC
        implies an identical expanded definition.
    ``UPSTREAM_CONSTANT``
        A layout upstream fixed from a known version on, such as
        ``TASK_COMM_LEN``.
    ``BOUND``
        A size upper bound only -- kallsyms adjacency says the object cannot
        be larger than this. Never an offset, never an exact size.
    """

    EXACT = "exact"
    ORDINAL = "ordinal"
    POPULATION = "population"
    CODE = "code"
    CRC_CERTIFIED = "crc_certified"
    UPSTREAM_CONSTANT = "upstream_constant"
    BOUND = "bound"


@dataclass(frozen=True)
class LayoutClaim:
    """One recovered fact about a struct: a member's offset, or the struct's size.

    ``member`` is ``None`` for a size claim, in which case ``width`` is the
    size (exact, or an upper bound when ``tier`` is `LayoutTier.BOUND`) and
    ``offset`` must be ``None``. A member claim always carries an ``offset``;
    its ``width`` is the member's byte width when known.

    ``source`` names the leg that produced the claim (``"anchor"``, ``"code"``,
    ``"crc"``), ``evidence`` carries replayable provenance strings such as
    ``init_task+0x9b8 == &init_mm``, and ``witnesses`` counts the independent
    observations behind the claim.
    """

    struct: str
    member: str | None
    offset: int | None
    width: int | None
    tier: LayoutTier
    source: str
    evidence: tuple[str, ...] = ()
    witnesses: int = 1

    def __post_init__(self) -> None:
        if not self.struct:
            raise ValueError("a layout claim needs a struct name")
        if self.member is None:
            self._validate_size_claim()
        else:
            self._validate_member_claim()
        if self.offset is not None and self.offset < 0:
            raise ValueError(f"{self.describe()}: offset {self.offset} is negative")
        if self.width is not None and self.width < 0:
            raise ValueError(f"{self.describe()}: width {self.width} is negative")
        if self.witnesses < 1:
            raise ValueError(f"{self.describe()}: witnesses must be at least 1")

    def _validate_size_claim(self) -> None:
        if self.width is None:
            raise ValueError(f"{self.describe()}: a size claim needs a width")
        if self.offset is not None:
            raise ValueError(f"{self.describe()}: a size claim carries no offset")

    def _validate_member_claim(self) -> None:
        if self.offset is None:
            raise ValueError(f"{self.describe()}: a member claim needs an offset")
        if self.tier is LayoutTier.BOUND:
            raise ValueError(f"{self.describe()}: BOUND is a size tier only")

    @property
    def is_size_claim(self) -> bool:
        return self.member is None

    @property
    def is_bound(self) -> bool:
        """True for a size upper bound, which never answers `struct_size`."""
        return self.tier is LayoutTier.BOUND

    def describe(self) -> str:
        """``struct.member`` for a member claim, ``sizeof(struct)`` for a size."""
        if self.member is None:
            return f"sizeof({self.struct})"
        return f"{self.struct}.{self.member}"


class LayoutOracle(Protocol):
    """What the minimal-ISF emitter reads: two layout lookups and a symbol table.

    `core.vmcoreinfo.VMCoreinfoFacts` satisfies this structurally -- its two
    methods have exactly these signatures and ``symbols`` is a dataclass
    field, which a read-only property member accepts. `RecoveredLayout`
    satisfies it by construction. Keep the member set minimal: everything the
    emitter needs beyond these three is a reason to widen the Protocol, not to
    reach for a concrete class.
    """

    def member_offset(self, struct: str, field_name: str) -> int | None: ...

    def struct_size(self, struct: str) -> int | None: ...

    @property
    def symbols(self) -> Mapping[str, int]: ...


_EMPTY_SYMBOLS: Mapping[str, int] = MappingProxyType({})
_EMPTY_CLAIMS: Mapping[str, LayoutClaim] = MappingProxyType({})


def _index_members(claims: tuple[LayoutClaim, ...]) -> Mapping[str, LayoutClaim]:
    """First claim per ``struct.member``; a second one at another offset refuses."""
    index: dict[str, LayoutClaim] = {}
    for claim in claims:
        if claim.is_size_claim:
            continue
        key = claim.describe()
        earlier = index.get(key)
        if earlier is None:
            index[key] = claim
        elif earlier.offset != claim.offset:
            raise ValueError(
                f"conflicting offsets for {key}: {earlier.offset} "
                f"({earlier.source}) vs {claim.offset} ({claim.source})"
            )
    return MappingProxyType(index)


def _index_sizes(claims: tuple[LayoutClaim, ...]) -> Mapping[str, LayoutClaim]:
    """First exact size per struct; a differing second one, or a violated bound, refuses."""
    index: dict[str, LayoutClaim] = {}
    for claim in claims:
        if not claim.is_size_claim or claim.is_bound:
            continue
        earlier = index.get(claim.struct)
        if earlier is None:
            index[claim.struct] = claim
        elif earlier.width != claim.width:
            raise ValueError(
                f"conflicting sizes for {claim.struct}: {earlier.width} "
                f"({earlier.source}) vs {claim.width} ({claim.source})"
            )
    _check_bounds(claims, index)
    return MappingProxyType(index)


def _check_bounds(claims: tuple[LayoutClaim, ...], exact: Mapping[str, LayoutClaim]) -> None:
    """An exact size above a BOUND claim for the same struct is a contradiction."""
    for bound in claims:
        if not bound.is_bound or bound.width is None:
            continue
        size = exact.get(bound.struct)
        if size is not None and size.width is not None and size.width > bound.width:
            raise ValueError(
                f"sizeof({bound.struct}) = {size.width} ({size.source}) exceeds "
                f"the bound {bound.width} ({bound.source})"
            )


@dataclass(frozen=True)
class RecoveredLayout:
    """The claims one or more legs recovered, readable as a `LayoutOracle`.

    ``regime`` names the evidence situation the claims came from (for the
    profile's provenance and the decline messages), e.g. ``"kallsyms_all"``.
    ``symbols`` is the de-shifted symbol table the emitter consults for
    ``init_task`` and the like, in the same frame as `VMCoreinfoFacts.symbols`.

    Lookups are answered from indexes built once at construction, where
    conflicting duplicates are refused with `ValueError` -- see the module
    docstring for why resolution is not this class's job.
    """

    claims: tuple[LayoutClaim, ...]
    # The shared empty mappings go through ``default_factory``, as in
    # `core.vmcoreinfo`: Python 3.11 rejects an unhashable `MappingProxyType`
    # as a plain dataclass default, so ``default=`` breaks the import there.
    symbols: Mapping[str, int] = field(default_factory=lambda: _EMPTY_SYMBOLS)
    regime: str = ""
    _members: Mapping[str, LayoutClaim] = field(
        init=False, repr=False, compare=False, default_factory=lambda: _EMPTY_CLAIMS
    )
    _sizes: Mapping[str, LayoutClaim] = field(
        init=False, repr=False, compare=False, default_factory=lambda: _EMPTY_CLAIMS
    )

    def __post_init__(self) -> None:
        object.__setattr__(self, "_members", _index_members(self.claims))
        object.__setattr__(self, "_sizes", _index_sizes(self.claims))

    def member_offset(self, struct: str, field_name: str) -> int | None:
        """The first claimed offset of ``struct.field_name``, or ``None``."""
        claim = self._members.get(f"{struct}.{field_name}")
        return None if claim is None else claim.offset

    def struct_size(self, struct: str) -> int | None:
        """The first exact size claimed for ``struct``, or ``None``.

        Bounds never answer here: an upper bound is not a size, and emitting
        one as the struct's size would be a guess dressed as a measurement.
        """
        claim = self._sizes.get(struct)
        return None if claim is None else claim.width

    def size_claim(self, struct: str) -> LayoutClaim | None:
        """The claim `struct_size` answers from, or ``None``; never a bound.

        For a caller that must say *how* a size was obtained: a population-tier
        allocation stride is the runtime ``arch_task_struct_size``, which sits
        below the static ``sizeof`` on x86 >= 4.2.
        """
        return self._sizes.get(struct)

    def members(self, struct: str) -> Mapping[str, LayoutClaim]:
        """The answering claim for each member of ``struct``, keyed by member name."""
        return MappingProxyType(
            {
                claim.member: claim
                for claim in self._members.values()
                if claim.struct == struct and claim.member is not None
            }
        )

    def by_tier(self, tier: LayoutTier) -> tuple[LayoutClaim, ...]:
        """Every claim established at ``tier``, in the order given."""
        return tuple(claim for claim in self.claims if claim.tier is tier)

    def with_symbols(self, symbols: Mapping[str, int]) -> RecoveredLayout:
        """A copy whose symbol table is this one updated by ``symbols``."""
        merged = dict(self.symbols)
        merged.update(symbols)
        return RecoveredLayout(
            claims=self.claims, symbols=MappingProxyType(merged), regime=self.regime
        )
