"""Tier A of the layout leg: member offsets pinned by the kernel's own static initialisers.

``init_task``, ``init_mm`` and the other named statics are initialised at
compile time with pointers to *other* named statics (``.fs = &init_fs``), to
themselves (``.real_parent = &init_task``), to their own list heads
(``LIST_HEAD_INIT``), or with a known string (``"swapper/0"``). Kallsyms names
all of those addresses, so a pointer-aligned walk over each instance's bytes
classifies every word, and the `rules.ANCHOR_RULES` table says which
classification pins which member. The rules are data; this module is the
matching and the validate-or-decline bookkeeping around it.

Every word is passed through ``arch.mask_pointer`` before comparison, so a
PAC- or MTE-tagged pointer still equals the kallsyms address it points at,
and only kernel VAs are ever matched against the table, so a per-CPU
symbol's tiny offset can never collide with a flags word.

A rule pins a claim only when its hit count equals the count it expects:
one hit is `LayoutTier.EXACT`; the expected several, assigned in declaration
order, are `LayoutTier.ORDINAL`; anything else is a refusal naming the
candidates. A ``symbol`` or ``boundary`` rule none of whose targets kallsyms
names at all is refused as unnamed before any counting, so a text-only table
(``CONFIG_KALLSYMS_ALL=n``) reads as what it is rather than as a window
that holds the wrong words. Nothing here guesses, averages or prefers.

The ``kthreadd_task`` hop is the one piece of deduction beyond matching:
``init_task.children.prev`` points at ``kthreadd``'s ``sibling`` node, and
``sibling`` is itself a self-pointing list head in ``init_task``, so the
single word ``children.prev - *kthreadd_task`` that lands on a self-list
offset fixes both members at once; ``tasks`` is then the one live list left
or, when several are live (a text-only table bounds no window, so list heads
of unrelated objects past ``init_task`` fall inside it), the one ``kthreadd``
sits two hops along -- measured ring membership, so still exact. The parent
triple is read off the two members it is declared around: ``real_parent``/
``parent`` are the two words before ``children`` and ``group_leader`` the
word two past ``sibling``. Each must be a self-pointer in ``init_task``, and
both children of ``init_task`` the hop reaches -- ``kthreadd`` and the task
``tasks.next`` names (PID 1) -- must read themselves in the leader slot and
``&init_task`` in the parent slots. A self-pointer anywhere else (a saved
``current`` in ``thread.cpu_context`` reads ``&init_task`` on arm64, and
reads *self* in every child too) is named and excluded, never counted.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

from pakunoda.core.layout_claims import LayoutClaim, LayoutTier
from pakunoda.core.version_utils import VERSION_UNAVAILABLE, parse_kernel_version
from pakunoda.recovery._scan import find_all
from pakunoda.recovery.layout.reads import canonical_pointer
from pakunoda.recovery.layout.rules import (
    INSTANCE_STRUCTS,
    PARENT_TRIPLE,
    AnchorRule,
    rules_for,
    unapplied_bounded_rules,
)
from pakunoda.recovery.layout.sizes import KallsymsIndex, size_bound_claim

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator, Mapping

    from pakunoda.core.version_utils import Release
    from pakunoda.recovery.module_symbols import WordReads

SOURCE = "anchor"

#: The rule kinds whose targets are kallsyms names: resolved to addresses once,
#: and refused as unnamed when kallsyms carries none of them.
_NAMED_KINDS = frozenset({"symbol", "boundary"})

#: Refusal texts, `str.format` templates; the braces of a member set are doubled.
MISSING_INSTANCE_REFUSAL = "{instance}: not in kallsyms"
VERSION_UNKNOWN_REFUSAL = "{rule}: kernel version unknown"
COUNT_REFUSAL = "{rule}: expected {expect} {kind} hit(s) in {instance}, found {found} ({where})"
UNNAMED_TARGET_REFUSAL = "{rule}: target(s) {targets} not in kallsyms"
HOP_REFUSAL = (
    "task_struct.{children,sibling,tasks,ptraced,ptrace_entry}: "
    "kthreadd_task unreadable or not in kallsyms"
)
CHILDREN_REFUSAL = (
    "task_struct.{{children,sibling}}: expected 1 word == *kthreadd_task + a "
    "self-list offset, found {found} ({where})"
)
LEADER_REFUSAL = (
    "task_struct.{{ptraced,ptrace_entry}}: {instance}+{leader:#x} is not a self-pointer"
)
PTRACE_LISTS_REFUSAL = (
    "task_struct.{{ptraced,ptrace_entry}}: {instance}+{ptraced:#x}/+{entry:#x} are not self-lists"
)
TASKS_REFUSAL = (
    "task_struct.tasks: expected 1 live list_head besides children in {instance}, "
    "found {found} ({where})"
)
TASKS_RING_REFUSAL = (
    "task_struct.tasks: expected 1 live list_head besides children in {instance} with "
    "kthreadd two hops along it, found {found} ({where}) among {live} live ({candidates})"
)
TRIPLE_REFUSAL = (
    "task_struct.{{{members}}}: declared around children/sibling at {where}; "
    "self-pointers in {instance} at {hits}; {failures}"
)
FILES_REFUSAL = (
    "files_struct.{{fdt,fdtab}}: expected 1 interior pointer whose pointee holds an "
    "interior pointer, found {found} ({where})"
)


class AnchorArch(Protocol):
    """What the solver asks of the architecture: width, tag stripping, the VA test,
    and the spellings it gives the symbols the rules name."""

    @property
    def pointer_size(self) -> int: ...

    @property
    def required_symbol_aliases(self) -> Mapping[str, tuple[str, ...]]: ...

    @property
    def init_mm_boundary_aliases(self) -> Mapping[str, tuple[str, ...]]: ...

    def mask_pointer(self, value: int) -> int: ...

    def is_kernel_va(self, value: int) -> bool: ...


@dataclass(frozen=True)
class Window:
    """One static instance's bytes, read once: the readable prefix and its masked words.

    ``data`` is what one `raw` read of the window returned (the readable
    prefix, possibly empty); ``words`` are the pointer-sized words at each
    offset up to the first unreadable one, through `canonical_pointer`.
    """

    instance: str
    struct: str
    base: int
    length: int
    words: Mapping[int, int]
    pointer_size: int
    data: bytes = b""

    def word(self, offset: int) -> int | None:
        return self.words.get(offset)

    def is_self_list(self, offset: int) -> bool:
        """True when the list_head at ``offset`` points at itself with both words."""
        here = self.base + offset
        return self.word(offset) == here and self.word(offset + self.pointer_size) == here

    def self_list_offsets(self) -> tuple[int, ...]:
        return tuple(offset for offset in self.words if self.is_self_list(offset))

    def contains(self, value: int) -> bool:
        """True for a value strictly inside the instance (not its base)."""
        return self.base < value < self.base + self.length


@dataclass(frozen=True)
class _Hit:
    offset: int
    evidence: str
    witnesses: int = 1


@dataclass(frozen=True)
class _Context:
    reads: WordReads
    arch: AnchorArch
    index: KallsymsIndex
    symbols: Mapping[str, int]
    derived_names: frozenset[str] = frozenset()
    kthreadd: int | None = None

    @property
    def pointer_size(self) -> int:
        return self.arch.pointer_size

    def ptr_at(self, va: int) -> int | None:
        value = self.reads.ptr(va)
        return None if value is None else canonical_pointer(self.arch, value)

    def off_image_kernel_va(self, value: int) -> bool:
        """A kernel VA outside the image: a slab object, never a named static."""
        return value != 0 and self.arch.is_kernel_va(value) and not self.index.in_image_span(value)


@dataclass(frozen=True)
class _Outcome:
    claims: tuple[LayoutClaim, ...] = ()
    refusals: tuple[str, ...] = ()

    def __add__(self, other: _Outcome) -> _Outcome:
        return _Outcome(self.claims + other.claims, self.refusals + other.refusals)

    @property
    def claimed_members(self) -> frozenset[str]:
        return frozenset(claim.member for claim in self.claims if claim.member is not None)


def recover_static_anchors(
    *,
    reads: WordReads,
    arch: AnchorArch,
    symbols: Mapping[str, int],
    kernel_version: str | None,
    instances: Mapping[str, int] | None = None,
    derived_names: frozenset[str] = frozenset(),
    kthreadd: int | None = None,
) -> tuple[tuple[LayoutClaim, ...], tuple[str, ...]]:
    """Every member the static-anchor rules pin, and every rule they refused.

    ``symbols`` is the runtime kallsyms table (name to VA); ``instances``
    overrides or adds instance addresses (``init_task`` found another way).
    ``kernel_version`` gates the version-bounded rules; without it those are
    refused, not guessed.

    ``derived_names`` are the names in ``symbols`` a text-only kallsyms
    (``CONFIG_KALLSYMS_ALL=n``) lacked and the leg found another way
    (``init_mm``, ``init_cred``, ``swapper_pg_dir``); the caller has
    already merged them into ``symbols``, kallsyms winning any clash, and
    here they only mark evidence ``(derived)``. ``kthreadd`` is the runtime
    VA of kthreadd's ``task_struct`` for a table that does not name
    ``kthreadd_task``.
    """
    context = _Context(
        reads, arch, KallsymsIndex.build(symbols, arch), symbols, derived_names, kthreadd
    )
    release = _release_of(kernel_version)
    outcome = _Outcome()
    for instance, struct in INSTANCE_STRUCTS.items():
        base = (instances or {}).get(instance, symbols.get(instance))
        if base is None:
            outcome += _Outcome(refusals=(MISSING_INSTANCE_REFUSAL.format(instance=instance),))
            continue
        outcome += _solve_instance(context, _scan_window(context, instance, struct, base), release)
    outcome += _Outcome(
        refusals=tuple(
            VERSION_UNKNOWN_REFUSAL.format(rule=r.describe())
            for r in unapplied_bounded_rules(release)
        )
    )
    return outcome.claims, outcome.refusals


def instance_window(
    reads: WordReads,
    arch: AnchorArch,
    symbols: Mapping[str, int],
    instance: str,
    struct: str,
    base: int,
) -> Window:
    """``instance`` read exactly as the solver reads it, for a caller that needs the same view."""
    context = _Context(reads, arch, KallsymsIndex.build(symbols, arch), symbols)
    return _scan_window(context, instance, struct, base)


def rule_targets(rule: AnchorRule, arch: AnchorArch) -> frozenset[str]:
    """The kallsyms names a ``symbol`` or ``boundary`` rule matches on *arch*.

    A ``symbol`` rule's targets grow by `required_symbol_aliases`: a name the
    architecture declares to be another's spelling (x86_64's ``init_top_pgt``
    for ``swapper_pg_dir``) is the same object. A ``boundary`` rule names a
    role and takes the architecture's own list for it.
    """
    if rule.kind == "boundary":
        return frozenset(arch.init_mm_boundary_aliases.get(rule.role or "", ()))
    names = set(rule.targets or ())
    for target in rule.targets or ():
        names.update(arch.required_symbol_aliases.get(target, ()))
    return frozenset(names)


def _release_of(kernel_version: str | None) -> Release | None:
    if kernel_version is None:
        return None
    release = parse_kernel_version(kernel_version)
    return None if release == VERSION_UNAVAILABLE else release


def _scan_window(context: _Context, instance: str, struct: str, base: int) -> Window:
    """Read ``instance`` up to the next kallsyms symbol: its bytes once, its words by offset.

    The words come from the reader rather than from the bytes because the
    reader owns the byte order (`AnchorArch` states none), so a big-endian
    reader resolves identically under a little-endian architecture.
    """
    size = context.pointer_size
    length = context.index.window_length(base)
    words: dict[int, int] = {}
    for offset in range(0, length - size + 1, size):
        value = context.reads.word(base + offset)
        if value is None:
            break
        words[offset] = canonical_pointer(context.arch, value)
    data = context.reads.raw(base, length) or b""
    return Window(instance, struct, base, length, words, size, data)


def _solve_instance(context: _Context, window: Window, release: Release | None) -> _Outcome:
    outcome = _Outcome(claims=_bound_claims(context, window))
    if window.instance == "init_task":
        outcome += _resolve_task_links(context, window)
    if window.instance == "init_files":
        outcome += _resolve_files_interiors(window)
    for rule in rules_for(window.instance, release):
        if rule.kind in ("deref_hop", "interior") or _already_settled(rule, outcome):
            continue
        outcome += _resolve_rule(context, rule, window)
    return outcome


def _resolve_rule(context: _Context, rule: AnchorRule, window: Window) -> _Outcome:
    """A named rule kallsyms cannot name is refused as such; every other rule is counted.

    The names resolve to addresses once, and the same addresses are what the
    window's words are matched against.
    """
    if rule.kind not in _NAMED_KINDS:
        return _resolve_counted(context, rule, window, _find_hits(context, rule, window))
    names = rule_targets(rule, context.arch)
    addresses = context.index.addresses_of(names)
    if not addresses:
        return _Outcome(refusals=(_unnamed_refusal(rule, names),))
    return _resolve_counted(context, rule, window, _symbol_hits(context, window, addresses))


def _unnamed_refusal(rule: AnchorRule, names: frozenset[str]) -> str:
    targets = "/".join(sorted(names)) or f"<none spelled for role {rule.role!r}>"
    return UNNAMED_TARGET_REFUSAL.format(rule=rule.describe(), targets=targets)


def _bound_claims(context: _Context, window: Window) -> tuple[LayoutClaim, ...]:
    bound = size_bound_claim(window.struct, window.instance, window.base, context.index)
    return () if bound is None else (bound,)


def _already_settled(rule: AnchorRule, outcome: _Outcome) -> bool:
    """True once an instance-specific resolver claimed or refused the rule's members."""
    members = set(rule.ordinal or ()) | {rule.member}
    if members & outcome.claimed_members:
        return True
    return any(refusal.startswith(rule.describe() + ":") for refusal in outcome.refusals)


# --------------------------------------------------------------------------
# hit finders, one per rule kind
# --------------------------------------------------------------------------


def _find_hits(context: _Context, rule: AnchorRule, window: Window) -> tuple[_Hit, ...]:
    if rule.kind in _NAMED_KINDS:
        addresses = context.index.addresses_of(rule_targets(rule, context.arch))
        return _symbol_hits(context, window, addresses)
    if rule.kind == "self":
        return _self_hits(window)
    if rule.kind == "self_list":
        return _list_hits(context, window)
    if rule.kind == "string":
        return _string_hits(window, rule.targets or ())
    raise ValueError(f"{rule.describe()}: kind {rule.kind!r} has no counted finder")


def _symbol_hits(context: _Context, window: Window, addresses: frozenset[int]) -> tuple[_Hit, ...]:
    """Every word in the window that equals one of ``addresses``."""
    return tuple(
        _Hit(offset, f"{window.instance}+{offset:#x} == &{_describe_target(context, word)}")
        for offset, word in window.words.items()
        if word in addresses
    )


def _describe_target(context: _Context, word: int) -> str:
    """The names at ``word``, each derived one marked as such."""
    return "/".join(
        f"{name} (derived)" if name in context.derived_names else name
        for name in context.index.names_at(word)
    )


def _self_hits(window: Window) -> tuple[_Hit, ...]:
    return tuple(
        _Hit(offset, f"{window.instance}+{offset:#x} == &{window.instance}")
        for offset, word in window.words.items()
        if word == window.base
    )


def _string_hits(window: Window, texts: tuple[str, ...]) -> tuple[_Hit, ...]:
    """Every offset where the bytes read one of ``texts`` with its terminating NUL.

    The NUL is part of each needle, so a shorter spelling (``"swapper"``)
    never matches as the prefix of a longer one (``"swapper/0"``): at most one
    text can hit at a given offset.
    """
    return tuple(
        _Hit(position, f'{window.instance}+{position:#x} == "{text}"')
        for text in texts
        for position in find_all(window.data, text.encode() + b"\x00")
    )


def _list_hits(context: _Context, window: Window) -> tuple[_Hit, ...]:
    """Self-pointing list heads (two witnesses) and live ones with a verified back-link."""
    hits = []
    for offset in window.words:
        if window.is_self_list(offset):
            evidence = f"{window.instance}+{offset:#x} is a self-pointing list_head"
            hits.append(_Hit(offset, evidence, 2))
            continue
        live = _live_list_hit(context, window, offset)
        if live is not None:
            hits.append(live)
    return tuple(hits)


def _live_list_hit(context: _Context, window: Window, offset: int) -> _Hit | None:
    """A list_head whose off-image pointee links back here; torn lists count once."""
    nxt, prv = window.word(offset), window.word(offset + window.pointer_size)
    if nxt is None or prv is None:
        return None
    if not (context.off_image_kernel_va(nxt) and context.off_image_kernel_va(prv)):
        return None
    links = tuple(_back_links(context, window, offset, nxt, prv))
    if not links:
        return None
    return _Hit(offset, f"{window.instance}+{offset:#x} list_head: " + ", ".join(links), len(links))


def _back_links(
    context: _Context, window: Window, offset: int, nxt: int, prv: int
) -> Iterator[str]:
    here = window.base + offset
    if context.ptr_at(nxt + window.pointer_size) == here:
        yield f"next->prev == &{window.instance}+{offset:#x}"
    if context.ptr_at(prv) == here:
        yield f"prev->next == &{window.instance}+{offset:#x}"


# --------------------------------------------------------------------------
# counted resolution: unique -> EXACT, expected set -> ORDINAL, else refuse
# --------------------------------------------------------------------------


def _resolve_counted(
    context: _Context, rule: AnchorRule, window: Window, hits: tuple[_Hit, ...]
) -> _Outcome:
    ordered = tuple(sorted(hits, key=lambda hit: hit.offset))
    if len(ordered) != rule.expect:
        return _Outcome(refusals=(_count_refusal(rule, window, ordered),))
    if rule.ordinal is None:
        return _Outcome(claims=(_claim(context, rule, rule.member, ordered[0], LayoutTier.EXACT),))
    return _Outcome(
        claims=tuple(
            _claim(context, rule, name, hit, LayoutTier.ORDINAL)
            for name, hit in zip(rule.ordinal, ordered, strict=True)
            if name is not None
        )
    )


def _count_refusal(rule: AnchorRule, window: Window, hits: tuple[_Hit, ...]) -> str:
    where = ", ".join(f"+{hit.offset:#x}" for hit in hits) or "none"
    return COUNT_REFUSAL.format(
        rule=rule.describe(),
        expect=rule.expect,
        kind=rule.kind,
        instance=window.instance,
        found=len(hits),
        where=where,
    )


def _claim(
    context: _Context, rule: AnchorRule, member: str, hit: _Hit, tier: LayoutTier
) -> LayoutClaim:
    size = context.pointer_size
    offset = hit.offset - rule.inner_words * size
    return LayoutClaim(
        rule.struct,
        member,
        offset,
        _claim_width(rule, size),
        tier,
        SOURCE,
        evidence=(hit.evidence,),
        witnesses=hit.witnesses,
    )


def _claim_width(rule: AnchorRule, pointer_size: int) -> int | None:
    if rule.width is not None:
        return rule.width
    if rule.kind == "self_list":
        return 2 * pointer_size
    return None if rule.inner_words else pointer_size


# --------------------------------------------------------------------------
# the kthreadd hop: children, sibling, tasks, ptraced/ptrace_entry, the parent triple
# --------------------------------------------------------------------------


def _resolve_task_links(context: _Context, window: Window) -> _Outcome:
    """The ``init_task`` members only the ``kthreadd_task`` dereference separates."""
    kthreadd = _kthreadd_base(context)
    if kthreadd is None:
        return _Outcome(refusals=(HOP_REFUSAL,))
    outcome = _resolve_children(context, window, kthreadd)
    outcome += _resolve_tasks(context, window, kthreadd, outcome)
    return outcome + _resolve_parent_triple(context, window, kthreadd, outcome)


def _kthreadd_base(context: _Context) -> int | None:
    if context.kthreadd is not None:
        return context.kthreadd if context.arch.is_kernel_va(context.kthreadd) else None
    address = context.symbols.get("kthreadd_task")
    if address is None:
        return None
    value = context.ptr_at(address)
    return value if value and context.arch.is_kernel_va(value) else None


def _resolve_children(context: _Context, window: Window, kthreadd: int) -> _Outcome:
    """``children.prev - *kthreadd_task`` landing on a self-list offset fixes both members."""
    size = window.pointer_size
    self_lists = set(window.self_list_offsets())
    found = [
        (offset - size, word - kthreadd)
        for offset, word in window.words.items()
        if offset >= size and word - kthreadd in self_lists
    ]
    if len(found) != 1:
        where = ", ".join(f"+{o:#x}" for o, _ in found) or "none"
        return _Outcome(refusals=(CHILDREN_REFUSAL.format(found=len(found), where=where),))
    children, sibling = found[0]
    evidence = f"{window.instance}+{children + size:#x} == *kthreadd_task+{sibling:#x}"
    return _Outcome(
        claims=(
            _link_claim("children", children, size, evidence),
            _link_claim("sibling", sibling, size, evidence),
        )
    ) + _resolve_ptrace_pair(window, sibling)


def _resolve_ptrace_pair(window: Window, sibling: int) -> _Outcome:
    """``group_leader``, ``ptraced``, ``ptrace_entry`` follow ``sibling`` in declaration order."""
    size = window.pointer_size
    leader, ptraced, entry = sibling + 2 * size, sibling + 3 * size, sibling + 5 * size
    if window.word(leader) != window.base:
        return _Outcome(refusals=(LEADER_REFUSAL.format(instance=window.instance, leader=leader),))
    if not (window.is_self_list(ptraced) and window.is_self_list(entry)):
        return _Outcome(
            refusals=(
                PTRACE_LISTS_REFUSAL.format(instance=window.instance, ptraced=ptraced, entry=entry),
            )
        )
    evidence = f"self-lists at sibling+{3 * size:#x} and sibling+{5 * size:#x} after group_leader"
    return _Outcome(
        claims=(
            _link_claim("ptraced", ptraced, size, evidence, LayoutTier.ORDINAL),
            _link_claim("ptrace_entry", entry, size, evidence, LayoutTier.ORDINAL),
        )
    )


def _resolve_tasks(context: _Context, window: Window, kthreadd: int, earlier: _Outcome) -> _Outcome:
    """The one live list besides ``children``; with several, the one ``kthreadd`` is on.

    A lone live list is pinned as before and ``kthreadd`` on its ring is one
    more witness (a torn ring may lack it). Several live lists -- an image
    whose kallsyms names no symbol after ``init_task`` leaves list heads of
    unrelated objects in the window -- are narrowed to those ``kthreadd`` is
    two hops along; exactly one must survive, else the refusal names both sets.
    """
    children = {claim.offset for claim in earlier.claims if claim.member == "children"}
    live = [
        hit
        for hit in _list_hits(context, window)
        if hit.offset not in children and not window.is_self_list(hit.offset)
    ]
    if len(live) > 1:
        return _tasks_on_kthreadds_ring(context, window, kthreadd, live)
    if not live:
        refusal = TASKS_REFUSAL.format(instance=window.instance, found=0, where="none")
        return _Outcome(refusals=(refusal,))
    hit = live[0]
    witnesses = hit.witnesses + int(_kthreadd_on_ring(context, window, kthreadd, hit.offset))
    claim = _link_claim("tasks", hit.offset, window.pointer_size, hit.evidence, witnesses=witnesses)
    return _Outcome(claims=(claim,))


def _kthreadd_on_ring(context: _Context, window: Window, kthreadd: int, offset: int) -> bool:
    """kthreadd's node at ``offset`` has ``prev == init_task``'s ``next``: two hops along."""
    return context.ptr_at(kthreadd + offset + window.pointer_size) == window.word(offset)


def _tasks_on_kthreadds_ring(
    context: _Context, window: Window, kthreadd: int, live: list[_Hit]
) -> _Outcome:
    """Of several live lists, the one ``kthreadd`` is on; the others are named as rejected."""
    on_ring: list[_Hit] = []
    off_ring: list[_Hit] = []
    for hit in live:
        on = _kthreadd_on_ring(context, window, kthreadd, hit.offset)
        (on_ring if on else off_ring).append(hit)
    rejected = _offsets(off_ring)
    if len(on_ring) != 1:
        return _Outcome(refusals=(_tasks_ring_refusal(window, on_ring, live),))
    hit = on_ring[0]
    evidence = (
        f"{hit.evidence}; kthreadd on the ring, "
        f"{len(live) - 1} other live list(s) rejected ({rejected})"
    )
    claim = _link_claim(
        "tasks", hit.offset, window.pointer_size, evidence, witnesses=hit.witnesses + 1
    )
    return _Outcome(claims=(claim,))


def _tasks_ring_refusal(window: Window, on_ring: list[_Hit], live: list[_Hit]) -> str:
    """The refusal naming the on-ring survivors and every live candidate."""
    return TASKS_RING_REFUSAL.format(
        instance=window.instance,
        found=len(on_ring),
        where=_offsets(on_ring),
        live=len(live),
        candidates=_offsets(live),
    )


def _offsets(hits: Iterable[_Hit]) -> str:
    return ", ".join(f"+{hit.offset:#x}" for hit in hits) or "none"


def _resolve_parent_triple(
    context: _Context, window: Window, kthreadd: int, earlier: _Outcome
) -> _Outcome:
    """The triple declared around ``children``/``sibling``, confirmed by two children."""
    placed = _triple_slots(window, earlier)
    if placed is None:
        return _Outcome()
    witnesses = _child_tasks(context, window, kthreadd, earlier)
    self_hits = frozenset(hit.offset for hit in _self_hits(window))
    failures = _triple_failures(context, window, placed, witnesses, self_hits)
    if failures:
        return _Outcome(refusals=(_triple_refusal(window, placed, self_hits, failures),))
    return _Outcome(claims=_triple_claims(window, placed, witnesses, self_hits))


def _triple_slots(window: Window, earlier: _Outcome) -> dict[str, int] | None:
    """Where declaration order puts the triple around the hop's ``children``/``sibling``."""
    offsets = {claim.member: claim.offset for claim in earlier.claims if claim.offset is not None}
    children, sibling = offsets.get("children"), offsets.get("sibling")
    if children is None or sibling is None:
        return None
    size = window.pointer_size
    return {
        "real_parent": children - 2 * size,
        "parent": children - size,
        "group_leader": sibling + 2 * size,
    }


def _child_tasks(
    context: _Context, window: Window, kthreadd: int, earlier: _Outcome
) -> tuple[tuple[str, int], ...]:
    """``kthreadd`` and, once ``tasks`` is pinned, the task its ``next`` link names (PID 1)."""
    witnesses = [("*kthreadd_task", kthreadd)]
    tasks = next((c.offset for c in earlier.claims if c.member == "tasks"), None)
    link = None if tasks is None else window.word(tasks)
    if tasks is not None and link and context.arch.is_kernel_va(link - tasks):
        witnesses.append(("pid1", link - tasks))
    return tuple(witnesses)


def _triple_failures(
    context: _Context,
    window: Window,
    placed: Mapping[str, int],
    witnesses: tuple[tuple[str, int], ...],
    self_hits: frozenset[int],
) -> tuple[str, ...]:
    """Every check the placed triple fails: self-pointers here, self/parent in each child."""
    failures = [
        f"{window.instance}+{slot:#x} is not a self-pointer"
        for slot in placed.values()
        if slot not in self_hits
    ]
    for label, task in witnesses:
        for member, slot in placed.items():
            expect = task if member == "group_leader" else window.base
            if context.ptr_at(task + slot) != expect:
                reads = "itself" if expect == task else "&init_task"
                failures.append(f"{label}+{slot:#x} != {reads}")
    return tuple(failures)


def _triple_refusal(
    window: Window, placed: Mapping[str, int], self_hits: frozenset[int], failures: tuple[str, ...]
) -> str:
    hits = ", ".join(f"+{offset:#x}" for offset in sorted(self_hits)) or "none"
    where = ", ".join(f"{member} +{slot:#x}" for member, slot in placed.items())
    return TRIPLE_REFUSAL.format(
        members=",".join(PARENT_TRIPLE),
        where=where,
        instance=window.instance,
        hits=hits,
        failures="; ".join(failures),
    )


def _triple_claims(
    window: Window,
    placed: Mapping[str, int],
    witnesses: tuple[tuple[str, int], ...],
    self_hits: frozenset[int],
) -> tuple[LayoutClaim, ...]:
    size, count = window.pointer_size, 1 + len(witnesses)
    leader, parents = placed["group_leader"], (placed["real_parent"], placed["parent"])
    leader_evidence = (
        _triple_evidence(window, leader, f"sibling+{2 * size:#x}", witnesses, "itself"),
        *_excluded_self_pointers(self_hits - set(placed.values())),
    )
    parent_evidence = tuple(
        _triple_evidence(
            window, slot, f"children-{parents[1] + size - slot:#x}", witnesses, "&init_task"
        )
        for slot in parents
    )
    return (
        _pointer_claim("group_leader", leader, size, LayoutTier.EXACT, leader_evidence, count),
        _pointer_claim("real_parent", parents[0], size, LayoutTier.ORDINAL, parent_evidence, count),
        _pointer_claim("parent", parents[1], size, LayoutTier.ORDINAL, parent_evidence, count),
    )


def _triple_evidence(
    window: Window, slot: int, position: str, witnesses: tuple[tuple[str, int], ...], reads: str
) -> str:
    """``init_task+off == &init_task, <position>; <child>+off == <itself|&init_task>; ...``."""
    in_children = "; ".join(
        f"{label}+{slot:#x} == {label if reads == 'itself' else reads}" for label, _ in witnesses
    )
    return f"{window.instance}+{slot:#x} == &init_task, {position}; {in_children}"


def _excluded_self_pointers(strays: frozenset[int]) -> tuple[str, ...]:
    if not strays:
        return ()
    listed = ", ".join(f"+{offset:#x}" for offset in sorted(strays))
    return (f"self-pointers not adjacent to children/sibling, excluded: {listed}",)


def _link_claim(
    member: str,
    offset: int,
    pointer_size: int,
    evidence: str,
    tier: LayoutTier = LayoutTier.EXACT,
    witnesses: int = 1,
) -> LayoutClaim:
    return LayoutClaim(
        "task_struct",
        member,
        offset,
        2 * pointer_size,
        tier,
        SOURCE,
        evidence=(evidence,),
        witnesses=witnesses,
    )


def _pointer_claim(
    member: str,
    offset: int,
    pointer_size: int,
    tier: LayoutTier,
    evidence: tuple[str, ...],
    witnesses: int = 1,
) -> LayoutClaim:
    return LayoutClaim(
        "task_struct",
        member,
        offset,
        pointer_size,
        tier,
        SOURCE,
        evidence=evidence,
        witnesses=witnesses,
    )


# --------------------------------------------------------------------------
# init_files: the interior pointers fdt -> fdtab -> fd -> fd_array
# --------------------------------------------------------------------------


def _in_self_list(window: Window, offset: int) -> bool:
    """True for either word of a self-pointing list_head (not an interior pointer)."""
    return window.is_self_list(offset) or window.is_self_list(offset - window.pointer_size)


def _resolve_files_interiors(window: Window) -> _Outcome:
    """``fdt`` is the interior pointer whose pointee's first pointer word is interior too."""
    size = window.pointer_size
    interior = _interior_targets(window)
    candidates = [
        (offset, target) for offset, target in interior.items() if target + size in interior
    ]
    if len(candidates) != 1:
        where = ", ".join(f"+{o:#x}" for o, _ in candidates) or "none"
        return _Outcome(refusals=(FILES_REFUSAL.format(found=len(candidates), where=where),))
    fdt, fdtab = candidates[0]
    return _Outcome(claims=_files_claims(window, fdt, fdtab, interior[fdtab + size]))


def _interior_targets(window: Window) -> dict[int, int]:
    """Offset -> pointee offset for every word pointing inside the instance (self-lists aside)."""
    return {
        offset: word - window.base
        for offset, word in window.words.items()
        if window.contains(word) and not _in_self_list(window, offset)
    }


def _files_claims(window: Window, fdt: int, fdtab: int, fd_array: int) -> tuple[LayoutClaim, ...]:
    size = window.pointer_size
    evidence = f"{window.instance}+{fdt:#x} == &{window.instance}+{fdtab:#x}"
    fd_evidence = (
        f"{window.instance}+{fdtab + size:#x} == &{window.instance}+{fd_array:#x} "
        "(first pointer of fdtab)"
    )
    return (
        LayoutClaim("files_struct", "fdt", fdt, size, LayoutTier.EXACT, SOURCE, (evidence,)),
        LayoutClaim("files_struct", "fdtab", fdtab, None, LayoutTier.EXACT, SOURCE, (evidence,)),
        LayoutClaim("fdtable", "fd", size, size, LayoutTier.ORDINAL, SOURCE, (fd_evidence,)),
        LayoutClaim(
            "files_struct", "fd_array", fd_array, None, LayoutTier.ORDINAL, SOURCE, (fd_evidence,)
        ),
    )
