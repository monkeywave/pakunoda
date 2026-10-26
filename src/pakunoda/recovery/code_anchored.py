"""Recover data symbols by reading the code that touches them.

With ``CONFIG_KALLSYMS_ALL=n`` kallsyms names text symbols only, yet many text
symbols are tiny accessors of exactly the data symbol we want
(``log_buf_addr_get`` returns ``log_buf``). The rule this module follows:

* Instructions only NOMINATE addresses. A recipe names the symbol, one or more
  ALTERNATIVE functions that refer to it, and a selector that picks targets by
  SEMANTICS -- reference kind, access width, uniqueness -- never by opcode,
  register or instruction order. The per-architecture decoder has already
  normalised encodings (RIP-relative ``mov``, ``lea``+``mov [reg]``,
  ``adrp``+``ldr``), so one recipe serves every ABI it covers.
* Value and structure invariants DECIDE. A nominated address is accepted only
  if what it holds looks like the symbol (a kernel pointer, a power-of-two
  length, an afinfo whose family checks out).
* A listed function that is missing (inlined, LTO-removed, renamed) is skipped
  with a note, never an error.

Everything reads through injected callables, so nothing here depends on a dump
format or an architecture.
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

from pakunoda.arch.data_refs import DataRefKind, DecodedFunction, ImmediateKind
from pakunoda.recovery._reads import hex_list

if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Iterable, Mapping, Sequence

    #: name -> (code bytes, runtime VA) of a kallsyms text symbol, or None.
    ReadFunction = Callable[[str], tuple[bytes, int] | None]
    #: runtime VA -> (code bytes, VA) of the function body there, or None.
    ReadFunctionAt = Callable[[int], tuple[bytes, int] | None]
    #: (code, va) -> decoded data references; `ArchDefinition.decode_data_references`.
    Decode = Callable[[bytes, int], DecodedFunction]
    Selector = Callable[[DecodedFunction], tuple[int, ...]]


class DecodingReadFunction(Protocol):
    """A `ReadFunction` that also carries the `Decode` matching its bodies."""

    def __call__(self, name: str, /) -> tuple[bytes, int] | None:
        """(code bytes, runtime VA) of the text symbol *name*, or None."""

    def decode(self, code: bytes, va: int, /) -> DecodedFunction:
        """The data references of *code* loaded at *va*."""


#: Smallest log buffer the kernel builds: CONFIG_LOG_BUF_SHIFT has range 12..25.
_LOG_BUF_LEN_MIN: int = 1 << 12
#: kernel/printk/printk.c: LOG_BUF_LEN_MAX = (u32)(1 << 31).
_LOG_BUF_LEN_MAX: int = 1 << 31
_U32_WIDTH: int = 4

#: Alternative per-net /proc init functions that pass each afinfo's address.
AFINFO_FUNCTIONS: dict[str, tuple[str, ...]] = {
    "tcp4_seq_afinfo": ("tcp4_proc_init_net",),
    "tcp6_seq_afinfo": ("tcp6_proc_init_net", "tcp6_proc_init"),
    "udp4_seq_afinfo": ("udp4_proc_init_net",),
    "udp6_seq_afinfo": ("udp6_proc_init_net", "udp6_proc_init"),
}

#: Alternative per-net /proc init functions that pass each seq_ops's address
#: (``proc_create_net{,_data}(name, mode, net->proc_net, &X_seq_ops, ...)``).
#: Names follow `proc_net.SEQ_OPS_BY_PROC_NAME`; `tcp6_proc_init` and
#: `udp6_proc_init` are the pre-rename spellings of the ipv6 init functions.
SEQ_OPS_FUNCTIONS: dict[str, tuple[str, ...]] = {
    "tcp4_seq_ops": ("tcp4_proc_init_net",),
    "tcp6_seq_ops": ("tcp6_proc_init_net", "tcp6_proc_init"),
    "udp_seq_ops": ("udp4_proc_init_net",),
    "udp6_seq_ops": ("udp6_proc_init_net", "udp6_proc_init"),
    "raw_seq_ops": ("raw_init_net",),
    "raw6_seq_ops": ("raw6_init_net",),
    "arp_seq_ops": ("arp_net_init",),
    "unix_seq_ops": ("unix_net_init",),
    "packet_seq_ops": ("packet_net_init",),
}

#: Functions whose body takes ``&modules``: they walk the list
#: (``list_for_each_entry_rcu(mod, &modules, list)``) or search it by name.
#: Present as text symbols from 2.6 (``kernel/module.c``) through 6.1+
#: (``kernel/module/{main,kallsyms}.c``); ``find_module_all`` was static before
#: 6.1 and is skipped where it was inlined. ``m_start``/``m_next`` are left out
#: on purpose: that name belongs to several unrelated seq_file iterators.
#: ``__module_address`` is too: it searches ``mod_tree`` since 4.2.
#:
#: The by-name exclusion is about the *name*, not the bodies. Reached by
#: address -- ``proc_root`` -> "modules" -> ``proc_open`` -> the
#: ``seq_operations`` it hands to ``seq_open`` -> ``.start``/``.next``
#: (`recovery.proc_modules`) -- there is no name to confuse, and the bodies
#: are exactly kernel/module's iterators. They arrive as `LabelledBody`
#: extras, and what they nominate is still only nominated: ``m_start`` also
#: takes ``&module_mutex`` (``modules + 0x20`` on 6.1), which
#: `_confirms_modules_head` rejects because a mutex is no list_head of
#: modules -- as it rejects arm64's ``module_notify_list`` (a notifier head,
#: an address-of neighbour in the same code) and any other non-ring target.
MODULES_FUNCTIONS: tuple[str, ...] = (
    "print_modules",
    "find_module_all",
    "find_symbol",
    "module_get_kallsym",
    "module_kallsyms_lookup_name",
    "module_kallsyms_on_each_symbol",
    "lookup_module_symbol_name",
    "lookup_module_symbol_attrs",
)

#: Distinct functions that must nominate an *empty* ``modules`` head. A
#: self-pointing ``list_head`` is structurally indistinguishable from every
#: other empty list, so code is the only evidence, and one body is not enough.
MODULES_EMPTY_MIN_NOMINATIONS: int = 2

#: Chain labels of `LabelledBody` extras: the /proc/modules seq_ops bodies
#: (`recovery.proc_modules`) and ``__symbol_get`` -> ``find_symbol``.
PROC_MODULES_CHAIN: str = "proc_modules"
SYMBOL_GET_CHAIN: str = "symbol_get"

#: An *empty* head nominated only by address-reached bodies needs one body
#: from every one of these chains. Two independent code paths that both name
#: the same self-pointing list_head stand in for the two named functions
#: `MODULES_EMPTY_MIN_NOMINATIONS` asks for; one chain alone never does.
#: `recovery.proc_modules` builds the first, `recover_symbol_get_bodies` the
#: second.
REQUIRED_EMPTY_HEAD_CHAINS: tuple[str, ...] = (PROC_MODULES_CHAIN, SYMBOL_GET_CHAIN)

#: Appended to the xref note when an empty head was nominated by extra bodies
#: but not by every chain `REQUIRED_EMPTY_HEAD_CHAINS` names.
MODULES_CHAINS_MISSING_NOTE: str = (
    "the empty list_head at {va:#x} is nominated by chain(s) {present} only; an "
    "empty head reached by address needs a body from every chain ({required}), "
    "and {missing} is missing"
)

#: Exported (``__ksymtab``) functions that call ``find_symbol``, which walks
#: ``list_for_each_entry_rcu(mod, &modules, list)``. Being exports, they read
#: by name even under CONFIG_KALLSYMS=n; ``find_symbol`` itself is static to
#: kernel/module, so it is reached as one of their direct callees.
EXPORTED_MODULES_ENTRYPOINTS: tuple[str, ...] = ("__symbol_get", "__symbol_put")

#: At most this many distinct callees of one entry point are followed; the
#: rest are dropped with a note. ``__symbol_get`` calls about half a dozen.
MAX_CALLEES_PER_ENTRYPOINT: int = 16

_ADDRESS_KINDS: frozenset[DataRefKind] = frozenset(
    {DataRefKind.ADDRESS_OF, DataRefKind.IMMEDIATE_ADDRESS},
)


@dataclass(frozen=True)
class LabelledBody:
    """A function body reached by address, not by name, and the chain that reached it.

    ``va`` is the body's runtime VA (the dedupe key: two chains reaching one
    function contribute one body), ``decoded`` its complete or incomplete decode.
    """

    chain: str
    va: int
    decoded: DecodedFunction


@dataclass(frozen=True)
class XrefRecipe:
    """Where code refers to `symbol`: alternative functions plus a semantic selector."""

    symbol: str
    functions: tuple[str, ...]
    selector: Selector


def nominate(
    recipe: XrefRecipe,
    *,
    read_function: ReadFunction,
    decode: Decode,
) -> tuple[frozenset[int], list[str]]:
    """Union of the selector's targets over every listed function, plus notes.

    An incomplete decode nominates nothing: a selector that counts references
    ("exactly one load") cannot trust a body it did not see to the end.
    """
    candidates: set[int] = set()
    notes: list[str] = []
    for function in recipe.functions:
        found, note = _nominate_from(function, recipe.selector, read_function, decode)
        candidates |= found
        if note is not None:
            notes.append(note)
    return frozenset(candidates), notes


def decode_whole(
    function: str,
    read_function: ReadFunction,
    decode: Decode,
) -> DecodedFunction | str:
    """*function*'s decoded body, or why it cannot be trusted whole.

    The reason is ``"not present"`` when *read_function* has no such text
    symbol and ``"incomplete decode (<stop reason>)"`` when the decoder did not
    see the body to its end -- which no counting selector may trust.
    """
    code = read_function(function)
    if code is None:
        return "not present"
    return decode_whole_code(code, decode)


def decode_whole_code(code: tuple[bytes, int], decode: Decode) -> DecodedFunction | str:
    """*code*'s decoded body, or ``"incomplete decode (<stop reason>)"``.

    The by-code core of `decode_whole`, for a body read by address rather
    than by name.
    """
    decoded = decode(*code)
    if not decoded.complete:
        return f"incomplete decode ({decoded.stop_reason})"
    return decoded


def decode_whole_at(va: int, read_at: ReadFunctionAt, decode: Decode) -> DecodedFunction | str:
    """The decoded body at runtime VA *va*, or ``"unreadable"`` / `decode_whole_code`'s reason."""
    code = read_at(va)
    if code is None:
        return "unreadable"
    return decode_whole_code(code, decode)


def _nominate_from(
    function: str,
    selector: Selector,
    read_function: ReadFunction,
    decode: Decode,
) -> tuple[set[int], str | None]:
    decoded = decode_whole(function, read_function, decode)
    if isinstance(decoded, str):
        return set(), f"{function}: {decoded}"
    targets = set(selector(decoded))
    if not targets:
        return set(), f"{function}: no matching reference"
    return targets, None


def loads_of_width(width: int) -> Selector:
    """Selector: distinct targets of every LOAD of exactly `width` bytes."""

    def select(decoded: DecodedFunction) -> tuple[int, ...]:
        return _distinct(
            r.target for r in decoded.refs if r.kind is DataRefKind.LOAD and r.width == width
        )

    return select


def address_targets(decoded: DecodedFunction) -> tuple[int, ...]:
    """Selector: distinct targets of every address-materialising reference."""
    return _distinct(r.target for r in decoded.refs if r.kind in _ADDRESS_KINDS)


def targets_of_kind(decoded: DecodedFunction, kind: DataRefKind) -> frozenset[int]:
    """Every target *decoded* refers to with a reference of *kind*."""
    return frozenset(r.target for r in decoded.refs if r.kind is kind)


def loaded_and_stored(decoded: DecodedFunction) -> frozenset[int]:
    """The targets *decoded* both LOADs and STOREs (a ``list_add`` head, a counter)."""
    return targets_of_kind(decoded, DataRefKind.LOAD) & targets_of_kind(decoded, DataRefKind.STORE)


def compared_addresses(
    decoded: DecodedFunction,
    word_bytes: int,
    *,
    compare_width: int | None = None,
) -> frozenset[int]:
    """`address_targets` plus the kernel-half COMPARE immediates, wrapped to a word.

    A sign-extended imm32 such as ``-0x7c9b73c0`` wraps to
    ``0xffffffff83648c40`` modulo ``2**(8*word_bytes)``; "kernel half" is the
    upper half of that word-sized address space. *compare_width*, when given,
    keeps only compares of that operand width (``cmp r64, imm32``, not a
    32-bit ``cmp`` of a small count).
    """
    modulus = 1 << (8 * word_bytes)
    wrapped = (
        operand.value % modulus
        for operand in decoded.immediates
        if operand.kind is ImmediateKind.COMPARE and compare_width in (None, operand.width)
    )
    compared = (value for value in wrapped if value >= modulus >> 1)
    return frozenset((*address_targets(decoded), *compared))


def address_targets_into(decoded: DecodedFunction, register: str) -> tuple[int, ...]:
    """Distinct addresses *decoded* materialises into *register*, loads excluded."""
    return _distinct(
        r.target for r in decoded.refs if r.dest_reg == register and r.kind in _ADDRESS_KINDS
    )


def argument_targets(
    decoded: DecodedFunction,
    arg_registers: tuple[str, ...],
    index: int = 0,
) -> tuple[int, ...]:
    """Distinct addresses *decoded* materialises into argument *index*, loads excluded.

    *arg_registers* is `ArchDefinition.arg_registers`, so the question "what is
    passed first" is asked without knowing the ABI. Only the final register
    counts: an arm64 section-anchor ``adrp x2`` shared by several references
    is not argument 0, the ``add x0, x2, #off`` built from it is. Empty when
    *index* names no argument register (including an architecture with none).
    """
    if not 0 <= index < len(arg_registers):
        return ()
    return address_targets_into(decoded, arg_registers[index])


def function_extent(va: int, sorted_text_vas: Sequence[int]) -> int | None:
    """Byte length from text symbol *va* to the next strictly higher text VA.

    *sorted_text_vas* is ascending and may repeat (aliases share an entry).
    None when *va* is not one of them, or is the last: the end of the final
    function is not bounded by any symbol.
    """
    start = bisect_left(sorted_text_vas, va)
    if start == len(sorted_text_vas) or sorted_text_vas[start] != va:
        return None
    following = bisect_right(sorted_text_vas, va, lo=start)
    if following == len(sorted_text_vas):
        return None
    return sorted_text_vas[following] - va


def _distinct(targets: Iterable[int]) -> tuple[int, ...]:
    return tuple(dict.fromkeys(targets))


def is_log_buf_len(value: int) -> bool:
    """log_buf_len is always a power of two in [4 KiB, 2 GiB].

    The static buffer is ``1 << CONFIG_LOG_BUF_SHIFT`` (shift 12..25), and a
    ``log_buf_len=`` boot parameter goes through ``roundup_pow_of_two`` in
    ``log_buf_len_update`` and is capped at ``LOG_BUF_LEN_MAX``.
    """
    is_pow2 = value > 0 and value & (value - 1) == 0
    return is_pow2 and _LOG_BUF_LEN_MIN <= value <= _LOG_BUF_LEN_MAX


def recover_log_buf(
    *,
    read_function: ReadFunction,
    decode: Decode,
    read_ptr_at_va: Callable[[int], int | None],
    read_u32_at_va: Callable[[int], int | None],
    is_kernel_va: Callable[[int], bool],
    pointer_size: int,
) -> tuple[dict[str, int], dict[str, str]]:
    """Recover `log_buf` and `log_buf_len` from their getters; returns (found, refused)."""
    checks = _log_buf_checks(read_ptr_at_va, read_u32_at_va, is_kernel_va, pointer_size)
    found: dict[str, int] = {}
    refused: dict[str, str] = {}
    for recipe, invariant, failure in checks:
        candidates, notes = nominate(recipe, read_function=read_function, decode=decode)
        outcome = _decide_unique(candidates, notes, invariant, failure)
        if isinstance(outcome, int):
            found[recipe.symbol] = outcome
        else:
            refused[recipe.symbol] = outcome
    return found, refused


def _log_buf_checks(
    read_ptr_at_va: Callable[[int], int | None],
    read_u32_at_va: Callable[[int], int | None],
    is_kernel_va: Callable[[int], bool],
    pointer_size: int,
) -> tuple[tuple[XrefRecipe, Callable[[int], bool], str], ...]:
    """Each log_buf symbol's recipe, value invariant and invariant-failure reason."""

    def holds_kernel_pointer(va: int) -> bool:
        value = read_ptr_at_va(va)
        return value is not None and is_kernel_va(value)

    def holds_log_buf_len(va: int) -> bool:
        value = read_u32_at_va(va)
        return value is not None and is_log_buf_len(value)

    return (
        (
            XrefRecipe("log_buf", ("log_buf_addr_get",), loads_of_width(pointer_size)),
            holds_kernel_pointer,
            "does not hold a kernel pointer",
        ),
        (
            XrefRecipe("log_buf_len", ("log_buf_len_get",), loads_of_width(_U32_WIDTH)),
            holds_log_buf_len,
            "does not hold a power-of-two length in [4 KiB, 2 GiB]",
        ),
    )


def _decide_unique(
    candidates: frozenset[int],
    notes: list[str],
    invariant: Callable[[int], bool],
    failure: str,
) -> int | str:
    """The single nominated address if its value invariant holds, else a reason."""
    if not candidates:
        return "no candidate: " + "; ".join(notes)
    if len(candidates) > 1:
        return "ambiguous: " + hex_list(sorted(candidates))
    (candidate,) = candidates
    if not invariant(candidate):
        return f"{candidate:#x} {failure}"
    return candidate


def nominate_seq_afinfo(
    *,
    read_function: ReadFunction,
    decode: Decode,
) -> dict[str, frozenset[int]]:
    """Candidate VAs for each `*_seq_afinfo`: every address its init function builds.

    The init function also materialises the seq_ops and the entry name, so this
    is deliberately a superset; `corroborate_walk_with_nominations` disambiguates. Symbols
    whose functions are all absent get no entry.
    """
    return _nominate_addresses(AFINFO_FUNCTIONS, read_function=read_function, decode=decode)


def nominate_seq_ops(
    *,
    read_function: ReadFunction,
    decode: Decode,
    symbols: Collection[str] | None = None,
) -> dict[str, frozenset[int]]:
    """Candidate VAs for each `*_seq_ops`: every address its init function builds.

    The same functions as `nominate_seq_afinfo` (the seq_ops is the fourth
    argument of the very call that registers the afinfo), so again a superset
    for `corroborate_walk_with_nominations` to disambiguate against the walk.
    *symbols*, when given, limits the nominations (and the bodies decoded) to
    those seq_ops names.
    """
    recipes = (
        SEQ_OPS_FUNCTIONS
        if symbols is None
        else {s: f for s, f in SEQ_OPS_FUNCTIONS.items() if s in symbols}
    )
    return _nominate_addresses(recipes, read_function=read_function, decode=decode)


def _nominate_addresses(
    functions_by_symbol: Mapping[str, tuple[str, ...]],
    *,
    read_function: ReadFunction,
    decode: Decode,
) -> dict[str, frozenset[int]]:
    """Address-materialising targets per symbol; symbols with none get no entry."""
    nominations: dict[str, frozenset[int]] = {}
    for symbol, functions in functions_by_symbol.items():
        recipe = XrefRecipe(symbol, functions, address_targets)
        candidates, _ = nominate(recipe, read_function=read_function, decode=decode)
        if candidates:
            nominations[symbol] = candidates
    return nominations


def corroborate_walk_with_nominations(
    walk_answers: Mapping[str, int],
    nominations: Mapping[str, frozenset[int]],
    walk_refusals: Mapping[str, str] | None = None,
    validate: Callable[[str, int], bool] | None = None,
) -> tuple[dict[str, int], dict[str, str]]:
    """Combine the /proc/net walk with code nominations; returns (found, refused).

    The walk agreeing with a nomination, or the walk alone when no function
    nominated, is accepted. Disagreement is refused. Without a walk answer a
    nomination is promoted only if exactly one candidate passes `validate`
    (for instance a BTF `family` check) -- never on code evidence alone.
    """
    found: dict[str, int] = {}
    refused: dict[str, str] = {}
    refusals = walk_refusals or {}
    for symbol in sorted(set(walk_answers) | set(nominations) | set(refusals)):
        outcome = _corroborate_one(
            symbol,
            walk_answers.get(symbol),
            nominations.get(symbol, frozenset()),
            refusals.get(symbol, "walk did not answer"),
            validate,
        )
        if isinstance(outcome, int):
            found[symbol] = outcome
        else:
            refused[symbol] = outcome
    return found, refused


#: The original, afinfo-specific name of `corroborate_walk_with_nominations`.
corroborate_afinfo = corroborate_walk_with_nominations


def _corroborate_one(
    symbol: str,
    walked: int | None,
    candidates: frozenset[int],
    walk_refusal: str,
    validate: Callable[[str, int], bool] | None,
) -> int | str:
    if walked is not None:
        if not candidates or walked in candidates:
            return walked
        listed = hex_list(sorted(candidates))
        return f"walk {walked:#x} disagrees with code nominations [{listed}]"
    return _promote_validated(symbol, candidates, walk_refusal, validate)


def _promote_validated(
    symbol: str,
    candidates: frozenset[int],
    walk_refusal: str,
    validate: Callable[[str, int], bool] | None,
) -> int | str:
    if validate is None or not candidates:
        return walk_refusal
    passing = sorted(c for c in candidates if validate(symbol, c))
    if len(passing) == 1:
        return passing[0]
    return f"{walk_refusal}; {len(passing)} of {len(candidates)} nominations validate"


def nominate_modules(
    *,
    read_function: ReadFunction,
    decode: Decode,
    pointer_size: int,
) -> tuple[dict[int, int], list[str]]:
    """``{candidate VA: number of distinct functions nominating it}``, plus notes.

    A list walk both materialises ``&modules`` (the loop-end compare) and loads
    ``modules.next`` (the first entry), so both reference kinds nominate.
    """
    selector = _address_or_pointer_load(pointer_size)
    counts: dict[int, int] = {}
    notes: list[str] = []
    for function in MODULES_FUNCTIONS:
        found, note = _nominate_from(function, selector, read_function, decode)
        for target in found:
            counts[target] = counts.get(target, 0) + 1
        if note is not None:
            notes.append(note)
    return counts, notes


def _address_or_pointer_load(pointer_size: int) -> Selector:
    loads = loads_of_width(pointer_size)

    def select(decoded: DecodedFunction) -> tuple[int, ...]:
        return _distinct((*address_targets(decoded), *loads(decoded)))

    return select


@dataclass(frozen=True)
class ModulesHeadChecks:
    """How a nominated ``modules`` candidate is read and judged."""

    read_ptr_at_va: Callable[[int], int | None]
    in_image: Callable[[int], bool]
    #: Whether the non-empty ring headed at the VA reads as loaded modules.
    ring_accepts: Callable[[int], bool]
    pointer_size: int
    #: ``offsetof(struct list_head, prev)``, resolved by the caller.
    prev_offset: int


def named_modules_functions_absent(read_function: ReadFunction) -> bool:
    """True when no `MODULES_FUNCTIONS` name reads at all -- the extra-body gate.

    Bodies reached by address are consulted only then (CONFIG_KALLSYMS=n,
    where only ``__ksymtab`` names survive), so a table that names even one
    of them keeps exactly the evidence it had before.
    """
    return all(read_function(name) is None for name in MODULES_FUNCTIONS)


def nominate_modules_from_bodies(
    bodies: Iterable[LabelledBody],
    pointer_size: int,
) -> dict[int, frozenset[str]]:
    """``{candidate VA: chains whose bodies nominate it}`` over complete *bodies*.

    The same selector as `nominate_modules`; one body per VA (the first seen),
    and an incomplete decode nominates nothing, as for a named function.
    """
    selector = _address_or_pointer_load(pointer_size)
    chains: dict[int, set[str]] = {}
    for body in _distinct_bodies(bodies):
        if not body.decoded.complete:
            continue
        for target in selector(body.decoded):
            chains.setdefault(target, set()).add(body.chain)
    return {target: frozenset(found) for target, found in chains.items()}


def _distinct_bodies(bodies: Iterable[LabelledBody]) -> tuple[LabelledBody, ...]:
    """*bodies* with one entry per VA, the first one seen."""
    by_va: dict[int, LabelledBody] = {}
    for body in bodies:
        by_va.setdefault(body.va, body)
    return tuple(by_va.values())


def missing_chains(chains: Collection[str]) -> tuple[str, ...]:
    """The `REQUIRED_EMPTY_HEAD_CHAINS` not in *chains*, in their stated order."""
    return tuple(chain for chain in REQUIRED_EMPTY_HEAD_CHAINS if chain not in chains)


def direct_callees(decoded: DecodedFunction) -> tuple[int, ...]:
    """Distinct direct call destinations of *decoded*, then its tail target.

    Valid on an incomplete decode too: every target comes from an
    instruction that was decoded, so a prefix names real callees.
    """
    tail = () if decoded.tail_target is None else (decoded.tail_target,)
    return _distinct((*decoded.call_targets, *tail))


def recover_symbol_get_bodies(
    *,
    read_function: ReadFunction,
    read_at: ReadFunctionAt,
    decode: Decode,
) -> tuple[tuple[LabelledBody, ...], str]:
    """The complete callee bodies of `EXPORTED_MODULES_ENTRYPOINTS`, plus notes.

    `callee_bodies` labelled `SYMBOL_GET_CHAIN`, so the ``find_symbol`` both
    entry points call is one body. What the callees nominate besides
    ``modules`` -- the ``__start___ksymtab`` bounds, a preempt counter -- is
    left to `_confirms_modules_head`, which no non-list target passes.
    """
    return callee_bodies(
        EXPORTED_MODULES_ENTRYPOINTS,
        chain=SYMBOL_GET_CHAIN,
        read_function=read_function,
        read_at=read_at,
        decode=decode,
    )


def callee_bodies(
    entries: Iterable[str],
    *,
    chain: str,
    read_function: ReadFunction,
    read_at: ReadFunctionAt,
    decode: Decode,
    cap: int = MAX_CALLEES_PER_ENTRYPOINT,
) -> tuple[tuple[LabelledBody, ...], str]:
    """The complete direct-callee bodies of the named *entries*, labelled *chain*, plus notes.

    One level deep: each entry is read by name and decoded, and every direct
    callee (`direct_callees`, at most *cap* per entry) is read by address and
    kept only when it decodes whole. Bodies are deduplicated by VA, so a
    callee several entries share is one body.
    """
    notes: list[str] = []
    callees: dict[int, None] = {}
    for entry in entries:
        found, note = _entrypoint_callees(entry, read_function, decode, cap)
        callees.update(dict.fromkeys(found))
        if note:
            notes.append(note)
    bodies: list[LabelledBody] = []
    for va in callees:
        body = _whole_body_at(va, chain, read_at, decode)
        if isinstance(body, str):
            notes.append(body)
        else:
            bodies.append(body)
    return tuple(bodies), "; ".join(notes)


def _entrypoint_callees(
    entry: str,
    read_function: ReadFunction,
    decode: Decode,
    cap: int,
) -> tuple[tuple[int, ...], str]:
    """At most *cap* callees of *entry*, and a note if any were lost."""
    code = read_function(entry)
    if code is None:
        return (), f"{entry}: not present"
    callees = direct_callees(decode(*code))
    if not callees:
        return (), f"{entry}: no direct call decoded"
    if len(callees) > cap:
        return callees[:cap], f"{entry}: {len(callees) - cap} callee(s) past the cap"
    return callees, ""


def _whole_body_at(
    va: int,
    chain: str,
    read_at: ReadFunctionAt,
    decode: Decode,
) -> LabelledBody | str:
    """The *chain* body at *va*, or why it is not usable whole."""
    decoded = decode_whole_at(va, read_at, decode)
    if isinstance(decoded, str):
        return f"callee {va:#x}: {decoded}"
    return LabelledBody(chain, va, decoded)


def recover_modules_by_xref(
    *,
    read_function: ReadFunction,
    decode: Decode,
    checks: ModulesHeadChecks,
    extra_bodies: tuple[LabelledBody, ...] = (),
) -> tuple[int | None, str]:
    """The unique confirmed ``modules`` head the module code names, or a reason.

    A candidate is confirmed when it is an image-resident, pointer-aligned
    ``list_head`` that is either empty (``next == prev == self``) *and*
    nominated by `MODULES_EMPTY_MIN_NOMINATIONS` functions -- or, nominated by
    *extra_bodies* reached by address, by a body from every chain in
    `REQUIRED_EMPTY_HEAD_CHAINS` -- or heads a ring
    `ModulesHeadChecks.ring_accepts` accepts. The empty case is legal only
    here: no scan can tell one empty list from another.
    """
    counts, notes = nominate_modules(
        read_function=read_function,
        decode=decode,
        pointer_size=checks.pointer_size,
    )
    chains = nominate_modules_from_bodies(extra_bodies, checks.pointer_size)
    candidates = sorted(set(counts) | set(chains))
    if not candidates:
        return None, "no candidate: " + "; ".join(notes)
    heads = {c: _read_head(c, checks) for c in candidates}
    confirmed = [
        c
        for c in candidates
        if _confirms_modules_head(c, heads[c], counts.get(c, 0), checks, chains.get(c, frozenset()))
    ]
    if len(confirmed) == 1:
        return confirmed[0], ""
    if confirmed:
        return None, "ambiguous: " + hex_list(confirmed)
    refusal = f"none of {len(candidates)} nominated addresses is a confirmed modules head"
    return None, "; ".join((refusal, *_chain_shortfalls(chains, counts, heads)))


def _chain_shortfalls(
    chains: Mapping[int, frozenset[str]],
    counts: Mapping[int, int],
    heads: Mapping[int, tuple[int, int] | None],
) -> tuple[str, ...]:
    """A `MODULES_CHAINS_MISSING_NOTE` per empty head the chain rule alone refused.

    *heads* is each candidate's `_read_head`, read once by the caller.
    """
    return tuple(
        MODULES_CHAINS_MISSING_NOTE.format(
            va=va,
            present=", ".join(sorted(present)),
            required=", ".join(REQUIRED_EMPTY_HEAD_CHAINS),
            missing=", ".join(missing_chains(present)),
        )
        for va, present in sorted(chains.items())
        if counts.get(va, 0) < MODULES_EMPTY_MIN_NOMINATIONS and heads.get(va) == (va, va)
    )


def _confirms_modules_head(
    candidate: int,
    head: tuple[int, int] | None,
    nominations: int,
    checks: ModulesHeadChecks,
    chains: frozenset[str] = frozenset(),
) -> bool:
    """Whether *candidate*, whose list_head reads as *head*, is the ``modules`` head."""
    if head is None:
        return False
    if head == (candidate, candidate):
        return nominations >= MODULES_EMPTY_MIN_NOMINATIONS or not missing_chains(chains)
    return checks.ring_accepts(candidate)


def _read_head(candidate: int, checks: ModulesHeadChecks) -> tuple[int, int] | None:
    """``(next, prev)`` of an aligned, image-resident list_head, else None."""
    if candidate % checks.pointer_size or not checks.in_image(candidate):
        return None
    head_next = checks.read_ptr_at_va(candidate)
    head_prev = checks.read_ptr_at_va(candidate + checks.prev_offset)
    if head_next is None or head_prev is None:
        return None
    return head_next, head_prev
