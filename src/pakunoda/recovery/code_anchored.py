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

from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.arch.data_refs import DataRefKind, DecodedFunction

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Mapping

    #: name -> (code bytes, runtime VA) of a kallsyms text symbol, or None.
    ReadFunction = Callable[[str], tuple[bytes, int] | None]
    #: (code, va) -> decoded data references; `ArchDefinition.decode_data_references`.
    Decode = Callable[[bytes, int], DecodedFunction]
    Selector = Callable[[DecodedFunction], tuple[int, ...]]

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

_ADDRESS_KINDS: frozenset[DataRefKind] = frozenset(
    {DataRefKind.ADDRESS_OF, DataRefKind.IMMEDIATE_ADDRESS},
)


@dataclass(frozen=True)
class XrefRecipe:
    """Where code refers to `symbol`: alternative functions plus a semantic selector."""

    symbol: str
    functions: tuple[str, ...]
    selector: Selector


def nominate(
    recipe: XrefRecipe, *, read_function: ReadFunction, decode: Decode,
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


def _nominate_from(
    function: str, selector: Selector, read_function: ReadFunction, decode: Decode,
) -> tuple[set[int], str | None]:
    code = read_function(function)
    if code is None:
        return set(), f"{function}: not present"
    decoded = decode(*code)
    if not decoded.complete:
        return set(), f"{function}: incomplete decode ({decoded.stop_reason})"
    targets = set(selector(decoded))
    if not targets:
        return set(), f"{function}: no matching reference"
    return targets, None


def loads_of_width(width: int) -> Selector:
    """Selector: distinct targets of every LOAD of exactly `width` bytes."""

    def select(decoded: DecodedFunction) -> tuple[int, ...]:
        return _distinct(r.target for r in decoded.refs
                         if r.kind is DataRefKind.LOAD and r.width == width)

    return select


def address_targets(decoded: DecodedFunction) -> tuple[int, ...]:
    """Selector: distinct targets of every address-materialising reference."""
    return _distinct(r.target for r in decoded.refs if r.kind in _ADDRESS_KINDS)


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

    def holds_kernel_pointer(va: int) -> bool:
        value = read_ptr_at_va(va)
        return value is not None and is_kernel_va(value)

    def holds_log_buf_len(va: int) -> bool:
        value = read_u32_at_va(va)
        return value is not None and is_log_buf_len(value)

    checks = (
        (XrefRecipe("log_buf", ("log_buf_addr_get",), loads_of_width(pointer_size)),
         holds_kernel_pointer, "does not hold a kernel pointer"),
        (XrefRecipe("log_buf_len", ("log_buf_len_get",), loads_of_width(_U32_WIDTH)),
         holds_log_buf_len, "does not hold a power-of-two length in [4 KiB, 2 GiB]"),
    )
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


def _decide_unique(
    candidates: frozenset[int], notes: list[str],
    invariant: Callable[[int], bool], failure: str,
) -> int | str:
    """The single nominated address if its value invariant holds, else a reason."""
    if not candidates:
        return "no candidate: " + "; ".join(notes)
    if len(candidates) > 1:
        return "ambiguous: " + ", ".join(hex(c) for c in sorted(candidates))
    (candidate,) = candidates
    if not invariant(candidate):
        return f"{candidate:#x} {failure}"
    return candidate


def nominate_seq_afinfo(
    *, read_function: ReadFunction, decode: Decode,
) -> dict[str, frozenset[int]]:
    """Candidate VAs for each `*_seq_afinfo`: every address its init function builds.

    The init function also materialises the seq_ops and the entry name, so this
    is deliberately a superset; `corroborate_afinfo` disambiguates. Symbols
    whose functions are all absent get no entry.
    """
    nominations: dict[str, frozenset[int]] = {}
    for symbol, functions in AFINFO_FUNCTIONS.items():
        recipe = XrefRecipe(symbol, functions, address_targets)
        candidates, _ = nominate(recipe, read_function=read_function, decode=decode)
        if candidates:
            nominations[symbol] = candidates
    return nominations


def corroborate_afinfo(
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
            symbol, walk_answers.get(symbol), nominations.get(symbol, frozenset()),
            refusals.get(symbol, "walk did not answer"), validate,
        )
        if isinstance(outcome, int):
            found[symbol] = outcome
        else:
            refused[symbol] = outcome
    return found, refused


def _corroborate_one(
    symbol: str, walked: int | None, candidates: frozenset[int],
    walk_refusal: str, validate: Callable[[str, int], bool] | None,
) -> int | str:
    if walked is not None:
        if not candidates or walked in candidates:
            return walked
        listed = ", ".join(hex(c) for c in sorted(candidates))
        return f"walk {walked:#x} disagrees with code nominations [{listed}]"
    return _promote_validated(symbol, candidates, walk_refusal, validate)


def _promote_validated(
    symbol: str, candidates: frozenset[int], walk_refusal: str,
    validate: Callable[[str, int], bool] | None,
) -> int | str:
    if validate is None or not candidates:
        return walk_refusal
    passing = sorted(c for c in candidates if validate(symbol, c))
    if len(passing) == 1:
        return passing[0]
    return f"{walk_refusal}; {len(passing)} of {len(candidates)} nominations validate"
