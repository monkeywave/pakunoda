"""Simulated kallsyms build regimes, for evaluation only.

A harness asks "what would Pakunoda recover had this kernel been built with
``CONFIG_KALLSYMS_ALL=n`` (``text_only``) or ``CONFIG_KALLSYMS=n``
(``none``)?" by setting `PakunodaConfig.kallsyms_regime`. Under the default,
``full``, nothing in this module is consulted and the run is byte-identical to
one that predates it.

``text_only`` follows ``scripts/kallsyms.c`` as read at v6.1 and v6.8 rather
than any type-letter heuristic: without ``--all-symbols``, ``symbol_valid``
keeps a symbol iff its address lies in ``[_stext, _etext]`` or
``[_sinittext, _einittext]`` (``symbol_in_range`` is inclusive at both ends),
and then discards any symbol sharing the address of ``_etext`` or
``_einittext`` that is not that marker itself, because such symbols can move
between the two link passes. The range markers are read from the same decoded
table being filtered.

``none`` removes the table outright (the scanner returns nothing) and, in the
vmcoreinfo note, exactly the ``SYMBOL()`` lines ``kernel/crash_core.c`` guards
with ``#ifdef CONFIG_KALLSYMS``. ``SYMBOL(_stext)`` is unconditional there and
is never stripped.

Pure: no dump access, no configuration object, no imports from the rest of the
package. `pakunoda.config` imports `KallsymsRegime` from here only under
``TYPE_CHECKING`` (the field annotation is a string at runtime), so nothing
here may depend on `pakunoda.config` at import time either.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from typing import Any

#: Which kallsyms build configuration a run simulates. ``full`` is the real
#: table as decoded; see the module docstring for the other two.
KallsymsRegime = Literal["full", "text_only", "none"]

#: ScanResult metadata key carrying ``{"regime": "text_only",
#: "text_range_fallback": bool}``. Written only when the regime is not
#: ``full``.
KALLSYMS_REGIME_KEY = "kallsyms_regime"

#: Prefix of every vmcoreinfo ``SYMBOL()`` name under ``#ifdef CONFIG_KALLSYMS``
#: in ``kernel/crash_core.c`` (v6.1, v6.8): ``kallsyms_names``,
#: ``kallsyms_num_syms``, ``kallsyms_token_table``, ``kallsyms_token_index``,
#: ``kallsyms_offsets``, ``kallsyms_relative_base`` and ``kallsyms_addresses``.
#: Nothing else in the note depends on kallsyms; in particular ``_stext`` is
#: unconditional. Same test as ``kallsyms_directed.locate_tables_from_note``
#: (``_KALLSYMS_PREFIX``), so the strip blinds exactly what that decode reads.
KALLSYMS_NOTE_PREFIX = "kallsyms_"

#: Range markers as ``(start, end)`` pairs, in ``scripts/kallsyms.c`` order.
#: Public so evaluation harnesses reuse this model rather than restating it.
TEXT_RANGES = (("_stext", "_etext"), ("_sinittext", "_einittext"))
#: Original private name, kept as an alias.
_TEXT_RANGES = TEXT_RANGES
_RANGE_MARKERS = frozenset(name for pair in _TEXT_RANGES for name in pair)

#: Fallback only: the kallsyms letters of text symbols, used when a range's
#: markers are absent from the table and its bounds therefore cannot be read.
#: Weak letters are included because a weak text symbol is still text; the
#: ``"tT"``/``"T"`` sets elsewhere in the package answer different questions.
_TEXT_TYPE_LETTERS = frozenset("tTwW")

#: The kallsyms type letters of non-text symbols (``nm(1)``): initialised
#: data, BSS, read-only data and weak objects. ``scripts/kallsyms.c`` without
#: ``--all-symbols`` keeps only symbols inside `TEXT_RANGES`, so a real
#: ``CONFIG_KALLSYMS_ALL=n`` table carries (almost) none of these while a full
#: table carries tens of thousands -- which is what lets the regime of a real
#: decode be *measured* rather than simulated. Wider than the residue's
#: adoptable ``DATA_TYPE_LETTERS`` (`recovery.system_map_residue`) by the weak
#: objects, which that module only lets vote; hence the name.
NON_TEXT_TYPE_LETTERS = frozenset("dDbBrRvV")


def kallsyms_table_census(symbol_types: Mapping[str, str]) -> dict[str, int]:
    """The two counts that measure a decoded table's regime: its size and its data letters."""
    data = sum(map(NON_TEXT_TYPE_LETTERS.__contains__, symbol_types.values()))
    return {"num_symbols": len(symbol_types), "data_type_letters": data}


def census_of(metadata: Mapping[str, Any]) -> dict[str, int] | None:
    """`kallsyms_table_census` over a decode's ``symbol_types`` metadata; None without one.

    The one place that spells the ``"symbol_types"`` key a kallsyms decode
    publishes beside ``num_symbols``: the scanner's `ScanResult` metadata and
    the live extraction's carry it alike. An absent or empty mapping is no
    census, so a caller never publishes or measures two zeros.
    """
    symbol_types = metadata.get("symbol_types")
    if not symbol_types:
        return None
    return kallsyms_table_census(symbol_types)


def is_kallsyms_note_symbol(name: str) -> bool:
    """Whether a vmcoreinfo ``SYMBOL()`` name is a kallsyms table."""
    return name.startswith(KALLSYMS_NOTE_PREFIX)


@dataclass(frozen=True)
class TextOnlyView:
    """The decoded instances a ``CONFIG_KALLSYMS_ALL=n`` table would hold.

    `decoded` and `addresses` stay index-aligned. `fallback_used` is True when
    at least one text range had a missing marker and the type-letter rule
    stood in for it.
    """

    decoded: tuple[tuple[str, str], ...]
    addresses: tuple[int, ...]
    fallback_used: bool


def _marker_addresses(
    decoded: Sequence[tuple[str, str]], addresses: Sequence[int]
) -> dict[str, int]:
    """The address of the first non-zero instance of each range marker."""
    found: dict[str, int] = {}
    for (_, name), address in zip(decoded, addresses, strict=False):
        if name in _RANGE_MARKERS and address and name not in found:
            found[name] = address
            if len(found) == len(_RANGE_MARKERS):
                break
    return found


def _is_shadowed_end(address: int, name: str, ends: Mapping[int, str]) -> bool:
    """Whether *name* shares a range end's address without being that marker.

    ``scripts/kallsyms.c`` drops such a symbol because it can move between the
    two link passes; the ``_etext``/``_einittext`` marker itself is kept.
    """
    end = ends.get(address)
    return end is not None and end != name


def _keeps(
    instance: tuple[str, str],
    address: int,
    ranges: Sequence[tuple[int, int]],
    ends: Mapping[int, str],
) -> bool:
    """Whether one decoded instance survives ``CONFIG_KALLSYMS_ALL=n``.

    The letter fallback applies exactly when a range is unreadable. Another
    symbol at ``_etext``/``_einittext``'s address is the kernel's moving-end
    corner case and is dropped.
    """
    sym_type, name = instance
    for start, end in ranges:
        if start <= address <= end:
            break
    else:
        letter_fallback = len(ranges) < len(_TEXT_RANGES)
        if not (letter_fallback and sym_type in _TEXT_TYPE_LETTERS):
            return False
    return not _is_shadowed_end(address, name, ends)


def text_only_view(
    decoded: Sequence[tuple[str, str]], addresses: Sequence[int]
) -> TextOnlyView:
    """Filter a decoded table to what ``CONFIG_KALLSYMS_ALL=n`` would emit.

    Selection is by address against the table's own range markers. When a
    range cannot be read because a marker is missing -- ``_sinittext`` or
    ``_einittext`` usually, ``_stext``/``_etext`` in the worst case -- the
    readable ranges still apply and an instance outside all of them is kept
    only if its letter is one of ``tTwW``; `fallback_used` records that. With
    no readable range at all, the letter rule is therefore the whole filter.

    Instances beyond the end of *addresses*, or at address 0, are dropped:
    `_emit_decoded_symbols` would skip them regardless. The inputs are never
    modified; the view holds new tuples.
    """
    markers = _marker_addresses(decoded, addresses)
    ranges = [
        (markers[start], markers[end])
        for start, end in _TEXT_RANGES
        if start in markers and end in markers
    ]
    ends = {markers[end]: end for _, end in _TEXT_RANGES if end in markers}
    kept_decoded: list[tuple[str, str]] = []
    kept_addresses: list[int] = []
    for instance, address in zip(decoded, addresses, strict=False):
        if address and _keeps(instance, address, ranges, ends):
            kept_decoded.append(instance)
            kept_addresses.append(address)
    return TextOnlyView(
        decoded=tuple(kept_decoded),
        addresses=tuple(kept_addresses),
        fallback_used=len(ranges) < len(_TEXT_RANGES),
    )


def strip_regime_vmcoreinfo_symbols(symbols: Mapping[str, int]) -> dict[str, int]:
    """*symbols* without the ``CONFIG_KALLSYMS``-conditional note lines.

    Returns a new dict; *symbols* is not modified.
    """
    return {
        name: value
        for name, value in symbols.items()
        if not is_kallsyms_note_symbol(name)
    }
