#!/usr/bin/env python3
"""Load a kernel ``System.map`` as ground truth for symbol comparison.

A ``System.map`` is the linker's own record of where every symbol landed, so it
is the only ground truth available for a kernel whose DWARF is gone.  It is not
an ISF, but the one thing a symbol comparison needs from an ISF is a
``{name: {"address": int}}`` mapping -- which is exactly what
:func:`load_system_map` produces.  That shape feeds
``isf_agreement.compare_symbols`` unchanged, so this module adds a *format*, not
a second comparator.

Whether a shift correction is needed is a fact about the ground truth's
*frame*, not about its file format.  A ``System.map`` is the linker's output and
holds link-time addresses, which is the frame Pakunoda emits, so nothing has to
move; a ``/proc/kallsyms`` capture wears the same three columns but was read out
of a running kernel, so every address in it carries that boot's KASLR shift.
The `shift` keyword exists for the second case and defaults to zero, so a caller
that does not declare a frame gets the link-time reading unchanged.  A shift is
something the caller declares from the ground truth and an architectural
constant, never something this module infers from the addresses it is comparing
against: ``compare_symbols`` still computes a modal delta, and on an undeclared
frame a non-zero mode is a finding to report, never a correction to apply
silently.

Three facts about the format drive the design:

* A line is ``<hex address> <type letter> <name>``.  Only the letters in
  `RELEVANT_TYPE_LETTERS` name storage a profile can be expected to carry.
* One name can appear several times.  File-static symbols legitimately repeat
  across translation units, and the linker keeps them all.  A dict cannot, so
  the *lowest* address wins the canonical mapping and every address is kept
  beside it in `SystemMap.addresses_by_name` -- a reconstruction that resolved
  the name to a later instance is right about the kernel and must not be scored
  wrong by an arbitrary tie-break.
* The map carries absolute (``A``) symbols whose "addresses" are small constants
  -- ``VDSO32_PRELINK`` at ``0x0``, ``VDSO32_sigreturn`` at ``0x400``.  Those
  collide with anything by chance, which is why `SystemMap.text_floor` exists:
  it separates a match that means something from one that does not.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

#: ``nm`` type letters naming storage a reconstructed profile can carry: data
#: (``D``/``d``), BSS (``B``/``b``), read-only data (``R``/``r``), text
#: (``T``/``t``) and absolute (``A``).  Everything else -- weak (``W``), common,
#: indirect, debug -- is excluded, so a profile is never charged for a symbol
#: whose address the map does not really assert.
RELEVANT_TYPE_LETTERS: frozenset[str] = frozenset("DdBbRrTtA")

#: The subset of `RELEVANT_TYPE_LETTERS` that lives in kernel text.  Their lowest
#: address is the floor below which an "exact match" is more plausibly a
#: coincidence than a recovery; see `SystemMap.text_floor`.
TEXT_TYPE_LETTERS: frozenset[str] = frozenset("Tt")


@dataclass(frozen=True)
class SystemMap:
    """A parsed ``System.map``, in the shape a symbol comparison consumes.

    ``symbols`` is deliberately ISF-shaped (``{name: {"address": int}}``) so it
    can be handed to ``isf_agreement.compare_symbols`` with no adapter.  The
    other fields are what that shape cannot carry: the repeated addresses one
    name may have, and the floor that tells a real match from a lucky one.

    ``shift`` records what was subtracted to produce all of the above, so the
    result says which frame it is in rather than leaving a reader to guess from
    the addresses.  Zero -- the default -- means the file was read as it stands.
    """

    path: str
    symbols: dict[str, dict[str, Any]]
    addresses_by_name: dict[str, tuple[int, ...]]
    text_floor: int | None
    total_lines: int
    skipped_lines: int
    filtered_by_type: int
    duplicate_names: int
    type_letter_counts: dict[str, int] = field(default_factory=dict)
    shift: int = 0

    def matches(self, name: str, address: int) -> bool:
        """True when *address* is one of the addresses the map gives *name*.

        Any occurrence counts.  A name the linker emitted three times is three
        correct answers, and picking one of them arbitrarily as "the" answer
        would score a correct reconstruction as wrong.
        """
        return address in self.addresses_by_name.get(name, ())

    def is_above_text_floor(self, name: str) -> bool:
        """True when *name*'s lowest address sits at or above `text_floor`.

        Used to separate signal from coincidence in an exact-match count.  False
        when the map has no text symbols at all, because then there is no floor
        to be above and claiming otherwise would invent a distinction.
        """
        floor = self.text_floor
        addresses = self.addresses_by_name.get(name)
        if floor is None or not addresses:
            return False
        return min(addresses) >= floor


def parse_system_map_line(line: str) -> tuple[int, str, str] | None:
    """Split one ``System.map`` line into ``(address, type_letter, name)``.

    Returns None for a line this loader cannot or should not read: a blank line,
    a malformed one, a non-hex address, a multi-character type field, or a type
    letter outside `RELEVANT_TYPE_LETTERS`.  A caller that needs to tell those
    apart re-checks the parts itself; the count of each is not worth a second
    return channel when :func:`load_system_map` already tallies them.
    """
    parts = line.split()
    if len(parts) < 3:
        return None
    address_text, type_letter, name = parts[0], parts[1], parts[2]
    if len(type_letter) != 1 or type_letter not in RELEVANT_TYPE_LETTERS:
        return None
    try:
        address = int(address_text, 16)
    except ValueError:
        return None
    return address, type_letter, name


def load_system_map(path: Path, *, shift: int = 0) -> SystemMap:
    """Parse the ``System.map`` at *path*, subtracting *shift* from every address.

    Every line is read; nothing is silently discarded without being counted, so
    the artifact can state how much of the file the comparison actually saw.

    *shift* is applied once, here, before ``symbols``, ``addresses_by_name`` and
    ``text_floor`` are derived, so all three are in the same frame by
    construction rather than by three callers remembering to agree.  The default
    of zero is the link-time reading a ``System.map`` already carries.

    The subtraction is unconditional, including on the absolute (``A``) symbols
    this loader admits, whose "addresses" are small constants rather than
    addresses -- shifting one produces a number that is neither.  Those entries
    can only ever lose a match, never manufacture one, so the effect is a
    slightly pessimistic score rather than a wrong one; the alternative, a
    kernel-VA test before subtracting, would import the architecture layer this
    comparison is supposed to grade.  Measured on the corpus, no runtime-frame
    ground truth has any ``A`` entries at all -- the Pixel 7 capture has none,
    and the 14 in the CentOS 7 ``System.map`` are never shifted -- so today the
    case is documented rather than live.
    """
    text = path.read_text(encoding="utf-8", errors="replace")

    addresses: dict[str, list[int]] = {}
    letter_counts: dict[str, int] = {}
    text_floor: int | None = None
    total = 0
    skipped = 0
    filtered = 0

    for line in text.splitlines():
        if not line.strip():
            continue
        total += 1
        parts = line.split()
        parsed = parse_system_map_line(line)
        if parsed is None:
            # A well-formed line rejected only for its type letter is filtered,
            # not malformed, and the two say different things about the file.
            if len(parts) >= 3 and len(parts[1]) == 1:
                filtered += 1
            else:
                skipped += 1
            continue
        address, letter, name = parsed
        address -= shift
        letter_counts[letter] = letter_counts.get(letter, 0) + 1
        addresses.setdefault(name, []).append(address)
        if letter in TEXT_TYPE_LETTERS and (text_floor is None or address < text_floor):
            text_floor = address

    by_name = {name: tuple(sorted(addrs)) for name, addrs in addresses.items()}
    return SystemMap(
        path=str(path),
        symbols={name: {"address": addrs[0]} for name, addrs in by_name.items()},
        addresses_by_name=by_name,
        text_floor=text_floor,
        total_lines=total,
        skipped_lines=skipped,
        filtered_by_type=filtered,
        duplicate_names=sum(1 for addrs in by_name.values() if len(addrs) > 1),
        type_letter_counts=dict(sorted(letter_counts.items())),
        shift=shift,
    )
