"""Locate the kallsyms tables from the running kernel's vmcoreinfo note.

Since Linux 6.0 (5fd8fea935a10, "vmcoreinfo: include kallsyms symbols") the
note prints ``SYMBOL()`` lines for every table the kallsyms decode needs --
``kallsyms_names``, ``kallsyms_num_syms`` (re-added by f09bddbd86619),
``kallsyms_token_table``, ``kallsyms_token_index`` and the address array,
``kallsyms_offsets`` (+ ``kallsyms_relative_base`` until 7.0) or the absolute
``kallsyms_addresses``. drgn locates the tables through these alone; this
module supplies the same idea to `KallsymsScanner` as a fast path ahead of its
memory-wide search.

Only the *location* comes from here. The decode itself is the scanner's
existing one, unchanged, fed the token table this module points it at; what
this module adds is the evidence a note-directed table must also satisfy before
it may stand in for the search:

* every ``kallsyms_*`` table the decode published must sit exactly where the
  note says it does (`anchor_disagreement`), and
* the decoded ``_stext`` must equal the note's ``SYMBOL(_stext)`` once both are
  in one frame (`stext_disagreement`) -- drgn's own discriminator.

Every function returns a refusal *reason* rather than raising, because each
refusal simply hands the scan back to the search it was trying to skip.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.core.translate import published_image_delta

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.vmcoreinfo import RunningKernelNote

#: `ScanResult.metadata` key recording which path produced a kallsyms table.
#: The name contains "provenance" on purpose: it is bookkeeping, and the
#: non-regression guard ignores keys so named.
TABLE_PROVENANCE_KEY = "kallsyms_table_provenance"

#: The two values `TABLE_PROVENANCE_KEY`'s ``path`` field takes.
PATH_VMCOREINFO_DIRECTED = "vmcoreinfo_directed"
PATH_SCAN = "scan"

#: Prefix shared by every kallsyms table the note can name.
_KALLSYMS_PREFIX = "kallsyms_"

#: The two tables the directed decode is started from; without both the note
#: cannot direct anything.
_TOKEN_TABLE = "kallsyms_token_table"
_TOKEN_INDEX = "kallsyms_token_index"

#: The symbol whose decoded address must match the note's.
_STEXT = "_stext"


@dataclass(frozen=True)
class NoteTableLocation:
    """Physical offsets of the kallsyms tables the note names.

    `expected_phys` holds every ``kallsyms_*`` symbol the note printed,
    translated, so the decode's own `TableAnchors` can be compared against it.
    """

    token_table: int
    token_index: int
    expected_phys: Mapping[str, int]


def locate_tables_from_note(
    note: RunningKernelNote, arch: ArchDefinition
) -> NoteTableLocation | str:
    """The note's kallsyms tables in physical offsets, or why it cannot say.

    The image delta is the one the architecture reads out of the note's own
    ``NUMBER()`` lines (`published_image_delta`): ``phys_base`` on x86_64,
    ``kimage_voffset`` on AArch64. Both describe where the kernel actually
    ran, which is the frame ``SYMBOL()`` is printed in.
    """
    delta = published_image_delta(arch, note)
    if delta is None:
        return "note states no kernel-image delta"
    expected = {
        name: va - delta
        for name, va in note.symbols.items()
        if name.startswith(_KALLSYMS_PREFIX)
    }
    if _TOKEN_TABLE not in expected or _TOKEN_INDEX not in expected:
        return "note lacks SYMBOL(kallsyms_token_table/kallsyms_token_index)"
    if any(phys < 0 for phys in expected.values()):
        return "note-derived kallsyms offset below physical zero"
    return NoteTableLocation(
        token_table=expected[_TOKEN_TABLE],
        token_index=expected[_TOKEN_INDEX],
        expected_phys=expected,
    )


def anchor_disagreement(
    expected_phys: Mapping[str, int], published_phys: Mapping[str, int]
) -> str | None:
    """Why the decoded table is not where the note says, or None.

    Compared over every name both sides state. A name the decode did not
    publish is not a contradiction -- the decode simply did not measure it --
    but every name it did measure must land exactly.
    """
    for name in sorted(expected_phys.keys() & published_phys.keys()):
        if expected_phys[name] != published_phys[name]:
            return (
                f"{name} decoded at {published_phys[name]:#x}, "
                f"note says {expected_phys[name]:#x}"
            )
    return None


def stext_disagreement(
    note: RunningKernelNote, symbols: Mapping[str, int], frame: str | None
) -> str | None:
    """Why the decoded ``_stext`` is not the note's, or None when it is.

    A runtime-frame table must match the note directly; a link-frame table
    (Linux 7.0's self-relative shape) must match once the note's own
    ``KERNELOFFSET`` is added back. Any other frame cannot be compared.
    """
    stated = note.symbols.get(_STEXT)
    if stated is None:
        return "note lacks SYMBOL(_stext)"
    decoded = symbols.get(_STEXT)
    if decoded is None:
        return "decoded table lacks _stext"
    shift = _frame_shift(note, frame)
    if shift is None:
        return f"cannot compare _stext in frame {frame!r}"
    if decoded + shift != stated:
        return f"decoded _stext {decoded + shift:#x} != note _stext {stated:#x}"
    return None


def _frame_shift(note: RunningKernelNote, frame: str | None) -> int | None:
    """What to add to a decoded address to reach the note's runtime frame."""
    if frame == "runtime":
        return 0
    if frame == "link":
        return note.kernel_offset
    return None


def provenance(path: str, refusal: str | None) -> dict[str, str | None]:
    """The `TABLE_PROVENANCE_KEY` value: which path, and why not the other."""
    return {"path": path, "directed_refusal": refusal}
