"""The one place a file on disk is judged to be an ISF profile, or not.

`sniff` classifies a file from its first few kilobytes, cheaply and without
decoding, so a caller handed a multi-gigabyte capture can route on the answer.
`read_isf` then parses a file the sniff called a profile, and refuses anything
that is not one with a message written for an operator, not a stack trace.

`memory_dump.detect_format` cannot be the discriminator: its `RawFormat` arm is
a catch-all that calls every file a memory dump, an ISF JSON included.

The sniff compares bytes and never decodes. Decoding a memory image raises
`UnicodeDecodeError`, and decoding a fixed-length head can cut a multi-byte
character in half and raise on a good profile.

There are three verdicts, not two: a file that is neither a profile nor a dump
(a `System.map`, a README, a log) is named as such rather than called a raw
memory dump because it failed a JSON test.

The branch is irrevocable: once the sniff says ``"isf"``, a parse failure is
reported as malformed JSON and never retried as a dump. A truncated profile
still opens with ``{``, so that is the right description of it.
"""

from __future__ import annotations

import bz2
import gzip
import json
import lzma
import shlex
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal

from pakunoda.core.constants import (
    ELF_MAGIC,
    ISF_TOP_LEVEL_SECTIONS,
    LIME_MAGIC,
)
from pakunoda.errors import NotAnISFError

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

#: Enough of the head to see past leading whitespace and to give the text test
#: a real sample. One page-ish read, paid once per invocation.
_SNIFF_BYTES = 4096

#: Derived from the int rather than spelled ``b"EMiL"`` so the two forms cannot
#: drift apart if the constant is ever corrected.
_LIME_MAGIC_LE = LIME_MAGIC.to_bytes(4, "little")
_UTF8_BOM = b"\xef\xbb\xbf"

#: Compression magics and the opener that reads each: Volatility 3 ships symbol
#: packs as ``.json.xz``, ``.json.gz`` and ``.json.bz2``, and captures get
#: compressed too. Keyed on the magic, not the suffix, so a mis-named file is
#: still recognised. ``Callable[..., Any]`` because the openers are overloaded
#: on their mode (binary for ``"rb"``, text for ``"rt"``) and both are used.
_COMPRESSORS: tuple[tuple[bytes, Callable[..., Any]], ...] = (
    (b"\xfd7zXZ\x00", lzma.open),
    (b"\x1f\x8b", gzip.open),
    (b"BZh", bz2.open),
)

#: A JSON document opens with one of these. ``[`` is here so that a JSON array
#: reaches `read_isf` and is rejected by name instead of being called a dump.
_JSON_OPENERS = (b"{", b"[")

#: An ISF carries at least *one* of these. Schema 6.2.0 requires all five, but
#: reporting each missing one is `generators.isf_validator`'s job; asking for
#: all five here would make `validate` report the wrong reason.
_ISF_SECTIONS = frozenset(ISF_TOP_LEVEL_SECTIONS)

#: Bytes that may appear in a file we are willing to call text.
_TEXT_BYTES = frozenset(bytes(range(0x20, 0x7F)) + b"\t\n\r\f\v")


#: Which of the three answers each piece of evidence implies. The mapping is
#: the single place the two are tied together, so an `InputSniff` cannot be
#: built claiming a `kind` its `detail` does not support.
_KIND_BY_DETAIL: dict[str, Literal["isf", "dump", "neither"]] = {
    "lime": "dump",
    "elf": "dump",
    "raw": "dump",
    "json": "isf",
    "compressed": "isf",
    "compressed_dump": "neither",
    "empty": "neither",
    "text": "neither",
    "unreadable": "neither",
}


@dataclass(frozen=True)
class InputSniff:
    """What a file looks like, and the evidence behind that.

    Only the evidence (`detail`: a container magic, an opening brace, a file of
    text) is stored; `kind` is derived from it, so the two never disagree. A
    headerless image is ``"raw"``, never a format the sniff cannot prove.
    """

    detail: str

    @property
    def kind(self) -> Literal["isf", "dump", "neither"]:
        """The verdict this evidence implies."""
        return _KIND_BY_DETAIL[self.detail]

    @property
    def description(self) -> str:
        """What this file is, as a predicate completing ``f"{path} is ..."``."""
        return {
            "lime": "a LiME memory dump, not an ISF profile",
            "elf": "an ELF core dump, not an ISF profile",
            "raw": "a memory dump or other binary file, not an ISF profile",
            "compressed_dump": (
                "a compressed memory dump; decompress it first, then run "
                "pakunoda extract on the result"
            ),
            "empty": "an empty file, so there is nothing to read",
            "text": "a text file, not an ISF profile",
            "unreadable": "unreadable",
        }.get(self.detail, "not an ISF profile")

    @property
    def is_actionable(self) -> bool:
        """Whether naming `extract`/`info` would help someone holding this.

        False for an empty or unreadable file and for a compressed dump, whose
        description already says to decompress it.
        """
        return self.detail not in ("empty", "unreadable", "compressed_dump")


def _read_head(path: Path) -> bytes:
    """The first `_SNIFF_BYTES` of *path*, exactly as they are on disk."""
    with path.open("rb") as f:
        return f.read(_SNIFF_BYTES)


def _compressor(head: bytes) -> Callable[..., Any] | None:
    """The opener for *head*'s compression, or None if it is not compressed."""
    for magic, opener in _COMPRESSORS:
        if head.startswith(magic):
            return opener
    return None


def _sniff_compressed(path: Path, opener: Callable[..., Any]) -> InputSniff:
    """Classify a compressed file by what its decompressed head turns out to be.

    A decompressed LiME or ELF magic makes it a compressed dump, so it is never
    pushed through `read_isf`'s UTF-8 reader. A stream that will not decompress
    stays a profile: a truncated ``.json.xz`` is a damaged profile, and being
    unable to look inside is no evidence of a dump.
    """
    try:
        with opener(path, "rb") as z:
            head = z.read(_SNIFF_BYTES)
    except (OSError, EOFError, lzma.LZMAError):
        return InputSniff("compressed")
    if head[:4] in (_LIME_MAGIC_LE, ELF_MAGIC):
        return InputSniff("compressed_dump")
    return InputSniff("compressed")


def _opens_a_json_document(head: bytes) -> bool:
    """Whether *head* begins a JSON document, BOM and indentation allowed."""
    body = head.removeprefix(_UTF8_BOM).lstrip(b" \t\r\n\f\v")
    return body.startswith(_JSON_OPENERS)


def _looks_like_text(head: bytes) -> bool:
    """Whether *head* is plausibly a text file rather than binary.

    A NUL settles it: no text format this tool is handed contains one, and page
    zero of a real capture is either zeros or binary firmware tables, so a raw
    image never passes. The 95 % floor tolerates a stray high byte in an
    otherwise-textual file (a UTF-8 name in a `System.map` comment).
    """
    if not head or b"\x00" in head:
        return False
    printable = sum(1 for b in head if b in _TEXT_BYTES)
    return printable / len(head) >= 0.95


def sniff(path: Path) -> InputSniff:
    """Classify *path* as an ISF profile, a memory dump, or neither.

    One head read, no decoding. Rungs run in order of evidence strength: a
    container magic, then a compression magic, then `_sniff_uncompressed`.
    ``"isf"`` is a routing decision, not a promise the file parses; that is
    `read_isf`'s job.
    """
    try:
        head = _read_head(path)
    except OSError:
        return InputSniff("unreadable")
    if not head:
        return InputSniff("empty")
    if head[:4] == _LIME_MAGIC_LE:
        return InputSniff("lime")
    if head[:4] == ELF_MAGIC:
        return InputSniff("elf")
    opener = _compressor(head)
    if opener is not None:
        # Terminal: the remaining rungs test uncompressed bytes.
        return _sniff_compressed(path, opener)
    return _sniff_uncompressed(head)


def _sniff_uncompressed(head: bytes) -> InputSniff:
    """The last three `sniff` rungs, for a head with no container magic.

    JSON opener first, then the text test that keeps a `System.map` from being
    called a memory image; whatever is left is binary without a magic, which is
    exactly what a headerless raw dump is.
    """
    if _opens_a_json_document(head):
        return InputSniff("json")
    if _looks_like_text(head):
        return InputSniff("text")
    return InputSniff("raw")


#: The suffixes Volatility 3 scans for under ``-s``, verbatim from its
#: ``framework/constants/__init__.py`` ``ISF_EXTENSIONS``. Any other file in a
#: symbols directory is silently ignored.
VOL3_ISF_SUFFIXES: tuple[str, ...] = (".json", ".json.xz", ".json.gz", ".json.bz2")


def vol3_discovery_problem(path: Path) -> str | None:
    """Why Volatility 3 will not load *path* from a ``-s`` directory, or None.

    Two failures are told apart: a suffix Vol3 does not scan for (the file is
    invisible), and a compressed suffix it does scan for (Pakunoda writes plain
    JSON, so the file is found and then fails to open). The message is meant
    to be printed verbatim and names the fix.
    """
    name = path.name
    if name.endswith(".json"):
        return None
    if name.endswith(VOL3_ISF_SUFFIXES):
        return (
            f"Volatility 3 will find {name} and then fail to open it: the "
            f"suffix claims compression and Pakunoda writes plain JSON. "
            f"Rename it to end in .json."
        )
    scanned = ", ".join(VOL3_ISF_SUFFIXES)
    return (
        f"Volatility 3 will not see {name}: it scans a -s directory for "
        f"{scanned} and nothing else. Rename it to end in .json."
    )


def read_isf(path: Path) -> dict[str, Any]:
    """Parse *path* as a Volatility 3 ISF profile.

    Accepts plain JSON and xz, gzip or bzip2 compression, detected by magic.
    Raises `errors.NotAnISFError` for binary, malformed or damaged input, a
    JSON array, and an object that is not a profile, with a message meant to
    be printed verbatim.
    """
    try:
        loaded = _parse_json(path)
    except (json.JSONDecodeError, UnicodeDecodeError, lzma.LZMAError, OSError, EOFError) as e:
        # `gzip` and `bz2` raise `OSError` and `EOFError` for a damaged stream;
        # only `lzma` has an error type of its own.
        raise NotAnISFError(_refuse_on_parse(path, str(e))) from e
    return _require_isf_object(path, loaded)


def _require_isf_object(path: Path, loaded: Any) -> dict[str, Any]:
    """Return parsed JSON *loaded* if it is an ISF-shaped object, else refuse.

    Raises `errors.NotAnISFError` for a non-object top level and for an object
    carrying none of the ISF sections, with `read_isf`'s verbatim messages.
    """
    if not isinstance(loaded, dict):
        raise NotAnISFError(
            _refuse_on_parse(
                path,
                f"the top level is a JSON {type(loaded).__name__}, not an object",
            )
        )
    if not _ISF_SECTIONS & loaded.keys():
        raise NotAnISFError(
            _refuse_on_parse(
                path,
                "it is valid JSON but carries none of the sections an ISF has "
                "(metadata, base_types, user_types, enums, symbols)",
            )
        )
    return loaded


def _parse_json(path: Path) -> Any:
    """Load JSON from *path*, decompressing by magic (xz, gzip or bzip2).

    Always ``utf-8-sig``: an explicit encoding keeps the parse independent of
    the locale, and the ``-sig`` half strips the byte-order mark that `sniff`
    already looks past. On a file without a BOM it is plain UTF-8.
    """
    opener = _compressor(_read_head(path))
    if opener is not None:
        with opener(path, "rt", encoding="utf-8-sig") as z:
            return json.load(z)
    with path.open(encoding="utf-8-sig") as f:
        return json.load(f)


def refuse_on_sniff(path: Path, verdict: InputSniff) -> str:
    """Refuse *path* on the sniff alone, for a caller that takes only profiles.

    Used where the verdict already settles it (`validate` handed a memory
    dump), so the operator is told what the file *is* instead of a decoder
    error.
    """
    return _refusal_text(path, verdict.description, actionable=verdict.is_actionable)


def _refusal_text(path: Path, predicate: str, *, actionable: bool = True) -> str:
    """The one refusal template. *predicate* completes "<path> is ___"."""
    if not actionable:
        return f"{path} is {predicate}."
    return f"{path} is {predicate}.\n{_ways_out(path)}"


def _ways_out(path: Path) -> str:
    """The two commands that do take this file, shell-quoted for pasting."""
    quoted = shlex.quote(str(path))
    return (
        f"To build a profile from a memory dump:\n"
        f"    pakunoda extract {quoted}\n"
        f"To summarise a dump without extracting:\n"
        f"    pakunoda info {quoted}"
    )


def _refuse_on_parse(path: Path, detail: str) -> str:
    """The refusal for a file that reached the parser and failed there.

    Always lists the commands that do take the file: a decode error alone does
    not tell the operator they meant a different command.
    """
    return _refusal_text(path, f"not an ISF profile: {detail}")
