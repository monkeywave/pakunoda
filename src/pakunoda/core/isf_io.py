"""The one place a file on disk is judged to be an ISF profile, or not.

Two questions live here, deliberately separate. `sniff` asks *what kind of
thing is this file* from its first few kilobytes, cheaply and without decoding,
so a caller handed a multi-gigabyte capture can route on the answer. `read_isf`
then parses a file the sniff called a profile, and refuses everything that is
not one with a message written for an operator rather than a stack trace.

**Why this is not `memory_dump.detect_format`.** That function answers "which
container is this?", and its `RawFormat` arm is a catch-all, so it says "memory
dump" for every file it is given -- an ISF JSON included. It cannot be the
discriminator; it is only useful once the discriminator has decided.

**Why the sniff compares bytes and never decodes.** Pushing a memory image
through Python's UTF-8 decoder is how `cli.info` used to fail: `json.load` on a
LiME capture raised `UnicodeDecodeError` at the first byte of the segment
header. Decoding a *fixed-length* head has the mirror-image bug -- the window
can cut a multi-byte character in half and raise on a perfectly good profile,
which a naive handler would then read as "not JSON, so a memory dump". Byte
comparisons have neither failure.

**Why there are three verdicts and not two.** A file that is neither a profile
nor a dump -- a `System.map`, a README, a log -- must be named as such. This
corpus is full of them, and calling one a "raw memory dump" because it fails a
JSON test would be a confidently wrong answer, which costs an operator more
than an honest refusal. That is what `NEITHER` is for.

The branch is irrevocable by design: once the sniff says `ISF`, a parse failure
is reported as a parse failure and never retried as a dump. A truncated profile
still opens with ``{``, so it lands here and is described as malformed JSON --
which is what it is -- instead of being relabelled a memory image.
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

#: Compression magics and the opener that reads each. All three appear in the
#: wild: Volatility 3 ships symbol packs as ``.json.xz``, ``.json.gz`` and
#: ``.json.bz2``, and an operator moving a multi-gigabyte capture between
#: machines compresses it too. Keyed on the magic rather than the suffix
#: because a mis-named file is exactly the case that used to fail silently.
#:
#: ``Callable[..., Any]`` rather than a precise return type because all three
#: openers are overloaded on their mode -- they hand back a binary stream for
#: ``"rb"`` and a text one for ``"rt"``, and both are used here.
_COMPRESSORS: tuple[tuple[bytes, Callable[..., Any]], ...] = (
    (b"\xfd7zXZ\x00", lzma.open),
    (b"\x1f\x8b", gzip.open),
    (b"BZh", bz2.open),
)

#: A JSON document opens with one of these. ``[`` is here because a JSON array
#: must reach `read_isf` to be rejected *by name* -- it is the input that used
#: to crash with ``'list' object has no attribute 'get'``, and routing it to
#: the dump branch instead would trade one wrong answer for another.
_JSON_OPENERS = (b"{", b"[")

#: An ISF carries at least *one* of these. Schema 6.2.0 requires all five, and
#: `generators.isf_validator` is what reports each missing one; asking for all
#: five here would quietly take that job away and make `validate` report the
#: wrong reason. Shared with the validator so the two cannot disagree about
#: what an ISF's sections are.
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

    Only the evidence is stored. `detail` is what the rungs actually establish
    -- a container magic, an opening brace, a file of text -- and `kind` is the
    verdict it implies, so deriving the second from the first is what stops the
    pair from ever disagreeing.

    The evidence never guesses: a headerless image is ``"raw"``, not a format
    the sniff cannot prove.
    """

    detail: str

    @property
    def kind(self) -> Literal["isf", "dump", "neither"]:
        """The verdict this evidence implies."""
        return _KIND_BY_DETAIL[self.detail]

    @property
    def description(self) -> str:
        """A complete predicate: what this file is, said to an operator.

        Self-contained rather than a bare noun, so a caller composes the
        message as ``f"{path} is {description}."`` and never has to append a
        clause that turns into a double negative on some of the branches.
        """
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

        False where those two commands cannot help: an empty or unreadable
        file, and a compressed dump, whose own description already says to
        decompress it. Printing commands that cannot work is noise on top of
        a refusal.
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

    A compressed *dump* has to be named as one. Routing every compressed file
    to the profile branch showed an operator holding a ``dump.lime.xz`` the
    exact decoder error -- "can't decode byte 0xff in position 16" -- that this
    module exists to stop showing, because `read_isf` then pushed a memory
    image through a UTF-8 reader.

    A stream that will not decompress stays a *profile*, which is the case the
    xz rung was made terminal for: a truncated ``.json.xz`` must be reported as
    a damaged profile, not relabelled a raw memory image. Being unable to look
    inside is not evidence that what is inside is a dump.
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

    One head read, no decoding, so a caller holding a 3 GB capture pays
    nothing. Rung order is evidence strength: a container magic is proof and
    wins outright; xz next, for the reason given inline; then the JSON opener;
    then the text test, which is what keeps a `System.map` from being called a
    memory image. Anything left is binary without a magic, which is exactly
    what a headerless raw dump is.

    A verdict of ``"isf"`` is a routing decision, not a promise the file
    parses. `read_isf` is what establishes that, and it is never second-guessed
    afterwards -- see the module docstring on why the branch is irrevocable.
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
        # Terminal either way: a compressed file is never handed to the plain
        # rungs below, whose tests are all about uncompressed bytes. Which of
        # the two compressed answers it gets is `_sniff_compressed`'s job.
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


#: The suffixes Volatility 3 will scan for under ``-s``, verbatim from its
#: ``framework/constants/__init__.py`` ``ISF_EXTENSIONS``. A file under a
#: symbols directory whose name ends in none of these is not "not loaded" --
#: it is never looked at, and the failure is silent.
VOL3_ISF_SUFFIXES: tuple[str, ...] = (".json", ".json.xz", ".json.gz", ".json.bz2")


def vol3_discovery_problem(path: Path) -> str | None:
    """Why Volatility 3 will not load *path* from a ``-s`` directory, or None.

    Two different failures, and telling them apart is the point. A name Vol3
    does not scan for is invisible: it reports no profile at all and says
    nothing about the file. A name it *does* scan for but cannot decompress is
    the more confusing one, because Pakunoda writes uncompressed JSON, so a
    ``.json.xz`` written by ``-o`` is found and then fails to open. A plain
    "wrong extension" test would call that second case fine.

    A message meant to be printed verbatim, so it names the fix.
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

    Accepts plain ``.json`` and the three compressed spellings Volatility 3's
    symbol packs and this project's donor cache use -- ``.json.xz``,
    ``.json.gz`` and ``.json.bz2`` -- detected by magic, not by suffix.

    Raises `errors.NotAnISFError` for every way this can go wrong -- binary
    input, malformed JSON, a JSON array, a JSON object that is not a profile --
    with a message meant to be printed verbatim. The `UnicodeDecodeError` arm
    is the one that was missing: it, like `json.JSONDecodeError`, subclasses
    `ValueError`, and catching neither is what turned `pakunoda info <a dump>`
    into a traceback. Both are spelled out rather than caught as `ValueError`,
    which is broad enough to swallow a genuine bug in this function.
    """
    try:
        loaded = _parse_json(path)
    except (json.JSONDecodeError, UnicodeDecodeError, lzma.LZMAError, OSError, EOFError) as e:
        # `gzip` and `bz2` raise `OSError` and `EOFError` for a damaged stream;
        # only `lzma` has an error type of its own, which is why it is the one
        # named here alongside the two builtins.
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
    """Load JSON from *path*, decompressing when the file is xz.

    Sniffs the magic rather than trusting the suffix, for the reason
    `_read_head` gives.

    Always ``utf-8-sig``, for two reasons. The old ``open(path)`` used the
    locale's default encoding, so the same profile could parse on one machine
    and fail on another. And the ``-sig`` half strips a leading byte-order mark
    if one is there: `sniff` already looks past a BOM, so without this a
    BOM-prefixed profile would be routed here and then rejected as malformed.
    On a file without a BOM it is plain UTF-8.
    """
    opener = _compressor(_read_head(path))
    if opener is not None:
        with opener(path, "rt", encoding="utf-8-sig") as z:
            return json.load(z)
    with path.open(encoding="utf-8-sig") as f:
        return json.load(f)


def refuse_on_sniff(path: Path, verdict: InputSniff) -> str:
    """Refuse *path* on the sniff alone, for a caller that takes only profiles.

    Used where the verdict already settles it -- `validate` handed a memory
    dump -- so the operator is told what the file *is* rather than shown the
    decoder error that reading it as JSON happens to produce. "cannot decode
    byte 0xff at position 16" is true and useless; "is a LiME memory dump" is
    what tells someone which command they meant.
    """
    return _refusal_text(path, verdict.description, actionable=verdict.is_actionable)


def _refusal_text(path: Path, predicate: str, *, actionable: bool = True) -> str:
    """The one refusal template. *predicate* completes "<path> is ___"."""
    if not actionable:
        return f"{path} is {predicate}."
    return f"{path} is {predicate}.\n{_ways_out(path)}"


def _ways_out(path: Path) -> str:
    """The two commands that do take this file, ready to paste.

    Shell-quoted because these lines exist to be pasted and this corpus is full
    of paths with spaces in them -- the same reason `cli._echo_vol3_hint`
    quotes its suggestions.
    """
    quoted = shlex.quote(str(path))
    return (
        f"To build a profile from a memory dump:\n"
        f"    pakunoda extract {quoted}\n"
        f"To summarise a dump without extracting:\n"
        f"    pakunoda info {quoted}"
    )


def _refuse_on_parse(path: Path, detail: str) -> str:
    """The refusal for a file that reached the parser and failed there.

    The way-out lines are unconditional here, and they are the whole point. A
    `UnicodeDecodeError` tells you a byte was wrong; it does not tell you that
    you meant to run a different command.
    """
    return _refusal_text(path, f"not an ISF profile: {detail}")
