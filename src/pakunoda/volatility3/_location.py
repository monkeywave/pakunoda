"""Turn a Volatility layer ``location`` URL into a local filesystem path.

Shared by both adapter entry points, which each had their own copy of
``dep.location.replace("file://", "")``. That is not URL decoding, and it is
wrong in a way that only shows up on the paths people actually have: Volatility
builds a `FileLayer`'s ``location`` with `pathlib.Path.as_uri`, which
percent-encodes, so a dump at ``/data/my dump.lime`` arrives as
``file:///data/my%20dump.lime``. Stripping the scheme leaves the literal
``%20`` in the path, and the extraction then fails against a file that does not
exist -- with an error naming a path the user can see is nearly right, which is
the worst kind.

Kept out of the `HAS_VOLATILITY` guard in the two adapter modules on purpose:
nothing here needs Volatility, so it stays importable, and therefore testable,
on an installation that does not have it.
"""

from __future__ import annotations

import logging
from pathlib import Path
from urllib.parse import ParseResult, urlparse
from urllib.request import url2pathname

logger = logging.getLogger(__name__)

#: Hosts a ``file://`` URL may name while still denoting a local path. RFC 8089
#: allows the empty host and ``localhost`` for exactly this; anything else names
#: a different machine, and silently reading a same-named local file instead
#: would be worse than declining.
_LOCAL_HOSTS = frozenset({"", "localhost"})


def dump_path_from_location(location: str) -> Path | None:
    """Decode *location* into a local path, or None when it does not name one.

    Returns None rather than guessing for a URL this process cannot open, so a
    caller reports "no dump path" instead of scanning a path assembled from a
    remote URL's text.

    A bare path is passed through **undecoded**, which is the one case where
    decoding would be actively wrong: a real file may legitimately contain a
    literal ``%20`` in its name, and unquoting it would rewrite the caller's
    own argument. A single-letter scheme is treated as a bare path too, because
    that is how `urlparse` reads a Windows drive: ``urlparse(r"C:\\dumps\\x.lime")``
    yields ``scheme='c'``, and rejecting it as an unknown scheme would break
    every absolute Windows path handed in without a scheme.
    """
    parsed = urlparse(location)

    if len(parsed.scheme) <= 1:
        return Path(location)

    if parsed.scheme != "file":
        logger.warning(
            "Layer location %r is not a local file (scheme %r); pakunoda needs a file to scan",
            location,
            parsed.scheme,
        )
        return None

    return _local_file_path(location, parsed)


def _local_file_path(location: str, parsed: ParseResult) -> Path | None:
    """The local path a parsed ``file://`` *location* names, or None for another host."""
    if parsed.netloc not in _LOCAL_HOSTS:
        logger.warning(
            "Layer location %r names host %r, not this machine",
            location,
            parsed.netloc,
        )
        return None

    return Path(url2pathname(parsed.path))
