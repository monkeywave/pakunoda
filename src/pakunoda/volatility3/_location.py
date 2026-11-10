"""Turn a Volatility layer ``location`` URL into a local filesystem path.

Shared by both adapter entry points. Volatility builds a `FileLayer`'s
``location`` with `pathlib.Path.as_uri`, which percent-encodes, so a dump at
``/data/my dump.lime`` arrives as ``file:///data/my%20dump.lime``; stripping
the scheme is not enough, the path must be URL-decoded.

Nothing here needs Volatility, so it lives outside the `HAS_VOLATILITY` guard
and stays importable and testable without it.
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

    None for a non-``file`` scheme or a remote host. A bare path is passed
    through undecoded, since a real file name may contain a literal ``%20``.
    A single-letter scheme is a Windows drive (``urlparse`` reads ``C:`` as
    ``scheme='c'``) and is treated as a bare path too.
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
