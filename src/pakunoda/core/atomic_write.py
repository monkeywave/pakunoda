"""One temp-file-plus-`os.replace` discipline, stated once.

The temp file lives beside the destination, never in ``/tmp``: `os.replace` is
atomic only within one filesystem, and a donor cache relocated onto another
volume by ``PAKUNODA_CACHE_DIR`` is a supported configuration.

The helper yields a path rather than an open handle so a caller can read the
bytes back (for instance through `core.isf_io.read_isf`, which detects
compression by opening the file) before committing: an exception anywhere in
the block skips the replace and leaves the destination untouched.

`donor_registry.write_manifest` does not use this, because it also keeps a
``.bak`` copy of a store that cannot be rebuilt from its inputs.
"""

from __future__ import annotations

import os
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterator

__all__ = ["atomic_replace"]


@contextmanager
def atomic_replace(destination: Path) -> Iterator[Path]:
    """Yield a temp path beside *destination*, replacing it on a clean exit.

    Write to the yielded path and return normally to commit; on any exception
    the temp file is removed and *destination* is never touched. The parent
    directory is created first. Any `OSError` from that, from `mkstemp` or
    from the replace propagates.

    The `mkstemp` descriptor is closed at once and the caller reopens by name,
    so the block can use any writer. The file keeps `mkstemp`'s 0600 mode.
    """
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=destination.name + ".", suffix=".tmp", dir=destination.parent
    )
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        yield tmp_path
        os.replace(tmp_name, destination)
    finally:
        tmp_path.unlink(missing_ok=True)
