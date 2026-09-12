"""One temp-file-plus-`os.replace` discipline, stated once.

Three writers in this package independently grew the same six steps -- mkdir
the parent, `mkstemp` **in that same directory**, write, `os.replace`, unlink
on failure -- and `donor_index.write_index`'s docstring said outright that it
was copied from `donor_registry.write_manifest`. Three copies of one rule is
three chances to get it subtly different, and they already had: one serialised
before `mkstemp` and one into the open handle, one unwound with
``except BaseException`` and one with ``finally``.

**Why the temp file lives beside the destination and not in ``/tmp``.**
`os.replace` is atomic only within one filesystem; across a device boundary it
is a copy, and a reader can see half a file. A donor cache relocated onto
another volume by ``PAKUNODA_CACHE_DIR`` is exactly the configuration where a
``/tmp`` temp file would start failing, and it is a configuration the tool
documents and expects. Same directory, always.

**Why ``finally`` and not ``except BaseException``.** Both unlink the temp
file on the way out; only ``finally`` also covers the paths an ``except``
clause never sees, and after a successful `os.replace` the temp name is gone
so the unlink is a no-op. One statement, every exit.

**Why a path rather than an open handle.** The fetch path has to read the
bytes *back* through `core.isf_io.read_isf` -- which detects compression by
opening the file -- before it will let them into the cache, and it has to do
that while the payload is still discardable. Yielding the path is what makes
"verify, then commit" expressible: an exception anywhere in the block skips
the replace and the destination is untouched.

`donor_registry.write_manifest` deliberately does **not** use this. It keeps a
``.bak`` copy the other two have no use for -- the manifest holds rows an
operator can only rebuild by re-registering every donor by hand, whereas both
files written through here are reproducible from their inputs -- and rewriting
it is a change to a store, not a tidy-up of a helper.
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

    Write to the yielded path, read it back if that is the check you need, and
    return normally to commit. Raise -- or let anything raise -- and the temp
    file is removed with *destination* never touched.

    The parent directory is created first, so a caller writing into a fresh
    cache does not have to. Any `OSError` from that, from `mkstemp`, or from
    the replace itself propagates: this helper reports a filesystem that will
    not cooperate, it does not decide what that means.

    The descriptor `mkstemp` hands back is closed immediately and the caller
    reopens by name. That costs one `open` and buys a block body that can use
    whatever writer it likes -- `gzip.GzipFile`, `Path.write_bytes`, a reader
    -- without the helper having to know. The file keeps `mkstemp`'s 0600
    until the replace, because reopening an existing file for writing does not
    change its mode.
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
