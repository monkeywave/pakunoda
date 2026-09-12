#!/usr/bin/env python3
"""Regenerate the bundled donor index from Abyss-W4tcher/volatility3-symbols.

Two network calls, both stdlib ``urllib``:

1. ``banners/banners.json`` -- every donor banner upstream holds, base64-keyed,
   each mapped to a one-element list holding its payload URL. Only the
   ``"linux"`` half is used; the ``"mac"`` half is discarded there rather than
   filtered downstream, so nothing later has to know it existed.
2. The git trees API with ``recursive=1`` -- one request returning all 21,054
   entries in about ten seconds, from which the ``(blob_sha1, size)`` of every
   ``.json.xz`` is taken. Pinning those two facts in the wheel is what lets a
   later download be *verified* rather than trusted from the wire.

**The whole read-and-convert sequence is the packaged one.**
`pakunoda.donor_index.build_catalogue` performs both downloads, the
conversion, the census and the collision refusal, and ``pakunoda donor sync``
calls the same function. This script kept its own copies of the downloads
until they had measurably drifted: the packaged pair type-check the JSON
document and translate every network failure into `DonorIndexError`, and these
did neither -- so the ``except DonorIndexError`` below caught nothing an
unreachable host could raise, and the operator got a traceback where this
docstring promises a refusal. The five steps around the conversion drifted the
same way, most consequentially the ``isf_path`` collision check, which lived
only here while ``donor sync`` wrote a cache catalogue -- one that *wins* over
the bundled copy -- with no equivalent. A catalogue whose two writers disagree
about what ``arch`` or ``isf_path`` mean is worse than no catalogue, and the
same goes for what counts as a failure.

Every anomaly fails the run: a banner that will not base64-decode, a banner with
no ``Linux version`` token, a banner mapping to more than one URL, a path whose
architecture segment the registry does not recognise, a path with no matching
tree blob, a truncated tree response, or an ``isf_path`` shared by two rows. The
first six were measured to occur zero times, so any of them means upstream
changed shape -- and a partial index is worse than a failed run, because it
looks like a working one.

Usage:
    python experiments/build_donor_index.py
    python experiments/build_donor_index.py --dry-run
    python experiments/build_donor_index.py --output /tmp/donor_index.json.gz --ref master
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

# ---------------------------------------------------------------------------
# Path setup for importing from src/
# ---------------------------------------------------------------------------

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from pakunoda.donor_index import (  # noqa: E402
    REPO_REF,
    CollidingIndexError,
    DonorIndexError,
    build_catalogue,
    index_document,
    write_index,
)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: Where the catalogue that ships *inside the wheel* is written, so the
#: no-argument invocation is the one that updates what users get.
#:
#: ``.json.gz`` and not ``.json.xz`` for a packaging reason that is invisible
#: until the wheel is built, and that `pakunoda.donor_index.BUNDLED_INDEX_PATH`
#: records in full: ``.gitignore`` carries a bare ``.xz`` and ``*.xz``,
#: hatchling drops gitignored files, and an ``.xz`` catalogue would silently not
#: be in the wheel at all. Changing this suffix is therefore not a compression
#: choice; verify any move with ``git check-ignore -v``.
#:
#: Resolved from ``__file__`` rather than from the working directory, because a
#: relative default would write a second catalogue wherever the operator
#: happened to be standing and leave the shipped one untouched -- a run that
#: looks like it worked and changes nothing.
DEFAULT_OUTPUT = Path(__file__).resolve().parent.parent / "src/pakunoda/vendor/donor_index.json.gz"


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """The four options, with ``--ref`` defaulting to the branch that exists.

    ``--dry-run`` fetches and converts and writes nothing, which is how the
    census is read without touching the shipped catalogue -- the useful
    rehearsal, since every failure this script has is raised during conversion
    and not during the write.
    """
    parser = argparse.ArgumentParser(
        description="Build the bundled donor index from the upstream symbol repository.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help=f"Output gzipped index path (default: {DEFAULT_OUTPUT})",
    )
    parser.add_argument(
        "--ref",
        type=str,
        default=REPO_REF,
        help=f"Repository ref to index (default: {REPO_REF}; there is no 'main' branch)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Fetch and convert, report the census, write nothing",
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable debug logging",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    """Fetch both documents, convert, report, refuse or write.

    The ref reaches three places and must reach all three: the tree listing the
    blob hashes come from, the raw-content root the banners are read from, and
    the envelope `index_document` writes. A catalogue built against one ref
    whose envelope names another would send `donor_index.upstream_url_for` to
    the wrong bytes, and the hash check would then refuse every download for
    what looks like a network fault. `build_catalogue` derives the base from
    the ref and hands both back, so the three can no longer disagree.

    Exits 1 on any `DonorIndexError` and on a colliding ``isf_path``, printing
    the reason to stderr; the census is printed first either way. That is what
    `CollidingIndexError` carries its census for -- the refusal happens inside
    `build_catalogue` now, and an operator who cannot see the numbers beside it
    cannot tell a two-row collision from a corrupt corpus.
    """
    args = parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)s: %(message)s",
    )

    try:
        catalogue = build_catalogue(ref=args.ref)
    except CollidingIndexError as exc:
        print(exc.census)
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)
    except DonorIndexError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)

    print(catalogue.census)

    if args.dry_run:
        print("--dry-run: nothing written")
        return

    output_path: Path = args.output.expanduser()
    write_index(
        output_path,
        index_document(
            catalogue.rows, ref=catalogue.ref, raw_base=catalogue.raw_base
        ),
    )
    print(f"Index written to {output_path} ({output_path.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
