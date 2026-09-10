"""Register a donor profile in the ISF cache manifest `profile_selector` reads.

The donor corpus is built offline. `experiments/harvest_profiles.py` runs
``dwarf2json`` over 8,588 Debian/Ubuntu/CentOS packages and
``experiments/merge_arm64_manifest.py`` appends the 168 ARM64 rows, and between
them they wrote every row the selector has ever seen. Neither can register a
Volatility 2 ``module.dwarf``: ``dwarf2json`` reads DWARF *sections* out of an
ELF file and a ``module.dwarf`` is ``dwarfdump`` **text**, which is the whole
reason `generators.dwarfdump_isf` exists.

This module is the manifest half of closing that gap -- the conversion half is
`generators.dwarfdump_isf`, and `cli.register_donor` is what joins them. It
lives in ``src`` rather than in ``experiments`` for two reasons. The first is
reach: the operator with the ``module.dwarf`` is holding a memory image of an
unknown kernel, not a harvest checkout, so the entry point has to be the
installed command. The second is the cache root. `profile_selector` resolves
``PAKUNODA_CACHE_DIR`` once at import and both experiment scripts hardcode
``~/.cache/pakunoda`` instead, so a relocated cache and a harvester-written
manifest silently name different files. Importing `PROFILE_MANIFEST_PATH` from
the selector -- rather than rebuilding the path -- is what makes this tool and
its only reader agree by construction.

**Nothing here runs at extract time.** Registering a donor is a harvest-time
act with a durable side effect on a shared cache, and the pipeline must not
acquire one: a run that rewrote the manifest it was about to read would make
its own result depend on how many times it had been run before.

The write discipline is `experiments/merge_arm64_manifest.py`'s, copied
deliberately rather than imported: that script sits outside the package, so
importing it from ``src`` would invert the dependency. (Corrected: an earlier
version of this note called it "a standalone stdlib tool", which is wrong --
it reaches *into* the package for `arch.registry.canonical_arch_name` behind a
``sys.path`` hack. The direction of the arrow is the argument, not the
dependency count, and that half stands.) The five overlapping helpers are also
not merely restated here -- each differs where it matters, most sharply in
`load_manifest`, which returns `empty_manifest` for a missing file where the
script raises. Unifying them needs a public ``refresh_derived_figures`` and
would delete measured history from that script's docstrings, so it is a design
change and not a tidy-up. Dedup is by
``filename`` with first-wins, so a second run is a no-op; the write goes
through a same-directory temp file and ``os.replace``, so a concurrent selector
never observes half a manifest; and ``subsets["full"]`` is re-extended while
``tiny`` and ``medium`` are left alone, because those two are curated samples of
the original corpus and re-drawing them would silently change what every
subset-driven experiment measures.
"""

from __future__ import annotations

import json
import logging
import os
import tempfile
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pakunoda.arch.registry import canonical_arch_name
from pakunoda.errors import PakunodaError
from pakunoda.profile_selector import distro_from_banner, normalise_banner

logger = logging.getLogger(__name__)

__all__ = [
    "DONOR_ROW_KEYS",
    "AppendOutcome",
    "DonorRegistryError",
    "append_donor",
    "build_donor_row",
    "empty_manifest",
    "load_manifest",
    "write_manifest",
]

#: The keys a row needs before `profile_selector` can rank, gate and load it.
#:
#: ``kernel_version`` is the selector's only unconditional drop; ``filename``
#: and ``isf_path`` name the file; ``arch`` drives `_arch_compatible`, which is
#: **permissive** on a row whose architecture it cannot read, so an undeclared
#: 4-byte-pointer donor is offered to an x86_64 dump; and ``banner`` plus
#: ``distro`` are what the tiers rank on -- tier T0 compares normalised banners
#: for equality and is the only tier that identifies a build uniquely.
#:
#: Matched to `tests/unit/test_i386_donor_manifest.py`'s ``REQUIRED_ROW_KEYS``,
#: which pins the same six against the selector's own readers.
DONOR_ROW_KEYS: tuple[str, ...] = (
    "banner",
    "kernel_version",
    "arch",
    "isf_path",
    "filename",
    "distro",
)


class DonorRegistryError(PakunodaError):
    """A manifest that cannot be read, or a row that must not be written."""


@dataclass(frozen=True)
class AppendOutcome:
    """What one `append_donor` call did, for the report and for tests.

    ``appended`` false with no ``reason`` is the idempotent case: the row was
    already there under the same ``filename``. A refusal raises instead, so
    this type never has to encode one.
    """

    #: The document to write. Identical to the input document when the row was
    #: already present *and* every derived figure was already consistent.
    document: dict[str, Any]
    #: Whether the row was new.
    appended: bool
    #: The row's index in ``profiles``, appended or pre-existing.
    index: int
    #: Rows in the merged document.
    total: int


def empty_manifest() -> dict[str, Any]:
    """The manifest a fresh cache directory needs, with no rows in it.

    Every key the live 8,756-row manifest carries, so a manifest this function
    created and one the harvest wrote are the same shape to every reader and to
    `append_donor`'s refresh. ``subsets`` is present with all three lists,
    because a reader distinguishes "no rows are in ``tiny``" from "this
    manifest has no notion of subsets" and only the first is true here.
    """
    return {
        "total_count": 0,
        "profiles": [],
        "subsets": {"tiny": [], "medium": [], "full": []},
        "stats": {"by_distro": {}, "unique_versions": 0},
    }


def load_manifest(path: Path) -> dict[str, Any]:
    """Load the manifest at *path*, or `empty_manifest` when it does not exist.

    An absent file is the fresh-cache case and is not an error: the first donor
    an operator registers on a new machine has no manifest to append to, and
    refusing there would make the tool unusable exactly where it is most
    needed.

    Requires the ``{"profiles": [...]}`` shape on a file that *does* exist. A
    bare list is a hard error rather than a supported shape, for
    `experiments/merge_arm64_manifest.load_manifest`'s reason: the selector
    reads ``manifest.get("profiles", [])`` and cannot read any other shape, so
    round-tripping a bare list would preserve a document its only consumer
    chokes on.
    """
    if not path.exists():
        logger.info("no manifest at %s; starting a new one", path)
        return empty_manifest()
    try:
        with path.open(encoding="utf-8") as f:
            raw = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        raise DonorRegistryError(f"cannot read manifest {path}: {e}") from e
    if not isinstance(raw, dict) or not isinstance(raw.get("profiles"), list):
        raise DonorRegistryError(
            f'manifest {path} is not {{"profiles": [...]}}-shaped; '
            f"the profile selector cannot read any other shape"
        )
    return raw


def build_donor_row(
    *,
    banner: str,
    kernel_version: str,
    arch: str,
    isf_path: Path,
    distro: str | None = None,
    require_file: bool = True,
) -> dict[str, Any]:
    """One manifest row for a donor ISF already written to *isf_path*.

    Refuses rather than guesses on each of the four facts a wrong answer would
    make invisible:

    * an ``arch`` no registry alias recognises, because an unreadable
      architecture makes the compatibility gate permissive rather than strict;
    * an ``isf_path`` that is not a file, because a dangling row poisons donor
      selection far from its cause;
    * a *banner* that does not contain *kernel_version*, which is what catches
      a banner pasted from the neighbouring build;
    * an empty banner or kernel version, either of which drops the row at a
      different tier for no stated reason.

    ``arch`` is stored canonically -- ``i386`` in, ``x86_32`` out -- so the
    merged manifest speaks one vocabulary. Both spellings are correct inputs
    and `profile_selector._profile_arch` maps either to the same answer; a
    single stored spelling is what keeps a reader from having to know that.

    ``distro`` defaults to `profile_selector.distro_from_banner`'s reading of
    this same banner, so the label the distro-scoped tiers rank on is derived
    from the evidence rather than typed twice. ``None`` survives into the row
    when the banner names no distro this corpus labels: the key is present
    because `DONOR_ROW_KEYS` says every reader may look for it, and a null is
    an honest answer where a guess is not.

    ``path`` is deliberately **not** written. No live row carries both it and
    ``isf_path``, and it only feeds the weaker path-sniffing branch of
    `profile_selector._profile_arch` -- the branch that matches whole
    ``/``-delimited components and therefore reads nothing at all out of a
    filename like ``Debian_4.19.0-12-686_i386.json``.

    The banner is stored **verbatim**, terminating newline and all. The
    selector normalises both sides before comparing, so the byte cannot defeat
    tier T0, and it is the byte that identified the real ``linux_banner``
    among eight copies of the same version string in ``debian32-memdump3.raw``.
    Stripping it would discard that evidence to no benefit.

    *require_file* exists for one caller: ``--dry-run``, which has to report
    the row it would write *before* the ISF is written and would otherwise be
    refused by the very check that protects the real path. Every other
    validation still runs, so a dry run rejects exactly what a real one
    rejects apart from the file it has not created yet. It defaults to the safe
    answer, and a caller passing False is asserting the file is about to exist.
    """
    if not banner.strip():
        raise DonorRegistryError(
            "banner is empty; tier T0 matches a banner exactly, so a donor "
            "without one can never be selected by build"
        )
    if not kernel_version.strip():
        raise DonorRegistryError(
            "kernel_version is empty; the selector drops such a row outright"
        )
    canonical = canonical_arch_name(arch)
    if canonical is None:
        raise DonorRegistryError(
            f"{arch!r} is not an architecture any registry alias names; an "
            f"unreadable arch makes the donor compatibility gate permissive"
        )
    resolved = isf_path.expanduser()
    if require_file and not resolved.is_file():
        raise DonorRegistryError(f"isf_path is not a file: {resolved}")
    if kernel_version not in normalise_banner(banner):
        raise DonorRegistryError(
            f"banner does not name kernel version {kernel_version!r}; one of "
            f"the two is from a different build"
        )
    return {
        "banner": banner,
        "kernel_version": kernel_version,
        "arch": canonical,
        # `resolve()` rather than `absolute()`: the selector takes an absolute
        # isf_path verbatim, so a row carrying ``..`` or a symlink would keep
        # working only from the directory it was registered in.
        "isf_path": str(resolved.resolve()),
        "filename": resolved.name,
        "distro": distro if distro is not None else distro_from_banner(banner),
    }


def append_donor(document: dict[str, Any], row: dict[str, Any]) -> AppendOutcome:
    """*document* with *row* appended, unless its ``filename`` is already there.

    Dedup is by ``filename`` -- the one field every row in both manifests is
    guaranteed to carry -- with first wins, which is what makes a second run of
    the registering command a no-op rather than a duplicate.

    The derived figures are refreshed whenever they are present, on the
    already-present path as well as the appended one: a manifest can carry a
    stale ``total_count`` or an unextended ``subsets["full"]`` from an earlier
    tool, and healing that on the next run costs nothing and needs no separate
    normalise command. Refreshing per key rather than rebuilding the block
    keeps a manifest shape this function does not model passing through
    untouched.

    Never mutates *document*; the returned one is a fresh dict over a fresh
    profile list.
    """
    profiles: list[dict[str, Any]] = list(document["profiles"])
    filename = str(row["filename"])
    # `next` rather than a comprehension: first-wins is the policy, so the
    # search must stop at the first hit rather than collect all 8,756 rows'
    # worth of matches and index into them.
    existing = next(
        (
            position
            for position, profile in enumerate(profiles)
            if str(profile.get("filename")) == filename
        ),
        None,
    )
    if existing is not None:
        index, appended = existing, False
        logger.info("%s is already registered at index %d", filename, index)
    else:
        profiles.append(row)
        index, appended = len(profiles) - 1, True
    return AppendOutcome(
        document=_refreshed_document(document, profiles),
        appended=appended,
        index=index,
        total=len(profiles),
    )


def _refreshed_document(
    document: dict[str, Any], profiles: list[dict[str, Any]]
) -> dict[str, Any]:
    """*document* carrying *profiles*, with every derived figure it has redone.

    ``total_count``, ``subsets`` and ``stats`` are each a claim about the
    profile list this replaces. A key absent from the input stays absent:
    inventing one would hand a reader a figure whose provenance is this tool
    rather than the harvest that owns the rest of the block.
    """
    refreshed = dict(document)
    refreshed["profiles"] = profiles
    if "total_count" in refreshed:
        refreshed["total_count"] = len(profiles)
    if "subsets" in refreshed:
        refreshed["subsets"] = _refreshed_subsets(refreshed["subsets"], len(profiles))
    if "stats" in refreshed:
        refreshed["stats"] = _refreshed_stats(refreshed["stats"], profiles)
    return refreshed


def _refreshed_subsets(subsets: Any, profile_count: int) -> Any:
    """``subsets`` with ``full`` re-extended over every row, and nothing else.

    ``full`` is ``list(range(len(profiles)))`` on the harvest side, so an
    append that did not extend it would leave the new donor invisible to
    everything that samples by subset -- which is how the first ARM64 merge
    left 168 donors outside ``full``.

    ``tiny`` (20 rows) and ``medium`` (174) are curated strided samples of the
    original corpus, not "all indices", so they are left exactly as they were.
    An appended row is therefore **outside every subset** until a harvest
    re-run redraws them, and that is the intended state: a donor registered by
    hand must not silently join the sample a published benchmark was measured
    on. Appending never invalidates an existing index, which is what makes
    leaving them alone safe rather than merely convenient.

    A ``subsets`` block that is not dict-shaped, or carries no ``full``, passes
    through untouched -- the same per-key discipline as `_refreshed_document`.
    """
    if not isinstance(subsets, dict) or "full" not in subsets:
        return subsets
    refreshed = dict(subsets)
    refreshed["full"] = list(range(profile_count))
    return refreshed


def _refreshed_stats(stats: Any, profiles: list[dict[str, Any]]) -> Any:
    """``stats`` recounted over *profiles*, for the keys it already has.

    ``by_distro`` counts rows per ``distro`` label, sorted by label, and
    ``unique_versions`` counts distinct non-empty ``kernel_version`` strings.
    A row whose ``distro`` is null is left uncounted rather than filed under an
    invented label. Any other key -- the harvest's ``version_range`` or
    ``by_major_version`` -- is preserved as-is and goes stale, exactly as
    `experiments/merge_arm64_manifest._refreshed_stats` records: those are
    derivable in principle and are left alone only because rebuilding them
    needs the harvest's version parsers.
    """
    if not isinstance(stats, dict):
        return stats
    refreshed = dict(stats)
    if "by_distro" in refreshed:
        counts = Counter(
            str(profile["distro"]) for profile in profiles if profile.get("distro")
        )
        refreshed["by_distro"] = dict(sorted(counts.items()))
    if "unique_versions" in refreshed:
        refreshed["unique_versions"] = len(
            {
                str(profile["kernel_version"])
                for profile in profiles
                if profile.get("kernel_version")
            }
        )
    return refreshed


def write_manifest(path: Path, document: dict[str, Any], *, backup: bool = True) -> None:
    """Write *document* to *path* atomically, keeping one ``.bak`` per run.

    Same-directory temp file plus ``os.replace``, because ``os.replace`` is
    atomic only within one filesystem and the selector must never read half a
    manifest. The parent directory is created when missing, which is the
    fresh-``PAKUNODA_CACHE_DIR`` case.

    The backup is written only when there is something to back up, so the first
    registration on a new machine does not leave an empty ``.bak`` beside a
    real manifest.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    if backup and path.exists():
        path.with_suffix(path.suffix + ".bak").write_bytes(path.read_bytes())
    fd, tmp_name = tempfile.mkstemp(
        prefix=path.name + ".", suffix=".tmp", dir=path.parent
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(document, f, indent=2)  # indent=2 matches the harvest side
            f.write("\n")
        os.replace(tmp_name, path)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise
