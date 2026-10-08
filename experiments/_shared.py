"""Shared utilities for experiment scripts."""
from __future__ import annotations

import hashlib
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Repository root, resolved from this file so it holds no matter which working
# directory an experiment was launched from.
REPO_ROOT = Path(__file__).resolve().parents[1]

#: Read size for :func:`sha256_file`. ISFs and dumps run to tens of megabytes
#: (dumps to gigabytes) and a corpus run hashes ~23 of them, so they are
#: streamed rather than slurped.
HASH_CHUNK_BYTES = 1 << 20

#: Digests already computed in this process, keyed by identity *and* by the two
#: stat fields a rewrite moves. A run audits two arms and may name one ISF from
#: both, and the coverage runner hashes what it just measured; nothing should pay
#: for the same file twice.
_DIGEST_CACHE: dict[tuple[str, int, int], str] = {}


def _digest_stream(path: Path, chunk_bytes: int) -> str:
    """Hash *path* in *chunk_bytes* reads, never holding the whole file."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_bytes), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_file(path: Path, *, chunk_bytes: int = HASH_CHUNK_BYTES) -> str:
    """Return the sha256 of *path* as lowercase hex, hashing it at most once.

    Raises:
        OSError: if *path* cannot be stat'd or read. Callers decide whether a
            missing file is unverifiable or fatal.
    """
    stat = path.stat()
    key = (str(path.resolve()), stat.st_size, stat.st_mtime_ns)
    cached = _DIGEST_CACHE.get(key)
    if cached is None:
        cached = _DIGEST_CACHE[key] = _digest_stream(path, chunk_bytes)
    return cached


def sanitize_path(value: str | Path) -> str:
    """Strip author-identifying path prefixes from a value that will be recorded or displayed.

    This project targets a double-blind artifact submission: a path such as
    ``/Users/<author>/.../env/bin/pakunoda`` written into a committed JSON
    artifact (e.g. under the ``isf_path``, ``dump_path``, ``gt_path`` or
    ``pak_path`` keys the experiment generators emit) is an anonymity break.
    This function is for recorded/displayed values only -- never use its
    return value to open a file or spawn a process; callers must keep using
    the original, real path for I/O.

    Order matters: an in-repo path is checked before a ``$HOME`` path, because
    on a machine where ``$HOME`` is a prefix of the repo root, checking
    ``$HOME`` first would render an in-repo path as a home-relative path
    (``~/research/.../env/bin/pakunoda``) instead of the cleaner repo-relative
    form (``env/bin/pakunoda``).
    """
    path = Path(value)
    if not path.is_absolute():
        return str(value)

    try:
        return str(path.relative_to(REPO_ROOT))
    except ValueError:
        pass

    try:
        return f"~/{path.relative_to(Path.home())}"
    except ValueError:
        pass

    return str(value)


def tex_escape(s: str) -> str:
    """Escape LaTeX special characters."""
    return s.replace("_", r"\_").replace("&", r"\&").replace("%", r"\%")


def utc_timestamp() -> str:
    """Return current UTC time as ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat()


def cause_annotation(detail: str) -> str:
    """Render a plugin failure cause as a bracketed suffix, or '' when absent.

    Shared by the coverage runner's progress line and the ablation failure report
    so a cell is annotated identically in both and the two can be grepped against
    each other.
    """
    return f" [{detail}]" if detail else ""


def ratio(numerator: int, denominator: int) -> float:
    """Return ``numerator / denominator``, or 0.0 when the denominator is empty.

    An empty denominator means "nothing was measured", which is reported as a
    zero rate rather than allowed to raise: a missing figure must not abort a
    run that produced every other figure.
    """
    return numerator / denominator if denominator > 0 else 0.0


def get_isf_section(isf: dict[str, Any], key: str) -> dict[str, Any]:
    """Extract a named section from an ISF dict, handling namespaced layouts.

    Some producers nest the ISF body one level down under a namespace key, so a
    direct lookup is tried first and a single-level search second. Returns an
    empty dict when the section is absent, because an ISF legitimately may have
    no ``user_types`` at all.

    Two limits of the fallback, stated rather than discovered by whoever hits
    them. It searches exactly one level, so a section nested deeper is invisible.
    And when several namespace keys carry the section, the first in *insertion
    order* wins -- which is JSON document order for a parsed ISF, so the answer
    depends on how the producer serialised its keys and the ambiguity is neither
    detected nor reported. No producer in the corpus emits two, so this is a
    documented sharp edge and not a live defect.

    The return type is declared, not verified: a section present but not a mapping
    (``"symbols": []``) is handed back as-is. Callers that index into it are
    responsible for the type check, because only they know which file to name in
    the error.
    """
    section: dict[str, Any]
    if key in isf:
        section = isf[key]
        return section
    for value in isf.values():
        if isinstance(value, dict) and key in value:
            section = value[key]
            return section
    return {}


#: Appended to a commit when the worktree that produced a figure did not match it.
DIRTY_SUFFIX = "-dirty"


def _git(args: list[str], repo_root: Path) -> str | None:
    """Run a git command in ``repo_root``, returning its stdout or None on failure.

    The ``timeout`` is not optional. git can block indefinitely on a lock held by
    another process or on a network filesystem, and an experiment that hangs while
    stamping its own provenance is worse than one that records an unknown commit.
    """
    try:
        completed = subprocess.run(
            ["git", *args],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode != 0:
        return None
    return completed.stdout


def git_commit(
    repo_root: Path = REPO_ROOT,
    *,
    short: bool = False,
    default: str = "unknown",
) -> str:
    """Return the HEAD commit of ``repo_root``, or ``default`` when git cannot answer.

    A figure without a commit is not reproducible, but a missing git is no reason
    to refuse the measurement -- it is a reason to say so in the artifact. Every
    way git can fail to answer is therefore folded into ``default``: no git on
    PATH, no repository at ``repo_root``, a non-zero exit, or empty output.

    A commit alone is not provenance when the worktree does not match it, so a
    dirty worktree earns a ``-dirty`` suffix. This is not hypothetical: an R6
    artifact recorded ``required_total: 36`` against a commit whose
    ``VOL3_REQUIRED_SYMBOLS`` had 35 entries, because the number was measured from
    uncommitted edits and the stamp said otherwise. ``git status --porcelain``
    decides, so an untracked file counts too -- an unimported one cannot change a
    figure, but a stamp that overstates cleanliness is the failure being fixed.

    When ``git status`` itself cannot answer, the commit is returned unsuffixed:
    the same repository just answered ``rev-parse``, so this is close to
    unreachable, and inventing a dirty verdict from a failed check would be its
    own false claim.
    """
    revision = ["rev-parse"] + (["--short"] if short else []) + ["HEAD"]
    stdout = _git(revision, repo_root)
    if stdout is None:
        return default
    commit = stdout.strip()
    if not commit:
        return default
    return f"{commit}{DIRTY_SUFFIX}" if _worktree_is_dirty(repo_root) else commit


def _worktree_is_dirty(repo_root: Path) -> bool:
    """True when ``repo_root`` has changes HEAD does not describe.

    False when git cannot answer, so an unavailable check never manufactures a
    verdict; see :func:`git_commit`.
    """
    stdout = _git(["status", "--porcelain"], repo_root)
    return bool(stdout and stdout.strip())


# ---------------------------------------------------------------------------
# Volatility 3 checkouts and dump containers
# ---------------------------------------------------------------------------

#: The project's two Volatility 3 checkouts (see CLAUDE.md "Volatility 3 Binary
#: Paths"); stock ``vol`` is never used for evaluation. Each harness maps these
#: onto its own architecture spelling.
VOL3_CHECKOUT_ROOT = Path(
    "/Users/danielbaier/Documents/projekte/paper/KeyLifespan_Paper/tls-haze/"
    "keylifespan/ipsec/volatility_versions"
)
X86_64_VOL3_PATH = VOL3_CHECKOUT_ROOT / "volatility3" / "vol.py"
ARM64_VOL3_PATH = VOL3_CHECKOUT_ROOT / "volatility3-arm64" / "vol.py"

#: Leading magic -> container name. Anything else is a headerless raw image.
_CONTAINER_MAGIC = {b"EMiL": "lime", b"\x7fELF": "elf"}


def dump_container(path: Path) -> str:
    """``"lime"``, ``"elf"`` or ``"raw"``, from the dump's first four bytes."""
    with path.open("rb") as fh:
        magic = fh.read(4)
    return _CONTAINER_MAGIC.get(magic, "raw")


def vol3_location_args(dump: Path) -> list[str]:
    """Vol3 location flags: ``-f`` for a container, ``--single-location`` for raw.

    ``-f`` drives automagic format detection, which needs a LiME or ELF header.
    """
    if dump_container(dump) != "raw":
        return ["-f", str(dump)]
    return ["--single-location", f"file://{dump}"]
