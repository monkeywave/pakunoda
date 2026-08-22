"""Repo-hygiene guards: properties of the git index itself, not of source code.

R64: four ``.tex`` files sat committed in this repo for years despite
``.gitignore:223`` listing ``*.tex``. gitignore is inert for a path already
in the index -- it only stops a *new* file from being added, it does not
untrack one that is already there -- so the ignore rule silently failed to
protect those four files the whole time. They have since been untracked with
``git rm --cached``. This test is the guard that stops it recurring: it
checks the actual tracked-file list from git, not the ignore rules, so it
would have failed on day one of the regression instead of staying green for
years.
"""

from __future__ import annotations

import subprocess
from pathlib import Path


def test_no_tex_file_is_tracked_in_git() -> None:
    """No ``.tex`` path may be present in ``git ls-files`` for this repo.

    Uses ``-z`` / NUL-splitting because without it ``git ls-files`` *quotes*
    paths containing unusual bytes (``core.quotePath``), wrapping them in
    double quotes with octal escapes, and a path containing a literal
    newline would split into two bogus entries. Spaces alone would be fine
    either way; quoting and embedded newlines are the actual hazards.

    Anti-vacuity: a `.tex` grep over an empty list would pass forever,
    including if `git` were missing, the command failed, or this ran outside
    a checkout. So the non-empty-list assertion below is checked first and
    is load-bearing in its own right -- if the git command fails, this test
    must fail loudly, not skip.
    """
    repo_root = Path(__file__).resolve().parents[2]

    result = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, (
        f"`git ls-files -z` failed in {repo_root} (exit {result.returncode}): "
        f"{result.stderr!r} -- this guard cannot verify anything without a "
        "working git checkout, so it fails rather than silently skipping"
    )

    tracked_paths = [p for p in result.stdout.split("\0") if p]

    # A tracked-file list of zero is itself a sign something is wrong (wrong
    # cwd, a git failure that still exited 0, a repo with no commits) --
    # never a legitimate "nothing to check" state for this project.
    assert tracked_paths, (
        f"`git ls-files -z` in {repo_root} returned no tracked paths -- "
        "this guard is vacuous unless the list is genuinely non-empty, so "
        "it fails instead of passing on an empty check"
    )

    tex_paths = [p for p in tracked_paths if p.lower().endswith(".tex")]

    assert not tex_paths, (
        f"{len(tex_paths)} `.tex` file(s) are tracked in git: {tex_paths} -- "
        "fix with `git rm --cached <path>` for each one. `.gitignore` alone "
        "(even though *.tex is already listed at .gitignore:223) cannot "
        "untrack a file that is already in the index; that is the exact "
        "misunderstanding that let these persist for years"
    )
