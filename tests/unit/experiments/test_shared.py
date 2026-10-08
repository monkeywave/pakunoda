"""Tests for experiments/_shared.py, the consolidated experiment helpers.

Each helper here existed in two or three experiment scripts before it was
consolidated. The copies had drifted, and the drift is what these tests pin:
notably ``git_commit``, whose oldest copies ran ``git`` with no timeout, so a
``git`` blocked on an index lock would hang the whole experiment while stamping
its own provenance.
"""
from __future__ import annotations

import subprocess
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    import pytest

import _shared
from _shared import (
    DIRTY_SUFFIX,
    cause_annotation,
    get_isf_section,
    git_commit,
    ratio,
    sanitize_path,
    tex_escape,
    utc_timestamp,
)

REPO_ROOT = Path(__file__).resolve().parents[3]


def _base_sha(commit: str) -> str:
    """The commit without the dirty marker, for assertions about the sha itself."""
    return commit.removesuffix(DIRTY_SUFFIX)


def _fake_git(
    monkeypatch: pytest.MonkeyPatch,
    *,
    rev_parse: str = "deadbee\n",
    status: str = "",
    rev_parse_code: int = 0,
    status_code: int = 0,
) -> list[dict[str, Any]]:
    """Stub ``git`` per subcommand, recording every call.

    Dispatching on the subcommand rather than answering every call identically is
    what lets a test say "clean worktree": one stub for both calls would return the
    commit as the output of ``git status --porcelain`` too, and every commit would
    read as dirty.
    """
    calls: list[dict[str, Any]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> Any:
        calls.append({"cmd": cmd, **kwargs})
        if "status" in cmd:
            return subprocess.CompletedProcess(cmd, status_code, status, "")
        return subprocess.CompletedProcess(cmd, rev_parse_code, rev_parse, "")

    monkeypatch.setattr(_shared.subprocess, "run", fake_run)
    return calls


class TestGitCommitTimeout:
    """A provenance stamp must never be able to hang the run it is stamping."""

    def test_every_subprocess_call_carries_a_timeout(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls = _fake_git(monkeypatch)

        assert git_commit() == "deadbee"
        assert [call["cmd"] for call in calls] == [
            ["git", "rev-parse", "HEAD"],
            ["git", "status", "--porcelain"],
        ]
        assert all(call["timeout"] == 5 for call in calls)

    def test_a_hung_git_degrades_to_the_default(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def fake_run(cmd: list[str], **kwargs: Any) -> Any:
            raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])

        monkeypatch.setattr(_shared.subprocess, "run", fake_run)

        assert git_commit() == "unknown"

    def test_a_missing_git_binary_degrades_to_the_default(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def fake_run(cmd: list[str], **kwargs: Any) -> Any:
            raise FileNotFoundError(2, "No such file or directory: 'git'")

        monkeypatch.setattr(_shared.subprocess, "run", fake_run)

        assert git_commit() == "unknown"

    def test_a_non_zero_exit_degrades_to_the_default(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """check=False must not let a failed rev-parse return empty output."""
        def fake_run(cmd: list[str], **kwargs: Any) -> Any:
            return subprocess.CompletedProcess(cmd, 128, stdout="", stderr="fatal")

        monkeypatch.setattr(_shared.subprocess, "run", fake_run)

        assert git_commit() == "unknown"

    def test_empty_output_degrades_to_the_default(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def fake_run(cmd: list[str], **kwargs: Any) -> Any:
            return subprocess.CompletedProcess(cmd, 0, stdout="  \n", stderr="")

        monkeypatch.setattr(_shared.subprocess, "run", fake_run)

        assert git_commit() == "unknown"


class TestGitCommitDirtyWorktree:
    """A commit stamp must not claim a worktree it does not describe.

    ``experiments/r6_targets/r6_targets.json`` once recorded ``required_total: 36``
    against a commit whose ``VOL3_REQUIRED_SYMBOLS`` had 35 entries: the figure came
    from uncommitted edits, and nothing in the artifact said so.
    """

    def test_a_dirty_worktree_is_marked_on_the_commit(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _fake_git(monkeypatch, status=" M src/pakunoda/core/constants.py\n")

        assert git_commit() == "deadbee-dirty"

    def test_an_untracked_file_also_counts_as_dirty(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """`--porcelain` reports untracked files, and the suffix follows it."""
        _fake_git(monkeypatch, status="?? experiments/scratch.py\n")

        assert git_commit() == "deadbee-dirty"

    def test_a_clean_worktree_is_left_unsuffixed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _fake_git(monkeypatch, status="\n")

        assert git_commit() == "deadbee"

    def test_the_suffix_applies_to_the_short_sha_too(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls = _fake_git(monkeypatch, rev_parse="dead\n", status=" M a\n")

        assert git_commit(short=True) == "dead-dirty"
        assert calls[0]["cmd"] == ["git", "rev-parse", "--short", "HEAD"]

    def test_a_failed_status_check_does_not_invent_a_verdict(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An unanswerable check is not evidence of dirtiness, so nothing is added."""
        _fake_git(monkeypatch, status="fatal: not a git repository\n", status_code=128)

        assert git_commit() == "deadbee"

    def test_the_default_still_wins_over_a_dirty_worktree(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No commit means no stamp to annotate, dirty or not."""
        _fake_git(monkeypatch, rev_parse="", rev_parse_code=128, status=" M a\n")

        assert git_commit(default="") == ""


class TestGitCommitBehaviour:
    """The three consolidated copies each needed one of these shapes."""

    def test_full_sha_in_this_repo(self) -> None:
        commit = git_commit(REPO_ROOT)

        assert commit != "unknown"
        assert len(_base_sha(commit)) == 40

    def test_short_sha_in_this_repo(self) -> None:
        commit = git_commit(REPO_ROOT, short=True)

        assert commit != "unknown"
        assert 7 <= len(_base_sha(commit)) <= 12
        assert _base_sha(git_commit(REPO_ROOT)).startswith(_base_sha(commit))

    def test_this_repos_dirtiness_is_reported_consistently(self) -> None:
        """Both spellings describe the same worktree, so both must agree on it."""
        dirty = git_commit(REPO_ROOT).endswith(DIRTY_SUFFIX)

        assert git_commit(REPO_ROOT, short=True).endswith(DIRTY_SUFFIX) is dirty

    def test_outside_a_repo_it_reports_unknown(self, tmp_path: Path) -> None:
        """A missing git is a fact to record, not a reason to refuse a figure."""
        assert git_commit(tmp_path / "not-a-repo") == "unknown"

    def test_a_custom_default_replaces_unknown(self, tmp_path: Path) -> None:
        """run_tier1's manifest records JSON null, not the string 'unknown'."""
        assert git_commit(tmp_path / "not-a-repo", default="") == ""


class TestRatio:
    def test_an_empty_denominator_is_a_zero_rate(self) -> None:
        assert ratio(0, 0) == 0.0
        assert ratio(7, 0) == 0.0

    def test_a_negative_denominator_is_also_treated_as_empty(self) -> None:
        assert ratio(1, -3) == 0.0

    def test_a_normal_ratio(self) -> None:
        assert ratio(1, 4) == 0.25
        assert ratio(3, 3) == 1.0


class TestGetIsfSection:
    def test_a_top_level_section_is_returned_directly(self) -> None:
        isf = {"symbols": {"init_task": {"address": 0x10}}}

        assert get_isf_section(isf, "symbols") == {"init_task": {"address": 0x10}}

    def test_a_namespaced_section_is_resolved_one_level_down(self) -> None:
        """The capability the promoted copy has and the discarded one lacked."""
        isf = {"linux": {"symbols": {"init_task": {"address": 0x10}}}}

        assert get_isf_section(isf, "symbols") == {"init_task": {"address": 0x10}}

    def test_a_top_level_section_wins_over_a_namespaced_one(self) -> None:
        isf = {"symbols": {"a": 1}, "linux": {"symbols": {"b": 2}}}

        assert get_isf_section(isf, "symbols") == {"a": 1}

    def test_an_absent_section_is_an_empty_dict(self) -> None:
        assert get_isf_section({"user_types": {}}, "symbols") == {}

    def test_non_dict_values_are_skipped_without_raising(self) -> None:
        assert get_isf_section({"base_types": [1, 2, 3]}, "symbols") == {}


class TestUnchangedHelpers:
    """The three helpers that were already here keep their behaviour."""

    def test_tex_escape(self) -> None:
        assert tex_escape("a_b&c%d") == r"a\_b\&c\%d"

    def test_cause_annotation(self) -> None:
        assert cause_annotation("") == ""
        assert cause_annotation("timeout") == " [timeout]"

    def test_utc_timestamp_is_aware_and_utc(self) -> None:
        assert utc_timestamp().endswith("+00:00")


class TestSanitizePath:
    """R63: generators write ``isf_path``/``dump_path``/``gt_path``/``pak_path``
    into committed JSON, and those must never carry the author's home
    directory in a double-blind artifact. ``benchmark_timing._display_exe``
    (R62) already pinned this behaviour for one call site; this is the
    generalised helper other generators are meant to delegate to.

    Every path built here comes from ``Path(__file__)`` or ``Path.home()``,
    never a hardcoded username or real absolute path, so these tests cannot
    themselves become the leak they are testing for.
    """

    def test_a_relative_path_is_returned_unchanged(self) -> None:
        assert (
            sanitize_path("experiments/dumps/acquired/x.lime")
            == "experiments/dumps/acquired/x.lime"
        )

    def test_an_in_repo_absolute_path_becomes_repo_relative(self) -> None:
        """The order requirement: this must resolve to a repo-relative path,
        not a ``~/...`` one, even though $HOME is a prefix of REPO_ROOT here."""
        in_repo = Path(__file__).resolve()

        assert sanitize_path(in_repo) == str(in_repo.relative_to(_shared.REPO_ROOT))

    def test_a_home_path_outside_the_repo_becomes_tilde_relative(self) -> None:
        under_home = Path.home() / "some_other_dir_not_the_repo" / "bin" / "pakunoda"

        assert sanitize_path(under_home) == "~/some_other_dir_not_the_repo/bin/pakunoda"

    def test_a_system_path_outside_home_and_repo_is_returned_unchanged(self) -> None:
        assert sanitize_path("/usr/local/bin/pakunoda") == "/usr/local/bin/pakunoda"

    def test_accepts_both_str_and_path_and_always_returns_str(self) -> None:
        in_repo = Path(__file__).resolve()

        as_str = sanitize_path(str(in_repo))
        as_path = sanitize_path(in_repo)

        assert as_str == as_path
        assert isinstance(as_str, str)
        assert isinstance(as_path, str)


# --- Vol3 checkouts and dump containers -----------------------------------------


def test_vol3_checkout_paths_are_the_two_canonical_forks() -> None:
    root = ("/Users/danielbaier/Documents/projekte/paper/KeyLifespan_Paper/tls-haze/"
            "keylifespan/ipsec/volatility_versions")
    assert str(_shared.X86_64_VOL3_PATH) == f"{root}/volatility3/vol.py"
    assert str(_shared.ARM64_VOL3_PATH) == f"{root}/volatility3-arm64/vol.py"


def test_dump_container_reads_lime_elf_and_raw_magic(tmp_path: Path) -> None:
    cases = {b"EMiL\x01\x00": "lime", b"\x7fELF\x02": "elf", b"\x00\x00\x00\x00": "raw",
             b"EM": "raw"}
    for index, (head, expected) in enumerate(cases.items()):
        dump = tmp_path / f"d{index}"
        dump.write_bytes(head)
        assert _shared.dump_container(dump) == expected


def test_vol3_location_args_uses_f_for_containers_and_single_location_for_raw(
    tmp_path: Path,
) -> None:
    lime, raw = tmp_path / "a.lime", tmp_path / "b.raw"
    lime.write_bytes(b"EMiL")
    raw.write_bytes(b"\x00" * 8)
    assert _shared.vol3_location_args(lime) == ["-f", str(lime)]
    assert _shared.vol3_location_args(raw) == ["--single-location", f"file://{raw}"]
