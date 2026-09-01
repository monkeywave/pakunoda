"""Tests for experiments/merge_arm64_manifest.py (N6 donor-cache wiring).

The merge tool is the only writer of the donor cache manifest besides the
original harvest, so the properties pinned here are the ones a mistake would
silently destroy: idempotence (a re-run must append nothing), shape
preservation (the cache's sibling top-level keys must survive a round-trip,
and a bare-list cache is rejected rather than written back), and the refusal
to append an entry whose ``isf_path`` does not exist -- a dangling entry
would surface much later as a selector failure with no pointer back to this
tool.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from pathlib import Path

import merge_arm64_manifest as merge_tool


def _source_entry(filename: str, isf_path: Path, **overrides: Any) -> dict[str, Any]:
    """A harvest-manifest entry shaped like the real 2026-04 ARM64 harvest."""
    entry: dict[str, Any] = {
        "kernel_version": "5.4.0-26-generic",
        "variant": "generic",
        "distro": "Ubuntu",
        "arch": "arm64",
        "release": "focal",
        "isf_path": str(isf_path),
        "filename": filename,
        "banner": "Linux version 5.4.0-26-generic (buildd@bos02-arm64-038)",
    }
    entry.update(overrides)
    return entry


def _cache_entry(filename: str) -> dict[str, Any]:
    """An x86-only entry shaped like the existing donor cache manifest."""
    return {
        "banner": "Linux version 5.15.0-1-amd64 (Debian)",
        "kernel_version": "5.15.0-1-amd64",
        "distro": "Debian",
        "path": f"Debian/amd64/5.15.0/1/{filename}",
        "filename": filename,
    }


def _write_json(path: Path, document: Any) -> None:
    path.write_text(json.dumps(document), encoding="utf-8")


def _make_isf(tmp_path: Path, name: str) -> Path:
    isf = tmp_path / name
    isf.write_bytes(b"not really xz, existence is what matters")
    return isf


def _setup(
    tmp_path: Path,
    source_profiles: list[dict[str, Any]],
    cache_document: Any,
) -> tuple[Path, Path]:
    """Write a source manifest (dict shape) and a cache manifest to tmp."""
    source = tmp_path / "source_manifest.json"
    cache = tmp_path / "cache_manifest.json"
    _write_json(source, {"total_count": len(source_profiles), "profiles": source_profiles})
    _write_json(cache, cache_document)
    return source, cache


def _run(source: Path, cache: Path, *extra: str) -> int:
    return merge_tool.main(
        ["--source", str(source), "--cache-manifest", str(cache), *extra]
    )


def _cache_profiles(cache: Path) -> list[dict[str, Any]]:
    document = json.loads(cache.read_text(encoding="utf-8"))
    return document["profiles"] if isinstance(document, dict) else document


# ── happy path ──────────────────────────────────────────────────────────────


def test_happy_merge_appends_normalized_entry(tmp_path: Path) -> None:
    isf = _make_isf(tmp_path, "Ubuntu_5.4.0-26-generic_arm64.json.xz")
    source, cache = _setup(
        tmp_path,
        [_source_entry("Ubuntu_5.4.0-26-generic_arm64.json.xz", isf)],
        {"total_count": 1, "profiles": [_cache_entry("Debian_x86.json.xz")], "stats": {"k": 1}},
    )

    assert _run(source, cache) == 0

    profiles = _cache_profiles(cache)
    assert len(profiles) == 2
    appended = profiles[-1]
    # Exactly the selector-facing vocabulary, nothing dangling -- and one
    # spelling of arch: the harvest declares "arm64", every entry this tool
    # appends stores the canonical "aarch64". Only what it appends: entries
    # merged before the canonicalisation kept "arm64" and dedup is by
    # filename, so a re-run never rewrites them. Harmless either way --
    # ``_profile_arch`` canonicalises both spellings on read.
    assert appended["filename"] == "Ubuntu_5.4.0-26-generic_arm64.json.xz"
    assert appended["kernel_version"] == "5.4.0-26-generic"
    assert appended["banner"].startswith("Linux version 5.4.0-26-generic")
    assert appended["arch"] == "aarch64"
    assert appended["isf_path"] == str(isf)
    assert appended["distro"] == "Ubuntu"
    assert appended["release"] == "focal"
    assert appended["variant"] == "generic"


def test_happy_merge_preserves_top_level_shape_and_keys(tmp_path: Path) -> None:
    isf = _make_isf(tmp_path, "Ubuntu_5.4.0-26-generic_arm64.json.xz")
    source, cache = _setup(
        tmp_path,
        [_source_entry("Ubuntu_5.4.0-26-generic_arm64.json.xz", isf)],
        {
            "total_count": 1,
            "profiles": [_cache_entry("Debian_x86.json.xz")],
            "subsets": {"tier1": []},
            "stats": {"distros": 1},
        },
    )

    assert _run(source, cache) == 0

    document = json.loads(cache.read_text(encoding="utf-8"))
    assert isinstance(document, dict)
    assert document["subsets"] == {"tier1": []}
    assert document["stats"] == {"distros": 1}
    assert document["total_count"] == 2  # refreshed to the merged count


# ── derived-figure refresh ──────────────────────────────────────────────────


def test_full_subset_extends_over_appended_indices(tmp_path: Path) -> None:
    """``full`` means ``list(range(len(profiles)))`` (the harvest's own
    definition), so an append must extend it -- the first ARM64 merge left it
    at the pre-merge length, silently excluding every appended donor from
    anything sampling by subset. ``tiny``/``medium`` are curated samples, not
    "all indices", and must survive untouched."""
    isf = _make_isf(tmp_path, "a.json.xz")
    source, cache = _setup(
        tmp_path,
        [_source_entry("a.json.xz", isf)],
        {
            "profiles": [_cache_entry("Debian_x86.json.xz")],
            "subsets": {"tiny": [0], "medium": [0], "full": [0]},
        },
    )

    assert _run(source, cache) == 0

    document = json.loads(cache.read_text(encoding="utf-8"))
    assert document["subsets"]["full"] == [0, 1]
    assert document["subsets"]["tiny"] == [0]
    assert document["subsets"]["medium"] == [0]


def test_stats_recomputed_for_present_keys_only(tmp_path: Path) -> None:
    """``by_distro``/``unique_versions`` are recomputed over the merged list
    (harvest semantics); a key this tool cannot define unambiguously from
    manifest entries -- ``version_range`` here -- passes through as it was."""
    isf = _make_isf(tmp_path, "a.json.xz")
    source, cache = _setup(
        tmp_path,
        [_source_entry("a.json.xz", isf)],  # Ubuntu, 5.4.0-26-generic
        {
            "profiles": [_cache_entry("Debian_x86.json.xz")],  # Debian, 5.15.0-1
            "stats": {
                "by_distro": {"Debian": 1},
                "unique_versions": 1,
                "version_range": ["5.15.0-1-amd64", "5.15.0-1-amd64"],
            },
        },
    )

    assert _run(source, cache) == 0

    stats = json.loads(cache.read_text(encoding="utf-8"))["stats"]
    assert stats["by_distro"] == {"Debian": 1, "Ubuntu": 1}
    assert stats["unique_versions"] == 2
    assert stats["version_range"] == ["5.15.0-1-amd64", "5.15.0-1-amd64"]


def test_an_entry_without_a_distro_is_left_uncounted() -> None:
    """Counting under an invented label would be a guess; skipping only
    forgoes a tally line."""
    labelled = _cache_entry("a.json.xz")
    unlabelled = dict(_cache_entry("b.json.xz"), kernel_version="6.1.0-1-amd64")
    del unlabelled["distro"]
    document = merge_tool.updated_document(
        {"profiles": [], "stats": {"by_distro": {}, "unique_versions": 0}},
        [labelled, unlabelled],
    )
    assert document["stats"]["by_distro"] == {"Debian": 1}
    assert document["stats"]["unique_versions"] == 2


def test_non_dict_subsets_and_stats_pass_through() -> None:
    """Guarded like ``total_count``: refresh only shapes the harvest wrote."""
    document = merge_tool.updated_document(
        {"profiles": [], "subsets": "not-a-dict", "stats": None},
        [_cache_entry("a.json.xz")],
    )
    assert document["subsets"] == "not-a-dict"
    assert document["stats"] is None


# ── dedup ───────────────────────────────────────────────────────────────────


def test_dedup_against_cache_and_within_source(tmp_path: Path) -> None:
    isf = _make_isf(tmp_path, "a.json.xz")
    already_cached = _source_entry("Debian_x86.json.xz", isf)
    twin_a = _source_entry("a.json.xz", isf, kernel_version="first-wins")
    twin_b = _source_entry("a.json.xz", isf, kernel_version="second-loses")
    source, cache = _setup(
        tmp_path,
        [already_cached, twin_a, twin_b],
        {"profiles": [_cache_entry("Debian_x86.json.xz")]},
    )

    assert _run(source, cache) == 0

    profiles = _cache_profiles(cache)
    assert len(profiles) == 2
    assert profiles[-1]["kernel_version"] == "first-wins"


# ── skip rules ──────────────────────────────────────────────────────────────


def test_missing_isf_file_is_skipped_and_reported(
    tmp_path: Path, capsys: Any
) -> None:
    gone = tmp_path / "vanished.json.xz"
    source, cache = _setup(
        tmp_path,
        [_source_entry("vanished.json.xz", gone)],
        {"profiles": []},
    )

    assert _run(source, cache) == 0  # nothing-to-do is not an error

    assert _cache_profiles(cache) == []
    out = capsys.readouterr().out
    assert "vanished.json.xz" in out
    assert "does not exist" in out


def test_entry_without_usable_arch_is_skipped_as_invalid(
    tmp_path: Path, capsys: Any
) -> None:
    isf = _make_isf(tmp_path, "Ubuntu_6.8.0-106-generic_arm64.json.xz")
    absent = _source_entry("Ubuntu_6.8.0-106-generic_arm64.json.xz", isf)
    del absent["arch"]
    unrecognized = _source_entry("Ubuntu_6.8.0-106-sparc64.json.xz", isf, arch="sparc64")
    source, cache = _setup(tmp_path, [absent, unrecognized], {"profiles": []})

    assert _run(source, cache) == 0  # nothing-to-do is not an error

    # The arch is skipped, never guessed -- not even from a filename that
    # spells "arm64" out loud, because a wrong donor architecture surfaces as
    # a selector failure with no pointer back to the guess that caused it.
    assert _cache_profiles(cache) == []
    out = capsys.readouterr().out
    assert "Ubuntu_6.8.0-106-generic_arm64.json.xz: arch missing or unrecognized" in out
    assert "Ubuntu_6.8.0-106-sparc64.json.xz: arch missing or unrecognized" in out


# ── write discipline ────────────────────────────────────────────────────────


def test_dry_run_writes_nothing(tmp_path: Path) -> None:
    isf = _make_isf(tmp_path, "a.json.xz")
    source, cache = _setup(tmp_path, [_source_entry("a.json.xz", isf)], {"profiles": []})
    before = cache.read_bytes()

    assert _run(source, cache, "--dry-run") == 0

    assert cache.read_bytes() == before
    assert not cache.with_suffix(cache.suffix + ".bak").exists()


def test_second_run_is_a_noop(tmp_path: Path) -> None:
    isf = _make_isf(tmp_path, "a.json.xz")
    source, cache = _setup(tmp_path, [_source_entry("a.json.xz", isf)], {"profiles": []})

    assert _run(source, cache) == 0
    after_first = cache.read_bytes()
    assert _run(source, cache) == 0

    assert cache.read_bytes() == after_first
    assert len(_cache_profiles(cache)) == 1


def test_a_stale_full_subset_is_healed_even_with_nothing_to_append(
    tmp_path: Path,
) -> None:
    # A manifest an earlier tool version left with subsets["full"] short of the
    # profile list is repaired on the next run, even though this run appends
    # nothing (its one source entry is already present). This is the heal-on-
    # content-change guard: "an append happened" would have skipped the write
    # and left "full" excluding real profiles forever.
    isf = _make_isf(tmp_path, "a.json.xz")
    present = _source_entry("a.json.xz", isf)
    present["arch"] = "aarch64"  # already canonical, so a re-merge is a 0-append
    source, cache = _setup(
        tmp_path,
        [present],
        {
            "total_count": 2,
            "profiles": [_cache_entry("Debian_x86.json.xz"), present],
            "subsets": {"full": [0], "tiny": [0]},  # stale: 2 profiles, one index
        },
    )

    assert _run(source, cache) == 0

    document = json.loads(cache.read_text(encoding="utf-8"))
    assert document["subsets"]["full"] == [0, 1]  # healed to cover both profiles
    assert document["subsets"]["tiny"] == [0]  # curated subset left untouched
    assert len(_cache_profiles(cache)) == 2  # nothing appended


def test_a_consistent_manifest_with_nothing_to_append_does_not_write(
    tmp_path: Path,
) -> None:
    # The other side of the heal guard: when the document already matches its
    # profile list, a 0-append run is a true no-op and must not rewrite the
    # file (no spurious mtime bump, the tool stays "append", not "normalize").
    isf = _make_isf(tmp_path, "a.json.xz")
    present = _source_entry("a.json.xz", isf)
    present["arch"] = "aarch64"
    source, cache = _setup(
        tmp_path,
        [present],
        {
            "total_count": 2,
            "profiles": [_cache_entry("Debian_x86.json.xz"), present],
            "subsets": {"full": [0, 1]},  # already consistent
        },
    )
    before = cache.read_bytes()

    assert _run(source, cache) == 0

    assert cache.read_bytes() == before
    assert not cache.with_suffix(cache.suffix + ".bak").exists()


def test_backup_written_before_overwrite(tmp_path: Path) -> None:
    isf = _make_isf(tmp_path, "a.json.xz")
    source, cache = _setup(tmp_path, [_source_entry("a.json.xz", isf)], {"profiles": []})
    original = cache.read_bytes()

    assert _run(source, cache) == 0

    backup = cache.with_suffix(cache.suffix + ".bak")
    assert backup.read_bytes() == original


def test_no_backup_flag_suppresses_backup(tmp_path: Path) -> None:
    isf = _make_isf(tmp_path, "a.json.xz")
    source, cache = _setup(tmp_path, [_source_entry("a.json.xz", isf)], {"profiles": []})

    assert _run(source, cache, "--no-backup") == 0

    assert not cache.with_suffix(cache.suffix + ".bak").exists()


# ── hard errors ─────────────────────────────────────────────────────────────


def test_bare_list_cache_manifest_is_rejected(tmp_path: Path, capsys: Any) -> None:
    isf = _make_isf(tmp_path, "a.json.xz")
    source, cache = _setup(
        tmp_path,
        [_source_entry("a.json.xz", isf)],
        [_cache_entry("Debian_x86.json.xz")],
    )
    before = cache.read_bytes()

    # The selector reads ``manifest.get("profiles", [])`` in
    # ``_load_manifest_profiles``, so a bare list is a shape it cannot read:
    # rejected outright rather than round-tripped into a manifest nothing
    # downstream can load.
    assert _run(source, cache) == 1

    assert "error:" in capsys.readouterr().err
    assert cache.read_bytes() == before  # a rejected run writes nothing


def test_unreadable_manifest_exits_nonzero(tmp_path: Path, capsys: Any) -> None:
    source = tmp_path / "source.json"
    source.write_text("{not json", encoding="utf-8")
    cache = tmp_path / "cache.json"
    _write_json(cache, {"profiles": []})

    assert _run(source, cache) == 1
    assert "error:" in capsys.readouterr().err


def test_missing_cache_manifest_exits_nonzero(tmp_path: Path) -> None:
    isf = _make_isf(tmp_path, "a.json.xz")
    source, _ = _setup(tmp_path, [_source_entry("a.json.xz", isf)], {"profiles": []})

    assert _run(source, tmp_path / "no_such_cache.json") == 1
