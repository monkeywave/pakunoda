"""Tests for the R6 design-figure table in experiments/pub_tables.py.

``measure_r6_targets.py`` computed three figures into a JSON artifact that
nothing read: a grep across ``experiments/``, ``paper/``, ``.github/`` and every
``*.md``/``*.sh`` found no reference to ``r6_targets.json`` outside the script's
own ``--output`` default, so the numbers were unreachable from the paper. These
tests pin the wiring that closed that gap, and the two properties that make it
safe to depend on: a missing artifact degrades to a LaTeX comment rather than
breaking the paper build, and the caveats the artifact carries reach the table
instead of being dropped on the way.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pub_tables
from pub_tables import table_r6_targets

REPO_ROOT = Path(__file__).resolve().parents[3]


def _artifact(**overrides: Any) -> dict[str, Any]:
    """A minimal r6_targets.json payload, shaped like the real one."""
    payload: dict[str, Any] = {
        "commit": "deadbee",
        "dump_stem": "experiments/dumps/acquired/debian-12_6.1.0-28-arm64",
        "split": {
            "required_total": 36,
            "derived_target_count": 19,
            "caveats": [],
        },
        "fops": {"struct_name": "file_operations", "instances": 375, "pointers": 3},
        "text": {
            "duplicate_name_total": 18,
            "duplicate_names_higher": 18,
            "figures": {
                "by_name": {"recovered": 41845, "total": 41856, "rate": 0.999737},
                "by_address_any_name": {
                    "recovered": 41773, "total": 41773, "rate": 1.0,
                },
                "by_address_exact": {
                    "recovered": 41755, "total": 41773, "rate": 0.999569,
                },
            },
        },
    }
    payload.update(overrides)
    return payload


def _stage(tmp_path: Path, payload: dict[str, Any] | None) -> Path:
    """Write the artifact to its canonical sibling location and return results_dir.

    Mirrors the real layout: ``experiments/tier1_results`` beside
    ``experiments/r6_targets``, which is why the loader looks one directory up.
    """
    results_dir = tmp_path / "tier1_results"
    results_dir.mkdir()
    if payload is not None:
        target = tmp_path / pub_tables.R6_TARGETS_DIRNAME
        target.mkdir()
        (target / pub_tables.R6_TARGETS_FILENAME).write_text(
            json.dumps(payload), encoding="utf-8"
        )
    pub_tables._json_cache.clear()
    return results_dir


def test_a_missing_artifact_degrades_to_a_comment_instead_of_raising(
    tmp_path: Path,
) -> None:
    """The paper build must survive a figure nobody has measured yet."""
    table = table_r6_targets(_stage(tmp_path, None))

    assert table.startswith("% No R6 design figures found")
    assert "measure_r6_targets.py" in table


def test_the_table_reports_all_three_figures_with_their_provenance(
    tmp_path: Path,
) -> None:
    table = table_r6_targets(_stage(tmp_path, _artifact()))

    assert "19 of 36" in table                     # recovery targets
    assert "375 (3 pointers)" in table             # fops instances, not 378
    assert "41755/41773" in table                  # by_address_exact
    assert "deadbee" in table                      # the commit that derived them
    assert "debian-12\\_6.1.0-28-arm64" in table


def test_the_unquotable_recall_rule_is_left_out_of_the_table(tmp_path: Path) -> None:
    """100 % is reachable only by forgiving a wrong address, so it is not a row."""
    table = table_r6_targets(_stage(tmp_path, _artifact()))

    assert "by\\_name" in table
    assert "by\\_address\\_exact" in table
    assert "by\\_address\\_any\\_name" not in table


def test_the_direction_of_the_duplicate_name_residual_survives_into_the_table(
    tmp_path: Path,
) -> None:
    """18 of 18 above ground truth is the finding; 18 alone is not."""
    table = table_r6_targets(_stage(tmp_path, _artifact()))

    assert "18 of 18 above ground truth" in table


def test_an_artifact_caveat_reaches_the_table_as_a_footnote(tmp_path: Path) -> None:
    """A caveat that stays in the JSON cannot warn the reader of the paper."""
    payload = _artifact()
    payload["split"]["caveats"] = [
        "module_kset is read by linux.check_modules but is NOT a member of "
        "VOL3_REQUIRED_SYMBOLS."
    ]

    table = table_r6_targets(_stage(tmp_path, payload))

    assert "module\\_kset is read by linux.check\\_modules" in table
    assert "\\multicolumn{3}{l}{\\footnotesize" in table


def test_a_complete_derivation_adds_no_footnote_rows(tmp_path: Path) -> None:
    table = table_r6_targets(_stage(tmp_path, _artifact()))

    assert "\\footnotesize" not in table


def test_a_partial_artifact_still_renders_the_rows_it_has(tmp_path: Path) -> None:
    """A truncated rerun must not crash the build on a key it never wrote."""
    payload = _artifact()
    payload["text"]["figures"].pop("by_name")

    table = table_r6_targets(_stage(tmp_path, payload))

    assert "by\\_address\\_exact" in table
    assert "by\\_name" not in table
    assert table.rstrip().endswith("\\end{table}")


def test_the_table_states_the_load_base_the_recall_was_measured_on(
    tmp_path: Path,
) -> None:
    """A same-base run says so explicitly, so silence never has to be interpreted."""
    payload = _artifact()
    payload["text"]["load_base_delta"] = 0

    table = table_r6_targets(_stage(tmp_path, payload))

    assert "load-base delta" in table
    assert "0 (same base)" in table
    assert "\\footnotesize" not in table


def test_a_relocated_profile_is_flagged_beside_its_recall_figures(
    tmp_path: Path,
) -> None:
    """The failed-de-shift case: 0 % recall must not print without its cause.

    The recall rules compare absolute addresses and the residual does not, so a
    relocation shows up as ``exact_rate = 0`` beside ``duplicate_name_total = 0``.
    Both the delta row and a footnote say what happened.
    """
    payload = _artifact()
    payload["text"]["load_base_delta"] = 0x1000000
    payload["text"]["load_base_warning"] = (
        "the profiles do not share a load base, so every recall figure above "
        "describes ONE relocation rather than per-symbol misses."
    )

    table = table_r6_targets(_stage(tmp_path, payload))

    assert "0x1000000" in table
    assert "do not share a load base" in table
    assert "\\multicolumn{3}{l}{\\footnotesize" in table


def test_an_artifact_predating_the_delta_field_still_renders(tmp_path: Path) -> None:
    """An older artifact reports no delta rather than crashing the paper build."""
    table = table_r6_targets(_stage(tmp_path, _artifact()))

    assert "0 (same base)" in table
    assert table.rstrip().endswith("\\end{table}")


def test_a_relocated_artifact_without_a_warning_field_still_gets_one(
    tmp_path: Path,
) -> None:
    """The table must be able to say it even for an artifact that could not."""
    payload = _artifact()
    payload["text"]["load_base_delta"] = 0x200000

    table = table_r6_targets(_stage(tmp_path, payload))

    assert "do not share a load base" in table


def test_an_artifact_staged_in_the_results_dir_wins(tmp_path: Path) -> None:
    """An explicit results directory overrides the canonical location."""
    results_dir = _stage(tmp_path, _artifact())
    override = _artifact()
    override["split"]["derived_target_count"] = 7
    (results_dir / pub_tables.R6_TARGETS_FILENAME).write_text(
        json.dumps(override), encoding="utf-8"
    )
    pub_tables._json_cache.clear()

    assert "7 of 36" in table_r6_targets(results_dir)
