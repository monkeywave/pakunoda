"""The thresholds registry resolves against the live code (offline)."""

from __future__ import annotations

import pytest
from gen_thresholds import format_value, measurement_note
from inventory import REPO_ROOT
from thresholds import (
    GROUP_ORDER,
    MEASUREMENT_KEYS,
    PACKAGE_ROOT,
    REASON_KINDS,
    THRESHOLDS,
    Threshold,
    resolve,
)

_IDS = [entry.key for entry in THRESHOLDS]


def _by_key(key: str) -> Threshold:
    return next(entry for entry in THRESHOLDS if entry.key == key)


@pytest.mark.parametrize("entry", THRESHOLDS, ids=_IDS)
def test_entry_resolves_to_a_number(entry: Threshold) -> None:
    resolved = resolve(entry)
    assert isinstance(resolved.value, (int, float))
    assert not isinstance(resolved.value, bool)
    assert (PACKAGE_ROOT / resolved.path).is_file()


@pytest.mark.parametrize("entry", [e for e in THRESHOLDS if e.attr is None], ids=lambda e: e.key)
def test_literal_still_sits_on_its_line(entry: Threshold) -> None:
    resolved = resolve(entry)
    lines = (PACKAGE_ROOT / resolved.path).read_text(encoding="utf-8").splitlines()
    assert repr(entry.literal) in lines[resolved.line - 1], entry.where


def test_keys_are_unique() -> None:
    assert len(_IDS) == len(set(_IDS))


def test_every_group_is_rendered() -> None:
    assert {entry.group for entry in THRESHOLDS} <= set(GROUP_ORDER)


@pytest.mark.parametrize("entry", THRESHOLDS, ids=_IDS)
def test_reason_kind_is_known_and_reason_given(entry: Threshold) -> None:
    assert entry.reason_kind in REASON_KINDS
    assert entry.reason.strip()


@pytest.mark.parametrize(
    "entry", [e for e in THRESHOLDS if e.reason_kind == "heuristic"], ids=lambda e: e.key
)
def test_heuristic_entries_say_what_breaks(entry: Threshold) -> None:
    assert entry.breaks_if and entry.breaks_if.strip()


@pytest.mark.parametrize("entry", [e for e in THRESHOLDS if e.test], ids=lambda e: e.key)
def test_pinning_test_exists(entry: Threshold) -> None:
    assert (REPO_ROOT / str(entry.test)).is_file()


@pytest.mark.parametrize("entry", [e for e in THRESHOLDS if e.measurement], ids=lambda e: e.key)
def test_measurement_key_is_planned(entry: Threshold) -> None:
    assert entry.measurement in MEASUREMENT_KEYS


def test_bytes_render_as_binary_multiples() -> None:
    assert format_value(16384, "bytes") == "16 KiB (16384)"
    assert format_value(2400, "bytes") == "2400 bytes"
    assert format_value(0xFFFF_FFFF_8000_0000, "VA") == "`0xffffffff80000000`"


def test_measurement_note_reports_headroom_or_pending() -> None:
    entry = _by_key("max-task-struct-size")
    assert measurement_note(entry, 14336, {}) == "Measurement pending."
    note = measurement_note(entry, 14336, {"task_struct_size": {"max": 7168, "n": 3}})
    assert note == "Measured max 7 KiB (7168) over 3 kernels (headroom ×2.0)."
