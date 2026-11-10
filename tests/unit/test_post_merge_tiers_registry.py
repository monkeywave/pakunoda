"""Consistency of the post-merge tier table (`POST_MERGE_TIERS`)."""

from __future__ import annotations

from pakunoda.forced_recovery import FORCE_RECOVERY_TIERS
from pakunoda.pipeline_stages.post_merge_tiers import (
    POST_MERGE_TIERS,
    PROC_NET_TIER,
    STATIC_OBJECTS_TIER,
    TIMEKEEPING_TIER,
)


def test_run_order_is_proc_net_then_timekeeping_then_static_objects() -> None:
    assert POST_MERGE_TIERS == (PROC_NET_TIER, TIMEKEEPING_TIER, STATIC_OBJECTS_TIER)


def test_every_tier_writes_its_own_metadata_and_timing_key() -> None:
    metadata_keys = [spec.metadata_key for spec in POST_MERGE_TIERS]
    timing_keys = [spec.timing_key for spec in POST_MERGE_TIERS]
    assert len(set(metadata_keys)) == len(metadata_keys)
    assert len(set(timing_keys)) == len(timing_keys)


def test_ledger_tiers_and_force_flags_name_real_force_recovery_tiers() -> None:
    for spec in POST_MERGE_TIERS:
        assert spec.ledger_tier in FORCE_RECOVERY_TIERS, spec.metadata_key
        assert spec.force_flag is None or spec.force_flag in FORCE_RECOVERY_TIERS
