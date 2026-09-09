"""Tests for the tier scoring in experiments/verify_symbol_recovery.py.

The `__ksymtab` carve and the two per-CPU tiers below it were, until this
scoring existed, the only symbol sources in the cascade with no measured
verdict anywhere: the cost gate skips the carve on precisely the dumps whose
kallsyms could check it, so the published artifact reports ``answered 0`` on
every image the rung fired on.  What is pinned here is the arithmetic that
turns the pipeline's verification records into verdicts -- not the pipeline,
which `tests/unit/test_pipeline_ksymtab.py` covers, and not a real dump, which
takes minutes and would pin memory content rather than the reduction.

The reduction has two ways to be quietly wrong and both are pinned below: it
can drop a name out of every bucket, so a tier's denominator silently shrinks;
and it can read a skipped tier as an abstaining one, which turns "never ran"
into "found nothing".
"""

from __future__ import annotations

from typing import Any

from verify_symbol_recovery import (
    TIER_SAMPLE_CAP,
    TIER_WRONG_CAP,
    TIERS,
    VERDICTS,
    score_tier,
    summarise_tiers,
    tier_records,
)


def _scored(**kwargs: Any) -> dict[str, Any]:
    defaults: dict[str, Any] = {
        "frame": "link",
        "ran": True,
        "carved": {},
        "kallsyms": {},
        "reference": {},
    }
    return score_tier("t", **(defaults | kwargs))


class TestTheFiveVerdicts:
    """Each verdict is reachable, and from the condition that names it."""

    def test_an_agreeing_name_is_exact(self) -> None:
        counts = _scored(carved={"printk": 0x1000}, kallsyms={"printk": 0x1000})
        assert counts["counts"]["kallsyms"]["exact"] == 1

    def test_a_disagreeing_name_is_wrong(self) -> None:
        record = _scored(carved={"printk": 0x9999}, kallsyms={"printk": 0x1000})
        assert record["counts"]["kallsyms"]["wrong"] == 1
        assert record["wrong"]["kallsyms"][0]["symbol"] == "printk"
        assert record["wrong"]["kallsyms"][0]["delta"] == 0x9999 - 0x1000

    def test_a_name_the_oracle_has_and_the_tier_missed_is_abstained(self) -> None:
        record = _scored(carved={}, kallsyms={"printk": 0x1000})
        assert record["counts"]["kallsyms"]["abstained"] == 1

    def test_the_same_name_is_not_attempted_when_the_tier_never_ran(self) -> None:
        """A skipped tier must not read as a tier that searched and failed.

        This is the whole reason the carve is unmeasured today: the cost gate
        skips it wherever kallsyms is complete, and a reduction that scored
        that as an abstention would report the gate's decision as the carve's.
        """
        record = _scored(carved={}, kallsyms={"printk": 0x1000}, ran=False)
        assert record["counts"]["kallsyms"]["not_attempted"] == 1
        assert record["counts"]["kallsyms"]["abstained"] == 0

    def test_a_name_no_oracle_carries_is_no_oracle(self) -> None:
        record = _scored(carved={"exotic": 0x1000})
        assert record["counts"]["kallsyms"]["no_oracle"] == 1


class TestThePartitionIsComplete:
    """Every name reaches exactly one bucket, per oracle.

    Without this a name can vanish from the denominator, and a tier that
    answered half its universe reports a perfect score over the half it
    answered.
    """

    def test_the_counts_sum_to_the_universe(self) -> None:
        record = _scored(
            carved={"a": 1, "b": 2, "c": 3},
            kallsyms={"a": 1, "b": 99, "d": 4},
            reference={"a": 1},
        )
        universe = {"a", "b", "c", "d"}
        for oracle in ("kallsyms", "reference"):
            assert sum(record["counts"][oracle].values()) == len(universe)

    def test_the_reference_profile_does_not_widen_the_universe(self) -> None:
        """A tier answers for its own domain, not for every symbol in the kernel.

        Measured on `ubuntu-22.04_6.1.128-pakunoda-kallsymsall`: scoring the
        `__ksymtab` carve against all 180,660 rows of the paired ISF buried
        11,992 real verdicts under 168,668 abstentions for names that are not
        exports at all. Recall against the full export set is reported by
        `expected_total`/`missed_total` instead.
        """
        record = _scored(
            carved={"printk": 1},
            kallsyms={"printk": 1},
            reference={f"unrelated{i}": i for i in range(500)} | {"printk": 1},
        )

        for oracle in ("kallsyms", "reference"):
            assert sum(record["counts"][oracle].values()) == 1
            assert record["counts"][oracle]["exact"] == 1

    def test_a_name_only_the_oracle_knows_is_still_counted(self) -> None:
        record = _scored(carved={}, kallsyms={"only_kallsyms": 1})
        assert sum(record["counts"]["kallsyms"].values()) == 1


class TestTruncation:
    """Findings are listed; absences are sampled. Totals stay untruncated."""

    def test_wrong_answers_are_capped_but_counted_in_full(self) -> None:
        n = TIER_WRONG_CAP + 10
        carved = {f"s{i}": i + 1 for i in range(n)}
        kallsyms = {f"s{i}": 0xF000 + i for i in range(n)}
        record = _scored(carved=carved, kallsyms=kallsyms)

        assert record["counts"]["kallsyms"]["wrong"] == n
        assert len(record["wrong"]["kallsyms"]) == TIER_WRONG_CAP

    def test_absences_are_sampled_but_counted_in_full(self) -> None:
        n = TIER_SAMPLE_CAP + 10
        kallsyms = {f"s{i}": i + 1 for i in range(n)}
        record = _scored(carved={}, kallsyms=kallsyms)

        assert record["counts"]["kallsyms"]["abstained"] == n
        assert len(record["absent_sample"]["kallsyms"]) == TIER_SAMPLE_CAP


def _records(
    *,
    ksymtab: dict[str, Any] | None = None,
    percpu_datasec: dict[str, Any] | None = None,
    reference: dict[str, Any] | None = None,
    ksymtab_ran: bool = False,
    datasec_ran: bool = False,
) -> dict[str, Any]:
    """`tier_records` with every block empty and every tier unrun by default."""
    return tier_records(
        ksymtab or {},
        percpu_datasec or {},
        reference or {},
        ksymtab_ran=ksymtab_ran,
        datasec_ran=datasec_ran,
    )


class TestTierRecords:
    """The three tiers are read out of the pipeline's own records."""

    def test_all_three_tiers_are_produced(self) -> None:
        records = _records()
        assert tuple(records) == TIERS

    def test_an_unrun_tier_is_reported_as_not_having_run(self) -> None:
        records = _records(ksymtab_ran=False, datasec_ran=False)
        assert not records["ksymtab_exports"]["ran"]
        assert not records["btf_percpu"]["ran"]

    def test_a_located_table_counts_as_having_run(self) -> None:
        """`ksymtab_ran` comes from the adopted key the carve writes.

        It is written whenever the carve found a table, including one it could
        not name -- which is the state four corpus rows are in, and the state
        that must not be reported as "skipped".
        """
        records = _records(ksymtab_ran=True)
        assert records["ksymtab_exports"]["ran"]

    def test_the_export_recall_figures_are_carried_through(self) -> None:
        ksymtab = {
            "layout": "prel32_v3",
            "entry_count": 12029,
            "exports": {
                "frame": "link",
                "carved": {"printk": 0x1000},
                "oracle": {"printk": 0x1000},
                "disagreements": [],
                "expected_total": 12026,
                "missed_total": 11,
                "missed_sample": ["vfree"],
            },
        }
        record = _records(ksymtab=ksymtab, ksymtab_ran=True)["ksymtab_exports"]

        assert record["expected_total"] == 12026
        assert record["missed_total"] == 11
        assert record["layout"] == "prel32_v3"
        assert record["counts"]["kallsyms"]["exact"] == 1

    def test_the_percpu_tiers_are_not_scored_against_the_reference(self) -> None:
        """A section offset is not an address, and the reference is an address table.

        A paired ISF need not carry per-CPU variables at their section-relative
        value, so scoring them against it would manufacture verdicts out of a
        frame mismatch.
        """
        ksymtab = {
            "percpu": {
                "frame": "percpu-offset",
                "carved": {"current_task": 0x1AD00},
                "oracle": {"current_task": 0x1AD00},
                "frame_conflicts": [],
            }
        }
        reference = {"current_task": 0xFFFF_FFFF_8200_0000}
        record = _records(
            ksymtab=ksymtab, reference=reference, ksymtab_ran=True
        )["ksymtab_percpu"]

        assert record["reference_oracle_count"] == 0
        assert record["counts"]["reference"]["wrong"] == 0

    def test_the_datasec_decline_is_carried_through(self) -> None:
        percpu_datasec = {
            "frame": "percpu-offset",
            "section_linked_at_zero": False,
            "section_size": 0x2CF28,
            "variables": 296,
            "carved": {},
            "oracle": {},
            "supplied_by_ksymtab": [],
            "frame_conflicts": [],
        }
        record = _records(percpu_datasec=percpu_datasec)["btf_percpu"]

        assert record["section_linked_at_zero"] is False
        assert record["variables"] == 296
        assert not record["ran"]


class TestSummariseTiers:
    """Corpus totals equal the per-row counts they came from."""

    def test_totals_add_up_across_rows(self) -> None:
        rows = [
            {
                "image_id": f"img{i}",
                "tiers": {
                    "ksymtab_exports": _scored(
                        carved={"printk": 0x1000}, kallsyms={"printk": 0x1000}
                    ),
                    "ksymtab_percpu": _scored(),
                    "btf_percpu": _scored(),
                },
            }
            for i in range(3)
        ]
        summary = summarise_tiers(rows)

        assert summary["ksymtab_exports"]["totals"]["kallsyms"]["exact"] == 3
        assert summary["ksymtab_exports"]["images_ran"] == 3

    def test_a_wrong_answer_is_named_with_its_image(self) -> None:
        rows = [
            {
                "image_id": "the_image",
                "tiers": {
                    "ksymtab_exports": _scored(
                        carved={"printk": 0x9999}, kallsyms={"printk": 0x1000}
                    ),
                },
            }
        ]
        wrong = summarise_tiers(rows)["ksymtab_exports"]["wrong_on"]

        assert len(wrong) == 1
        assert wrong[0]["image_id"] == "the_image"
        assert wrong[0]["symbol"] == "printk"

    def test_a_row_without_a_tier_block_is_skipped_not_counted(self) -> None:
        summary = summarise_tiers([{"image_id": "x", "tiers": {}}])
        for tier in TIERS:
            assert summary[tier]["images_ran"] == 0
            assert sum(summary[tier]["totals"]["kallsyms"].values()) == 0


def test_every_verdict_name_is_a_known_one() -> None:
    record = _scored(carved={"a": 1}, kallsyms={"a": 2})
    assert set(record["counts"]["kallsyms"]) == set(VERDICTS)
