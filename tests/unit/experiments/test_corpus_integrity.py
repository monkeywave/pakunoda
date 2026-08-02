"""Guards that a non-memory-image cannot re-enter the evaluation corpus.

An Android emulator snapshot sat in ``experiments/dumps/acquired/`` for three
months and was reported as a covered corpus row. Two facts about it were
individually visible the whole time and neither was checked: its sidecar
``.meta.json`` recorded ``acquisition_tool: "emulator-snapshot"`` while every
real capture records ``avml``/``lime``/``lemon``, and its ISF recorded
``producer: {"name": "btf2json"}`` while every real profile records
``pakunoda``. It was retired on 2026-07-31 to
``experiments/dumps/acquired.bak/emulator_snapshot_2026-07-31/``.

These tests check the corpus by those two properties rather than by that one
dump's id, so the next such file is caught on the day it lands regardless of
what it is called. ``discover_dumps`` had no test coverage of any kind before
this file.

The module skips when the corpus is absent, so a checkout without the ~169 GB
of dumps (they ship via Zenodo, not git) still runs green in CI.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "experiments"))

from pub_tables import (  # noqa: E402
    EXPECTED_COVERAGE_DUMPS,
    FOREIGN_PRODUCER_DUMPS,
    PAKUNODA_ISF_PRODUCER,
    UNTESTABLE_DUMPS,
    _is_untestable_dump,
)
from run_plugin_coverage import (  # noqa: E402
    PHYSICAL_ACQUISITION_TOOLS,
    DumpEntry,
    discover_dumps,
)

ACQUIRED = REPO_ROOT / "experiments" / "dumps" / "acquired"
MANIFEST = REPO_ROOT / "experiments" / "dumps" / "manifest.json"

#: Every file a retired dump would leave behind in the live corpus directory.
RETIRED_SUFFIXES = (".raw", ".lime", ".isf.json", ".meta.json")

pytestmark = pytest.mark.skipif(
    not ACQUIRED.is_dir(),
    reason="corpus absent (experiments/dumps/ ships via Zenodo, not git)",
)


@pytest.fixture(scope="module")
def discovered() -> list[DumpEntry]:
    """Every dump ``discover_dumps`` finds in the real corpus directory."""
    return discover_dumps(ACQUIRED)


@pytest.fixture(scope="module")
def manifest_acquisition_tools() -> dict[str, str | None]:
    """``acquisition_tool`` per dump id from the tracked corpus manifest.

    Not every dump has a sidecar ``.meta.json`` -- ``arch_6.19.10-arch1-1`` has
    none and records ``meta_path: null`` -- so the manifest is the authoritative
    record for those. It is also the only one of the two that is tracked in git.
    """
    pairs = json.loads(MANIFEST.read_text(encoding="utf-8"))["pairs"]
    return {entry["id"]: entry.get("acquisition_tool") for entry in pairs}


def _isf_producer(isf_path: Path) -> str | None:
    """Return an ISF's ``metadata.producer.name`` without parsing the whole file.

    A corpus ISF is 10-60 MB and the whole set is ~600 MB, so a full
    ``json.loads`` per dump costs ~5.4 s and ~600 MB of peak RSS to read twenty
    short strings. A fixed-length prefix read is *not* a safe substitute:
    Pakunoda emits top-level keys sorted, so ``metadata`` follows the ``enums``
    block and lands past byte 650 000 (past 1 200 000 on the larger kernels).
    Only dwarf2json happens to put it first. So scan for the key, then decode
    just the object that follows it.
    """
    needle = b'"metadata"'
    with isf_path.open("rb") as handle:
        window = b""
        while True:
            chunk = handle.read(1 << 20)
            if not chunk:
                return None
            window += chunk
            index = window.find(needle)
            if index != -1:
                # Ensure the value itself is inside the window before decoding.
                window += handle.read(1 << 12)
                tail = window[index + len(needle):].lstrip(b" \t\r\n:")
                try:
                    metadata, _ = json.JSONDecoder().raw_decode(
                        tail.decode("utf-8", errors="ignore")
                    )
                except ValueError:
                    return None
                producer = metadata.get("producer")
                return producer.get("name") if isinstance(producer, dict) else None
            # Keep a needle-length overlap so a split key is still found.
            window = window[-len(needle):]


class TestCorpusDenominator:
    """The published denominator must match what discovery actually finds."""

    def test_discovered_corpus_matches_the_published_denominator(
        self, discovered: list[DumpEntry]
    ) -> None:
        """A dump appearing or vanishing must not silently move the denominator.

        Holds both before the Android retirement (21 found - 1 excluded) and
        after it (20 found - 0 excluded), because the point is the agreement
        between discovery and ``EXPECTED_COVERAGE_DUMPS``, not either number.

        Reuses ``pub_tables._is_untestable_dump`` rather than testing membership
        inline, so this denominator and the published one cannot diverge if the
        exclusion rule ever stops being an exact id match.
        """
        testable = sum(
            1
            for entry in discovered
            if not _is_untestable_dump({"dump_id": entry.dump_id})
        )
        assert testable == EXPECTED_COVERAGE_DUMPS, (
            f"discovery found {testable} testable dumps but the paper reports "
            f"{EXPECTED_COVERAGE_DUMPS}; reconcile before measuring"
        )

    def test_retired_dumps_have_no_live_data_files(self) -> None:
        """An excluded dump must be gone from acquired/, not merely filtered.

        Leaving the file in place means the next fresh run rediscovers it,
        ``num_dumps`` becomes 21, and ``pub_tables`` raises on the mismatch --
        an error whose message points nowhere near the real cause.
        """
        for dump_id in UNTESTABLE_DUMPS:
            live = [
                path
                for path in (
                    ACQUIRED / f"{dump_id}{suffix}" for suffix in RETIRED_SUFFIXES
                )
                if path.exists()
            ]
            assert live == [], (
                f"{dump_id} is in UNTESTABLE_DUMPS but still has live files in "
                f"acquired/: {[p.name for p in live]}"
            )


class TestCorpusProvenance:
    """Every discovered dump must be a physical capture with its own ISF."""

    def test_no_discovered_dump_is_an_emulator_snapshot(
        self,
        discovered: list[DumpEntry],
        manifest_acquisition_tools: dict[str, str | None],
    ) -> None:
        """Catch the retired row by its actual defect, not by its name.

        A missing sidecar is not a free pass -- an earlier version of this test
        skipped a dump whose ``.meta.json`` was absent, which silently exempted
        one of the twenty. It falls back to the manifest instead, and a dump that
        neither source vouches for is an offender.
        """
        offenders = {}
        for entry in discovered:
            tool = entry.acquisition_tool or manifest_acquisition_tools.get(
                entry.dump_id
            )
            if tool not in PHYSICAL_ACQUISITION_TOOLS:
                offenders[entry.dump_id] = tool
        assert offenders == {}, (
            "dumps not acquired from physical memory are in the corpus: "
            f"{offenders}; expected one of {sorted(PHYSICAL_ACQUISITION_TOOLS)} "
            "from either the sidecar .meta.json or manifest.json"
        )

    def test_foreign_isf_producers_are_exactly_the_known_set(
        self, discovered: list[DumpEntry]
    ) -> None:
        """The check that would have caught the fabricated row on day one.

        Compares against :data:`FOREIGN_PRODUCER_DUMPS` as an exact mapping, so a
        new foreign-producer ISF fails, a *changed* producer fails, and repairing
        a known one also fails -- forcing that list to shrink rather than rot.

        Not marked ``slow``: CI runs ``-m "not slow"``, and a guard that does not
        run in CI is not a guard. ``_isf_producer`` keeps the whole sweep at
        ~0.01 s.
        """
        offenders = {}
        for entry in discovered:
            producer = _isf_producer(entry.isf_path)
            if producer != PAKUNODA_ISF_PRODUCER:
                offenders[entry.dump_id] = producer

        assert offenders == FOREIGN_PRODUCER_DUMPS, (
            "the set of corpus ISFs not produced by Pakunoda changed; these "
            "rows compare another tool's profile against ground truth under a "
            f"Pakunoda label.\n  found:    {offenders}\n"
            f"  expected: {dict(FOREIGN_PRODUCER_DUMPS)}"
        )
