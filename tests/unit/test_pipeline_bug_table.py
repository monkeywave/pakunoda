"""Pipeline wiring for the ``__bug_table`` carve (no-metadata cascade N3).

`carve_bug_table` was in the tree and tested but nothing in the pipeline called
it. These tests pin the decisions the wiring makes: it records the build
fingerprint's facts on the donor path, distinguishes a buildable fingerprint
from a located-but-unbuildable table, keeps a declined carve non-fatal, and
never lets a carve error abort the run. The carve produces no symbols, so unlike
the ksymtab wiring there is no symbol merge and no cost gate -- the donor-path
placement is the only gate.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock

from pakunoda.arch.registry import X86_64
from pakunoda.config import PakunodaConfig
from pakunoda.errors import OutOfBoundsError
from pakunoda.pipeline import (
    BUG_TABLE_KEY,
    BUG_TABLE_PROVENANCE,
    Pipeline,
    PipelineResult,
)
from pakunoda.recovery.kernel_tables import (
    BUG_TABLE_NO_BUGVERBOSE_WARNING,
    BUG_TABLE_NOT_FOUND_WARNING,
    LAYOUT_REL_NONVERBOSE,
    LAYOUT_REL_VERBOSE,
    BugTableFacts,
)

if TYPE_CHECKING:
    import pytest

_ARCH = X86_64
_CONFIG = PakunodaConfig()


def _facts(
    *,
    fingerprint: frozenset[tuple[str, int]],
    entry_count: int,
    layout: str = LAYOUT_REL_VERBOSE,
    digest: str = "abc123def456",
) -> BugTableFacts:
    """A synthetic `BugTableFacts` carrying just the fields the wiring reads."""
    return BugTableFacts(
        fingerprint=fingerprint,
        basename_fingerprint=frozenset(
            (path.rsplit("/", 1)[-1], line) for path, line in fingerprint
        ),
        digest=digest if fingerprint else "",
        entry_count=entry_count,
        layout=layout,
        table_start=0x4000,
        address_to_file=MappingProxyType({}),
        va_pa_delta=None,
    )


def _carve(
    monkeypatch: pytest.MonkeyPatch,
    carve: Any,
) -> PipelineResult:
    """Drive `_carve_bug_table` with `carve_bug_table` patched to *carve*."""
    monkeypatch.setattr("pakunoda.pipeline.carve_bug_table", carve)
    result = PipelineResult(kernel_version="4.9.0")
    Pipeline._carve_bug_table(result, MagicMock(name="dump"), _ARCH, _CONFIG)
    return result


class TestHappyRecord:
    """A resolved fingerprint is recorded whole, with its timing."""

    def test_fingerprint_recorded(self, monkeypatch: pytest.MonkeyPatch) -> None:
        fingerprint = frozenset({("kernel/fork.c", 1234), ("mm/slab.c", 42)})
        facts = _facts(fingerprint=fingerprint, entry_count=2, digest="deadbeef00")
        result = _carve(monkeypatch, lambda *a, **k: (facts, None))

        assert result.bug_table is facts
        record = result.metadata[BUG_TABLE_KEY]
        assert record["provenance"] == BUG_TABLE_PROVENANCE
        assert record["layout"] == LAYOUT_REL_VERBOSE
        assert record["entry_count"] == 2
        assert record["digest"] == "deadbeef00"
        assert record["fingerprint_size"] == 2
        assert "bug_table" in result.timings


class TestDecline:
    """A carve that finds no table records a warning and keeps nothing."""

    def test_declined_carve(self, monkeypatch: pytest.MonkeyPatch) -> None:
        reason = BUG_TABLE_NOT_FOUND_WARNING.format(8)
        result = _carve(monkeypatch, lambda *a, **k: (None, reason))

        assert result.bug_table is None
        assert BUG_TABLE_KEY not in result.metadata
        assert any(reason in w for w in result.warnings)
        assert "bug_table" in result.timings


class TestNonVerboseHybrid:
    """A located-but-unbuildable table records its existence, empty fingerprint."""

    def test_records_existence_without_fingerprint(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        facts = _facts(
            fingerprint=frozenset(),
            entry_count=20,
            layout=LAYOUT_REL_NONVERBOSE,
        )
        reason = BUG_TABLE_NO_BUGVERBOSE_WARNING.format(20)
        result = _carve(monkeypatch, lambda *a, **k: (facts, reason))

        assert result.bug_table is facts
        record = result.metadata[BUG_TABLE_KEY]
        assert record["layout"] == LAYOUT_REL_NONVERBOSE
        assert record["entry_count"] == 20
        assert record["fingerprint_size"] == 0
        assert record["digest"] == ""
        # The tri-state warning is surfaced, not dropped: the fingerprint_size==0
        # above is the fact, this is the reason a reader needs alongside it.
        assert any("located but unbuildable" in w for w in result.warnings)
        assert any(reason in w for w in result.warnings)


class TestCarveErrorIsCaught:
    """A carve error is recorded as a warning without raising; timing still set."""

    def test_error_recorded(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def _boom(*a: Any, **k: Any) -> Any:
            raise OutOfBoundsError("read past the dump")

        result = _carve(monkeypatch, _boom)

        assert result.bug_table is None
        assert BUG_TABLE_KEY not in result.metadata
        assert any("__bug_table carve failed" in w for w in result.warnings)
        assert "bug_table" in result.timings
