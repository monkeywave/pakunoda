"""Pipeline wiring for the ``__bug_table`` carve (no-metadata cascade N3).

`carve_bug_table` was in the tree and tested but nothing in the pipeline called
it. These tests pin the decisions the wiring makes: it records the build
fingerprint's facts on the donor path, distinguishes a buildable fingerprint
from a located-but-unbuildable table, keeps a declined carve non-fatal, and
never lets a carve error abort the run. The carve produces no symbols, so unlike
the ksymtab wiring there is no symbol merge -- the donor-path placement and the
no-consumer gate are its only two gates, the VA/PA delta being an input the
carve decides about per layout rather than a precondition of the rung. The
no-consumer gate is closed in the tree today, so every case here bar its own
tests opens it and describes what the carve does once a consumer lands.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock

from pakunoda.arch.registry import X86_64
from pakunoda.config import PakunodaConfig
from pakunoda.core.deshift import KALLSYMS_VA_BITS_KEY
from pakunoda.errors import OutOfBoundsError
from pakunoda.pipeline import (
    _BUG_TABLE_FINGERPRINT_HAS_CONSUMER,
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
from pakunoda.recovery.ksymtab import LAYOUT_ABS64, KsymtabFacts

if TYPE_CHECKING:
    import pytest

_ARCH = X86_64
_CONFIG = PakunodaConfig()
_DELTA = 0xFFFF_FFFF_8000_0000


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


def _ksymtab_facts(va_pa_delta: int | None) -> KsymtabFacts:
    """A minimal `KsymtabFacts` carrying the one field the wiring reads."""
    return KsymtabFacts(
        symbols={},
        entry_count=1,
        layout=LAYOUT_ABS64,
        strings_start=0x1000,
        strings_end=0x1800,
        table_start=0x4000,
        va_pa_delta=va_pa_delta,
    )


#: A delta-bearing ksymtab, the ordinary case: the abs64 self-derive succeeded.
#: It is the default only because it is the less interesting of the two inputs
#: to vary -- not because the carve requires it. See `_carve` below.
_KSYMTAB_WITH_DELTA = _ksymtab_facts(_DELTA)


def _carve(
    monkeypatch: pytest.MonkeyPatch,
    carve: Any,
    *,
    ksymtab: KsymtabFacts | None = _KSYMTAB_WITH_DELTA,
    has_consumer: bool = True,
    kernel_version: str = "4.9.0",
    va_bits: int | None = None,
) -> PipelineResult:
    """Drive `_carve_bug_table` with `carve_bug_table` patched to *carve*.

    *ksymtab* is placed on the result before the call, because the wiring reads
    `result.ksymtab` for the abs64 self-derived delta; it defaults to a
    delta-bearing table merely as the ordinary case. A delta is emphatically
    *not* a precondition of this carve -- the common ``rel_verbose`` fingerprint
    is delta-free, so `ksymtab=None` still reaches `carve_bug_table`, which is
    what `TestDeltaPlumbing` pins. *has_consumer*
    stands in for `_BUG_TABLE_FINGERPRINT_HAS_CONSUMER` and defaults to True --
    the tree's own value is False today, and every case here but the gate's own
    tests describes what the carve does once a consumer lands. *kernel_version*
    is the release the result carries, which the wiring forwards to the carve
    as ``version_hint``.
    """
    monkeypatch.setattr(
        "pakunoda.pipeline._BUG_TABLE_FINGERPRINT_HAS_CONSUMER", has_consumer
    )
    monkeypatch.setattr("pakunoda.pipeline.carve_bug_table", carve)
    result = PipelineResult(kernel_version=kernel_version)
    result.ksymtab = ksymtab
    if va_bits is not None:
        result.metadata[KALLSYMS_VA_BITS_KEY] = va_bits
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


class TestConsumerGate:
    """The carve is held off entirely while nothing reads its fingerprint.

    `result.bug_table` and `BUG_TABLE_KEY` have no reader in the tree -- donor
    selection ranks on the banner, donors carrying no fingerprint to rank
    against -- so the full-dump sweep is not paid. The gate is a build-time
    constant precisely so a future consumer's enablement is one edit, and the
    open-gate case below is already pinned.
    """

    def test_tree_default_holds_the_carve_off(self) -> None:
        # The shipped value, asserted directly: a flip to True is a deliberate
        # act that has to change this line too.
        assert _BUG_TABLE_FINGERPRINT_HAS_CONSUMER is False

    def test_no_consumer_skips_the_carve(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _boom(*a: Any, **k: Any) -> Any:
            raise AssertionError("carve_bug_table must not be called")

        result = _carve(monkeypatch, _boom, has_consumer=False)

        assert result.bug_table is None
        assert BUG_TABLE_KEY not in result.metadata
        assert "bug_table" in result.timings

    def test_no_consumer_records_no_warning(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # A `result.warnings` entry describes the image; this skip describes the
        # tree and would read identically on every run, so it is logged instead.
        result = _carve(
            monkeypatch, lambda *a, **k: (None, "unreachable"), has_consumer=False
        )

        assert result.warnings == []

    def test_the_gate_holds_without_a_delta_too(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The gate does not care what the ksymtab rung found. The cases above
        # close it on a delta-bearing run (`_carve`'s default); this closes it
        # on a delta-free one, so the gate is pinned as consumer-only rather
        # than as something the delta could influence from either side.
        def _boom(*a: Any, **k: Any) -> Any:
            raise AssertionError("carve_bug_table must not be called")

        result = _carve(monkeypatch, _boom, ksymtab=None, has_consumer=False)

        assert result.bug_table is None
        assert result.warnings == []

    def test_an_open_gate_runs_the_carve(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Pins the capability against the day the constant flips: nothing but
        # the constant needs to change for the carve to record its facts again.
        facts = _facts(fingerprint=frozenset({("mm/slab.c", 42)}), entry_count=1)
        result = _carve(
            monkeypatch, lambda *a, **k: (facts, None), has_consumer=True
        )

        assert result.bug_table is facts
        assert result.metadata[BUG_TABLE_KEY]["fingerprint_size"] == 1


class TestDeltaPlumbing:
    """The delta reaches the carve as an input, and never gates the rung.

    `va_pa_delta` used to be hardcoded to None at this call site, so an
    absolute-layout table could never be read even on a run whose ksymtab rung
    had derived a delta. Nothing but an assertion on the value passed through
    would catch that regressing. The delta is deliberately *not* a precondition:
    only `_resolve_absolute` needs one, while the common ``rel_verbose``
    fingerprint is delta-free, so a delta-free run must still reach the carve.
    """

    def test_ksymtab_delta_is_passed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        seen: dict[str, Any] = {}

        def _stub(*a: Any, **k: Any) -> Any:
            seen.update(k)
            return None, "no table"

        _carve(monkeypatch, _stub, ksymtab=_ksymtab_facts(_DELTA))

        assert seen["va_pa_delta"] == _DELTA

    def test_a_delta_free_run_still_carves(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Retargeted from a test that pinned a delta gate here. That gate
        # over-fired -- `kernel_tables.py:253` builds the rel_verbose
        # fingerprint with no delta at all -- so the live contract is the
        # opposite one: no delta means the carve runs anyway, with None.
        seen: dict[str, Any] = {}
        facts = _facts(fingerprint=frozenset({("kernel/fork.c", 7)}), entry_count=1)

        def _stub(*a: Any, **k: Any) -> Any:
            seen.update(k)
            return facts, None

        result = _carve(monkeypatch, _stub, ksymtab=None)

        assert seen["va_pa_delta"] is None
        assert result.bug_table is facts
        assert BUG_TABLE_KEY in result.metadata


class TestVersionHintPlumbing:
    """The carve receives the recovered release, and "" arrives as None.

    `carve_bug_table` takes a `version_hint` so it can prefer the ``bug_entry``
    layout that release used. The pipeline passes ``result.kernel_version or
    None``, and both halves of that expression matter: the release must reach
    the carve at all, and an *empty* release -- the state a run that never
    identified a kernel is left in -- must arrive as None, "unstated", rather
    than as ``""``, a release that matches nothing. Deleting the argument
    outright used to fail no test, because the carve stubs swallow ``**kwargs``.
    """

    @staticmethod
    def _capturing_carve() -> tuple[dict[str, Any], Any]:
        """A declining carve stub that records the keyword arguments given."""
        seen: dict[str, Any] = {}

        def _stub(*a: Any, **k: Any) -> Any:
            seen.update(k)
            return None, "no table"

        return seen, _stub

    def test_the_recovered_release_is_passed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        seen, carve = self._capturing_carve()

        _carve(monkeypatch, carve, kernel_version="5.15.0")

        assert seen["version_hint"] == "5.15.0"

    def test_an_empty_release_arrives_as_none(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        seen, carve = self._capturing_carve()

        _carve(monkeypatch, carve, kernel_version="")

        assert seen["version_hint"] is None

    def test_the_inferred_address_width_is_passed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The de-shift's width reaches the carve, not just the release.

        The release and the width are the two halves of one key, and the width
        was the half that never travelled: every image-window gate in the carve
        moves by 0x7fc000000000 between a 39-bit and a 48-bit arm64 build.
        `_scan_live_kallsyms` publishes the width into `result.metadata` before
        this rung runs, so the wiring reads it back with `inferred_va_bits`.
        """
        seen, carve = self._capturing_carve()

        _carve(monkeypatch, carve, va_bits=39)

        assert seen["va_bits"] == 39

    def test_an_unpublished_width_arrives_as_none(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No published width is None -- the architecture's own default.

        See `tests.unit.test_pipeline_ksymtab` for the two paths through
        `_scan_live_kallsyms` that publish nothing.
        """
        seen, carve = self._capturing_carve()

        _carve(monkeypatch, carve)

        assert seen["va_bits"] is None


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
