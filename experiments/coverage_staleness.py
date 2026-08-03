"""Staleness guard for cached plugin-coverage artifacts.

A coverage report measures specific ISF files at a specific time. It stops being
evidence the moment one of those ISFs is regenerated -- and nothing in the
artifact says so, because it keeps its shape, its dump count and its summary. The
project has paid for this twice: the corpus once read 13/16 while the code was
already correct, and the stream gate was quoted across three handoffs from a
2026-05-10 artifact that predated two later fixes.

The check is a property of any artifact rather than a list of known-bad ones:
**every ISF a report names must be older than the report**. A newly-created
cached run therefore needs no registration here, which is the same shape as the
corpus-integrity gate -- check the invariant, not the instance.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class OutdatedIsf:
    """An ISF that was regenerated after the report claiming to measure it."""

    dump_id: str
    #: Days by which the ISF is newer than the measurement.
    newer_by_days: float


@dataclass(frozen=True)
class StalenessReport:
    """Whether a cached coverage artifact still describes the ISFs on disk."""

    coverage_path: Path
    measured_at: float
    #: ISFs regenerated since the measurement, sorted by dump ID.
    outdated: tuple[OutdatedIsf, ...]
    #: Dump IDs whose recorded ISF is gone, so their provenance cannot be checked
    #: either way. Common and benign for runs that staged profiles in a temporary
    #: directory; reported so it is not mistaken for a clean result.
    unverifiable: tuple[str, ...]

    @property
    def is_stale(self) -> bool:
        """True when at least one measured ISF has since been regenerated."""
        return bool(self.outdated)


def _measurement_time(coverage_path: Path, data: dict[str, Any]) -> float:
    """Return when the report was measured, as a POSIX timestamp.

    Prefers the report's own ``timestamp`` field over the file mtime. mtime is
    rewritten by any copy that does not preserve it, and these artifacts do get
    copied between result directories, so trusting mtime can make a stale report
    look fresh. That is a false pass, which is the exact failure this guard
    exists to prevent, so the field that cannot drift forward wins.
    """
    stamp = data.get("timestamp")
    if isinstance(stamp, str):
        try:
            return datetime.fromisoformat(stamp).timestamp()
        except ValueError:
            pass
    return coverage_path.stat().st_mtime


def audit_coverage_artifact(
    coverage_path: Path,
    data: dict[str, Any],
) -> StalenessReport:
    """Check every ISF *data* claims to have measured against its own age.

    No tolerance window is applied: a coverage run reads each ISF before it
    records its timestamp, so any ISF newer than the report was necessarily
    written after the measurement.
    """
    measured_at = _measurement_time(coverage_path, data)
    outdated: list[OutdatedIsf] = []
    unverifiable: list[str] = []

    for dump_result in data.get("results", []):
        dump_id = dump_result.get("dump_id", "<unnamed>")
        recorded = dump_result.get("isf_path")
        if not recorded:
            # Checked before Path(), because Path("") is "." -- a directory that
            # stats successfully, so an empty path would silently pass the audit.
            unverifiable.append(dump_id)
            continue
        try:
            isf_mtime = Path(recorded).stat().st_mtime
        except OSError:
            unverifiable.append(dump_id)
            continue
        newer_by_s = isf_mtime - measured_at
        if newer_by_s > 0:
            outdated.append(OutdatedIsf(dump_id, newer_by_s / 86400))

    return StalenessReport(
        coverage_path=coverage_path,
        measured_at=measured_at,
        outdated=tuple(sorted(outdated, key=lambda o: o.dump_id)),
        unverifiable=tuple(sorted(unverifiable)),
    )


def _iso_utc(posix_timestamp: float, *, timespec: str = "auto") -> str:
    """Render a POSIX timestamp as an aware UTC ISO-8601 string.

    Aware and UTC to match ``_shared.utc_timestamp``, which stamps the artifact
    these strings are embedded in. A naive local-time rendering would put two
    different clocks in one provenance record and only round-trip through
    ``_measurement_time`` on the machine that wrote it.
    """
    return datetime.fromtimestamp(posix_timestamp, timezone.utc).isoformat(
        timespec=timespec,
    )


def format_staleness_report(report: StalenessReport, label: str) -> str:
    """Render an audit as an actionable message, or '' when nothing to say."""
    if not report.outdated and not report.unverifiable:
        return ""

    measured = _iso_utc(report.measured_at, timespec="seconds")
    lines = [f"{label} results: {report.coverage_path}", f"  measured {measured}"]

    if report.outdated:
        lines.append(
            f"  STALE: {len(report.outdated)} ISF(s) were regenerated after this "
            f"measurement, so it no longer describes the profiles on disk:"
        )
        lines.extend(
            f"    {o.dump_id:44} ISF newer by {o.newer_by_days:.1f} days"
            for o in report.outdated
        )
    if report.unverifiable:
        lines.append(
            f"  UNVERIFIABLE: {len(report.unverifiable)} row(s) name an ISF that "
            f"no longer exists, so their provenance cannot be checked: "
            + ", ".join(report.unverifiable)
        )
    return "\n".join(lines)


def audit_to_dict(report: StalenessReport) -> dict[str, Any]:
    """Serialise an audit so the artifact it gated carries its own provenance.

    Without this, a report produced from stale inputs is byte-indistinguishable
    from a clean one -- which is the same defect this module exists to catch, one
    level up.
    """
    return {
        "coverage_path": str(report.coverage_path),
        "measured_at": _iso_utc(report.measured_at),
        "is_stale": report.is_stale,
        "outdated": [
            {"dump_id": o.dump_id, "newer_by_days": round(o.newer_by_days, 2)}
            for o in report.outdated
        ],
        "unverifiable": list(report.unverifiable),
    }
