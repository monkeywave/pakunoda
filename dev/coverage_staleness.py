"""Staleness guard for cached plugin-coverage artifacts.

A coverage report measures specific ISF files at a specific time. It stops being
evidence the moment one of those ISFs is regenerated -- and nothing in the
artifact says so, because it keeps its shape, its dump count and its summary. The
project has paid for this twice: the corpus once read 13/16 while the code was
already correct, and the stream gate was quoted across three handoffs from a
2026-05-10 artifact that predated two later fixes.

The check is a property of any artifact rather than a list of known-bad ones:
**every ISF a report names must still be the ISF the report measured**. A
newly-created cached run therefore needs no registration here, which is the same
shape as the corpus-integrity gate -- check the invariant, not the instance.

Identity is decided by content hash, not by timestamp. The corpus ships to
reviewers as a Zenodo deposit, and downloading it rewrites every mtime: on a
fresh clone an ordering heuristic over mtimes reads every historical artifact as
stale, or -- if the archive happens to preserve mtimes -- as whatever the archive
felt like. A sha256 equality check survives copy, download and rsync, and
Volatility already pays for the same hash per ISF in its ``valid_isf.hashcache``.

Artifacts written before ``isf_sha256`` was recorded have no hash to compare, so
those rows fall back to the original mtime ordering. Both regimes are reported
per row, because "fresh by hash" and "fresh by a timestamp a download can
rewrite" are not the same claim.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from _shared import sha256_file

#: How a row's verdict was reached. ``hash`` compares the recorded ``isf_sha256``
#: against the file on disk; ``mtime`` is the pre-hash fallback that compares the
#: ISF's mtime against the report's own timestamp.
StalenessBasis = Literal["hash", "mtime"]


@dataclass(frozen=True)
class OutdatedIsf:
    """An ISF that is no longer the file the report claims to have measured."""

    dump_id: str
    #: Days by which the ISF is newer than the measurement. Only meaningful under
    #: the ``mtime`` basis; 0.0 for a hash mismatch, where age says nothing.
    newer_by_days: float
    #: Which check produced this verdict. Defaults to the pre-hash regime so
    #: artifacts predating ``isf_sha256`` describe themselves correctly.
    basis: StalenessBasis = "mtime"

    @property
    def reason(self) -> str:
        """Human-readable verdict, naming the check that produced it."""
        if self.basis == "hash":
            return "ISF content no longer matches the recorded sha256"
        return f"ISF newer by {self.newer_by_days:.1f} days (mtime fallback)"


@dataclass(frozen=True)
class StalenessReport:
    """Whether a cached coverage artifact still describes the ISFs on disk."""

    coverage_path: Path
    measured_at: float
    #: ISFs that changed since the measurement, sorted by dump ID.
    outdated: tuple[OutdatedIsf, ...]
    #: Dump IDs whose recorded ISF is gone, so their provenance cannot be checked
    #: either way. Common and benign for runs that staged profiles in a temporary
    #: directory; reported so it is not mistaken for a clean result.
    unverifiable: tuple[str, ...]
    #: Dump IDs decided by ``isf_sha256`` equality, fresh or stale.
    checked_by_hash: tuple[str, ...] = ()
    #: Dump IDs that recorded no hash and fell back to mtime ordering, fresh or
    #: stale. A non-empty list means part of this verdict rests on timestamps,
    #: which any copy or download can rewrite.
    checked_by_mtime: tuple[str, ...] = ()

    @property
    def is_stale(self) -> bool:
        """True when at least one measured ISF is no longer the one measured."""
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
        if stamp.endswith("Z"):
            # Python 3.10's fromisoformat requires a numeric UTC offset.
            stamp = stamp.removesuffix("Z") + "+00:00"
        try:
            return datetime.fromisoformat(stamp).timestamp()
        except ValueError:
            pass
    return coverage_path.stat().st_mtime


def _recorded_hash(dump_result: dict[str, Any]) -> str:
    """Return the row's recorded ISF digest, or '' when it predates the field."""
    return str(dump_result.get("isf_sha256") or "").strip().lower()


def _hash_verdict(dump_id: str, isf: Path, recorded_hash: str) -> OutdatedIsf | None:
    """Compare the ISF's content against the digest the report recorded.

    An equality check, so it holds under any timestamp: a Zenodo download, a
    `cp` without `-p` and an rsync all leave the content untouched.
    """
    if sha256_file(isf) == recorded_hash:
        return None
    return OutdatedIsf(dump_id, 0.0, basis="hash")


def _mtime_verdict(dump_id: str, isf: Path, measured_at: float) -> OutdatedIsf | None:
    """Compare the ISF's mtime against the measurement, for pre-hash artifacts.

    No tolerance window is applied: a coverage run reads each ISF before it
    records its timestamp, so any ISF newer than the report was necessarily
    written after the measurement.
    """
    newer_by_s = isf.stat().st_mtime - measured_at
    if newer_by_s <= 0:
        return None
    return OutdatedIsf(dump_id, newer_by_s / 86400, basis="mtime")


def audit_coverage_artifact(
    coverage_path: Path,
    data: dict[str, Any],
) -> StalenessReport:
    """Check every ISF *data* claims to have measured against the file on disk.

    Rows that recorded an ``isf_sha256`` are decided by hash equality; rows
    written before that field existed fall back to :func:`_mtime_verdict`. The
    two populations are reported separately so a mtime-only pass is never read as
    a content guarantee.
    """
    measured_at = _measurement_time(coverage_path, data)
    outdated: list[OutdatedIsf] = []
    unverifiable: list[str] = []
    checked: dict[StalenessBasis, list[str]] = {"hash": [], "mtime": []}

    for dump_result in data.get("results", []):
        dump_id = dump_result.get("dump_id", "<unnamed>")
        recorded = dump_result.get("isf_path")
        if not recorded:
            # Checked before Path(), because Path("") is "." -- a directory that
            # stats successfully, so an empty path would silently pass the audit.
            unverifiable.append(dump_id)
            continue
        digest = _recorded_hash(dump_result)
        basis: StalenessBasis = "hash" if digest else "mtime"
        try:
            verdict = (
                _hash_verdict(dump_id, Path(recorded), digest)
                if digest
                else _mtime_verdict(dump_id, Path(recorded), measured_at)
            )
        except OSError:
            unverifiable.append(dump_id)
            continue
        checked[basis].append(dump_id)
        if verdict is not None:
            outdated.append(verdict)

    return StalenessReport(
        coverage_path=coverage_path,
        measured_at=measured_at,
        outdated=tuple(sorted(outdated, key=lambda o: o.dump_id)),
        unverifiable=tuple(sorted(unverifiable)),
        checked_by_hash=tuple(sorted(checked["hash"])),
        checked_by_mtime=tuple(sorted(checked["mtime"])),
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
    """Render an audit as an actionable message, or '' when nothing to say.

    A clean report still has something to say when any row was judged by mtime:
    that verdict rests on a timestamp a Zenodo download, a ``cp`` or an rsync
    rewrites, so it is not the content guarantee a silent pass would imply. Gating
    the whole message on staleness made the mtime NOTE below unreachable for
    exactly the artifacts that need it -- the hashless ones that pass.
    """
    if not (report.outdated or report.unverifiable or report.checked_by_mtime):
        return ""

    measured = _iso_utc(report.measured_at, timespec="seconds")
    lines = [
        f"{label} results: {report.coverage_path}",
        f"  measured {measured}",
        f"  checked {len(report.checked_by_hash)} row(s) by sha256, "
        f"{len(report.checked_by_mtime)} by mtime fallback",
    ]

    if report.outdated:
        lines.append(
            f"  STALE: {len(report.outdated)} ISF(s) no longer match what this "
            f"measurement described, so it does not describe the profiles on disk:"
        )
        lines.extend(
            f"    {o.dump_id:44} {o.reason}" for o in report.outdated
        )
    if report.checked_by_mtime:
        lines.append(
            f"  NOTE: {len(report.checked_by_mtime)} row(s) record no isf_sha256 "
            f"and were judged by mtime, which a copy, download or rsync rewrites; "
            f"re-run the coverage to record content hashes."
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
            {
                "dump_id": o.dump_id,
                "newer_by_days": round(o.newer_by_days, 2),
                "basis": o.basis,
            }
            for o in report.outdated
        ],
        "unverifiable": list(report.unverifiable),
        "checked_by_hash": list(report.checked_by_hash),
        "checked_by_mtime": list(report.checked_by_mtime),
    }
