"""Regression tests for experiments/coverage_staleness.py.

The guard exists because a coverage artifact goes stale invisibly: it keeps its
shape, its dump count and its summary while the ISFs it measured are regenerated
underneath it. These tests pin the two properties that decide whether it can be
trusted -- that a regenerated ISF is detected, and that the measurement time is
taken from the report's own timestamp rather than from a file mtime any copy can
rewrite forward.
"""
from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "experiments"))

from coverage_staleness import (  # noqa: E402
    audit_coverage_artifact,
    audit_to_dict,
    format_staleness_report,
)
from run_plugin_coverage import DumpResult, results_to_dict  # noqa: E402

MEASURED_AT = datetime(2026, 5, 10, 15, 34, 12, tzinfo=timezone.utc)


#: Default stamp for _payload; passing timestamp=None omits the key instead.
_DEFAULT_STAMP = MEASURED_AT.isoformat()


def _payload(
    *rows: tuple[str, str],
    timestamp: str | None = _DEFAULT_STAMP,
) -> dict[str, Any]:
    """Build a coverage payload from (dump_id, isf_path) rows.

    Routed through the production ``results_to_dict`` so the key names this guard
    reads are the ones the coverage runner actually writes; a hand-rolled dict
    would keep passing after a field rename. Only the timestamp is overridden,
    because ``results_to_dict`` stamps "now" and these tests need a fixed epoch.
    """
    payload = results_to_dict([
        DumpResult(
            dump_id=dump_id,
            dump_path=f"{dump_id}.lime",
            architecture="arm64",
            kernel_version="6.1.0-28-arm64",
            isf_path=isf_path,
            plugin_runs=(),
        )
        for dump_id, isf_path in rows
    ])
    if timestamp is None:
        del payload["timestamp"]
        return payload
    payload["timestamp"] = timestamp
    return payload


def _write_artifact(tmp_path: Path, data: dict[str, Any]) -> Path:
    path = tmp_path / "plugin_coverage.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _isf(tmp_path: Path, name: str, *, written: datetime) -> Path:
    """Create an ISF whose mtime is *written*."""
    path = tmp_path / name
    path.write_text("{}", encoding="utf-8")
    stamp = written.timestamp()
    os.utime(path, (stamp, stamp))
    return path


# --- the core invariant ------------------------------------------------------


def test_an_isf_older_than_the_measurement_is_not_stale(tmp_path: Path) -> None:
    isf = _isf(tmp_path, "d.isf.json", written=MEASURED_AT - timedelta(days=3))
    data = _payload(("d", str(isf)))

    audit = audit_coverage_artifact(_write_artifact(tmp_path, data), data)

    assert not audit.is_stale
    assert audit.unverifiable == ()


def test_an_isf_regenerated_after_the_measurement_is_stale(tmp_path: Path) -> None:
    """The failure that let a 2026-05-10 artifact be quoted for three months."""
    isf = _isf(tmp_path, "d.isf.json", written=MEASURED_AT + timedelta(days=79))
    data = _payload(("debian-12_6.1.0-28-arm64", str(isf)))

    audit = audit_coverage_artifact(_write_artifact(tmp_path, data), data)

    assert audit.is_stale
    assert [o.dump_id for o in audit.outdated] == ["debian-12_6.1.0-28-arm64"]
    assert audit.outdated[0].newer_by_days == 79


def test_outdated_rows_are_reported_in_dump_id_order(tmp_path: Path) -> None:
    """Deterministic output, so a diff between two audits is readable."""
    later = MEASURED_AT + timedelta(days=1)
    data = _payload(
        ("zulu", str(_isf(tmp_path, "z.isf.json", written=later))),
        ("alpha", str(_isf(tmp_path, "a.isf.json", written=later))),
    )

    audit = audit_coverage_artifact(_write_artifact(tmp_path, data), data)

    assert [o.dump_id for o in audit.outdated] == ["alpha", "zulu"]


# --- measurement time provenance --------------------------------------------


def test_the_reports_own_timestamp_beats_a_forward_shifted_mtime(
    tmp_path: Path,
) -> None:
    """The safety property. A copy that does not preserve mtime moves it forward.

    Trusting mtime would then make a stale report look fresh -- a false pass,
    which is the one outcome this guard must never produce.
    """
    isf = _isf(tmp_path, "d.isf.json", written=MEASURED_AT + timedelta(days=79))
    data = _payload(("d", str(isf)))
    artifact = _write_artifact(tmp_path, data)
    touched = (MEASURED_AT + timedelta(days=365)).timestamp()
    os.utime(artifact, (touched, touched))

    assert audit_coverage_artifact(artifact, data).is_stale


def test_a_missing_timestamp_falls_back_to_the_file_mtime(tmp_path: Path) -> None:
    isf = _isf(tmp_path, "d.isf.json", written=MEASURED_AT + timedelta(days=2))
    data = _payload(("d", str(isf)), timestamp=None)
    artifact = _write_artifact(tmp_path, data)
    stamp = MEASURED_AT.timestamp()
    os.utime(artifact, (stamp, stamp))

    assert audit_coverage_artifact(artifact, data).is_stale


def test_an_unparseable_timestamp_falls_back_to_the_file_mtime(
    tmp_path: Path,
) -> None:
    isf = _isf(tmp_path, "d.isf.json", written=MEASURED_AT - timedelta(days=2))
    data = _payload(("d", str(isf)), timestamp="not a date")
    artifact = _write_artifact(tmp_path, data)
    stamp = MEASURED_AT.timestamp()
    os.utime(artifact, (stamp, stamp))

    assert not audit_coverage_artifact(artifact, data).is_stale


# --- unverifiable provenance -------------------------------------------------


def test_a_vanished_isf_is_unverifiable_rather_than_stale(tmp_path: Path) -> None:
    """A run that staged profiles in a temp dir leaves paths that no longer exist.

    That is neither fresh nor stale: the check cannot be performed. Reporting it
    separately keeps it from reading as a clean pass -- the retired Android row
    is in this state in both cached arms.
    """
    data = _payload(("android-api36_6.6.66-android15", str(tmp_path / "gone.json")))

    audit = audit_coverage_artifact(_write_artifact(tmp_path, data), data)

    assert not audit.is_stale
    assert audit.unverifiable == ("android-api36_6.6.66-android15",)


def test_a_row_with_no_recorded_isf_path_is_unverifiable(tmp_path: Path) -> None:
    data = _payload(("orphan", ""))

    audit = audit_coverage_artifact(_write_artifact(tmp_path, data), data)

    assert audit.unverifiable == ("orphan",)


def test_an_empty_report_has_nothing_to_flag(tmp_path: Path) -> None:
    data = _payload()

    audit = audit_coverage_artifact(_write_artifact(tmp_path, data), data)

    assert not audit.is_stale
    assert audit.unverifiable == ()


# --- rendering ---------------------------------------------------------------


def test_a_clean_audit_renders_nothing(tmp_path: Path) -> None:
    """Silence on success, so the message only ever appears when it matters."""
    isf = _isf(tmp_path, "d.isf.json", written=MEASURED_AT - timedelta(days=1))
    data = _payload(("d", str(isf)))
    audit = audit_coverage_artifact(_write_artifact(tmp_path, data), data)

    assert format_staleness_report(audit, "Pakunoda") == ""


def test_the_message_names_the_arm_the_dump_and_the_age(tmp_path: Path) -> None:
    isf = _isf(tmp_path, "d.isf.json", written=MEASURED_AT + timedelta(days=79))
    data = _payload(("debian-12_6.1.0-28-arm64", str(isf)))
    audit = audit_coverage_artifact(_write_artifact(tmp_path, data), data)

    message = format_staleness_report(audit, "Pakunoda")

    assert "Pakunoda results:" in message
    assert "STALE: 1 ISF(s)" in message
    assert "debian-12_6.1.0-28-arm64" in message
    assert "79.0 days" in message


def test_unverifiable_rows_are_reported_without_claiming_staleness(
    tmp_path: Path,
) -> None:
    data = _payload(("android-api36_6.6.66-android15", str(tmp_path / "gone.json")))
    audit = audit_coverage_artifact(_write_artifact(tmp_path, data), data)

    message = format_staleness_report(audit, "GT")

    assert "UNVERIFIABLE: 1 row(s)" in message
    assert "STALE" not in message


# --- serialisation into the gated artifact -----------------------------------


def test_a_stale_audit_serialises_so_the_artifact_records_it(tmp_path: Path) -> None:
    """Printing the verdict is not enough: the artifact must carry it.

    Otherwise a report produced from superseded inputs is byte-indistinguishable
    from a clean one, which is this module's own complaint one level up.
    """
    isf = _isf(tmp_path, "d.isf.json", written=MEASURED_AT + timedelta(days=79))
    data = _payload(("debian-12_6.1.0-28-arm64", str(isf)))
    audit = audit_coverage_artifact(_write_artifact(tmp_path, data), data)

    serialised = audit_to_dict(audit)

    assert serialised["is_stale"] is True
    assert serialised["outdated"] == [
        {"dump_id": "debian-12_6.1.0-28-arm64", "newer_by_days": 79.0},
    ]
    assert json.dumps(serialised)  # must survive the JSON round trip


def test_a_clean_audit_still_serialises_a_verdict(tmp_path: Path) -> None:
    """Absence of a warning and a recorded pass are different things."""
    isf = _isf(tmp_path, "d.isf.json", written=MEASURED_AT - timedelta(days=1))
    data = _payload(("d", str(isf)))
    audit = audit_coverage_artifact(_write_artifact(tmp_path, data), data)

    assert audit_to_dict(audit)["is_stale"] is False
