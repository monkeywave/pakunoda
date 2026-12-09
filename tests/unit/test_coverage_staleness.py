import os
from pathlib import Path

import pytest


def test_z_timestamp_takes_precedence_over_copied_report_mtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "dev"))
    from coverage_staleness import audit_coverage_artifact

    report_path = tmp_path / "coverage.json"
    report_path.touch()
    os.utime(report_path, (3600, 3600))
    isf = tmp_path / "profile.json"
    isf.touch()
    os.utime(isf, (1800, 1800))

    report = audit_coverage_artifact(
        report_path,
        {"timestamp": "1970-01-01T00:00:00Z", "results": [{"isf_path": str(isf)}]},
    )

    assert report.measured_at == 0
    assert report.is_stale
