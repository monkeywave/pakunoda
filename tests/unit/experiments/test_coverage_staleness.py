"""Regression tests for experiments/coverage_staleness.py.

The guard exists because a coverage artifact goes stale invisibly: it keeps its
shape, its dump count and its summary while the ISFs it measured are regenerated
underneath it. These tests pin the properties that decide whether it can be
trusted: that a changed ISF is detected by content hash regardless of what any
timestamp claims, that artifacts predating ``isf_sha256`` still fall back to the
mtime ordering they were written for, and that a reader can tell which of the two
produced a verdict.
"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from _shared import _DIGEST_CACHE, HASH_CHUNK_BYTES, sha256_file
from coverage_staleness import (
    audit_coverage_artifact,
    audit_to_dict,
    format_staleness_report,
)
from run_plugin_coverage import DumpResult, results_to_dict

from tests.conftest import isf_file

REPO_ROOT = Path(__file__).resolve().parents[3]

MEASURED_AT = datetime(2026, 5, 10, 15, 34, 12, tzinfo=timezone.utc)


#: Default stamp for _payload; passing timestamp=None omits the key instead.
_DEFAULT_STAMP = MEASURED_AT.isoformat()


@pytest.fixture(autouse=True)
def _isolate_digest_cache() -> Any:
    """Keep the process-wide digest memo from leaking between tests."""
    _DIGEST_CACHE.clear()
    yield
    _DIGEST_CACHE.clear()


def _payload(
    *rows: tuple[str, str],
    timestamp: str | None = _DEFAULT_STAMP,
    hashes: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Build a coverage payload from (dump_id, isf_path) rows.

    Routed through the production ``results_to_dict`` so the key names this guard
    reads are the ones the coverage runner actually writes; a hand-rolled dict
    would keep passing after a field rename. Only the timestamp is overridden,
    because ``results_to_dict`` stamps "now" and these tests need a fixed epoch.

    Args:
        hashes: recorded ``isf_sha256`` per dump ID. Omitting a dump reproduces a
            pre-hash artifact, which is the mtime-fallback regime.
    """
    payload = results_to_dict(
        [
            DumpResult(
                dump_id=dump_id,
                dump_path=f"{dump_id}.lime",
                architecture="arm64",
                kernel_version="6.1.0-28-arm64",
                isf_path=isf_path,
                plugin_runs=(),
                isf_sha256=(hashes or {}).get(dump_id, ""),
            )
            for dump_id, isf_path in rows
        ]
    )
    if timestamp is None:
        del payload["timestamp"]
        return payload
    payload["timestamp"] = timestamp
    return payload


def _write_artifact(tmp_path: Path, data: dict[str, Any]) -> Path:
    path = tmp_path / "plugin_coverage.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _isf(tmp_path: Path, name: str, *, written: datetime, **sections: Any) -> Path:
    """Create an ISF whose mtime is *written*."""
    return isf_file(tmp_path, name, mtime=written, **sections)


# --- chunked hashing ---------------------------------------------------------
#
# ISFs run to tens of megabytes and a corpus run hashes ~23 of them, so the file
# is streamed and each one is hashed at most once per process.


def test_the_digest_matches_a_whole_file_hash(tmp_path: Path) -> None:
    """Chunking is an implementation detail; the digest must not depend on it."""
    payload = (b"ISF" * 1000) + b"\x00tail"
    path = tmp_path / "big.isf.json"
    path.write_bytes(payload)

    assert sha256_file(path) == hashlib.sha256(payload).hexdigest()


def test_a_file_larger_than_one_chunk_hashes_identically(tmp_path: Path) -> None:
    """The multi-read path. A tiny chunk size forces many iterations."""
    payload = os.urandom(HASH_CHUNK_BYTES + 4096)
    path = tmp_path / "multi.isf.json"
    path.write_bytes(payload)
    expected = hashlib.sha256(payload).hexdigest()

    assert sha256_file(path, chunk_bytes=17) == expected
    _DIGEST_CACHE.clear()
    assert sha256_file(path) == expected


def test_an_empty_file_hashes_without_reading_a_chunk(tmp_path: Path) -> None:
    path = tmp_path / "empty.isf.json"
    path.write_bytes(b"")

    assert sha256_file(path) == hashlib.sha256(b"").hexdigest()


def test_the_same_isf_is_never_hashed_twice(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two arms of one comparison can name the same profile; it is read once."""
    path = tmp_path / "cached.isf.json"
    path.write_bytes(b"content")
    reads: list[Path] = []

    def _counting_stream(target: Path, chunk_bytes: int) -> str:
        reads.append(target)
        return hashlib.sha256(target.read_bytes()).hexdigest()

    monkeypatch.setattr("_shared._digest_stream", _counting_stream)

    first = sha256_file(path)
    second = sha256_file(path)

    assert first == second
    assert reads == [path]


def test_a_missing_file_raises_rather_than_returning_a_digest(
    tmp_path: Path,
) -> None:
    """The caller decides whether that is unverifiable or fatal."""
    with pytest.raises(OSError):
        sha256_file(tmp_path / "gone.isf.json")


# --- the core invariant, by content hash -------------------------------------


def test_a_matching_hash_is_fresh_however_new_the_mtime(tmp_path: Path) -> None:
    """The Zenodo case. Downloading the corpus rewrites every ISF mtime forward.

    Under the mtime ordering that alone made a historical artifact read as stale.
    Content is unchanged, so the hash regime must call it fresh.
    """
    isf = _isf(tmp_path, "d.isf.json", written=MEASURED_AT + timedelta(days=365))
    data = _payload(("d", str(isf)), hashes={"d": sha256_file(isf)})

    audit = audit_coverage_artifact(_write_artifact(tmp_path, data), data)

    assert not audit.is_stale
    assert audit.checked_by_hash == ("d",)
    assert audit.checked_by_mtime == ()


def test_a_differing_hash_is_stale_however_old_the_mtime(tmp_path: Path) -> None:
    """The converse: an mtime-preserving rewrite hides a regenerated ISF."""
    isf = _isf(
        tmp_path,
        "d.isf.json",
        written=MEASURED_AT - timedelta(days=30),
        symbols={"regenerated": {"address": 1}},
    )
    data = _payload(
        ("debian-12_6.1.0-28-arm64", str(isf)),
        hashes={"debian-12_6.1.0-28-arm64": hashlib.sha256(b"{}").hexdigest()},
    )

    audit = audit_coverage_artifact(_write_artifact(tmp_path, data), data)

    assert audit.is_stale
    assert [o.dump_id for o in audit.outdated] == ["debian-12_6.1.0-28-arm64"]
    assert audit.outdated[0].basis == "hash"


def test_a_recorded_hash_is_compared_case_insensitively(tmp_path: Path) -> None:
    """An upper-case digest is the same digest, not a mismatch."""
    isf = _isf(tmp_path, "d.isf.json", written=MEASURED_AT - timedelta(days=1))
    data = _payload(("d", str(isf)), hashes={"d": sha256_file(isf).upper()})

    assert not audit_coverage_artifact(_write_artifact(tmp_path, data), data).is_stale


def test_a_vanished_isf_with_a_recorded_hash_is_unverifiable(tmp_path: Path) -> None:
    """A hash cannot rescue a file that is gone -- and must not read as stale."""
    data = _payload(
        ("staged-in-tmp", str(tmp_path / "gone.json")),
        hashes={"staged-in-tmp": hashlib.sha256(b"{}").hexdigest()},
    )

    audit = audit_coverage_artifact(_write_artifact(tmp_path, data), data)

    assert not audit.is_stale
    assert audit.unverifiable == ("staged-in-tmp",)
    assert audit.checked_by_hash == ()


def test_hash_and_mtime_rows_are_audited_side_by_side(tmp_path: Path) -> None:
    """A report can be half-migrated; each row is judged by what it recorded."""
    hashed = _isf(tmp_path, "h.isf.json", written=MEASURED_AT + timedelta(days=9))
    legacy = _isf(tmp_path, "l.isf.json", written=MEASURED_AT - timedelta(days=9))
    data = _payload(
        ("hashed", str(hashed)),
        ("legacy", str(legacy)),
        hashes={"hashed": sha256_file(hashed)},
    )

    audit = audit_coverage_artifact(_write_artifact(tmp_path, data), data)

    assert not audit.is_stale
    assert audit.checked_by_hash == ("hashed",)
    assert audit.checked_by_mtime == ("legacy",)


# --- the mtime fallback, for artifacts written before isf_sha256 --------------


def test_an_isf_older_than_the_measurement_is_not_stale(tmp_path: Path) -> None:
    isf = _isf(tmp_path, "d.isf.json", written=MEASURED_AT - timedelta(days=3))
    data = _payload(("d", str(isf)))

    audit = audit_coverage_artifact(_write_artifact(tmp_path, data), data)

    assert not audit.is_stale
    assert audit.unverifiable == ()
    assert audit.checked_by_mtime == ("d",)


def test_an_isf_regenerated_after_the_measurement_is_stale(tmp_path: Path) -> None:
    """The failure that let a 2026-05-10 artifact be quoted for three months."""
    isf = _isf(tmp_path, "d.isf.json", written=MEASURED_AT + timedelta(days=79))
    data = _payload(("debian-12_6.1.0-28-arm64", str(isf)))

    audit = audit_coverage_artifact(_write_artifact(tmp_path, data), data)

    assert audit.is_stale
    assert [o.dump_id for o in audit.outdated] == ["debian-12_6.1.0-28-arm64"]
    assert audit.outdated[0].newer_by_days == 79
    assert audit.outdated[0].basis == "mtime"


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


def test_a_clean_hash_checked_audit_renders_nothing(tmp_path: Path) -> None:
    """Silence on success, so the message only ever appears when it matters.

    Hash-checked and clean is the one state with nothing to say: the verdict rests
    on content, which no copy or download can move.
    """
    isf = _isf(tmp_path, "d.isf.json", written=MEASURED_AT - timedelta(days=1))
    data = _payload(("d", str(isf)), hashes={"d": sha256_file(isf)})
    audit = audit_coverage_artifact(_write_artifact(tmp_path, data), data)

    assert audit.checked_by_hash == ("d",)
    assert format_staleness_report(audit, "Pakunoda") == ""


def test_a_clean_but_hashless_audit_still_notes_the_mtime_fallback(
    tmp_path: Path,
) -> None:
    """The case the NOTE exists for, and the one it used to be unreachable in.

    A hashless row that passes is exactly the artifact whose verdict must not read
    as a content guarantee -- the whitelisted gate evidence records no
    ``isf_sha256``, so after a Zenodo download this is its regime. Gating the whole
    message on staleness printed nothing at all here.
    """
    isf = _isf(tmp_path, "d.isf.json", written=MEASURED_AT - timedelta(days=1))
    data = _payload(("d", str(isf)))
    audit = audit_coverage_artifact(_write_artifact(tmp_path, data), data)

    message = format_staleness_report(audit, "Pakunoda")

    assert not audit.is_stale
    assert audit.checked_by_mtime == ("d",)
    assert "checked 0 row(s) by sha256, 1 by mtime fallback" in message
    assert "record no isf_sha256" in message
    assert "STALE" not in message


def test_the_message_names_the_arm_the_dump_and_the_age(tmp_path: Path) -> None:
    isf = _isf(tmp_path, "d.isf.json", written=MEASURED_AT + timedelta(days=79))
    data = _payload(("debian-12_6.1.0-28-arm64", str(isf)))
    audit = audit_coverage_artifact(_write_artifact(tmp_path, data), data)

    message = format_staleness_report(audit, "Pakunoda")

    assert "Pakunoda results:" in message
    assert "STALE: 1 ISF(s)" in message
    assert "debian-12_6.1.0-28-arm64" in message
    assert "79.0 days" in message


def test_the_message_says_a_verdict_came_from_a_hash(tmp_path: Path) -> None:
    """A reader must not have to guess which check ran."""
    isf = _isf(tmp_path, "d.isf.json", written=MEASURED_AT - timedelta(days=1))
    data = _payload(("d", str(isf)), hashes={"d": hashlib.sha256(b"old").hexdigest()})
    audit = audit_coverage_artifact(_write_artifact(tmp_path, data), data)

    message = format_staleness_report(audit, "Pakunoda")

    assert "checked 1 row(s) by sha256, 0 by mtime fallback" in message
    assert "no longer matches the recorded sha256" in message
    assert "mtime fallback)" not in message


def test_the_message_warns_that_mtime_rows_rest_on_timestamps(
    tmp_path: Path,
) -> None:
    """The fallback is weaker evidence, so it says so wherever it is used."""
    isf = _isf(tmp_path, "d.isf.json", written=MEASURED_AT + timedelta(days=2))
    data = _payload(("d", str(isf)))
    audit = audit_coverage_artifact(_write_artifact(tmp_path, data), data)

    message = format_staleness_report(audit, "GT")

    assert "checked 0 row(s) by sha256, 1 by mtime fallback" in message
    assert "record no isf_sha256" in message
    assert "ISF newer by 2.0 days (mtime fallback)" in message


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
        {
            "dump_id": "debian-12_6.1.0-28-arm64",
            "newer_by_days": 79.0,
            "basis": "mtime",
        },
    ]
    assert json.dumps(serialised)  # must survive the JSON round trip


def test_a_clean_audit_still_serialises_a_verdict(tmp_path: Path) -> None:
    """Absence of a warning and a recorded pass are different things."""
    isf = _isf(tmp_path, "d.isf.json", written=MEASURED_AT - timedelta(days=1))
    data = _payload(("d", str(isf)))
    audit = audit_coverage_artifact(_write_artifact(tmp_path, data), data)

    assert audit_to_dict(audit)["is_stale"] is False


def test_the_serialised_audit_records_which_check_judged_each_row(
    tmp_path: Path,
) -> None:
    """The gated artifact must carry the strength of its own evidence."""
    hashed = _isf(tmp_path, "h.isf.json", written=MEASURED_AT - timedelta(days=1))
    legacy = _isf(tmp_path, "l.isf.json", written=MEASURED_AT - timedelta(days=1))
    data = _payload(
        ("hashed", str(hashed)),
        ("legacy", str(legacy)),
        hashes={"hashed": sha256_file(hashed)},
    )
    audit = audit_coverage_artifact(_write_artifact(tmp_path, data), data)

    serialised = audit_to_dict(audit)

    assert serialised["checked_by_hash"] == ["hashed"]
    assert serialised["checked_by_mtime"] == ["legacy"]
    assert json.dumps(serialised)
