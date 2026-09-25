"""Settling `taint_flags`'s element count against the dump, for the emitting legs.

`core.taint_flags` measures ``TAINT_FLAGS_COUNT`` given a reader; this module
supplies the readers a pipeline run has -- one per ``linux_banner`` copy the
scan found, displaced from it by the ISF's own ``linux_banner`` address -- and
publishes the measurement on the run. `pipeline._finalize_emitted_isf` is its
one production caller.
"""

from __future__ import annotations

from collections.abc import Mapping
from functools import partial
from typing import TYPE_CHECKING, Any

from pakunoda.core.taint_flags import (
    TAINT_FLAGS_COUNT_KEY,
    Reader,
    TaintFlagsMeasurement,
    refusal_text,
    settle_taint_flags,
)
from pakunoda.core.translate import read_image_displaced
from pakunoda.profile_probe import max_physical_address
from pakunoda.profile_selector import matching_banner_scans, settled_banner_phys

if TYPE_CHECKING:
    from pakunoda.core.memory_dump import MemoryDump


def banner_phys_candidates(result: Any) -> list[int]:
    """Every physical offset the settled banner may sit at, `settled_banner_phys` first.

    The rest are the scan's other byte-identical ``linux_banner`` hits: a stale
    page-cache copy is indistinguishable by its bytes, so a reader anchored on
    the wrong one is only caught by what it reads, and the caller tries each.
    """
    first = settled_banner_phys(result)
    head = [first] if first is not None else []
    copies = [int(sr.offset) for sr in matching_banner_scans(result)]
    return list(dict.fromkeys(head + copies))


def banner_displaced_reader(
    dump: MemoryDump, anchor_phys: int, anchor_va: int, *, max_phys: int | None
) -> Reader:
    """A `Reader` for VAs in *anchor_va*'s frame, displaced from the banner.

    `core.translate.read_image_displaced` bound to one anchor: a refused
    translation or read is ``None``, never an exception.
    """
    return partial(read_image_displaced, dump, anchor_phys, anchor_va, max_phys=max_phys)


#: Why no reader could be built -- the refusal reason when there are none.
NO_ISF_BANNER_REASON = "ISF has no linux_banner address"
NO_BANNER_HIT_REASON = "no linux_banner scan hit to anchor on"


def _taint_flags_readers(
    dump: MemoryDump, result: Any, isf: Mapping[str, Any]
) -> tuple[list[Reader], str]:
    """One banner-anchored reader per banner candidate, best first.

    Paired with the reason there are none, for when the list is empty: the
    ISF has no ``linux_banner`` address to pair an anchor with, or the scan
    found no banner copy to anchor on. The caller then still settles, to a
    refused count of 0 carrying that reason.
    """
    banner = (isf.get("symbols") or {}).get("linux_banner")
    anchor_va = banner.get("address") if isinstance(banner, Mapping) else None
    if not isinstance(anchor_va, int) or not anchor_va:
        return [], NO_ISF_BANNER_REASON
    max_phys = max_physical_address(dump)
    readers = [
        banner_displaced_reader(dump, phys, anchor_va, max_phys=max_phys)
        for phys in banner_phys_candidates(result)
    ]
    return readers, NO_BANNER_HIT_REASON


def settle_dump_taint_flags(
    dump: MemoryDump, result: Any, isf: dict[str, Any], pointer_size: int
) -> TaintFlagsMeasurement | None:
    """Settle `taint_flags`'s count in *isf* from the image, and record it.

    Tries each banner anchor in turn and stops at the first measured count;
    otherwise the last refusal stands, so the count is 0 rather than
    whatever a donor stated. ``None`` -- and nothing recorded -- when the
    profile has no `taint_flags` array to settle.
    """
    readers, no_reader_reason = _taint_flags_readers(dump, result, isf)
    measurement = settle_taint_flags(isf, readers, pointer_size, no_reader_reason=no_reader_reason)
    if measurement is not None:
        record_taint_flags(result, measurement)
    return measurement


def record_taint_flags(result: Any, measurement: TaintFlagsMeasurement) -> None:
    """Publish *measurement* on the run, with a warning when it was refused."""
    result.metadata[TAINT_FLAGS_COUNT_KEY] = measurement.to_metadata()
    refusal = measurement.refusal_message()
    if refusal is not None:
        result.warnings.append(refusal)


def retract_taint_flags(result: Any) -> None:
    """Withdraw the record an earlier leg published, and its refusal warning.

    A leg that settled and then fell through must leave nothing behind: its
    record would otherwise be stamped onto a later leg's profile, and its
    "count not measured" warning would contradict the count that profile
    carries -- once more for every leg that is tried. The warning is the one
    `record_taint_flags` appended, rebuilt from the record's own reason.
    """
    record = result.metadata.pop(TAINT_FLAGS_COUNT_KEY, None)
    if not isinstance(record, Mapping) or record.get("outcome") != "unmeasured":
        return
    warning = refusal_text(str(record.get("reason")))
    if warning in result.warnings:
        result.warnings.remove(warning)
