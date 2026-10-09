"""Pin `mount_hash._scan_route`: committed, kept, and no longer called.

`recover_mount_hashtables` now runs its two halves (`_window_clusters`,
`_scan_result`) directly; this pins that the kept function still composes them.
"""

from __future__ import annotations

from pakunoda.recovery.mount_hash import (
    MOUNT_HASHTABLE,
    MOUNTPOINT_HASHTABLE,
    _Reads,
    _scan_result,
    _scan_route,
    _window_clusters,
)
from tests.unit.recovery.test_mount_hash import (
    _MEASURED,
    _WINDOW,
    _btf,
    _is_la57_heap,
    _Mem,
    _plant_vars,
    _world,
)


def _reads(mem: _Mem) -> _Reads:
    return _Reads(mem.read_ptr, mem.read_u32, _is_la57_heap, 8)


def test_no_window_is_no_result() -> None:
    mem = _world()
    assert _scan_route(_btf(), None, mem.read_window, _reads(mem), "<") is None


def test_unique_cluster_is_named() -> None:
    mem = _world()
    result = _scan_route(_btf(), _WINDOW, mem.read_window, _reads(mem), "<")
    assert result is not None and result.cluster is not None
    assert result.named == {MOUNT_HASHTABLE: _MEASURED[MOUNT_HASHTABLE],
                            MOUNTPOINT_HASHTABLE: _MEASURED[MOUNTPOINT_HASHTABLE]}
    assert result.note.startswith("cluster: ")


def test_two_clusters_are_counted_not_named() -> None:
    mem = _world()
    _plant_vars(mem, {k: v + 0x400 for k, v in _MEASURED.items()})
    result = _scan_route(_btf(), _WINDOW, mem.read_window, _reads(mem), "<")
    assert result is not None and result.cluster is None and result.named == {}
    assert result.note.startswith("2 clusters")


def test_equals_its_two_halves() -> None:
    mem = _world()
    reads = _reads(mem)
    clusters = _window_clusters(_WINDOW, mem.read_window, reads, "<")
    assert clusters is not None
    assert _scan_route(_btf(), _WINDOW, mem.read_window, reads, "<") == _scan_result(
        clusters, _btf(), reads)
