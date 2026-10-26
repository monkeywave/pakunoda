"""Pure tests for the delta anchoring of mine_accessor_model.py (no dump is opened)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

import mine_accessor_model as miner
import pytest

if TYPE_CHECKING:
    from pathlib import Path

BANNER = 0x1000
INIT_TASK = 0x8000
COMM_OFFSET = 0x100
VA_BASE = 0xFFFF_0000


class FakeDump:
    """A sparse physical image: unwritten bytes read as zero, reads past *limit* raise."""

    def __init__(self, limit: int = 0x100000) -> None:
        self.memory: dict[int, int] = {}
        self.limit = limit

    def write(self, phys: int, data: bytes) -> None:
        for index, byte in enumerate(data):
            self.memory[phys + index] = byte

    def read(self, phys: int, size: int) -> bytes:
        if phys < 0 or phys + size > self.limit:
            raise ValueError("unmapped")
        return bytes(self.memory.get(phys + i, 0) for i in range(size))


@dataclass(frozen=True)
class Decoded:
    complete: bool
    stop_reason: str


@dataclass
class FakeArch:
    """Decodes every non-zero buffer as *decoded*; records the VAs it was asked about."""

    decoded: Decoded = Decoded(True, "body end")
    seen: list[int] = field(default_factory=list)

    def sweep_data_references(self, code: bytes, va: int) -> Decoded:
        self.seen.append(va)
        return self.decoded

    def entry_preamble_end(self, code: bytes) -> int:
        return 4


@dataclass(frozen=True)
class Table:
    offset: int
    metadata: dict[str, Any]


def symbols(delta: int = VA_BASE) -> dict[str, int]:
    """A table whose banner and init_task sit at the module constants under *delta*."""
    names = {"_stext": 0x2000, "__set_task_comm": 0x3000, "get_task_mm": 0x3100, "do_exit": 0x3200}
    return {
        "linux_banner": BANNER + delta,
        "init_task": INIT_TASK + delta,
        **{name: phys + delta for name, phys in names.items()},
    }


def booted_dump(comm: bytes = b"swapper/0\x00", text: bytes = b"\x55" * 64) -> FakeDump:
    dump = FakeDump()
    dump.write(INIT_TASK + COMM_OFFSET, comm)
    for phys in (0x2000, 0x3000, 0x3100, 0x3200):
        dump.write(phys, text)
    return dump


# --- decoded_extent -----------------------------------------------------------
@pytest.mark.parametrize(
    ("decoded", "extent"),
    [
        (Decoded(True, "unsupported opcode byte 0x06 at offset 0x2"), 64),
        (Decoded(False, "unsupported opcode byte 0x06 at offset 0x2"), 2),
        (Decoded(False, "truncated instruction at offset 0x3e"), 0x3E),
        (Decoded(False, "end of buffer without a terminating instruction"), 64),
    ],
)
def test_decoded_extent(decoded: Decoded, extent: int) -> None:
    assert miner.decoded_extent(decoded, 64) == extent


# --- init_task_comm / ranked_hits ---------------------------------------------
def test_init_task_comm_requires_the_btf_offset_when_known() -> None:
    dump, syms = FakeDump(), symbols()
    dump.write(INIT_TASK + COMM_OFFSET + 8, b"swapper/0\x00")
    assert miner.init_task_comm(dump, syms, BANNER, COMM_OFFSET) is None
    assert miner.init_task_comm(dump, syms, BANNER, None) == b"swapper/0\x00"


def test_init_task_comm_unmapped_window_is_none() -> None:
    assert miner.init_task_comm(FakeDump(limit=0x100), symbols(), BANNER, None) is None


def test_ranked_hits_prefers_swapper0_over_an_earlier_bare_swapper() -> None:
    dump, syms = FakeDump(), symbols()
    dump.write(INIT_TASK + COMM_OFFSET, b"swapper\x00")  # hit BANNER: stale copy
    dump.write(INIT_TASK + 0x10000 + COMM_OFFSET, b"swapper/0\x00")  # hit BANNER+0x10000
    ranked = miner.ranked_hits(dump, syms, [BANNER, BANNER + 0x10000, 0x500], COMM_OFFSET)
    assert ranked == [(BANNER + 0x10000, "swapper/0")]


def test_ranked_hits_falls_back_to_bare_swapper() -> None:
    dump = booted_dump(comm=b"swapper\x00")
    assert miner.ranked_hits(dump, symbols(), [BANNER], COMM_OFFSET) == [(BANNER, "swapper")]


# --- text_probe / text_self_test ----------------------------------------------
def test_text_probe_rejects_zero_and_unreadable_bytes() -> None:
    syms = symbols()
    assert miner.text_probe(FakeDump(), FakeArch(), syms, VA_BASE, "do_exit")["why"] == "all zero"
    probe = miner.text_probe(FakeDump(limit=0x10), FakeArch(), syms, VA_BASE, "do_exit")
    assert probe == {"name": "do_exit", "sound": False, "why": "unreadable"}


def test_text_probe_needs_eight_instructions_before_a_decode_error() -> None:
    dump, syms = booted_dump(), symbols()
    early = FakeArch(Decoded(False, "unsupported opcode byte 0x06 at offset 0x2"))
    late = FakeArch(Decoded(False, "truncated instruction at offset 0x40"))
    assert not miner.text_probe(dump, early, syms, VA_BASE, "do_exit")["sound"]
    assert miner.text_probe(dump, late, syms, VA_BASE, "do_exit")["sound"]
    assert late.seen == [syms["do_exit"]]


def test_text_self_test_passes_sound_text() -> None:
    test = miner.text_self_test(booted_dump(), FakeArch(), symbols(), VA_BASE)
    assert test["passed"] and test["image_start"]["name"] == "_stext"
    assert [p["sound"] for p in test["functions"]] == [True, True, True]


def test_text_self_test_needs_the_image_start_even_with_sound_functions() -> None:
    dump = booted_dump()
    dump.write(0x2000, b"\x00" * 64)  # the Arch 6.19 wrong-table signature
    test = miner.text_self_test(dump, FakeArch(), symbols(), VA_BASE)
    assert not test["passed"] and test["image_start"]["why"] == "all zero"


def test_text_self_test_needs_two_sound_functions() -> None:
    dump = booted_dump()
    dump.write(0x3000, b"\x00" * 64)
    dump.write(0x3100, b"\x00" * 64)
    assert not miner.text_self_test(dump, FakeArch(), symbols(), VA_BASE)["passed"]


# --- candidate_tables / anchor_on_table / image_reads -------------------------
def test_candidate_tables_rescans_lazily_and_skips_seen_tables() -> None:
    calls: list[list[int]] = []

    def rescan(hints: list[int]) -> list[Table]:
        calls.append(hints)
        if hints == [2]:
            raise miner.DumpSkippedError("kallsyms: no table")
        return [Table(0xA, {}), Table(0xB, {})]

    tables = miner.candidate_tables([Table(0xA, {})], rescan, [1, 2, 3])
    assert next(tables) == ("all", Table(0xA, {}))
    assert calls == []
    assert list(tables) == [("0x1", Table(0xB, {}))]
    assert calls == [[1], [2], [3]]


def test_anchor_on_table_rejects_zeroed_text(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(miner, "image_reads_for", lambda *a: ("reads", None))
    dump = booted_dump(text=b"\x00" * 64)
    reads, choice = miner.anchor_on_table(dump, FakeArch(), symbols(), [BANNER], COMM_OFFSET)
    assert reads is None and choice["hits_rejected"][0]["why"] == "text"


def test_image_reads_takes_the_first_validating_table(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(miner, "image_reads_for", lambda *a: ("reads", None))
    stale = {**symbols(), "init_task": symbols()["init_task"] + 0x40}  # the other build
    wrong = Table(0xA, {"symbols": stale})
    right = Table(0xB, {"symbols": symbols()})
    tables = iter([("all", wrong), ("0x1000", right)])
    reads, syms, choice = miner.image_reads(
        booted_dump(), FakeArch(), tables, [BANNER], COMM_OFFSET
    )
    assert (reads, syms) == ("reads", symbols())
    assert (choice["table_phys"], choice["table_hints"], choice["hit_phys"]) == (
        "0xb",
        "0x1000",
        "0x1000",
    )
    assert [t["table_phys"] for t in choice["tables_rejected"]] == ["0xa"]


def test_image_reads_skips_when_no_pair_validates() -> None:
    tables = iter([("all", Table(0xA, {"symbols": {"init_task": 1}}))])
    with pytest.raises(miner.DumpSkippedError, match="1 tables tried"):
        miner.image_reads(FakeDump(), FakeArch(), tables, [BANNER], COMM_OFFSET)


# --- release / report / paths -------------------------------------------------
def test_banner_release() -> None:
    dump = FakeDump()
    dump.write(BANNER, b"Linux version 6.19.10-arch1-1 (linux@archlinux)")
    assert miner.banner_release(dump, BANNER) == "6.19.10-arch1-1"
    assert miner.banner_release(dump, 0) is None


def test_release_notes_name_only_discrepancies() -> None:
    caches = [
        {"id": "a", "release": "6.19.10", "release_registry": "6.19.11"},
        {"id": "b", "release": "6.1", "release_registry": "6.1"},
        {"id": "c", "release": "5"},
    ]
    notes = miner.release_notes(caches)
    assert len(notes) == 1 and "`6.19.10`" in notes[0] and "`6.19.11`" in notes[0]


def test_anchor_summary_handles_old_caches() -> None:
    assert "predates" in miner.anchor_summary({})
    test = {"image_start": {"sound": True}, "functions": [{"sound": True}, {"sound": False}]}
    choice = {
        "table_phys": "0xb",
        "table_hints": "all",
        "hit_phys": "0x10",
        "comm": "swapper/0",
        "text_self_test": test,
    }
    assert miner.anchor_summary({"delta_choice": choice}).endswith("1/2 functions")


def test_cache_path_defaults_to_the_real_cache_dir(tmp_path: Path) -> None:
    assert miner.cache_path("x") == miner.CACHE_DIR / "x.observations.json"
    assert miner.cache_path("x", tmp_path) == tmp_path / "x.observations.json"
