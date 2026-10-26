"""Tests for the pure KALLSYMS_ALL=n model in kallsyms_all_n_plugin_parity.py."""

from __future__ import annotations

from typing import TYPE_CHECKING

import kallsyms_all_n_plugin_parity as parity

from pakunoda.scanners.kallsyms_regime import TEXT_RANGES

if TYPE_CHECKING:
    from pathlib import Path

TEXT = {"_stext": 0x1000, "_etext": 0x2000, "_sinittext": 0x3000, "_einittext": 0x3100}


def _isf(**addresses: int) -> dict[str, dict[str, object]]:
    return {
        name: {"address": va, "type": {"kind": "base", "name": "int"}}
        for name, va in addresses.items()
    }


def test_text_letters_survive_and_data_letters_do_not() -> None:
    ranges = parity.text_ranges(TEXT)
    assert parity.survives_kallsyms_all_n("T", 0x9999, ranges)
    assert parity.survives_kallsyms_all_n("t", 0x1500, ranges)
    for letter in "dDbBrRvV":
        assert not parity.survives_kallsyms_all_n(letter, 0x1500, ranges)


def test_other_letters_survive_only_inside_a_text_range() -> None:
    ranges = parity.text_ranges(TEXT)
    assert parity.survives_kallsyms_all_n("W", 0x3050, ranges)
    assert not parity.survives_kallsyms_all_n("W", 0x5000, ranges)
    assert not parity.survives_kallsyms_all_n("A", 0x0, ranges)


def test_kallsyms_all_n_view_drops_data() -> None:
    symbols = {**TEXT, "do_fork": 0x1100, "init_task": 0x9000}
    types = dict.fromkeys(TEXT, "T") | {"do_fork": "T", "init_task": "D"}
    assert set(parity.kallsyms_all_n_view(symbols, types)) == {*TEXT, "do_fork"}


def test_strip_keeps_text_recovers_data_and_drops_the_rest() -> None:
    full = _isf(
        **TEXT,
        do_fork=0x1100,
        init_task=0x9000,
        modules=0x9100,
        linux_banner=0x9200,
        synthetic_only=0x9300,
    )
    full["linux_banner"]["constant_data"] = "TGludXg="
    types = dict.fromkeys(TEXT, "T") | {
        "do_fork": "T",
        "init_task": "D",
        "modules": "d",
        "linux_banner": "R",
    }
    recovered = {"init_task": 0x9000, "linux_banner": 0x9204, "do_fork": 0x1100, "extra": 0x9400}

    out = parity.strip_data_symbols(full, types, recovered)

    assert out.dropped == {"modules": "d", "synthetic_only": None}
    assert out.recovered == ["init_task", "linux_banner"]
    assert out.symbols["linux_banner"]["address"] == 0x9204
    assert out.symbols["linux_banner"]["constant_data"] == "TGludXg="
    assert out.mismatches == {
        "linux_banner": {"recovered": "0x9204", "full": "0x9200", "kallsyms_type": "R"}
    }
    assert out.added == ["extra"]
    assert "do_fork" in out.symbols and "modules" not in out.symbols


def test_normalise_rows_is_order_free_and_flattens_children() -> None:
    a = [{"PID": 1, "__children": [{"PID": 2, "__children": []}]}]
    b = [{"PID": 2, "__children": []}, {"PID": 1, "__children": []}]
    assert parity.normalise_rows(a, "pslist") == parity.normalise_rows(b, "pslist")


def test_malfind_rows_compare_on_region_tuple_only() -> None:
    row = {"PID": 1, "Start": 16, "End": 32, "Protection": "rwx", "Disasm": "x"}
    other = {**row, "Disasm": "y", "Hexdump": "00"}
    assert parity.normalise_rows([row], "malfind") == parity.normalise_rows([other], "malfind")


def test_provenance_index_splits_per_tier_mappings() -> None:
    metadata = {
        "forced_recovery_crosscheck_provenance": {
            "residue": {"agree": ["tk_core"]},
            "synthesis": {"tier_only": ["init_task"]},
        },
        "vmcoreinfo_adopted": {"symbols": {"prb": 1}},
        "kallsyms_symbols_pre_merge": {"modules": 2},
    }
    routes = parity.provenance_index(metadata)
    assert routes["tk_core"] == {"forced_recovery_crosscheck_provenance.residue"}
    assert routes["prb"] == {"vmcoreinfo_adopted.symbols"}
    assert "modules" not in routes
    assert parity.only_via(routes, ["tk_core", "prb", "nowhere"], parity.SYSTEM_MAP_ROUTES) == {
        "tk_core"
    }


def test_differing_columns_names_only_changed_columns() -> None:
    full = parity.normalise_rows([{"PID": 1, "CREATION TIME": "t"}], "pslist")
    blind = parity.normalise_rows([{"PID": 1, "CREATION TIME": None}], "pslist")
    assert parity.differing_columns(full, blind) == ["CREATION TIME"]


def test_boottime_is_in_the_plugin_list_for_x86_64_only() -> None:
    assert parity.PLUGINS["boottime"] == {"x86_64": "linux.boottime.Boottime"}
    assert "boottime" in parity.plugins_for("x86_64")
    assert "boottime" not in parity.plugins_for("aarch64")


def test_plugins_for_keeps_every_plugin_both_checkouts_provide() -> None:
    shared = [p for p, names in parity.PLUGINS.items() if {"x86_64", "aarch64"} <= set(names)]
    assert parity.plugins_for("aarch64") == shared
    assert parity.plugins_for("x86_64") == list(parity.PLUGINS)


def test_text_range_bounds_are_the_scanner_regime_model() -> None:
    assert parity.TEXT_RANGE_BOUNDS is TEXT_RANGES


def test_container_args_flags_lime_with_f_and_raw_with_single_location(tmp_path: Path) -> None:
    lime, raw = tmp_path / "a.lime", tmp_path / "b.raw"
    lime.write_bytes(b"EMiL")
    raw.write_bytes(b"\x00" * 4)
    assert parity.container_args(lime) == ["-f", str(lime)]
    assert parity.container_args(raw) == ["--single-location", f"file://{raw}"]
