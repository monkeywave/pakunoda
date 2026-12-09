"""Unit tests for ``docs/_tools/measure_thresholds.py`` and its tracked output."""

from __future__ import annotations

import base64
import hashlib
import json
import zipfile
from pathlib import Path

import measure_thresholds as mt
import pytest

KERNEL_BASE = 0xFFFFFFFF81000000
BANNER = b"Linux version 6.1.0-test (builder@host) (gcc) #1 SMP\n\x00"
FORBIDDEN_SUBSTRINGS = ("/Users/", "~/", "ownCloud", "Downloads")


def make_isf(symbols: dict[str, int], **extra: object) -> dict[str, object]:
    """A minimal dwarf2json-shaped ISF with *symbols* and a test banner."""
    entries: dict[str, dict[str, object]] = {n: {"address": a} for n, a in symbols.items()}
    entries.setdefault("linux_banner", {"address": KERNEL_BASE + 0x800000})
    entries["linux_banner"]["constant_data"] = base64.b64encode(BANNER).decode()
    isf: dict[str, object] = {
        "metadata": {"producer": {"name": "dwarf2json"}, "linux": {"symbols": [], "types": []}},
        "base_types": {"pointer": {"size": 8}},
        "user_types": {"task_struct": {"size": 9792}},
        "symbols": entries,
    }
    isf.update(extra)
    return isf


def make_source(symbols: dict[str, int], **kwargs: object) -> mt.SymbolSource:
    defaults: dict[str, object] = {
        "release": "6.1.0",
        "arch": "x86_64",
        "source": mt.SOURCE_DWARF2JSON,
    }
    defaults.update(kwargs)
    return mt.SymbolSource(symbols=symbols, **defaults)  # type: ignore[arg-type]


# --------------------------------------------------------------------------- System.map


def test_parse_system_map_drops_zero_and_prefers_global() -> None:
    text = (
        "0000000000000000 A zero_sym\n"
        "ffffffff81000000 T _text\n"
        "ffffffff81086220 t _end\n"
        "ffffffff82698000 B _end\n"
        "ffffffff81000010 t dup\n"
        "ffffffff81000020 t dup\n"
        "garbage line\n"
        "zzzz T not_hex\n"
    )
    addresses, types = mt.parse_system_map(text)
    assert "zero_sym" not in addresses
    assert types["zero_sym"] == "A"
    assert addresses["_end"] == 0xFFFFFFFF82698000
    assert types["_end"] == "B"
    assert addresses["dup"] == 0xFFFFFFFF81000010
    assert "not_hex" not in types


def test_system_map_source_takes_release_from_isf_hash() -> None:
    raw = b"ffffffff81000000 T startup_64\nffffffff81000100 W weak_fn\n"
    digest = hashlib.sha256(raw).hexdigest()
    source = mt.system_map_source(raw, "System.map", {digest: "6.8.12-x"})
    assert (source.release, source.arch, source.source) == ("6.8.12-x", "x86_64", "System.map")


def test_system_map_blobs_reads_zip_member(tmp_path: Path) -> None:
    archive = tmp_path / "profile.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("boot/System.map-4.19.0-12-686", "c1000000 T startup_32\n")
        zf.writestr("volatility/tools/linux/module.dwarf", "x")
    blobs = list(mt.system_map_blobs(archive))
    assert blobs == [(b"c1000000 T startup_32\n", "System.map-4.19.0-12-686")]


@pytest.mark.parametrize(
    ("name", "release"),
    [
        ("System.map-2.6.26-2-686", "2.6.26-2-686"),
        ("debian-12_6.1.0-50-686-pae.System.map", "6.1.0-50-686-pae"),
        ("cumulus-5.10.0_6.1.0-cl-1-amd64_avml.System.map", "6.1.0-cl-1-amd64"),
        ("openwrt-25.12_6.12.94.gt.isf.json", "6.12.94"),
        ("System.map", None),
    ],
)
def test_release_from_filename(name: str, release: str | None) -> None:
    assert mt.release_from_filename(name) == release


# --------------------------------------------------------------------------- ISF


def test_isf_symbols_filters_address_zero() -> None:
    isf = {"symbols": {"a": {"address": 0}, "b": {"address": 5}, "c": {}}}
    assert mt.isf_symbols(isf) == {"b": 5}


def test_isf_banner_release_and_kind() -> None:
    isf = make_isf({"startup_64": KERNEL_BASE})
    assert mt.isf_banner_release(isf) == "6.1.0-test"
    assert mt.isf_source_kind(isf) == mt.SOURCE_DWARF2JSON
    isf["metadata"] = {"producer": {"name": "btf2json"}}
    assert mt.isf_source_kind(isf) == mt.SOURCE_BTF2JSON
    isf["metadata"] = {"producer": {"name": "dwarf2json", "pakunoda": {"name": "pakunoda"}}}
    assert mt.isf_source_kind(isf) is None


def test_load_isf_refuses_pakunoda_and_reads_ground_truth(tmp_path: Path) -> None:
    path = tmp_path / "stale-name_9.9.9.isf.json"
    path.write_text(json.dumps(make_isf({"startup_64": KERNEL_BASE})))
    source = mt.load_isf(path)
    assert source is not None
    assert (source.release, source.arch, source.task_struct_size) == ("6.1.0-test", "x86_64", 9792)
    reconstructed = make_isf({}, metadata={"producer": {"pakunoda": {}}})
    path.write_text(json.dumps(reconstructed))
    assert mt.load_isf(path) is None


# --------------------------------------------------------------------------- arch


@pytest.mark.parametrize(
    ("symbols", "pointer", "arch"),
    [
        ({"startup_64": KERNEL_BASE}, 8, "x86_64"),
        ({"primary_entry": 0xFFFF800008000000}, None, "arm64"),
        ({"startup_32": 0xC1000000}, None, "x86_32"),
        ({"startup_32": 0xC1000000}, 4, "x86_32"),
        ({"foo": 0xC1000000}, None, "unknown32"),
        ({"foo": KERNEL_BASE}, None, "unknown64"),
    ],
)
def test_infer_arch(symbols: dict[str, int], pointer: int | None, arch: str) -> None:
    assert mt.infer_arch(symbols, pointer) == arch


# --------------------------------------------------------------------------- measures


def test_symbol_pair_measures_skip_missing() -> None:
    src = make_source({"_stext": 100, "init_task": 400, "init_mm": 300})
    assert mt.difference(src, "init_task", "_stext") == 300
    assert mt.distance(src, "init_mm", "init_task") == 100
    assert mt.difference(src, "init_task", "absent") is None


def test_banner_to_kallsyms_takes_max_of_present() -> None:
    src = make_source({"linux_banner": 1000, "kallsyms_names": 1200, "kallsyms_token_index": 5000})
    assert mt.banner_to_kallsyms(src) == 4000
    assert mt.banner_to_kallsyms(make_source({"linux_banner": 1000})) is None


def test_sys_call_table_slots_uses_next_symbol() -> None:
    src = make_source({"sys_call_table": 0x1000, "next": 0x1000 + 8 * 464, "far": 0x9000})
    assert mt.sys_call_table_slots(src) == 464
    assert mt.sys_call_table_slots(make_source({"sys_call_table": 0x1000})) is None
    assert mt.sys_call_table_slots(make_source({"sys_call_table": 1, "x": 9}, arch="odd")) is None


def test_text_counts_only_for_system_map() -> None:
    types = {"a": "T", "b": "t", "c": "W", "d": "w", "e": "D", "f": "A"}
    smap = make_source({}, source=mt.SOURCE_SYSTEM_MAP, symbol_types=types)
    assert mt.text_symbol_count(smap) == 4
    assert mt.system_map_symbol_count(smap) == 6
    assert mt.text_symbol_count(make_source({})) is None
    assert mt.isf_task_struct_size(smap) is None


# --------------------------------------------------------------------------- aggregation


def test_collect_samples_dedups_preferring_isf() -> None:
    measure = mt.MEASUREMENTS["stext_to_init_task"]
    sources = [
        make_source({"_stext": 0, "init_task": 1}, source=mt.SOURCE_SYSTEM_MAP),
        make_source({"_stext": 10, "init_task": 30}),
        make_source({"_stext": 10, "init_task": 99}, source=mt.SOURCE_SYSTEM_MAP),
        make_source({"_stext": 1, "init_task": 2}, release="3.10.0"),
    ]
    samples = mt.collect_samples(sources, measure)
    assert [(s["release"], s["source"], s["value"]) for s in samples] == [
        ("3.10.0", mt.SOURCE_DWARF2JSON, 1),
        ("6.1.0", mt.SOURCE_DWARF2JSON, 20),
    ]


def test_aggregate_schema_and_summary() -> None:
    sources = [
        make_source({"_stext": 10, "init_task": 30}),
        make_source({"_stext": 10, "init_task": 50}, release="5.4", arch="arm64"),
    ]
    document = mt.aggregate(sources)
    entry = document["measurements"]["stext_to_init_task"]
    assert (entry["n"], entry["min"], entry["max"]) == (2, 20, 40)
    assert entry["by_arch"]["arm64"] == {"n": 1, "min": 40, "max": 40}
    assert document["measurements"]["btf_section_size"]["n"] == 0
    assert_schema(document)


def test_expand_sources_and_read_list(tmp_path: Path) -> None:
    (tmp_path / "a.isf.json").write_text("{}")
    (tmp_path / "System.map-1.2.3").write_text("")
    (tmp_path / "notes.txt").write_text("")
    entries = mt.read_source_list(f"# comment\n\n{tmp_path}\n{tmp_path / 'missing'}\n")
    assert [p.name for p in mt.expand_sources(entries)] == ["System.map-1.2.3", "a.isf.json"]


def test_main_writes_document(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    isf_path = tmp_path / "k.isf.json"
    isf_path.write_text(
        json.dumps(
            make_isf(
                {"startup_64": KERNEL_BASE, "_stext": KERNEL_BASE, "init_task": KERNEL_BASE + 0x100}
            )
        )
    )
    listing = tmp_path / "sources.txt"
    listing.write_text(f"{isf_path}\n")
    monkeypatch.setenv(mt.SOURCES_ENV, str(listing))
    output = tmp_path / "out.json"
    assert mt.main(["--output", str(output)]) == 0
    document = json.loads(output.read_text())
    assert document["measurements"]["stext_to_init_task"]["max"] == 0x100
    assert_no_local_paths(output.read_text())


# --------------------------------------------------------------------------- tracked output


def assert_schema(document: dict[str, object]) -> None:
    assert document["schema"] == 1
    assert document["script"] == "measure_thresholds.py"
    assert isinstance(document["script_version"], int)
    measurements = document["measurements"]
    assert isinstance(measurements, dict)
    for entry in measurements.values():
        assert {"unit", "description", "samples", "n"} <= entry.keys()
        assert entry["n"] == len(entry["samples"])
        for sample in entry["samples"]:
            assert set(sample) == {"release", "arch", "source", "value"}
            assert sample["source"] in mt.SOURCE_PREFERENCE
            assert isinstance(sample["value"], int)
        if entry["n"]:
            values = [s["value"] for s in entry["samples"]]
            assert (entry["min"], entry["max"]) == (min(values), max(values))


def assert_no_local_paths(text: str) -> None:
    for forbidden in FORBIDDEN_SUBSTRINGS:
        assert forbidden not in text, forbidden


def test_tracked_measurements_json() -> None:
    path = Path(mt.DEFAULT_OUTPUT)
    if not path.exists():
        pytest.skip("measurements.json not generated")
    text = path.read_text(encoding="utf-8")
    assert_schema(json.loads(text))
    assert_no_local_paths(text)
    assert set(json.loads(text)["measurements"]) == set(mt.MEASUREMENTS)
