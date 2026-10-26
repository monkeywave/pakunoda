"""Tests for the accessor model loader and value objects."""

from __future__ import annotations

import gzip
import json
import logging
from typing import TYPE_CHECKING, Any

import pytest

from pakunoda.recovery.accessor_model import (
    EMPTY_MODEL,
    MODEL_ENV_VAR,
    MODEL_SCHEMA_VERSION,
    AccessorLabel,
    AccessorVariant,
    clear_accessor_model_cache,
    load_accessor_model,
    model_from_document,
    ordered_labels,
    release_distance,
    release_version,
)

if TYPE_CHECKING:
    from pathlib import Path

LABEL = {
    "base": "arg0",
    "struct": "task_struct",
    "member": "comm",
    "sub": 0,
    "mwidth": 16,
    "width": 1,
    "kind": "store",
    "disp": 2856,
}


def _document() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "sources": [{"id": "u", "arch": "x86_64", "release": "6.8.0-106-generic"}],
        "functions": {
            "x86_64": {
                "__set_task_comm": {
                    "variants": [{"releases": ["6.8.0-106-generic"], "labels": [LABEL]}],
                    "absent": ["6.12.48+deb13-amd64"],
                }
            },
            "aarch64": {},
        },
    }


def _multi_variant_document() -> dict[str, Any]:
    def variant(release: str) -> dict[str, Any]:
        return {"releases": [release], "labels": [LABEL]}

    doc = _document()
    doc["functions"]["x86_64"]["f"] = {
        "variants": [
            variant("5.4.0-1"),
            variant("6.1.0-1"),
            variant("6.8.0-106-generic"),
        ],
        "absent": [],
    }
    return doc


def _write(path: Path, document: object) -> Path:
    with gzip.open(path, "wt", encoding="utf-8") as f:
        json.dump(document, f)
    return path


@pytest.fixture(autouse=True)
def _fresh_cache() -> None:
    clear_accessor_model_cache()


def test_round_trip() -> None:
    model = model_from_document(_document())
    assert model.sources[0].release == "6.8.0-106-generic"
    function = model.functions["x86_64"]["__set_task_comm"]
    label = function.variants[0].labels[0]
    assert (label.member, label.disp, label.width, label.kind) == ("comm", 2856, 1, "store")
    assert function.absent == ("6.12.48+deb13-amd64",)
    assert model.has_arch("x86_64") and not model.has_arch("aarch64")
    assert not model.is_empty


def test_empty_model_is_empty() -> None:
    assert EMPTY_MODEL.is_empty
    assert EMPTY_MODEL.variants_for("x", "x86_64", "6.8.0") == ()


def test_variants_for_nearest_first() -> None:
    model = model_from_document(_multi_variant_document())
    ordered = model.variants_for("f", "x86_64", "6.8.5")
    assert [v.releases[0] for v in ordered] == ["6.8.0-106-generic", "6.1.0-1", "5.4.0-1"]
    near_major = model.variants_for("f", "x86_64", "5.15.0")
    assert near_major[0].releases[0] == "5.4.0-1"


def test_variants_for_exact_release_first_and_none_keeps_file_order() -> None:
    model = model_from_document(_multi_variant_document())
    assert model.variants_for("f", "x86_64", "6.1.0-1")[0].releases == ("6.1.0-1",)
    kept = model.variants_for("f", "x86_64", None)
    assert [v.releases[0] for v in kept] == ["5.4.0-1", "6.1.0-1", "6.8.0-106-generic"]


def test_absent_in() -> None:
    model = model_from_document(_document())
    assert model.absent_in("__set_task_comm", "x86_64", "6.12.48+deb13-amd64")
    assert not model.absent_in("__set_task_comm", "x86_64", "6.8.0-106-generic")
    assert not model.absent_in("nope", "x86_64", "6.12.48+deb13-amd64")
    assert not model.absent_in("__set_task_comm", "x86_64", None)


def test_release_version_spellings() -> None:
    assert release_version("6.12.48+deb13-amd64") == (6, 12, 48)
    assert release_version("4.18.0-553.16.1.el8_10.x86_64") == (4, 18, 0)
    assert release_version("6.8.0-106-generic") == (6, 8, 0)
    assert release_version("5.15") == (5, 15, 0)
    assert release_version("garbage") is None
    assert release_distance("garbage", "6.8.0") == (999, 999, 999)
    assert release_distance("6.8.0", "5.10.3") == (1, 2, 3)


def test_release_version_maps_the_parser_sentinel_to_none_and_is_memoised() -> None:
    assert release_version("") is None
    assert release_version("6.8.0-106-generic") is release_version("6.8.0-106-generic")


def test_release_distance_prefers_the_same_major_even_when_farther() -> None:
    """The documented limitation: 5.19 is nearer 5.4 than 6.0 under the tuple metric."""
    assert release_distance("5.19.0", "5.4.0") < release_distance("5.19.0", "6.0.0")


def _variant(*releases: str, labels: tuple[AccessorLabel, ...] = ()) -> AccessorVariant:
    return AccessorVariant(releases, labels)


def test_nearest_release_returns_the_closest_with_its_distance() -> None:
    variant = _variant("5.4.0-1", "6.1.0-1", "6.8.0-50")
    assert variant.nearest_release("6.2.0") == ("6.1.0-1", (0, 1, 0))


def test_nearest_release_keeps_file_order_on_ties_and_has_a_far_default() -> None:
    assert _variant("6.1.0", "6.3.0").nearest_release("6.2.0") == ("6.1.0", (0, 1, 0))
    assert _variant().nearest_release("6.2.0") == ("", (999, 999, 999))


def _label(disp: int, base: str = "arg0") -> AccessorLabel:
    return AccessorLabel(base, "task_struct", f"m{disp}", 0, 8, 8, "load", disp)


def test_ordered_labels_sorts_by_base_then_disp_keeping_indices() -> None:
    labels = (_label(0x20), _label(0x10, "current"), _label(0x10))
    assert ordered_labels(labels) == ((2, labels[2]), (0, labels[0]), (1, labels[1]))


def test_variant_ordered_labels_is_computed_once() -> None:
    variant = _variant("6.1.0", labels=(_label(0x20), _label(0x10)))
    assert variant.ordered_labels is variant.ordered_labels
    assert variant.ordered_labels == ordered_labels(variant.labels)


def test_load_with_env_override(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = _write(tmp_path / "m.json.gz", _document())
    monkeypatch.setenv(MODEL_ENV_VAR, str(path))
    assert load_accessor_model().has_arch("x86_64")


def test_missing_file_warns_and_is_empty(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        model = load_accessor_model(tmp_path / "absent.json.gz")
    assert model is EMPTY_MODEL
    assert "no accessor model at" in caplog.text


def test_wrong_schema_version_is_empty(tmp_path: Path) -> None:
    doc = _document()
    doc["schema_version"] = MODEL_SCHEMA_VERSION + 1
    assert load_accessor_model(_write(tmp_path / "m.json.gz", doc)).is_empty


def test_bad_gzip_is_empty(tmp_path: Path) -> None:
    path = tmp_path / "m.json.gz"
    path.write_bytes(b"not gzip at all")
    assert load_accessor_model(path).is_empty


def test_load_is_cached_by_path(tmp_path: Path) -> None:
    path = _write(tmp_path / "m.json.gz", _document())
    assert load_accessor_model(path) is load_accessor_model(path)


def test_malformed_function_dropped_rest_kept(caplog: pytest.LogCaptureFixture) -> None:
    doc = _document()
    doc["functions"]["x86_64"]["broken"] = {"variants": [{"releases": ["1.0"]}]}
    with caplog.at_level(logging.WARNING):
        model = model_from_document(doc)
    assert model.function_names("x86_64") == ("__set_task_comm",)
    assert "broken" in caplog.text
