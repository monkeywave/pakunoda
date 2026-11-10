"""Golden characterization of `validate_isf` and of how the pipeline surfaces it.

Every expected value was generated from the code as it stood on 2026-11-05 and
lives in ``tests/fixtures/golden/isf_validator_golden.json`` (each case carries
~40 "Missing critical ..." warnings, too many to inline). A failure means a
verdict, a message's text or the messages' order changed; the tests never
rewrite the golden. After a deliberate change, regenerate it by hand::

    env/bin/python tests/unit/test_isf_validator_golden.py

and review the diff of the JSON file before keeping it.
"""

from __future__ import annotations

import base64
import copy
import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from pakunoda.generators.isf_validator import _compiled_schema_validator, validate_isf
from pakunoda.pipeline_stages import emit as emit_stage
from pakunoda.pipeline_stages.result import PipelineResult

if TYPE_CHECKING:
    from collections.abc import Callable

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"
GOLDEN_PATH = FIXTURES_DIR / "golden" / "isf_validator_golden.json"
MAX_FIXTURE_BYTES = 5 * 1024 * 1024

#: Schema-violation text differs between the two schema backends, so the
#: ``check_schema=True`` goldens hold only for the backend they were made with.
GOLDEN_SCHEMA_BACKEND = "compiled"
SCHEMA_BACKEND = "compiled" if _compiled_schema_validator() is not None else "interpreted"
requires_golden_backend = pytest.mark.skipif(
    SCHEMA_BACKEND != GOLDEN_SCHEMA_BACKEND,
    reason=f"schema goldens were made with the {GOLDEN_SCHEMA_BACKEND} backend",
)

Observation = dict[str, Any]


def _observe(isf: dict[str, Any], *, check_schema: bool) -> Observation:
    """`validate_isf`'s full result as plain JSON-comparable data."""
    result = validate_isf(copy.deepcopy(isf), check_schema=check_schema)
    return {
        "is_valid": result.is_valid,
        "errors": list(result.errors),
        "warnings": list(result.warnings),
    }


# ---------------------------------------------------------------------------
# Fixture ISFs (golden JSON file)
# ---------------------------------------------------------------------------


def _fixture_paths() -> list[Path]:
    """Every JSON fixture under tests/fixtures small enough to validate cheaply."""
    return sorted(
        path
        for path in FIXTURES_DIR.rglob("*.json")
        if path != GOLDEN_PATH and path.stat().st_size <= MAX_FIXTURE_BYTES
    )


def _fixture_key(path: Path) -> str:
    return path.relative_to(FIXTURES_DIR).as_posix()


def _load_golden() -> dict[str, Any]:
    with GOLDEN_PATH.open(encoding="utf-8") as handle:
        golden: dict[str, Any] = json.load(handle)
    return golden


def _build_golden() -> dict[str, Any]:
    fixtures: dict[str, dict[str, Observation]] = {}
    for path in _fixture_paths():
        isf = json.loads(path.read_text(encoding="utf-8"))
        fixtures[_fixture_key(path)] = {
            "check_schema": _observe(isf, check_schema=True),
            "no_schema": _observe(isf, check_schema=False),
        }
    variants = {
        name: {
            "check_schema": _observe(build(), check_schema=True),
            "no_schema": _observe(build(), check_schema=False),
        }
        for name, build in VARIANTS.items()
    }
    warnings, errors = _surfaced_messages()
    return {
        "schema_backend": SCHEMA_BACKEND,
        "fixtures": fixtures,
        "variants": variants,
        "surfaced": {"warnings": warnings, "errors": errors},
    }


def test_golden_covers_exactly_the_current_fixture_set() -> None:
    assert sorted(_load_golden()["fixtures"]) == [_fixture_key(p) for p in _fixture_paths()]


def test_golden_was_made_with_the_recorded_backend() -> None:
    assert _load_golden()["schema_backend"] == GOLDEN_SCHEMA_BACKEND


@pytest.mark.parametrize("path", _fixture_paths(), ids=_fixture_key)
def test_fixture_without_schema_matches_golden(path: Path) -> None:
    isf = json.loads(path.read_text(encoding="utf-8"))
    expected = _load_golden()["fixtures"][_fixture_key(path)]["no_schema"]
    assert _observe(isf, check_schema=False) == expected


@requires_golden_backend
@pytest.mark.parametrize("path", _fixture_paths(), ids=_fixture_key)
def test_fixture_with_schema_matches_golden(path: Path) -> None:
    isf = json.loads(path.read_text(encoding="utf-8"))
    expected = _load_golden()["fixtures"][_fixture_key(path)]["check_schema"]
    assert _observe(isf, check_schema=True) == expected


# ---------------------------------------------------------------------------
# Synthetic variants of one small valid ISF (literal expectations)
# ---------------------------------------------------------------------------

BANNER_TEXT = b"Linux version 6.1.0-golden (gcc) #1 SMP\n\x00"
KERNEL_BASE = 0xFFFFFFFF81000000


def _base(kind: str, size: int, *, signed: bool) -> dict[str, Any]:
    return {"size": size, "signed": signed, "kind": kind, "endian": "little"}


def _ref(kind: str, name: str) -> dict[str, Any]:
    return {"kind": kind, "name": name}


def _field(offset: int, type_: dict[str, Any]) -> dict[str, Any]:
    return {"offset": offset, "type": type_}


def _pointer_to(kind: str, name: str) -> dict[str, Any]:
    return {"kind": "pointer", "subtype": _ref(kind, name)}


def _char_array(count: int) -> dict[str, Any]:
    return {"kind": "array", "count": count, "subtype": _ref("base", "char")}


def _small_valid_isf() -> dict[str, Any]:
    """A tiny, self-contained, schema-conformant ISF; independent of tests/conftest."""
    list_head = _pointer_to("struct", "list_head")
    return {
        "metadata": {"format": "6.2.0", "producer": {"name": "pakunoda", "version": "0.0.0"}},
        "base_types": {
            "pointer": _base("int", 8, signed=False),
            "char": _base("char", 1, signed=True),
            "int": _base("int", 4, signed=True),
        },
        "user_types": {
            "list_head": {
                "kind": "struct",
                "size": 16,
                "fields": {"next": _field(0, list_head), "prev": _field(8, list_head)},
            },
            "task_struct": {
                "kind": "struct",
                "size": 64,
                "fields": {
                    "pid": _field(0, _ref("base", "int")),
                    "tasks": _field(8, _ref("struct", "list_head")),
                    "comm": _field(24, _char_array(16)),
                },
            },
        },
        "enums": {},
        "symbols": {
            "linux_banner": {
                "address": KERNEL_BASE + 0x1000000,
                "type": _char_array(len(BANNER_TEXT)),
                "constant_data": base64.b64encode(BANNER_TEXT).decode("ascii"),
            },
            "init_task": {
                "address": KERNEL_BASE + 0x1400000,
                "type": _ref("struct", "task_struct"),
            },
            "init_top_pgt": {"address": KERNEL_BASE + 0x1800000},
        },
    }


def _without_section(section: str) -> Callable[[], dict[str, Any]]:
    def build() -> dict[str, Any]:
        isf = _small_valid_isf()
        del isf[section]
        return isf

    return build


def _no_pointer_base_type() -> dict[str, Any]:
    isf = _small_valid_isf()
    del isf["base_types"]["pointer"]
    return isf


def _banner_address_zero() -> dict[str, Any]:
    isf = _small_valid_isf()
    isf["symbols"]["linux_banner"]["address"] = 0
    return isf


def _banner_without_constant_data() -> dict[str, Any]:
    isf = _small_valid_isf()
    del isf["symbols"]["linux_banner"]["constant_data"]
    return isf


def _with_symbols(**addresses: int) -> Callable[[], dict[str, Any]]:
    def build() -> dict[str, Any]:
        isf = _small_valid_isf()
        isf["symbols"].update({name: {"address": addr} for name, addr in addresses.items()})
        return isf

    return build


def _dangling_type_reference() -> dict[str, Any]:
    isf = _small_valid_isf()
    fields = isf["user_types"]["task_struct"]["fields"]
    fields["mm"] = _field(40, _pointer_to("struct", "no_such_struct"))
    return isf


def _format_version_5() -> dict[str, Any]:
    isf = _small_valid_isf()
    isf["metadata"]["format"] = "5.1.0"
    return isf


def _ksymtab_stride_violation() -> dict[str, Any]:
    isf = _with_symbols(
        __start___ksymtab=KERNEL_BASE + 0x2000000,
        __stop___ksymtab=KERNEL_BASE + 0x2000000 + 13,
    )()
    isf["user_types"]["kernel_symbol"] = {"kind": "struct", "size": 12, "fields": {}}
    return isf


VARIANTS: dict[str, Callable[[], dict[str, Any]]] = {
    "small_valid": _small_valid_isf,
    "missing_metadata": _without_section("metadata"),
    "missing_base_types": _without_section("base_types"),
    "missing_user_types": _without_section("user_types"),
    "missing_enums": _without_section("enums"),
    "missing_symbols": _without_section("symbols"),
    "no_pointer_base_type": _no_pointer_base_type,
    "banner_address_zero": _banner_address_zero,
    "banner_without_constant_data": _banner_without_constant_data,
    "partial_printk_group": _with_symbols(log_first_idx=KERNEL_BASE + 0x1900000),
    "dangling_type_reference": _dangling_type_reference,
    "format_version_5": _format_version_5,
    "ksymtab_stride_violation": _ksymtab_stride_violation,
}


def test_golden_covers_exactly_the_current_variants() -> None:
    assert sorted(_load_golden()["variants"]) == sorted(VARIANTS)


@pytest.mark.parametrize("name", sorted(VARIANTS))
def test_variant_without_schema_matches_golden(name: str) -> None:
    observed = _observe(VARIANTS[name](), check_schema=False)
    assert observed == _load_golden()["variants"][name]["no_schema"]


@requires_golden_backend
@pytest.mark.parametrize("name", sorted(VARIANTS))
def test_variant_with_schema_matches_golden(name: str) -> None:
    observed = _observe(VARIANTS[name](), check_schema=True)
    assert observed == _load_golden()["variants"][name]["check_schema"]


# ---------------------------------------------------------------------------
# How the pipeline surfaces a validation result
# ---------------------------------------------------------------------------


def _surfaced_messages() -> tuple[list[str], list[str]]:
    """What `emit_stage._record_validation` leaves on a fresh result for an invalid ISF."""
    isf = _no_pointer_base_type()
    isf["symbols"]["linux_banner"]["address"] = 0
    result = PipelineResult()
    emit_stage._record_validation(result, isf, check_schema=False)
    return list(result.warnings), list(result.errors)


def test_record_validation_surfaces_prefixed_messages_in_order() -> None:
    warnings, errors = _surfaced_messages()
    expected = _load_golden()["surfaced"]
    assert warnings == expected["warnings"]
    assert errors == expected["errors"]


def test_record_validation_errors_literal() -> None:
    """The two error texts, inline, so the prefix and order are visible here."""
    _, errors = _surfaced_messages()
    assert errors == [
        "Validation: Missing 'pointer' base type (required for arch detection)",
        "Validation: linux_banner has no usable address (0) — Vol3 derives "
        "aarch64 VA_BITS from it and cannot load a profile without one",
    ]


if __name__ == "__main__":
    GOLDEN_PATH.parent.mkdir(parents=True, exist_ok=True)
    GOLDEN_PATH.write_text(json.dumps(_build_golden(), indent=2) + "\n", encoding="utf-8")
    sys.stdout.write(f"wrote {GOLDEN_PATH}\n")
