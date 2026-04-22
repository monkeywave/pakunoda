"""ISF JSON validation against Volatility 3 schema 6.2.0."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pakunoda.core.constants import DTB_SYMBOLS

logger = logging.getLogger(__name__)

_VENDORED_SCHEMA_PATH = Path(__file__).parent.parent / "vendor" / "isf_schema_6_2_0.json"


def _load_isf_schema() -> dict[str, Any] | None:
    """Load the ISF 6.2.0 JSON schema, vendored copy first.

    Falls back to the volatility3 package schema if the vendored copy
    is not found.  Returns ``None`` when neither source is available.
    """
    # 1. Vendored copy (works without volatility3 installed)
    if _VENDORED_SCHEMA_PATH.is_file():
        try:
            return json.loads(_VENDORED_SCHEMA_PATH.read_text(encoding="utf-8"))  # type: ignore[no-any-return]
        except (json.JSONDecodeError, OSError) as exc:
            logger.warning("Failed to load vendored ISF schema: %s", exc)

    # 2. Fallback: volatility3 package
    try:
        import importlib.resources as _resources  # noqa: PLC0415

        _vol3_schemas = _resources.files("volatility3") / "schemas" / "schema-6.2.0.json"
        return json.loads(_vol3_schemas.read_text(encoding="utf-8"))  # type: ignore[no-any-return]
    except Exception:  # noqa: BLE001 — optional dependency
        logger.debug("volatility3 schema not available either")

    return None

# Critical types that Volatility 3 Linux plugins need
CRITICAL_STRUCTS: tuple[str, ...] = (
    "task_struct", "mm_struct", "vm_area_struct", "file", "dentry",
    "inode", "super_block", "cred", "nsproxy", "pid_namespace",
    "mount", "socket", "sock", "inet_sock", "module", "list_head",
    "rb_node",
)

CRITICAL_SYMBOLS: tuple[str, ...] = (
    "init_task", "modules", "init_net", "linux_banner",
)

TASK_STRUCT_ESSENTIAL_FIELDS: tuple[str, ...] = (
    "pid", "tgid", "comm", "tasks", "mm",
)


@dataclass
class ValidationResult:
    """Result of ISF validation."""

    is_valid: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def validate_isf(isf: dict[str, Any]) -> ValidationResult:
    """Validate an ISF dict for Volatility 3 compatibility.

    Checks:
    1. Required top-level sections exist
    2. Pointer base type exists (critical for arch detection)
    3. Critical structs and symbols are present
    4. task_struct has essential fields
    """
    result = ValidationResult(is_valid=True)

    # JSON Schema validation (best-effort — degrades gracefully)
    schema = _load_isf_schema()
    if schema is not None:
        try:
            import jsonschema  # noqa: PLC0415

            jsonschema.validate(instance=isf, schema=schema)
            logger.debug("ISF passed JSON schema validation")
        except jsonschema.ValidationError as exc:
            result.errors.append(f"JSON schema violation: {exc.message}")
            result.is_valid = False
        except ImportError:
            logger.debug("jsonschema not installed — skipping schema validation")
    else:
        logger.debug("ISF schema not available — skipping schema validation")

    # Check required sections
    for section in ("metadata", "base_types", "user_types", "enums", "symbols"):
        if section not in isf:
            result.errors.append(f"Missing required section: {section}")
            result.is_valid = False

    if not result.is_valid:
        return result

    # Check pointer base type
    if "pointer" not in isf["base_types"]:
        result.errors.append("Missing 'pointer' base type (required for arch detection)")
        result.is_valid = False

    # Check format version
    metadata = isf.get("metadata", {})
    fmt = metadata.get("format", "")
    if not fmt.startswith("6."):
        result.warnings.append(f"Unexpected format version: {fmt}")

    # Check critical structs
    user_types = isf.get("user_types", {})
    for struct_name in CRITICAL_STRUCTS:
        if struct_name not in user_types:
            result.warnings.append(f"Missing critical struct: {struct_name}")

    # Check critical symbols
    symbols = isf.get("symbols", {})
    for sym_name in CRITICAL_SYMBOLS:
        if sym_name not in symbols:
            result.warnings.append(f"Missing critical symbol: {sym_name}")

    # Check task_struct fields
    task_struct = user_types.get("task_struct", {})
    task_fields = task_struct.get("fields", {})
    for field_name in TASK_STRUCT_ESSENTIAL_FIELDS:
        if field_name not in task_fields:
            result.warnings.append(f"task_struct missing field: {field_name}")

    # Check linux_banner constant_data
    banner_sym = symbols.get("linux_banner", {})
    if banner_sym and "constant_data" not in banner_sym:
        result.warnings.append(
            "linux_banner symbol missing constant_data (needed for Vol3 banner matching)"
        )

    # Check for at least one DTB symbol
    if not set(DTB_SYMBOLS).intersection(symbols):
        result.warnings.append(
            "No DTB symbol found (init_top_pgt/init_level4_pgt/swapper_pg_dir) "
            "— Vol3 cannot create translation layer without one"
        )

    return result
