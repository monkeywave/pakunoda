"""FieldMapper: assign real field names using conservation data."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_DEFAULT_CONSERVATION_DIR = (
    Path(__file__).resolve().parents[4] / "experiments" / "conservation" / "results"
)

_MUST_MAP_FIELDS: frozenset[str] = frozenset({"comm", "pid", "state"})

_TYPE_COMPAT: dict[str, set[str]] = {
    "pointer": {"pointer", "nullable_pointer"},
    "u32": {"u32", "u16"},
    "u8": {"u8", "string"},
}


def _types_compatible(conservation_type: str, field_type: str, field_name: str) -> bool:
    """Check whether a conservation entry type is compatible with a field type."""
    if field_name in _MUST_MAP_FIELDS:
        return True
    allowed = _TYPE_COMPAT.get(conservation_type)
    if allowed is None:
        return conservation_type == field_type
    return field_type in allowed


def extract_conservation_entries(data: Any, path: Path | str) -> list[dict[str, Any]]:
    """Normalize a conservation document to a list of per-field entry dicts.

    Two shapes are accepted: the document written by
    ``experiments/train_hmm_models.py`` (``{"struct_name", "scores", "summary"}``,
    where the entries live under ``scores``) and a bare list of entries.

    This is the one reader of that document. ``experiments/conservation_heatmaps.py``
    imports it rather than parsing the files a second time, so a future change to the
    document shape has exactly one place to land. ``path`` is only a label for the
    warnings -- a file path, or any name identifying the document -- and is never opened.
    """
    if isinstance(data, dict):
        raw = data.get("scores", [])
    elif isinstance(data, list):
        raw = data
    else:
        logger.warning("Unexpected conservation shape in %s: %s", path, type(data).__name__)
        return []
    if not isinstance(raw, list):
        logger.warning("Conservation entries in %s are not a list", path)
        return []
    entries = [entry for entry in raw if isinstance(entry, dict)]
    if len(entries) != len(raw):
        logger.warning(
            "Dropped %d non-dict conservation entries in %s", len(raw) - len(entries), path
        )
    return entries


class FieldMapper:
    """Map offset-based field placeholders to real names via conservation data."""

    def __init__(self, conservation_dir: Path | None = None) -> None:
        self._conservation_dir = conservation_dir or _DEFAULT_CONSERVATION_DIR
        self._cache: dict[str, list[dict[str, Any]]] = {}

    def _load_conservation(self, struct_name: str) -> list[dict[str, Any]]:
        """Return the per-field conservation entries for one struct."""
        if struct_name in self._cache:
            return self._cache[struct_name]
        path = self._conservation_dir / f"{struct_name}_conservation.json"
        if not path.exists():
            logger.warning("Conservation file not found: %s", path)
            self._cache[struct_name] = []
            return []
        try:
            entries = extract_conservation_entries(
                json.loads(path.read_text(encoding="utf-8")), path
            )
        except (json.JSONDecodeError, OSError) as exc:
            logger.warning("Failed to load %s: %s", path, exc)
            entries = []
        self._cache[struct_name] = entries
        return entries

    def map_fields(
        self,
        labeled_types: dict[str, dict[str, Any]],
    ) -> tuple[dict[str, dict[str, Any]], dict[str, dict[int, str]]]:
        """Return (labeled_types unchanged, field_name_overrides by struct)."""
        overrides: dict[str, dict[int, str]] = {}
        for name, type_info in labeled_types.items():
            if name.startswith("chain_"):
                continue
            entries = self._load_conservation(name)
            if not entries:
                continue
            mapping = _map_struct_fields(entries, type_info.get("fields", {}))
            if mapping:
                overrides[name] = mapping
        return labeled_types, overrides


def _map_struct_fields(
    entries: list[dict[str, Any]],
    fields: dict[Any, Any],
) -> dict[int, str]:
    """Map one struct's offsets to names from its well-conserved entries.

    Only ``core``/``stable`` entries with an offset CV below 0.1 are used,
    and only when the placeholder's type is compatible with the majority type.
    """
    mapping: dict[int, str] = {}
    for entry in entries:
        if entry.get("conservation_tier") not in ("core", "stable"):
            continue
        if entry.get("offset_cv", 1.0) >= 0.1:
            continue
        offset = round(entry["offset_mean"])
        field_type = fields.get(str(offset)) or fields.get(offset)
        if field_type is None:
            continue
        if not isinstance(field_type, str):
            continue
        if _types_compatible(entry["majority_type"], field_type, entry["field_name"]):
            mapping[offset] = entry["field_name"]
    return mapping
