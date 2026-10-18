"""TypeLabeler: match anonymous FieldProber chains to named HMM types."""
from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)

# Field-type compatibility groups for fuzzy matching.
_INT_FAMILY = frozenset(
    {"u8", "u16", "u32", "u64", "s8", "s16", "s32", "s64", "int", "unsigned_int"}
)
_POINTER_FAMILY = frozenset({"pointer", "nullable_pointer"})


def _types_compatible(a: str, b: str) -> bool:
    """Return True if two field-type labels are compatible."""
    if a == b:
        return True
    if a in _POINTER_FAMILY and b in _POINTER_FAMILY:
        return True
    return a in _INT_FAMILY and b in _INT_FAMILY


def _field_overlap_score(
    fp_fields: dict[int, str],
    hmm_fields: dict[int, str],
) -> float:
    """Fraction of shared offsets with compatible types."""
    common_offsets = set(fp_fields) & set(hmm_fields)
    if not common_offsets:
        return 0.0
    matched = sum(
        1 for off in common_offsets if _types_compatible(fp_fields[off], hmm_fields[off])
    )
    denominator = min(len(fp_fields), len(hmm_fields))
    if denominator == 0:
        return 0.0
    return matched / denominator


def _best_hmm_match(
    chain_fields: dict[int, str],
    best_hmm: dict[str, dict[str, Any]],
) -> tuple[str | None, float]:
    """Return the HMM name with the strictly highest field-overlap score."""
    best_name: str | None = None
    best_score: float = 0.0
    for hmm_name, hmm_entry in best_hmm.items():
        hmm_fields: dict[int, str] = hmm_entry.get("fields", {})
        score = _field_overlap_score(chain_fields, hmm_fields)
        if score > best_score:
            best_score = score
            best_name = hmm_name
    return best_name, best_score


def _add_unmatched_hmm_types(
    result: dict[str, dict[str, Any]],
    best_hmm: dict[str, dict[str, Any]],
    matched_hmm_names: set[str],
) -> None:
    """Include HMM-only types that had no matching chain, verbatim."""
    for hmm_name, hmm_entry in best_hmm.items():
        if hmm_name not in matched_hmm_names:
            result[hmm_name] = dict(hmm_entry)


class TypeLabeler:
    """Match anonymous FieldProber chains to named HMM-identified types.

    Combines field-overlap evidence to assign struct names to chains
    discovered by multi-instance probing.
    """

    _MIN_FIELD_OVERLAP: float = 0.4

    def label(
        self,
        field_prober_types: dict[str, dict[str, Any]],
        hmm_types: dict[str, dict[str, Any]],
    ) -> dict[str, dict[str, Any]]:
        """Merge anonymous chains with named HMM hits.

        Returns a dict where matched chains carry the HMM name (but
        retain the chain's fields), unmatched chains keep their
        anonymous key, and HMM-only types are included verbatim.
        """
        best_hmm = self._deduplicate_hmm(hmm_types)
        result: dict[str, dict[str, Any]] = {}
        matched_hmm_names: set[str] = set()

        for chain_key, chain in field_prober_types.items():
            best_name, best_score = _best_hmm_match(chain.get("fields", {}), best_hmm)
            if best_name is not None and best_score >= self._MIN_FIELD_OVERLAP:
                labeled = dict(chain)
                labeled["name"] = best_name
                labeled["label_score"] = best_score
                result[best_name] = labeled
                matched_hmm_names.add(best_name)
                logger.debug("Labeled %s -> %s (score=%.2f)", chain_key, best_name, best_score)
            else:
                result[chain_key] = dict(chain)

        _add_unmatched_hmm_types(result, best_hmm, matched_hmm_names)
        return result

    @staticmethod
    def _deduplicate_hmm(hmm_types: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
        """Keep only the highest-scoring HMM hit per struct name."""
        best: dict[str, dict[str, Any]] = {}
        for entry in hmm_types.values():
            name: str = entry.get("name", "")
            if not name:
                continue
            existing = best.get(name)
            if existing is None or entry.get("bit_score", 0.0) > existing.get("bit_score", 0.0):
                best[name] = entry
        return best
