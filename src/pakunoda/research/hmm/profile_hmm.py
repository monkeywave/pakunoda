"""Profile HMMs for version-tolerant kernel struct detection.

Detects kernel struct instances (task_struct, cred, etc.) in raw memory
dumps using HMMER-inspired Profile HMMs trained on 10,000+ ISF profiles
from different kernel versions.  Works even without BTF by heuristically
classifying raw memory bytes and scoring them against trained models.

Phase R4 of the pakunoda research roadmap.
"""

from __future__ import annotations

import logging
import struct as _struct
from pathlib import Path
from typing import TYPE_CHECKING, Any

from pakunoda.research.base import ResearchAlgorithmBase, ResearchMode, ResearchResult
from pakunoda.research.hmm.alphabet import FieldTypeClassifier, FieldTypeSymbol
from pakunoda.research.hmm.model import ProfileHMMModel
from pakunoda.research.hmm.ssv_filter import (
    build_score_matrix,
    classify_region_to_indices,
    select_top_positions,
    ssv_scan,
    ssv_threshold_for_model,
)
from pakunoda.research.hmm.viterbi import (
    StateType,
    ViterbiResult,
    compute_evalue,
    evalue_to_confidence,
    viterbi,
)

if TYPE_CHECKING:
    from pakunoda.research.base import ResearchContext

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Symbol-to-field-type mapping (for complement mode)
# ---------------------------------------------------------------------------

_SYMBOL_TO_FIELD_TYPE: dict[FieldTypeSymbol, str] = {
    FieldTypeSymbol.PTR: "pointer",
    FieldTypeSymbol.INT8: "u8",
    FieldTypeSymbol.INT16: "u16",
    FieldTypeSymbol.INT32: "u32",
    FieldTypeSymbol.INT64: "u64",
    FieldTypeSymbol.LIST_HEAD: "list_head",
    FieldTypeSymbol.CHAR_ARRAY: "string",
    FieldTypeSymbol.PADDING: "zero",
    FieldTypeSymbol.UNKNOWN: "unknown",
    FieldTypeSymbol.HLIST_HEAD: "unknown",
    FieldTypeSymbol.HLIST_NODE: "unknown",
    FieldTypeSymbol.CALLBACK: "unknown",
    FieldTypeSymbol.ATOMIC: "unknown",
    FieldTypeSymbol.BOOL: "unknown",
    FieldTypeSymbol.ENUM: "unknown",
    FieldTypeSymbol.BITFIELD: "unknown",
    FieldTypeSymbol.EMBEDDED_STRUCT: "unknown",
    FieldTypeSymbol.UNION: "unknown",
}


# ---------------------------------------------------------------------------
# HMM hit dataclass
# ---------------------------------------------------------------------------


class _HMMHit:
    """Internal representation of a single Viterbi hit."""

    __slots__ = (
        "struct_type", "phys_offset", "bit_score",
        "evalue", "confidence", "viterbi_result",
    )

    def __init__(
        self,
        struct_type: str,
        phys_offset: int,
        bit_score: float,
        evalue: float,
        confidence: float,
        viterbi_result: ViterbiResult,
    ) -> None:
        self.struct_type = struct_type
        self.phys_offset = phys_offset
        self.bit_score = bit_score
        self.evalue = evalue
        self.confidence = confidence
        self.viterbi_result = viterbi_result


# ---------------------------------------------------------------------------
# ProfileHMM research algorithm
# ---------------------------------------------------------------------------


class ProfileHMM(ResearchAlgorithmBase):
    """Profile HMMs trained on kernel struct layouts across versions.

    Uses HMMER-style Plan7 HMMs with match/insert/delete states
    trained on Multiple Struct Alignments from ISF profiles.

    Modes of operation:
    - **VALIDATE** (default): Cross-checks BTF-extracted types against
      HMM predictions, flagging mismatches.
    - **COMPLEMENT**: Augments BTF results with struct instances found
      by HMM scanning (e.g., to discover freed or recycled objects).

    When no pre-trained models are available, returns a stub result.
    """

    # Minimum match fraction to accept a hit.
    _MIN_MATCH_FRACTION: float = 0.3

    # How many anchor fields must match in the pre-filter.
    _MIN_ANCHOR_MATCHES: int = 2

    # Maximum number of hits to report per struct type.
    _MAX_HITS_PER_TYPE: int = 100

    # Default models directory: data/hmm_profiles/ at repo root.
    _DEFAULT_MODELS_DIR: Path = Path(__file__).resolve().parents[4] / "data" / "hmm_profiles"

    def __init__(self, models_dir: Path | None = None) -> None:
        self._models_dir = models_dir or self._DEFAULT_MODELS_DIR
        self._models: list[ProfileHMMModel] | None = None

    # ------------------------------------------------------------------ #
    # ResearchAlgorithmBase interface
    # ------------------------------------------------------------------ #

    @property
    def name(self) -> str:
        return "profile_hmm"

    @property
    def mode(self) -> ResearchMode:
        return ResearchMode.VALIDATE

    @property
    def description(self) -> str:
        return "Profile HMMs for version-tolerant kernel struct detection"

    def _execute(self, context: ResearchContext) -> list[ResearchResult]:
        models = self._load_models()
        if not models:
            logger.info("No pre-trained HMM models found; returning stub result")
            return [ResearchResult(
                algorithm_name=self.name,
                confidence=0.0,
                evidence=("no pre-trained models available",),
                warnings=[
                    f"{self.name}: run the training pipeline first "
                    "(pakunoda train-hmm) to build models",
                ],
            )]

        complement = context.btf_table is None

        classifier = self._build_classifier(context)
        scan_regions = self._get_scan_regions(context)
        total_scanned = sum(end - start for start, end in scan_regions)

        all_hits: list[_HMMHit] = []

        for region_start, region_end in scan_regions:
            data = context.dump.read_chunk(region_start, region_end - region_start)
            for model in models:
                hits = self._scan_region(
                    data, region_start, model, classifier, total_scanned,
                )
                all_hits.extend(hits)

        return [self._build_result(all_hits, models, complement_mode=complement)]

    # ------------------------------------------------------------------ #
    # Model loading
    # ------------------------------------------------------------------ #

    def _load_models(self) -> list[ProfileHMMModel]:
        """Load pre-trained models from the models directory."""
        if self._models is not None:
            return self._models

        if self._models_dir is None or not self._models_dir.is_dir():
            self._models = []
            return self._models

        loaded: list[ProfileHMMModel] = []
        for json_file in sorted(self._models_dir.glob("*.json")):
            try:
                loaded.append(ProfileHMMModel.load(json_file))
            except Exception:
                logger.warning("Failed to load model from %s", json_file)
        self._models = loaded
        logger.info("Loaded %d pre-trained HMM models", len(loaded))
        return loaded

    # ------------------------------------------------------------------ #
    # Classifier construction
    # ------------------------------------------------------------------ #

    @staticmethod
    def _build_classifier(context: ResearchContext) -> FieldTypeClassifier:
        """Create a FieldTypeClassifier from the architecture definition."""
        va_lo, va_hi = context.arch.kernel_va_range
        endian_prefix = context.arch.endianness.value
        return FieldTypeClassifier(va_lo, va_hi, endian_prefix)

    # ------------------------------------------------------------------ #
    # Scan region selection
    # ------------------------------------------------------------------ #

    @staticmethod
    def _get_scan_regions(
        context: ResearchContext,
    ) -> list[tuple[int, int]]:
        """Determine which memory regions to scan.

        Prefers PointerOracle narrowed regions when available,
        otherwise falls back to full dump.
        """
        oracle = context.prior_research.get("pointer_oracle", [])
        if oracle and oracle[0].narrowed_regions:
            regions = list(oracle[0].narrowed_regions)
            logger.info(
                "Using %d narrowed regions from PointerOracle", len(regions),
            )
            return regions

        # Fallback: scan the dump's physical address ranges.
        try:
            return list(context.dump.format.physical_ranges())
        except (AttributeError, AssertionError):
            dump_size = len(context.dump)
            return [(0, dump_size)]

    # ------------------------------------------------------------------ #
    # Region scanning
    # ------------------------------------------------------------------ #

    def _scan_region(
        self,
        data: bytes,
        region_start: int,
        model: ProfileHMMModel,
        classifier: FieldTypeClassifier,
        total_scanned: int,
    ) -> list[_HMMHit]:
        """Scan a memory region for struct instances matching *model*.

        Uses a two-stage pipeline inspired by HMMER3:
        1. SSV pre-filter: diagonal-only scoring, O(M) per candidate.
           Rejects ~95% of positions before expensive Viterbi.
        2. Full Viterbi: only on SSV survivors.
        """
        hits: list[_HMMHit] = []
        window_size = model.length * 8 * 2  # 2x model size in bytes

        # Stage 1: SSV pre-filter across entire region.
        va_lo, va_hi = classifier._va_lo, classifier._va_hi
        endian = classifier._fmt[0]  # "<" or ">"
        sym_indices = classify_region_to_indices(
            data, va_lo, va_hi, endian,
        )
        score_matrix = build_score_matrix(model)

        # Use partial SSV (top-50 positions) for large models.
        # This is O(50) per candidate instead of O(496) for task_struct.
        top_k = min(50, model.length)
        top_pos = select_top_positions(score_matrix, model.length, top_k)

        # Threshold must be based on the partial max (sum of top-K
        # positions), not the full-model max — partial SSV can only
        # achieve a score up to the sum of its K selected positions.
        ssv_thresh = ssv_threshold_for_model(
            model, fraction=0.3, top_positions=top_pos,
        )

        # Step in slots: 8 slots = 64 bytes (same as old stride)
        survivors = ssv_scan(
            sym_indices, score_matrix, model.length,
            threshold=ssv_thresh, step=8,
            top_positions=top_pos,
        )

        logger.info(
            "%s SSV: %d/%d positions survive (%.1f%%)",
            model.struct_name,
            len(survivors),
            len(sym_indices) // 8,
            100 * len(survivors) / max(len(sym_indices) // 8, 1),
        )

        # Stage 2: Full Viterbi on SSV survivors.
        for slot_offset, ssv_score in survivors:
            byte_offset = slot_offset * 8
            if byte_offset + window_size > len(data):
                continue

            window = data[byte_offset : byte_offset + window_size]
            query = classifier.classify_sequence(window)
            result = viterbi(query, model)

            if result.bit_score < model.effective_threshold:
                continue
            if result.match_fraction < self._MIN_MATCH_FRACTION:
                continue

            evalue = compute_evalue(
                result.bit_score, model, total_scanned // 8,
            )
            confidence = evalue_to_confidence(evalue)

            hits.append(_HMMHit(
                struct_type=model.struct_name,
                phys_offset=region_start + byte_offset,
                bit_score=result.bit_score,
                evalue=evalue,
                confidence=confidence,
                viterbi_result=result,
            ))

            if len(hits) >= self._MAX_HITS_PER_TYPE:
                break

        return hits

    # ------------------------------------------------------------------ #
    # Anchor pre-filter
    # ------------------------------------------------------------------ #

    def _check_anchors(
        self,
        data: bytes,
        offset: int,
        model: ProfileHMMModel,
        classifier: FieldTypeClassifier,
    ) -> bool:
        """Fast pre-filter: check anchor fields at expected offsets.

        Returns True if at least ``_MIN_ANCHOR_MATCHES`` anchor fields
        match the expected type at the expected byte offset.
        """
        if not model.anchor_states:
            return True  # no anchors → skip filter

        matches = 0
        for anchor_idx in model.anchor_states:
            byte_offset = offset + (anchor_idx - 1) * 8
            if byte_offset + 8 > len(data):
                continue
            slot = data[byte_offset : byte_offset + 8]
            observed = classifier.classify_slot(slot)
            # Check if this matches the model's expected type at this position.
            # Accept PTR ("P") when expecting LIST_HEAD ("L") because
            # classify_slot sees each 8-byte half of a list_head as a pointer.
            emissions = model.emissions[anchor_idx]
            expected_sym = max(emissions, key=emissions.get)  # type: ignore[arg-type]
            obs = observed.value
            if obs == expected_sym:
                matches += 1
            elif expected_sym == "L" and obs == "P":
                matches += 1  # list_head slots contain pointers

        return matches >= self._MIN_ANCHOR_MATCHES

    # ------------------------------------------------------------------ #
    # Complement-mode helpers
    # ------------------------------------------------------------------ #

    @staticmethod
    def _estimate_size(hit: _HMMHit) -> int:
        """Estimate struct size in bytes from the Viterbi alignment span."""
        return (hit.viterbi_result.query_end - hit.viterbi_result.query_start + 1) * 8

    @staticmethod
    def _extract_fields(hit: _HMMHit) -> dict[int, str]:
        """Extract field offset-to-type mapping from the Viterbi state path.

        Walks the state path and collects MATCH states with a non-None
        symbol, mapping each to a field type string via _SYMBOL_TO_FIELD_TYPE.
        Entries that resolve to "unknown" are skipped.
        """
        fields: dict[int, str] = {}
        for step in hit.viterbi_result.state_path:
            if step.state_type != StateType.MATCH:
                continue
            if step.symbol is None:
                continue
            field_type = _SYMBOL_TO_FIELD_TYPE.get(step.symbol, "unknown")
            if field_type == "unknown":
                continue
            byte_offset = step.query_pos * 8
            fields[byte_offset] = field_type
        return fields

    # ------------------------------------------------------------------ #
    # Result construction
    # ------------------------------------------------------------------ #

    def _build_result(
        self,
        hits: list[_HMMHit],
        models: list[ProfileHMMModel],
        *,
        complement_mode: bool = False,
    ) -> ResearchResult:
        """Construct a ResearchResult from accumulated hits."""
        if not hits:
            return ResearchResult(
                algorithm_name=self.name,
                confidence=0.0,
                evidence=("no struct instances detected by profile HMM",),
                metadata={"models_used": [m.struct_name for m in models]},
            )

        # Sort by bit score descending.
        hits.sort(key=lambda h: h.bit_score, reverse=True)

        best = hits[0]
        best_confidence = max(h.confidence for h in hits)

        discovered_types: dict[str, dict[str, Any]] = {}
        for hit in hits[:50]:  # Cap at 50 for result size
            key = f"{hit.struct_type}@{hit.phys_offset:#x}"
            entry: dict[str, Any] = {
                "kind": "struct",
                "name": hit.struct_type,
                "phys_offset": hit.phys_offset,
                "bit_score": hit.bit_score,
                "evalue": hit.evalue,
                "match_fraction": hit.viterbi_result.match_fraction,
            }
            if complement_mode:
                entry["size"] = self._estimate_size(hit)
                entry["fields"] = self._extract_fields(hit)
            discovered_types[key] = entry

        evidence = (
            f"detected {len(hits)} struct instances via profile HMM",
            f"best: {best.struct_type} at {best.phys_offset:#x} "
            f"(bit_score={best.bit_score:.1f}, E={best.evalue:.2e})",
        )

        return ResearchResult(
            algorithm_name=self.name,
            confidence=best_confidence,
            evidence=evidence,
            discovered_types=discovered_types,
            metadata={
                "total_hits": len(hits),
                "models_used": [m.struct_name for m in models],
                "hit_summary": [
                    (h.struct_type, h.phys_offset, h.bit_score)
                    for h in hits[:20]
                ],
            },
        )
