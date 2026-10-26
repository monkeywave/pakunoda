"""Bayesian EM inference for layout optimization.

Uses Expectation-Maximization to jointly infer struct type assignments
across memory regions near known kernel symbols.

Formulation: P(layout | dump) proportional to P(dump | layout) * P(layout)
  - E-step: compute posterior probabilities over which struct type each
    memory region belongs to (soft assignment)
  - M-step: update field confidence weights based on observed data
  - Converges in 3-5 iterations on well-separated types

The algorithm validates BTF by checking whether observed memory content
is consistent with the claimed type layout.
"""

from __future__ import annotations

import logging
import math
import struct
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from pakunoda.research.base import (
    ResearchAlgorithmBase,
    ResearchMode,
    ResearchResult,
)
from pakunoda.research.structural.direct_mapping import translate_va_to_pa

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition
    from pakunoda.parsers.btf.parser import BTFType, BTFTypeTable
    from pakunoda.research.base import ResearchContext

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_MAX_EM_ITERATIONS = 5
_CONVERGENCE_THRESHOLD = 1e-4
_SEARCH_RADIUS = 4096  # bytes around each known symbol
_MAX_CANDIDATE_TYPES = 8

# Log-likelihood scores for field constraint checks
_LOG_HIGH = math.log(0.9)  # field matches expectation
_LOG_LOW = math.log(0.05)  # field violates expectation
_LOG_MEDIUM = math.log(0.5)  # field is ambiguous

# Key kernel struct types to validate (in priority order)
_KEY_STRUCT_NAMES = (
    "task_struct",
    "mm_struct",
    "cred",
    "file",
    "dentry",
    "inode",
    "vm_area_struct",
    "signal_struct",
)


# Derive symbol -> struct name mapping from the canonical known_symbols registry.
# Only entries whose ISF descriptor is kind=struct are useful for EM validation.
def _build_symbol_type_map() -> dict[str, str]:
    from pakunoda.generators.known_symbols import KNOWN_SYMBOL_TYPES

    return {
        sym: desc["name"]
        for sym, desc in KNOWN_SYMBOL_TYPES.items()
        if desc.get("kind") == "struct" and "name" in desc
    }


_SYMBOL_TYPE_MAP: dict[str, str] = _build_symbol_type_map()

# Reasonable upper bound for size fields (1 GB)
_MAX_REASONABLE_SIZE = 1 << 30


# ---------------------------------------------------------------------------
# Internal data structures
# ---------------------------------------------------------------------------


@dataclass
class FieldConstraint:
    """A constraint on a single struct field for likelihood scoring."""

    offset: int
    size: int  # field width in bytes (4 or 8 typically)
    kind: str  # "pointer", "size", "padding", "small_int"
    weight: float = 1.0  # updated during M-step
    # Pre-computed struct.unpack format string, set once at model-build time
    # via _precompute_constraint_fmts() to avoid rebuilding per _score_field call.
    fmt: str = ""


@dataclass
class TypeModel:
    """Model for a single struct type: constraints + prior."""

    type_name: str
    struct_size: int
    constraints: list[FieldConstraint] = field(default_factory=list)
    prior: float = 0.0  # log-prior, updated during M-step


@dataclass
class CandidateRegion:
    """A memory region that might contain a struct instance."""

    address: int
    expected_type: str | None  # if from a known symbol
    posteriors: dict[str, float] = field(default_factory=dict)
    raw_data: bytes = b""


# ---------------------------------------------------------------------------
# Field constraint extraction from BTF types
# ---------------------------------------------------------------------------


def _classify_member(
    member: Any,
    btf_table: BTFTypeTable,
    ptr_size: int,
) -> FieldConstraint | None:
    """Classify one BTF member as a FieldConstraint, or None to skip it.

    Bitfields are skipped (too complex for EM scoring).  INT members whose
    name contains *size*, *len*, *count* or *nr* are size fields; a
    zero-size nested struct is padding or an empty nested struct.
    """
    from pakunoda.parsers.btf.kinds import BTFKind

    byte_offset = member.bit_offset // 8
    if member.bit_size > 0:
        return None
    resolved = btf_table.resolve_type(member.type_id)
    if resolved.kind == BTFKind.PTR:
        return FieldConstraint(offset=byte_offset, size=ptr_size, kind="pointer")
    if resolved.kind == BTFKind.INT and resolved.size <= 8:
        name_lower = member.name.lower()
        is_size = any(kw in name_lower for kw in ("size", "len", "count", "nr"))
        kind = "size" if is_size else "small_int"
        return FieldConstraint(offset=byte_offset, size=resolved.size, kind=kind)
    if resolved.kind == BTFKind.STRUCT and resolved.size == 0:
        return FieldConstraint(offset=byte_offset, size=0, kind="padding")
    return None


def _extract_constraints(
    btf_type: BTFType,
    btf_table: BTFTypeTable,
    arch: ArchDefinition,
) -> list[FieldConstraint]:
    """Extract field constraints from a BTF struct type.

    Examines each member to classify its kind (pointer, size, padding)
    and creates a FieldConstraint for likelihood scoring.
    """
    constraints: list[FieldConstraint] = []
    ptr_size = arch.pointer_size
    for member in btf_type.members:
        constraint = _classify_member(member, btf_table, ptr_size)
        if constraint is not None:
            constraints.append(constraint)
    _precompute_constraint_fmts(constraints, arch.endianness.value)
    return constraints


def _constraint_fmt(kind: str, size: int, endian: str) -> str:
    """Return the struct.unpack format for a non-zero-size constraint."""
    if kind == "pointer":
        return f"{endian}{'Q' if size == 8 else 'I'}"
    code = "Q" if size == 8 else "I" if size == 4 else "H" if size == 2 else "B"
    return f"{endian}{code}"


def _precompute_constraint_fmts(
    constraints: list[FieldConstraint],
    endian: str,
) -> None:
    """Pre-compute struct.unpack format strings for all constraints.

    Called once at model-build time so _score_field never rebuilds the
    format string on every invocation.
    """
    for c in constraints:
        c.fmt = "" if c.size == 0 else _constraint_fmt(c.kind, c.size, endian)


# ---------------------------------------------------------------------------
# Likelihood scoring
# ---------------------------------------------------------------------------


def _fallback_constraint_fmt(
    constraint: FieldConstraint,
    arch: ArchDefinition,
) -> str:
    """Build and cache the format of a constraint not built via _extract_constraints.

    Covers e.g. tests constructing FieldConstraint directly; the result is
    cached on the constraint for subsequent calls.
    """
    fmt = _constraint_fmt(constraint.kind, constraint.size, arch.endianness.value)
    constraint.fmt = fmt
    return fmt


def _score_scalar_field(
    kind: str,
    field_bytes: bytes,
    fmt: str,
    weight: float,
) -> float:
    """Score a non-pointer field (size, padding, small_int; else 0.0).

    Small ints: most kernel ints are < 2^32.
    """
    if kind == "size":
        if len(field_bytes) < struct.calcsize(fmt):
            return _LOG_LOW
        value = struct.unpack(fmt, field_bytes)[0]
        return _LOG_HIGH * weight if value < _MAX_REASONABLE_SIZE else _LOG_LOW * weight
    if kind == "padding":
        if all(b == 0 for b in field_bytes):
            return _LOG_HIGH * weight
        return _LOG_LOW * weight
    if kind == "small_int":
        if len(field_bytes) < struct.calcsize(fmt):
            return _LOG_LOW
        value = struct.unpack(fmt, field_bytes)[0]
        return _LOG_MEDIUM * weight if value < (1 << 32) else _LOG_LOW * weight
    return 0.0


def _score_field(
    raw_data: bytes,
    constraint: FieldConstraint,
    arch: ArchDefinition,
) -> float:
    """Compute log-likelihood of a single field given raw bytes.

    Returns a log-probability score based on field kind.  Zero-size fields
    carry no information (0.0); truncated fields are penalized; a NULL
    pointer is acceptable but less informative.  Uses pre-computed
    ``constraint.fmt`` (set at model-build time) to avoid rebuilding
    struct.unpack format strings on every call.
    """
    offset = constraint.offset
    size = constraint.size
    if size == 0:
        return 0.0
    if offset + size > len(raw_data):
        return _LOG_LOW
    fmt = constraint.fmt or _fallback_constraint_fmt(constraint, arch)
    field_bytes = raw_data[offset : offset + size]
    if constraint.kind == "pointer":
        value = struct.unpack(fmt, field_bytes)[0]
        if value == 0:
            return _LOG_MEDIUM
        if arch.is_kernel_va(value):
            return _LOG_HIGH * constraint.weight
        return _LOG_LOW * constraint.weight
    return _score_scalar_field(constraint.kind, field_bytes, fmt, constraint.weight)


def _compute_log_likelihood(
    raw_data: bytes,
    model: TypeModel,
    arch: ArchDefinition,
) -> float:
    """Compute total log-likelihood of raw_data under a TypeModel."""
    total = 0.0
    for constraint in model.constraints:
        total += _score_field(raw_data, constraint, arch)
    return total


# ---------------------------------------------------------------------------
# EM core
# ---------------------------------------------------------------------------


# Type alias for the per-field score cache populated during E-step and
# consumed by M-step, avoiding redundant _score_field calls.
# Key: (candidate index, type_name, constraint index) -> log-score.
_FieldScoreCache = dict[tuple[int, str, int], float]


def _score_candidate(
    ci: int,
    candidate: CandidateRegion,
    models: list[TypeModel],
    arch: ArchDefinition,
    field_score_cache: _FieldScoreCache,
) -> dict[str, float]:
    """Return log P(data | type) + log P(type) for every model.

    A candidate shorter than a model's struct scores -1e10 for it.  The
    per-field scores are cached individually in ``field_score_cache``.
    """
    log_scores: dict[str, float] = {}
    raw_data = candidate.raw_data
    for model in models:
        if len(raw_data) < model.struct_size:
            log_scores[model.type_name] = -1e10
            continue
        ll = 0.0
        for fi, constraint in enumerate(model.constraints):
            s = _score_field(raw_data, constraint, arch)
            field_score_cache[(ci, model.type_name, fi)] = s
            ll += s
        log_scores[model.type_name] = ll + model.prior
    return log_scores


def _posteriors_from_log_scores(log_scores: dict[str, float]) -> dict[str, float]:
    """Convert log-scores to probabilities via log-sum-exp.

    When all types scored extremely low (freed/corrupted object), the
    posterior is uniform.
    """
    max_score = max(log_scores.values())
    if max_score <= -1e9:
        return {name: 1.0 / len(log_scores) for name in log_scores}
    exp_scores = {name: math.exp(score - max_score) for name, score in log_scores.items()}
    total = sum(exp_scores.values())
    return {name: exp_val / total for name, exp_val in exp_scores.items()}


def _e_step(
    candidates: list[CandidateRegion],
    models: list[TypeModel],
    arch: ArchDefinition,
) -> _FieldScoreCache:
    """E-step: compute posterior probabilities for each candidate region.

    For each candidate, compute P(type | data) proportional to
    P(data | type) * P(type), using log-likelihoods for stability.
    Updates candidate.posteriors in place.

    Returns a per-field score cache so that M-step can reuse individual
    field scores without re-calling ``_score_field``.
    """
    field_score_cache: _FieldScoreCache = {}
    for ci, candidate in enumerate(candidates):
        log_scores = _score_candidate(ci, candidate, models, arch, field_score_cache)
        if log_scores:
            candidate.posteriors = _posteriors_from_log_scores(log_scores)
    return field_score_cache


def _update_constraint_weights(
    model: TypeModel,
    assigned_indices: list[int],
    field_score_cache: _FieldScoreCache,
) -> None:
    """Set each constraint weight to the fraction of instances scoring positively.

    Scores come from the E-step cache; the weight is floored at 0.1.
    """
    type_name = model.type_name
    for fi, constraint in enumerate(model.constraints):
        scores: list[float] = [
            field_score_cache[(ci, type_name, fi)]
            for ci in assigned_indices
            if (ci, type_name, fi) in field_score_cache
        ]
        if not scores:
            continue
        positive = sum(1 for s in scores if s > _LOG_MEDIUM)
        constraint.weight = max(0.1, positive / len(scores))


def _update_prior(model: TypeModel, candidates: list[CandidateRegion]) -> None:
    """Update a model's log-prior from its share of the assigned posterior mass."""
    total_assigned = sum(c.posteriors.get(model.type_name, 0.0) for c in candidates)
    total_all = sum(sum(c.posteriors.values()) for c in candidates)
    if total_all > 0:
        model.prior = math.log(max(1e-10, total_assigned / total_all))


def _m_step(
    candidates: list[CandidateRegion],
    models: list[TypeModel],
    field_score_cache: _FieldScoreCache,
) -> None:
    """M-step: update field confidence weights and type priors.

    For each type model, update constraint weights based on how well
    fields match across instances assigned to that type (posterior > 0.3).
    Uses the ``field_score_cache`` populated during E-step to avoid
    re-scoring.
    """
    for model in models:
        assigned_indices = [
            ci for ci, c in enumerate(candidates) if c.posteriors.get(model.type_name, 0.0) > 0.3
        ]
        if not assigned_indices:
            continue
        _update_constraint_weights(model, assigned_indices, field_score_cache)
        _update_prior(model, candidates)


def _check_convergence(
    candidates: list[CandidateRegion],
    prev_posteriors: list[dict[str, float]],
) -> bool:
    """Check if posteriors have converged (max change < threshold)."""
    max_change = 0.0
    for candidate, prev in zip(candidates, prev_posteriors, strict=False):
        for type_name, posterior in candidate.posteriors.items():
            prev_val = prev.get(type_name, 0.0)
            max_change = max(max_change, abs(posterior - prev_val))
    return max_change < _CONVERGENCE_THRESHOLD


# ---------------------------------------------------------------------------
# Main algorithm class
# ---------------------------------------------------------------------------


class BayesianEM(ResearchAlgorithmBase):
    """Bayesian EM inference for layout optimization.

    Validates BTF type definitions by checking whether memory regions
    near known symbols are consistent with their expected struct layouts.
    Uses iterative EM to refine type assignments and field weights.
    """

    @property
    def name(self) -> str:
        return "bayesian_em"

    @property
    def mode(self) -> ResearchMode:
        return ResearchMode.PARALLEL

    @property
    def dependencies(self) -> tuple[str, ...]:
        return ("direct_mapping",)

    @property
    def description(self) -> str:
        return "Bayesian EM inference for layout optimization"

    def _execute(self, context: ResearchContext) -> list[ResearchResult]:
        """Run EM over candidate regions near known symbols.

        context.symbols holds virtual addresses from kallsyms while
        dump.read_chunk expects physical addresses, so page_offset_base
        (from direct_mapping) is required for VA->PA translation; phys_base
        is needed for text-mapping VAs (statically linked symbols).
        """
        reason, page_offset_base = _missing_input_reason(context)
        if page_offset_base is None or context.btf_table is None:
            return [self._empty_result(reason)]
        arch = context.arch
        models = self._build_type_models(context.btf_table, arch)
        if not models:
            return [self._empty_result("no key struct types found in BTF")]
        candidates = self._build_candidates(
            context.symbols,
            models,
            context.dump,
            arch,
            page_offset_base,
            context.symbols.get("phys_base", 0),
        )
        if not candidates:
            return [self._empty_result("no candidate regions built")]
        iterations_run = _run_em(candidates, models, arch)
        return [self._build_result(candidates, models, iterations_run)]

    def _build_type_models(
        self,
        btf_table: BTFTypeTable,
        arch: ArchDefinition,
    ) -> list[TypeModel]:
        """Select key struct types and build TypeModels with constraints."""
        models: list[TypeModel] = []
        for struct_name in _KEY_STRUCT_NAMES:
            if len(models) >= _MAX_CANDIDATE_TYPES:
                break
            model = _build_type_model(struct_name, btf_table, arch)
            if model is not None:
                models.append(model)
        return models

    def _build_candidates(
        self,
        symbols: dict[str, int],
        models: list[TypeModel],
        dump: Any,
        arch: ArchDefinition,
        page_offset_base: int,
        phys_base: int,
    ) -> list[CandidateRegion]:
        """Build candidate regions from known symbols."""
        candidates: list[CandidateRegion] = []
        model_names = {m.type_name for m in models}
        read_size = max(max(m.struct_size for m in models), _SEARCH_RADIUS)
        arch_name = arch.name
        for sym_name, sym_va in symbols.items():
            expected_type = _SYMBOL_TYPE_MAP.get(sym_name)
            if expected_type is None or expected_type not in model_names:
                continue
            raw_data = _read_symbol_region(
                dump,
                sym_name,
                sym_va,
                read_size,
                (page_offset_base, arch_name, phys_base),
            )
            if raw_data is None or len(raw_data) < 64:
                continue
            candidates.append(
                CandidateRegion(
                    address=sym_va,
                    expected_type=expected_type,
                    raw_data=raw_data,
                )
            )
        return candidates

    def _build_result(
        self,
        candidates: list[CandidateRegion],
        models: list[TypeModel],
        iterations: int,
    ) -> ResearchResult:
        """Build ResearchResult from EM output.

        Per-type scores record the fraction of known instances correctly
        assigned; confidence is that fraction over all known instances.
        """
        type_scores = {m.type_name: _score_type(m, candidates) for m in models}
        correct = sum(s["known_correct"] for s in type_scores.values())
        total_known = sum(s["known_total"] for s in type_scores.values())
        confidence = correct / total_known if total_known > 0 else 0.0
        validation_report: dict[str, Any] = {
            "type_scores": type_scores,
            "total_candidates": len(candidates),
            "total_known_instances": total_known,
            "correctly_assigned": correct,
            "em_iterations": iterations,
        }
        return ResearchResult(
            algorithm_name=self.name,
            confidence=confidence,
            evidence=tuple(
                _evidence_lines(
                    type_scores,
                    iterations,
                    len(candidates),
                    correct,
                    total_known,
                )
            ),
            validation_report=validation_report,
        )

    def _empty_result(self, reason: str) -> ResearchResult:
        """Build a zero-confidence result for early returns."""
        return ResearchResult(
            algorithm_name=self.name,
            confidence=0.0,
            evidence=(reason,),
            warnings=[f"{self.name}: {reason}"],
        )


def _argmax_posterior(posteriors: dict[str, float]) -> str | None:
    """Return the type name with the highest posterior, or None."""
    if not posteriors:
        return None
    return max(posteriors, key=posteriors.get)  # type: ignore[arg-type]


def _missing_input_reason(context: ResearchContext) -> tuple[str, int | None]:
    """Return ``(reason, page_offset_base)``; the base is None when EM cannot run.

    *reason* names the first missing input: BTF table, symbols, or
    page_offset_base.
    """
    if context.btf_table is None:
        return "no BTF table available", None
    if not context.symbols:
        return "no symbols available", None
    page_offset_base = context.page_offset_base
    if page_offset_base is None:
        return "page_offset_base not available (direct_mapping required)", None
    return "", page_offset_base


def _run_em(
    candidates: list[CandidateRegion],
    models: list[TypeModel],
    arch: ArchDefinition,
) -> int:
    """Run EM iterations until convergence or the cap; return iterations run."""
    iterations_run = 0
    for iteration in range(_MAX_EM_ITERATIONS):
        prev_posteriors = [dict(c.posteriors) for c in candidates]
        score_cache = _e_step(candidates, models, arch)
        _m_step(candidates, models, score_cache)
        iterations_run = iteration + 1
        if iteration > 0 and _check_convergence(candidates, prev_posteriors):
            logger.info(
                "Bayesian EM converged after %d iterations",
                iterations_run,
            )
            break
    return iterations_run


def _build_type_model(
    struct_name: str,
    btf_table: BTFTypeTable,
    arch: ArchDefinition,
) -> TypeModel | None:
    """Build a TypeModel with a uniform prior, or None if the type is unusable."""
    btf_types = btf_table.get_by_name(struct_name)
    if not btf_types:
        return None
    btf_type = btf_types[0]
    if btf_type.size == 0:
        return None
    constraints = _extract_constraints(btf_type, btf_table, arch)
    if not constraints:
        return None
    return TypeModel(
        type_name=struct_name,
        struct_size=btf_type.size,
        constraints=constraints,
        prior=math.log(1.0 / len(_KEY_STRUCT_NAMES)),
    )


def _read_symbol_region(
    dump: Any,
    sym_name: str,
    sym_va: int,
    read_size: int,
    translation: tuple[int, str, int],
) -> bytes | None:
    """Translate a symbol VA to PA and read ``read_size`` bytes, or None.

    ``translation`` is ``(page_offset_base, arch_name, phys_base)``.
    """
    page_offset_base, arch_name, phys_base = translation
    phys_addr = translate_va_to_pa(sym_va, page_offset_base, arch_name, phys_base)
    if phys_addr is None:
        logger.debug("Could not translate VA %#x for symbol %s", sym_va, sym_name)
        return None
    try:
        raw_data: bytes = dump.read_chunk(phys_addr, read_size)
    except Exception:
        logger.debug(
            "Could not read %d bytes at PA %#x (VA %#x) for symbol %s",
            read_size,
            phys_addr,
            sym_va,
            sym_name,
        )
        return None
    return raw_data


def _score_type(
    model: TypeModel,
    candidates: list[CandidateRegion],
) -> dict[str, Any]:
    """Per-type assignment scores for the validation report."""
    assigned_count = sum(1 for c in candidates if c.posteriors.get(model.type_name, 0.0) > 0.5)
    known_correct = sum(
        1
        for c in candidates
        if c.expected_type == model.type_name and _argmax_posterior(c.posteriors) == model.type_name
    )
    known_total = sum(1 for c in candidates if c.expected_type == model.type_name)
    return {
        "assigned_instances": assigned_count,
        "known_correct": known_correct,
        "known_total": known_total,
        "constraint_count": len(model.constraints),
        "avg_weight": _average_weight(model),
    }


def _average_weight(model: TypeModel) -> float:
    """Mean constraint weight of a model (0.0 when it has no constraints)."""
    if not model.constraints:
        return 0.0
    return sum(c.weight for c in model.constraints) / len(model.constraints)


def _evidence_lines(
    type_scores: dict[str, dict[str, Any]],
    iterations: int,
    n_candidates: int,
    correct: int,
    total_known: int,
) -> list[str]:
    """Human-readable evidence lines summarising the EM run."""
    lines = [
        f"EM ran {iterations} iteration(s) on {n_candidates} candidate(s)",
        f"{correct}/{total_known} known instances correctly assigned",
    ]
    for name, scores in type_scores.items():
        lines.append(
            f"  {name}: {scores['known_correct']}/{scores['known_total']} correct, "
            f"{scores['constraint_count']} constraints"
        )
    return lines
