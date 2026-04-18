"""Calibrate Profile HMM E-value parameters and gathering thresholds.

Provides two calibration approaches:

1. **Synthetic calibration** (``calibrate_model``): generates random
   field-type sequences from the background distribution.  Fast but
   produces unrealistic null distributions because kernel memory is
   far from i.i.d.

2. **Empirical calibration** (``calibrate_from_memory``): extracts
   random windows from a real memory dump, classifies them, and scores
   with Viterbi.  Produces realistic Gumbel parameters and meaningful
   E-values.

Also provides ``compute_gathering_thresholds`` to set Pfam-style
GA/TC/NC thresholds from labelled true-positive and false-positive
score lists.
"""

from __future__ import annotations

import dataclasses
import logging
import math
import random
import struct as _struct
from dataclasses import dataclass

from pakunoda.research.hmm.alphabet import ALPHABET_SIZE, FieldTypeClassifier, FieldTypeSymbol
from pakunoda.research.hmm.model import ProfileHMMModel
from pakunoda.research.hmm.viterbi import viterbi

logger = logging.getLogger(__name__)

# Euler-Mascheroni constant.
_EULER_MASCHERONI: float = 0.5772156649015329


# ---------------------------------------------------------------------------
# Gumbel parameter container
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class GumbelParameters:
    """Fitted Gumbel distribution parameters.

    Attributes
    ----------
    lambda_ : float
        Scale parameter (inverse of beta).
    mu : float
        Location parameter.
    """

    lambda_: float
    mu: float


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def calibrate_model(
    model: ProfileHMMModel,
    num_samples: int = 200,
    sequence_length: int | None = None,
    seed: int = 42,
) -> ProfileHMMModel:
    """Calibrate a model's Gumbel parameters for E-value computation.

    Generates random field type sequences from the model's background
    distribution, runs Viterbi on each, and fits a Gumbel distribution
    to the resulting bit scores.

    Parameters
    ----------
    model : ProfileHMMModel
        Model to calibrate (returns a NEW model with updated parameters).
    num_samples : int
        Number of random sequences to generate (default 200).
    sequence_length : int or None
        Length of random sequences (default: 2 * model.length).
    seed : int
        Random seed for reproducibility.

    Returns
    -------
    ProfileHMMModel
        New model with calibrated gumbel_lambda and gumbel_mu.
    """
    seq_len = sequence_length if sequence_length is not None else 2 * model.length
    rng = random.Random(seed)

    scores = _collect_viterbi_scores(model, num_samples, seq_len, rng)

    if len(scores) < 3:
        logger.warning(
            "Only %d valid scores collected; cannot fit Gumbel distribution",
            len(scores),
        )
        return model

    params = _fit_gumbel(scores)
    logger.info(
        "Calibrated '%s': lambda=%.4f, mu=%.4f (%d scores)",
        model.struct_name, params.lambda_, params.mu, len(scores),
    )

    return dataclasses.replace(
        model,
        gumbel_lambda=params.lambda_,
        gumbel_mu=params.mu,
    )


# ---------------------------------------------------------------------------
# Score collection
# ---------------------------------------------------------------------------


def _collect_viterbi_scores(
    model: ProfileHMMModel,
    num_samples: int,
    seq_len: int,
    rng: random.Random,
) -> list[float]:
    """Generate random sequences, run Viterbi, and collect finite scores."""
    scores: list[float] = []
    log_interval = max(1, num_samples // 5)

    # Pre-compute sampling weights (invariant across samples).
    symbols, weights = _background_to_weights(model.background)

    for i in range(num_samples):
        seq = rng.choices(symbols, weights=weights, k=seq_len)
        result = viterbi(seq, model)
        score = result.bit_score

        if math.isfinite(score) and score != 0.0:
            scores.append(score)

        if (i + 1) % log_interval == 0:
            logger.debug("Calibration progress: %d/%d samples", i + 1, num_samples)

    return scores


# ---------------------------------------------------------------------------
# Random sequence generation
# ---------------------------------------------------------------------------


def _generate_random_sequence(
    background: dict[str, float],
    length: int,
    rng: random.Random,
) -> list[FieldTypeSymbol]:
    """Generate a random field type sequence from background frequencies.

    Converts log2 background probabilities to linear probabilities
    and samples from the distribution.
    """
    symbols, weights = _background_to_weights(background)
    return rng.choices(symbols, weights=weights, k=length)


def _background_to_weights(
    background: dict[str, float],
) -> tuple[list[FieldTypeSymbol], list[float]]:
    """Convert log2 background probabilities to linear weights."""
    symbols: list[FieldTypeSymbol] = []
    weights: list[float] = []

    for sym in FieldTypeSymbol:
        log_prob = background.get(sym.value, float("-inf"))
        weight = 2.0 ** log_prob if math.isfinite(log_prob) else 0.0
        symbols.append(sym)
        weights.append(weight)

    return symbols, weights


# ---------------------------------------------------------------------------
# Gumbel fitting (method of moments)
# ---------------------------------------------------------------------------


def _fit_gumbel(scores: list[float]) -> GumbelParameters:
    """Fit Gumbel distribution parameters via method of moments.

    For the Gumbel distribution:
        mu = mean - gamma * sqrt(6) * std / pi
        lambda = pi / (sqrt(6) * std)

    where gamma is the Euler-Mascheroni constant (~0.5772).
    """
    mean = _mean(scores)
    std = _std(scores, mean)

    if std <= 0.0:
        return GumbelParameters(lambda_=1.0, mu=mean)

    sqrt6_std = math.sqrt(6.0) * std
    mu = mean - _EULER_MASCHERONI * sqrt6_std / math.pi
    lambda_ = math.pi / sqrt6_std

    return GumbelParameters(lambda_=lambda_, mu=mu)


def _mean(values: list[float]) -> float:
    """Compute the arithmetic mean of a list of floats."""
    return sum(values) / len(values)


def _std(values: list[float], mean: float) -> float:
    """Compute sample standard deviation."""
    if len(values) < 2:
        return 0.0
    variance = sum((x - mean) ** 2 for x in values) / (len(values) - 1)
    return math.sqrt(variance)


# ---------------------------------------------------------------------------
# Empirical null model calibration (from real memory)
# ---------------------------------------------------------------------------


def calibrate_from_memory(
    model: ProfileHMMModel,
    memory_data: bytes,
    va_lo: int,
    va_hi: int,
    endian_prefix: str = "<",
    num_samples: int = 500,
    seed: int = 42,
) -> ProfileHMMModel:
    """Calibrate Gumbel parameters from real memory windows.

    Instead of generating synthetic i.i.d. random sequences, this
    function samples random windows from an actual memory dump.  This
    captures the real symbol composition of kernel memory (heavy PTR
    concentration, padding, spatial autocorrelation) and produces
    Gumbel parameters that yield meaningful E-values.

    Parameters
    ----------
    model:
        Model to calibrate (returns a NEW model with updated Gumbel params).
    memory_data:
        Raw bytes from a memory dump (at least ``2 * model.length * 8``
        bytes).
    va_lo:
        Lowest valid kernel virtual address (inclusive).
    va_hi:
        Highest valid kernel virtual address (inclusive).
    endian_prefix:
        ``struct`` format prefix (``"<"`` little-endian or ``">"``
        big-endian).
    num_samples:
        Number of random windows to score (default 500).
    seed:
        Random seed for reproducibility.

    Returns
    -------
    ProfileHMMModel
        New model with calibrated ``gumbel_lambda`` and ``gumbel_mu``.
    """
    window_slots = model.length * 2  # 2x model length in slots
    window_bytes = window_slots * 8
    max_offset = len(memory_data) - window_bytes

    if max_offset < 0:
        logger.warning(
            "Memory data too small for calibration (%d bytes, need %d)",
            len(memory_data),
            window_bytes,
        )
        return model

    classifier = FieldTypeClassifier(va_lo, va_hi, endian_prefix)
    rng = random.Random(seed)
    scores: list[float] = []

    # Sample random 8-byte-aligned windows from the dump.
    for _ in range(num_samples):
        offset = rng.randrange(0, max_offset + 1) & ~7  # 8-byte align
        window = memory_data[offset : offset + window_bytes]
        query = classifier.classify_sequence(window)
        result = viterbi(query, model)

        if math.isfinite(result.bit_score) and result.bit_score != 0.0:
            scores.append(result.bit_score)

    if len(scores) < 3:
        logger.warning(
            "Only %d valid scores from memory calibration; "
            "cannot fit Gumbel distribution",
            len(scores),
        )
        return model

    params = _fit_gumbel(scores)
    mean_val = _mean(scores)
    logger.info(
        "Empirical calibration '%s': lambda=%.4f, mu=%.4f "
        "(%d scores, mean=%.1f, std=%.1f)",
        model.struct_name,
        params.lambda_,
        params.mu,
        len(scores),
        mean_val,
        _std(scores, mean_val),
    )

    return dataclasses.replace(
        model,
        gumbel_lambda=params.lambda_,
        gumbel_mu=params.mu,
    )


# ---------------------------------------------------------------------------
# D4: Offset-bounded null calibration
# ---------------------------------------------------------------------------


def calibrate_bounded_null(
    model: ProfileHMMModel,
    memory_data: bytes,
    va_lo: int,
    va_hi: int,
    endian_prefix: str = "<",
    num_samples: int = 500,
    seed: int = 42,
    exclude_ranges: list[tuple[int, int]] | None = None,
) -> GumbelParameters:
    """Calibrate Gumbel parameters for offset-bounded Viterbi scoring.

    Unlike :func:`calibrate_from_memory` which uses 2× model-length
    windows (for local alignment), this function samples windows of
    **exactly** the model's struct size.  This produces a null
    distribution matched to the constrained support of a bounded
    query — the same size a real struct instance occupies.

    To avoid circularity (Agent 2 info-theory trap), windows that
    overlap with known struct instance locations are excluded.

    Parameters
    ----------
    model:
        Trained Profile HMM for the target struct type.
    memory_data:
        Raw bytes from a memory dump.
    va_lo, va_hi:
        Kernel virtual address range for pointer classification.
    endian_prefix:
        Byte order prefix (``"<"`` or ``">"``).
    num_samples:
        Number of random windows to sample (default 500).
    seed:
        Random seed for reproducibility.
    exclude_ranges:
        List of (start_offset, end_offset) byte ranges to avoid.
        Typically the physical address ranges of known struct instances.

    Returns
    -------
    GumbelParameters
        Fitted Gumbel distribution for bounded E-value computation.
    """
    window_slots = model.length
    window_bytes = window_slots * 8
    max_offset = len(memory_data) - window_bytes

    if max_offset < 0:
        logger.warning(
            "Memory too small for bounded calibration (%d bytes, need %d)",
            len(memory_data), window_bytes,
        )
        return GumbelParameters(lambda_=1.0, mu=0.0)

    excludes = exclude_ranges or []
    classifier = FieldTypeClassifier(va_lo, va_hi, endian_prefix)
    rng = random.Random(seed)
    scores: list[float] = []

    attempts = 0
    max_attempts = num_samples * 10

    while len(scores) < num_samples and attempts < max_attempts:
        attempts += 1
        offset = rng.randrange(0, max_offset + 1) & ~7
        window_end = offset + window_bytes

        if any(offset < er and window_end > sr for sr, er in excludes):
            continue

        window = memory_data[offset:window_end]
        query = classifier.classify_sequence(window)
        result = viterbi(query, model)

        if math.isfinite(result.bit_score) and result.bit_score != 0.0:
            scores.append(result.bit_score)

    if len(scores) < 3:
        logger.warning(
            "Only %d bounded null scores; cannot fit Gumbel", len(scores),
        )
        return GumbelParameters(lambda_=1.0, mu=0.0)

    params = _fit_gumbel(scores)
    mean_val = _mean(scores)
    logger.info(
        "Bounded null '%s': lambda=%.4f, mu=%.4f "
        "(%d scores, mean=%.1f, std=%.1f, window=%d slots)",
        model.struct_name, params.lambda_, params.mu,
        len(scores), mean_val, _std(scores, mean_val), window_slots,
    )
    return params


def score_bounded_window(
    window_symbols: list[FieldTypeSymbol],
    model: ProfileHMMModel,
    bounded_null: GumbelParameters,
    database_size: int = 1,
) -> tuple[float, float, float]:
    """Score a bounded memory window with offset-bounded E-value.

    Runs standard Viterbi alignment, then computes E-value using
    the bounded null Gumbel parameters (from :func:`calibrate_bounded_null`)
    instead of the model's global Gumbel parameters.

    Parameters
    ----------
    window_symbols:
        Classified field type symbols for the bounded window.
    model:
        Profile HMM for the target struct type.
    bounded_null:
        Gumbel parameters fitted on constrained support.
    database_size:
        Number of candidate windows (typically 1 for single-instance scoring).

    Returns
    -------
    tuple of (bit_score, bounded_evalue, bounded_confidence)
    """
    result = viterbi(window_symbols, model)
    bit_score = result.bit_score

    lam = bounded_null.lambda_
    mu = bounded_null.mu

    if lam == 0.0:
        return bit_score, float("inf"), 0.0

    exponent = -lam * (bit_score - mu)
    if exponent > 700:
        evalue = float(database_size)
    elif exponent < -700:
        evalue = 0.0
    else:
        survival_prob = 1.0 - math.exp(-math.exp(exponent))
        evalue = database_size * survival_prob

    from pakunoda.research.hmm.viterbi import evalue_to_confidence
    confidence = evalue_to_confidence(evalue)

    return bit_score, evalue, confidence


# ---------------------------------------------------------------------------
# Gathering threshold computation (Pfam-style GA/TC/NC)
# ---------------------------------------------------------------------------


def compute_gathering_thresholds(
    model: ProfileHMMModel,
    tp_scores: list[float],
    fp_scores: list[float],
) -> ProfileHMMModel:
    """Compute Pfam-style gathering thresholds from labelled scores.

    Sets three thresholds on the model:

    - **TC** (trusted cutoff): score of the weakest true positive.
      Everything above TC is definitely a real hit.
    - **NC** (noise cutoff): score of the strongest false positive.
      Everything below NC is definitely noise.
    - **GA** (gathering): recommended search threshold, set midway
      between TC and NC.  When TC > NC (clean separation), GA gives
      zero false positives at maximum recall.

    When ``TC <= NC`` (overlap between TP and FP distributions), GA
    is set to the 5th percentile of TP scores as a conservative
    fallback — accepting ~5% recall loss to suppress false positives.

    Parameters
    ----------
    model:
        Model to update (returns a NEW model with thresholds set).
    tp_scores:
        Bit scores of confirmed true positive hits.
    fp_scores:
        Bit scores of confirmed false positive hits.

    Returns
    -------
    ProfileHMMModel
        New model with ``ga_threshold``, ``tc_threshold``, and
        ``nc_threshold`` set.

    Raises
    ------
    ValueError
        If ``tp_scores`` is empty.
    """
    if not tp_scores:
        raise ValueError("Cannot compute gathering thresholds without true positive scores")

    tc = min(tp_scores)
    nc = max(fp_scores) if fp_scores else 0.0

    if tc > nc:
        # Clean separation: GA midway between worst TP and best FP.
        ga = (tc + nc) / 2.0
    else:
        # Overlap: use 5th percentile of TP scores as conservative cutoff.
        sorted_tp = sorted(tp_scores)
        idx = max(0, int(len(sorted_tp) * 0.05))
        ga = sorted_tp[idx]

    logger.info(
        "Gathering thresholds '%s': GA=%.1f, TC=%.1f, NC=%.1f "
        "(separation=%.1f bits)",
        model.struct_name,
        ga, tc, nc,
        tc - nc,
    )

    return dataclasses.replace(
        model,
        ga_threshold=ga,
        tc_threshold=tc,
        nc_threshold=nc,
    )
