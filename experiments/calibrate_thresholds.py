#!/usr/bin/env python3
"""Calibrate Profile HMM gathering thresholds from a real memory dump.

End-to-end pipeline:
1. Load trained models from data/hmm_profiles/
2. Empirical Gumbel calibration: score random windows from the dump
3. Targeted scan: collect all hit scores with TP/FP labels
4. Compute Pfam-style GA/TC/NC thresholds per model
5. Save calibrated models to data/hmm_profiles_calibrated/
6. Print before/after comparison

Usage:
    python experiments/calibrate_thresholds.py \
        --dump ~/Downloads/x86_64_ipsec_dump.lime \
        --isf ~/Downloads/linux-6.14.0-37-generic-x86-64-vm.json
"""

from __future__ import annotations

import sys
from pathlib import Path

# Allow running as standalone script from repo root.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import argparse
import functools
import json
import struct
import time
from dataclasses import dataclass, field
from typing import Any

# Force unbuffered output so progress appears in real time.
print = functools.partial(print, flush=True)  # type: ignore[assignment]

from pakunoda.core.memory_dump import MemoryDump
from pakunoda.research.hmm.alphabet import FieldTypeClassifier, FieldTypeSymbol
from pakunoda.research.hmm.calibration import (
    calibrate_from_memory,
    compute_gathering_thresholds,
)
from pakunoda.research.hmm.model import ProfileHMMModel
from pakunoda.research.hmm.training.extractor import ISFExtractor
from pakunoda.research.hmm.viterbi import (
    compute_evalue,
    evalue_to_confidence,
    viterbi,
)


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

KERNEL_VA_LO: int = 0xFFFF_8000_0000_0000
KERNEL_VA_HI: int = 0xFFFF_FFFF_FFFF_FFFF
PTR_SIZE: int = 8
SCAN_STRUCTS: tuple[str, ...] = ("task_struct", "cred", "list_head")


# ---------------------------------------------------------------------------
# Phase 1: Empirical Gumbel calibration
# ---------------------------------------------------------------------------


def empirical_calibrate(
    model: ProfileHMMModel,
    dump: MemoryDump,
    scan_start: int,
    scan_size_bytes: int,
    num_samples: int = 1000,
) -> ProfileHMMModel:
    """Calibrate Gumbel parameters from random windows in the dump."""
    # Read a contiguous region for sampling.
    read_size = min(scan_size_bytes, 64 * 1024 * 1024)  # cap at 64 MB
    data = dump.read_chunk(scan_start, read_size)

    return calibrate_from_memory(
        model,
        data,
        va_lo=KERNEL_VA_LO,
        va_hi=KERNEL_VA_HI,
        endian_prefix="<",
        num_samples=num_samples,
        seed=42,
    )


# ---------------------------------------------------------------------------
# Phase 2: Score collection (full scan with TP/FP labeling)
# ---------------------------------------------------------------------------


@dataclass
class ScoredHit:
    """A hit with its score and TP/FP label."""

    phys_addr: int
    bit_score: float
    match_fraction: float
    evalue: float
    is_true_positive: bool


def find_init_task(dump: MemoryDump, gt_info: dict[str, Any]) -> int | None:
    """Find init_task by scanning for 'swapper' comm + PID=0 verification."""
    comm_offset = gt_info.get("comm_offset", -1)
    pid_offset = gt_info.get("pid_offset", -1)
    if comm_offset < 0:
        return None

    patterns = [b"swapper/0\x00", b"swapper\x00"]
    chunk_size = 16 * 1024 * 1024  # 16 MB chunks
    scan_end = min(len(dump), 6 * 1024 * 1024 * 1024)  # first 6 GB

    phys = 0
    while phys < scan_end:
        read_size = min(chunk_size, scan_end - phys)
        try:
            chunk = dump.read_chunk(phys, read_size)
        except Exception:
            phys += read_size
            continue

        for pattern in patterns:
            pos = 0
            while True:
                idx = chunk.find(pattern, pos)
                if idx == -1:
                    break

                task_phys = phys + idx - comm_offset
                if task_phys < 0:
                    pos = idx + 1
                    continue

                # Verify PID = 0 at pid_offset (if available).
                if pid_offset >= 0:
                    try:
                        pid_data = dump.read(task_phys + pid_offset, 4)
                        pid_val = struct.unpack("<i", pid_data)[0]
                        if pid_val == 0:
                            print(f"  Found init_task: swapper comm at "
                                  f"{phys + idx:#x}, task at {task_phys:#x}")
                            return task_phys
                    except Exception:
                        pass
                else:
                    return task_phys

                pos = idx + 1

        phys += read_size

    return None


def collect_ground_truth_addrs(
    dump: MemoryDump,
    gt_info: dict[str, Any],
    init_task_phys: int,
    page_offset_base: int = 0,
) -> set[int]:
    """Walk task list from init_task to collect all task_struct addresses.

    Traverses the circular tasks linked list: reads tasks.next pointer at
    each node, converts the VA to a PA, subtracts tasks_offset to get the
    struct base, and validates comm is printable ASCII.

    Falls back to {init_task_phys} if page_offset_base is 0 or if the
    walk fails immediately.
    """
    from pakunoda.research.structural.direct_mapping import translate_va_to_pa

    tasks_offset = gt_info.get("tasks_offset", -1)
    comm_offset = gt_info.get("comm_offset", -1)
    if tasks_offset < 0 or comm_offset < 0:
        return {init_task_phys}

    if page_offset_base == 0:
        return {init_task_phys}

    addrs: set[int] = {init_task_phys}
    current_phys = init_task_phys

    for _ in range(2000):
        try:
            next_ptr_data = dump.read(current_phys + tasks_offset, PTR_SIZE)
            next_va = struct.unpack("<Q", next_ptr_data)[0]
        except Exception:
            break

        next_tasks_pa = translate_va_to_pa(next_va, page_offset_base)
        if next_tasks_pa is None:
            if next_va < page_offset_base:
                break
            next_tasks_pa = next_va - page_offset_base

        next_task_phys = next_tasks_pa - tasks_offset

        if next_task_phys < 0 or next_task_phys > 0x8_0000_0000:
            break
        if next_task_phys in addrs:
            break

        try:
            comm_data = dump.read(next_task_phys + comm_offset, 16)
            null_idx = comm_data.find(b"\x00")
            if null_idx < 0:
                break
            if not all(32 <= b <= 126 for b in comm_data[:null_idx]):
                break
        except Exception:
            break

        addrs.add(next_task_phys)
        current_phys = next_task_phys

    if len(addrs) > 1:
        print(f"  Walked task list: {len(addrs)} task_struct addresses found")
    else:
        print(f"  Task list walk found only init_task (fallback)")

    return addrs


def _build_robust_anchors(
    model: ProfileHMMModel,
    n: int = 5,
) -> list[tuple[int, str]]:
    """Select top-N PTR-dominant positions as anchor pre-filter."""
    candidates: list[tuple[int, str, float]] = []
    for j in range(1, model.length + 1):
        emissions = model.emissions[j]
        best_sym = max(emissions, key=emissions.get)  # type: ignore[arg-type]
        if best_sym == "P":  # PTR only
            bg = model.background.get(best_sym, float("-inf"))
            info = emissions[best_sym] - bg
            candidates.append((j, best_sym, info))

    candidates.sort(key=lambda c: c[2], reverse=True)
    return [((pos - 1) * PTR_SIZE, sym) for pos, sym, _ in candidates[:n]]


def _fast_anchor_check(
    chunk: bytes,
    offset: int,
    anchors: list[tuple[int, str]],
    classifier: FieldTypeClassifier,
    min_matches: int = 2,
) -> bool:
    """Check anchor slots without classifying the full window."""
    if not anchors:
        return True
    matches = 0
    for byte_off, expected_sym in anchors:
        pos = offset + byte_off
        if pos + PTR_SIZE > len(chunk):
            continue
        slot = chunk[pos : pos + PTR_SIZE]
        observed = classifier.classify_slot(slot)
        if observed.value == expected_sym:
            matches += 1
            if matches >= min_matches:
                return True
    return False


def collect_scores(
    dump: MemoryDump,
    model: ProfileHMMModel,
    classifier: FieldTypeClassifier,
    scan_start: int,
    scan_size_bytes: int,
    ground_truth_addrs: set[int],
    tolerance: int = 64,
) -> list[ScoredHit]:
    """Scan and collect hit scores with TP/FP labels.

    Uses anchor-based pre-filter (same as validate_real_dump.py):
    1. Fast anchor check: classify 2-5 PTR anchor slots only
    2. Full Viterbi on anchor-passing positions
    3. Low threshold (50% of heuristic) to capture FP score distribution
    """
    hits: list[ScoredHit] = []
    window_bytes = min(model.length * PTR_SIZE * 2, 8192)
    chunk_size = 4 * 1024 * 1024
    scan_end = scan_start + scan_size_bytes
    stride = 64

    collection_threshold = model.score_threshold * 0.5

    # Build anchor pre-filter.
    anchors = _build_robust_anchors(model, n=5)
    min_anchor_matches = min(2, max(1, len(anchors)))

    db_size = max(scan_size_bytes // PTR_SIZE, 1)
    t0 = time.monotonic()
    anchor_passes = 0
    positions_checked = 0
    phys = scan_start

    while phys < scan_end:
        read_size = min(chunk_size, scan_end - phys)
        try:
            chunk = dump.read_chunk(phys, read_size + window_bytes)
        except Exception:
            phys += read_size
            continue

        offset = 0
        while offset + window_bytes <= len(chunk):
            positions_checked += 1

            if not _fast_anchor_check(
                chunk, offset, anchors, classifier, min_anchor_matches,
            ):
                offset += stride
                continue

            anchor_passes += 1
            window = chunk[offset : offset + window_bytes]
            symbols = classifier.classify_sequence(window)
            result = viterbi(symbols, model)

            if result.bit_score > collection_threshold:
                hit_phys = phys + offset
                ev = compute_evalue(result.bit_score, model, db_size)

                is_tp = any(
                    abs(hit_phys - gt_addr) <= tolerance
                    for gt_addr in ground_truth_addrs
                )

                hits.append(ScoredHit(
                    phys_addr=hit_phys,
                    bit_score=result.bit_score,
                    match_fraction=result.match_fraction,
                    evalue=ev,
                    is_true_positive=is_tp,
                ))

                offset += max(model.length * PTR_SIZE, stride)
                continue

            offset += stride

        elapsed = time.monotonic() - t0
        scanned_mb = (phys + read_size - scan_start) / (1024 * 1024)
        total_mb = scan_size_bytes / (1024 * 1024)
        print(f"    {model.struct_name}: {scanned_mb:.0f}/{total_mb:.0f} MB, "
              f"anchors={anchor_passes}/{positions_checked}, "
              f"hits={len(hits)}, {elapsed:.1f}s")

        phys += read_size

    return hits


# ---------------------------------------------------------------------------
# Phase 3: Compute thresholds
# ---------------------------------------------------------------------------


def compute_thresholds(
    model: ProfileHMMModel,
    scored_hits: list[ScoredHit],
) -> ProfileHMMModel:
    """Compute GA/TC/NC from labelled score distributions."""
    tp_scores = [h.bit_score for h in scored_hits if h.is_true_positive]
    fp_scores = [h.bit_score for h in scored_hits if not h.is_true_positive]

    if not tp_scores:
        print(f"    WARNING: No true positives for {model.struct_name}")
        print(f"    Using top-scoring hit as estimated TP")
        if scored_hits:
            best = max(scored_hits, key=lambda h: h.bit_score)
            tp_scores = [best.bit_score]
            fp_scores = [h.bit_score for h in scored_hits if h is not best]
        else:
            return model

    return compute_gathering_thresholds(model, tp_scores, fp_scores)


# ---------------------------------------------------------------------------
# Phase 4: Report
# ---------------------------------------------------------------------------


def print_comparison(
    name: str,
    original: ProfileHMMModel,
    calibrated: ProfileHMMModel,
    scored_hits: list[ScoredHit],
) -> dict[str, Any]:
    """Print before/after comparison and return metrics dict."""
    tp_scores = [h.bit_score for h in scored_hits if h.is_true_positive]
    fp_scores = [h.bit_score for h in scored_hits if not h.is_true_positive]
    total_hits = len(scored_hits)
    tp_count = len(tp_scores)
    fp_count = len(fp_scores)

    # Before: how many would pass the old threshold?
    old_thresh = original.score_threshold
    old_pass = sum(1 for h in scored_hits if h.bit_score >= old_thresh)
    old_tp_pass = sum(1 for h in scored_hits if h.is_true_positive and h.bit_score >= old_thresh)
    old_fp_pass = old_pass - old_tp_pass

    # After: how many pass the GA threshold?
    new_thresh = calibrated.effective_threshold
    new_pass = sum(1 for h in scored_hits if h.bit_score >= new_thresh)
    new_tp_pass = sum(1 for h in scored_hits if h.is_true_positive and h.bit_score >= new_thresh)
    new_fp_pass = new_pass - new_tp_pass

    print(f"\n  {name}:")
    print(f"    Total scored hits:    {total_hits} (TP={tp_count}, FP={fp_count})")
    if tp_scores:
        print(f"    TP score range:       [{min(tp_scores):.1f}, {max(tp_scores):.1f}]")
    if fp_scores:
        print(f"    FP score range:       [{min(fp_scores):.1f}, {max(fp_scores):.1f}]")
    print()
    print(f"    OLD threshold:        {old_thresh:.1f} (heuristic 0.1*M)")
    print(f"      Hits passing:       {old_pass} (TP={old_tp_pass}, FP={old_fp_pass})")
    old_prec = old_tp_pass / old_pass if old_pass > 0 else 0
    print(f"      Precision:          {old_prec:.6f}")
    print()
    print(f"    NEW GA threshold:     {new_thresh:.1f}")
    print(f"    NEW TC (worst TP):    {calibrated.tc_threshold:.1f}")
    print(f"    NEW NC (best FP):     {calibrated.nc_threshold:.1f}")
    print(f"    Separation:           {calibrated.tc_threshold - calibrated.nc_threshold:.1f} bits")
    print(f"      Hits passing:       {new_pass} (TP={new_tp_pass}, FP={new_fp_pass})")
    new_prec = new_tp_pass / new_pass if new_pass > 0 else 0
    print(f"      Precision:          {new_prec:.6f}")
    print()

    if old_fp_pass > 0 and new_fp_pass < old_fp_pass:
        reduction = (1 - new_fp_pass / old_fp_pass) * 100
        print(f"    FP REDUCTION:         {reduction:.1f}% ({old_fp_pass} -> {new_fp_pass})")
    elif new_fp_pass == 0:
        print(f"    FP REDUCTION:         100% ({old_fp_pass} -> 0)")

    # Gumbel comparison.
    print(f"\n    Gumbel (old/synthetic): lambda={original.gumbel_lambda:.4f}, mu={original.gumbel_mu:.4f}")
    print(f"    Gumbel (new/empirical): lambda={calibrated.gumbel_lambda:.4f}, mu={calibrated.gumbel_mu:.4f}")

    # E-value comparison for the best TP.
    if tp_scores:
        best_tp = max(tp_scores)
        db_size = 256 * 1024 * 1024 // PTR_SIZE
        old_ev = compute_evalue(best_tp, original, db_size)
        new_ev = compute_evalue(best_tp, calibrated, db_size)
        print(f"\n    E-value for best TP (score={best_tp:.1f}):")
        print(f"      Old calibration:    {old_ev:.2e}")
        print(f"      New calibration:    {new_ev:.2e}")

    return {
        "struct_name": name,
        "old_threshold": old_thresh,
        "new_ga_threshold": calibrated.ga_threshold,
        "new_tc_threshold": calibrated.tc_threshold,
        "new_nc_threshold": calibrated.nc_threshold,
        "old_gumbel_lambda": original.gumbel_lambda,
        "old_gumbel_mu": original.gumbel_mu,
        "new_gumbel_lambda": calibrated.gumbel_lambda,
        "new_gumbel_mu": calibrated.gumbel_mu,
        "total_hits": total_hits,
        "tp_count": tp_count,
        "fp_count": fp_count,
        "old_pass": old_pass,
        "old_fp_pass": old_fp_pass,
        "new_pass": new_pass,
        "new_fp_pass": new_fp_pass,
        "old_precision": old_prec,
        "new_precision": new_prec,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Calibrate Profile HMM gathering thresholds from a real dump.",
    )
    parser.add_argument(
        "--dump", type=Path, required=True,
        help="Path to the memory dump (LiME, RAW, or ELF core)",
    )
    parser.add_argument(
        "--isf", type=Path, required=True,
        help="Path to the known ISF profile (ground truth)",
    )
    parser.add_argument(
        "--models", type=Path, default=Path("data/hmm_profiles"),
        help="Input models directory (default: data/hmm_profiles)",
    )
    parser.add_argument(
        "--output-dir", type=Path,
        default=Path("data/hmm_profiles_calibrated"),
        help="Output directory for calibrated models",
    )
    parser.add_argument(
        "--scan-size", type=int, default=32,
        help="MB to scan for score collection (default: 32)",
    )
    parser.add_argument(
        "--cal-samples", type=int, default=100,
        help="Random windows for empirical Gumbel calibration (default: 100)",
    )
    parser.add_argument(
        "--structs", nargs="+", default=list(SCAN_STRUCTS),
        help=f"Struct types to calibrate (default: {' '.join(SCAN_STRUCTS)})",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    print("=" * 72)
    print("Profile HMM Threshold Calibration")
    print("=" * 72)
    print(f"  Dump:          {args.dump}")
    print(f"  ISF:           {args.isf}")
    print(f"  Models:        {args.models}")
    print(f"  Output:        {args.output_dir}")
    print(f"  Scan size:     {args.scan_size} MB")
    print(f"  Cal samples:   {args.cal_samples}")
    print(f"  Structs:       {args.structs}")

    # Validate inputs.
    if not args.dump.exists():
        print(f"\nERROR: Dump not found: {args.dump}")
        sys.exit(1)
    if not args.isf.exists():
        print(f"\nERROR: ISF not found: {args.isf}")
        sys.exit(1)

    # Load ISF for ground truth.
    print(f"\n--- Phase 0: Load ground truth ---")
    extractor = ISFExtractor()
    isf_data = extractor._load_isf(args.isf)
    user_types = isf_data.get("user_types", {})
    task_struct = user_types.get("task_struct", {})
    task_fields = task_struct.get("fields", {})

    gt_info: dict[str, Any] = {
        "task_struct_size": task_struct.get("size", 0),
    }
    for fname in ("comm", "pid", "tasks", "state"):
        fdef = task_fields.get(fname, {})
        gt_info[f"{fname}_offset"] = fdef.get("offset", -1)
        if fdef.get("offset", -1) >= 0:
            print(f"  task_struct.{fname} @ offset {fdef['offset']}")

    # Extract page_offset_base from ISF symbols (needed for VA->PA in task walk).
    isf_symbols = isf_data.get("symbols", {})
    pob_sym = isf_symbols.get("page_offset_base", {})
    page_offset_base: int = pob_sym.get("address", 0)
    if page_offset_base == 0:
        # Default candidate for x86_64 direct mapping base.
        page_offset_base = 0xFFFF_8880_0000_0000
        print(f"  page_offset_base not in ISF, using default {page_offset_base:#x}")
    else:
        print(f"  page_offset_base from ISF: {page_offset_base:#x}")

    # Load models.
    print(f"\n--- Phase 1: Load models ---")
    models: dict[str, ProfileHMMModel] = {}
    for name in args.structs:
        path = args.models / f"{name}.json"
        if path.exists():
            models[name] = ProfileHMMModel.load(path)
            m = models[name]
            print(f"  {name}: M={m.length}, "
                  f"old_threshold={m.score_threshold:.1f}, "
                  f"lambda={m.gumbel_lambda:.4f}, mu={m.gumbel_mu:.4f}")
        else:
            print(f"  WARNING: {path} not found")

    if not models:
        print("\nERROR: No models loaded")
        sys.exit(1)

    classifier = FieldTypeClassifier(
        va_lo=KERNEL_VA_LO, va_hi=KERNEL_VA_HI, endian_prefix="<",
    )

    with MemoryDump(args.dump) as dump:
        # Find init_task for ground truth.
        print(f"\n--- Phase 2: Find ground truth ---")
        init_task_phys = find_init_task(dump, gt_info)
        if init_task_phys is not None:
            print(f"  init_task at {init_task_phys:#x}")
            gt_addrs = collect_ground_truth_addrs(
                dump, gt_info, init_task_phys, page_offset_base,
            )
        else:
            print("  WARNING: init_task not found, using empty ground truth")
            gt_addrs = set()

        # Centre scan around init_task.
        half = (args.scan_size * 1024 * 1024) // 2
        if init_task_phys is not None:
            scan_start = max(0, init_task_phys - half)
        else:
            scan_start = 0x0100_0000  # 16 MB
        scan_bytes = args.scan_size * 1024 * 1024

        # Phase 3: Empirical Gumbel calibration.
        print(f"\n--- Phase 3: Empirical Gumbel calibration ({args.cal_samples} samples) ---")
        calibrated: dict[str, ProfileHMMModel] = {}
        for name, model in models.items():
            t0 = time.monotonic()
            calibrated[name] = empirical_calibrate(
                model, dump, scan_start, scan_bytes,
                num_samples=args.cal_samples,
            )
            elapsed = time.monotonic() - t0
            m = calibrated[name]
            print(f"  {name}: lambda={m.gumbel_lambda:.4f}, "
                  f"mu={m.gumbel_mu:.4f} ({elapsed:.1f}s)")

        # Phase 4: Score collection.
        print(f"\n--- Phase 4: Collect scores ({args.scan_size} MB) ---")
        all_scores: dict[str, list[ScoredHit]] = {}
        for name, model in calibrated.items():
            t0 = time.monotonic()
            hits = collect_scores(
                dump, model, classifier,
                scan_start, scan_bytes, gt_addrs,
            )
            elapsed = time.monotonic() - t0
            all_scores[name] = hits
            tp = sum(1 for h in hits if h.is_true_positive)
            fp = len(hits) - tp
            print(f"  {name}: {len(hits)} hits (TP={tp}, FP={fp}), {elapsed:.1f}s")

    # Phase 5: Compute thresholds.
    print(f"\n--- Phase 5: Compute gathering thresholds ---")
    final_models: dict[str, ProfileHMMModel] = {}
    for name, model in calibrated.items():
        final_models[name] = compute_thresholds(model, all_scores[name])
        m = final_models[name]
        print(f"  {name}: GA={m.ga_threshold:.1f}, "
              f"TC={m.tc_threshold:.1f}, NC={m.nc_threshold:.1f}")

    # Phase 6: Save and report.
    print(f"\n--- Phase 6: Save calibrated models ---")
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for name, model in final_models.items():
        out_path = args.output_dir / f"{name}.json"
        model.save(out_path)
        print(f"  Saved {out_path}")

    # Comparison report.
    print("\n" + "=" * 72)
    print("BEFORE / AFTER COMPARISON")
    print("=" * 72)

    results: list[dict[str, Any]] = []
    for name in models:
        metrics = print_comparison(
            name, models[name], final_models[name], all_scores[name],
        )
        results.append(metrics)

    # Save results JSON.
    results_path = Path("experiments/comparison/results/calibration_results.json")
    results_path.parent.mkdir(parents=True, exist_ok=True)
    results_path.write_text(
        json.dumps(results, indent=2, default=str),
        encoding="utf-8",
    )
    print(f"\n  Results saved to {results_path}")


if __name__ == "__main__":
    main()
