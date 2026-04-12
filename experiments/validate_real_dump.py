#!/usr/bin/env python3
"""Validate Profile HMM models against a real memory dump with ground truth.

Scans a LiME memory dump for struct instances using trained Profile HMMs,
then compares detected hits against ground truth from a known ISF profile.
Ground truth is established by locating init_task via the "swapper" comm
string and walking the task linked list.

Usage:
    python experiments/validate_real_dump.py \
        --dump ~/Downloads/x86_64_ipsec_dump.lime \
        --isf ~/Downloads/linux-6.14.0-37-generic-x86-64-vm.json \
        --models data/hmm_profiles \
        --scan-size 256
"""

from __future__ import annotations

import sys
from pathlib import Path

# Allow running as standalone script from repo root.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import argparse
import json
import struct
import time
from dataclasses import dataclass, field
from typing import Any

from pakunoda.core.memory_dump import MemoryDump
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.research.hmm.alphabet import FieldTypeClassifier, FieldTypeSymbol
from pakunoda.research.hmm.model import ProfileHMMModel
from pakunoda.research.hmm.viterbi import viterbi, compute_evalue, evalue_to_confidence
from pakunoda.research.hmm.training.extractor import ISFExtractor


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class HMMHit:
    """A single HMM detection hit in the memory dump."""

    phys_addr: int
    bit_score: float
    matched_positions: int
    model_start: int
    model_end: int
    match_fraction: float
    evalue: float
    confidence: float


@dataclass
class ScanResult:
    """Results from scanning with one HMM model."""

    struct_name: str
    model_length: int
    hits: list[HMMHit] = field(default_factory=list)
    scan_time_s: float = 0.0
    bytes_scanned: int = 0
    windows_evaluated: int = 0


@dataclass(frozen=True)
class GroundTruthInstance:
    """A known struct instance from ISF-guided traversal."""

    phys_addr: int
    comm: str  # only for task_struct


@dataclass
class ComparisonResult:
    """Precision/recall comparison of HMM hits vs ground truth."""

    true_positives: int = 0
    false_positives: int = 0
    false_negatives: int = 0
    tolerance_bytes: int = 64

    @property
    def precision(self) -> float:
        total = self.true_positives + self.false_positives
        return self.true_positives / total if total > 0 else 0.0

    @property
    def recall(self) -> float:
        total = self.true_positives + self.false_negatives
        return self.true_positives / total if total > 0 else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) > 0 else 0.0


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Common page_offset_base candidates (KASLR randomizes this).
PAGE_OFFSET_CANDIDATES: tuple[int, ...] = (
    0xFFFF_8880_0000_0000,  # default on modern kernels
    0xFFFF_8800_0000_0000,  # older kernels / some configs
)

# Struct types to scan (subset for speed).
FAST_SCAN_STRUCTS: tuple[str, ...] = ("task_struct", "cred", "list_head")

# Pointer size for x86_64.
PTR_SIZE: int = 8


# ---------------------------------------------------------------------------
# Phase 1: Load ground truth ISF
# ---------------------------------------------------------------------------


def load_ground_truth_isf(isf_path: Path) -> dict[str, Any]:
    """Load the known ISF profile and extract task_struct layout info."""
    print(f"\n--- Phase 1: Load ground truth ISF ---")
    t0 = time.monotonic()

    extractor = ISFExtractor()
    isf_data = extractor._load_isf(isf_path)

    metadata = isf_data.get("metadata", {})
    banner = metadata.get("linux", {}).get("banner", "unknown")
    print(f"  Banner: {banner}")

    user_types = isf_data.get("user_types", {})
    task_struct = user_types.get("task_struct", {})
    task_size = task_struct.get("size", 0)
    task_fields = task_struct.get("fields", {})

    # Extract key field offsets for ground truth traversal.
    info: dict[str, Any] = {
        "banner": banner,
        "task_struct_size": task_size,
        "isf_data": isf_data,
    }

    for field_name in ("comm", "pid", "tasks", "state", "real_cred", "cred"):
        field_def = task_fields.get(field_name, {})
        offset = field_def.get("offset", -1)
        info[f"{field_name}_offset"] = offset
        if offset >= 0:
            print(f"  task_struct.{field_name} offset: {offset} ({offset:#x})")

    elapsed = time.monotonic() - t0
    print(f"  task_struct size: {task_size} bytes")
    print(f"  Loaded in {elapsed:.2f}s")

    return info


# ---------------------------------------------------------------------------
# Phase 2: Load models and scan dump
# ---------------------------------------------------------------------------


def load_models(
    models_dir: Path,
    struct_names: tuple[str, ...],
) -> dict[str, ProfileHMMModel]:
    """Load trained HMM models for the requested struct types."""
    models: dict[str, ProfileHMMModel] = {}
    for name in struct_names:
        model_path = models_dir / f"{name}.json"
        if model_path.exists():
            models[name] = ProfileHMMModel.load(model_path)
            print(f"  Loaded {name}: M={models[name].length}, "
                  f"threshold={models[name].effective_threshold:.1f}, "
                  f"anchors={models[name].anchor_states}")
        else:
            print(f"  WARNING: Model not found: {model_path}")
    return models


def _anchor_expected_types(model: ProfileHMMModel) -> list[tuple[int, str]]:
    """Pre-compute (byte_offset, expected_symbol_value) for each anchor."""
    result = []
    for anchor_pos in model.anchor_states:
        byte_off = (anchor_pos - 1) * PTR_SIZE
        emissions = model.emissions[anchor_pos]
        expected = max(emissions, key=emissions.get)  # type: ignore[arg-type]
        result.append((byte_off, expected))
    return result


def _build_robust_anchors(
    model: ProfileHMMModel,
    n: int = 5,
) -> list[tuple[int, str]]:
    """Build robust anchor positions from the model.

    Instead of using the model's information-content anchors (which
    pick rare/discriminative types like BOOL, ENUM, CALLBACK), we
    choose the top-*n* positions where the majority emission is PTR
    or LIST_HEAD — these are the most reliably classifiable types
    in raw memory and the most common in kernel structs.
    """
    # Only select PTR positions — LIST_HEAD slots classify as PTR
    # via classify_slot(), causing a mismatch if "L" is expected.
    good_types = {"P"}  # PTR only
    candidates: list[tuple[int, str, float]] = []

    for j in range(1, model.length + 1):
        emissions = model.emissions[j]
        best_sym = max(emissions, key=emissions.get)  # type: ignore[arg-type]
        if best_sym in good_types:
            bg = model.background.get(best_sym, float("-inf"))
            emit = emissions[best_sym]
            info = emit - bg  # log-odds
            candidates.append((j, best_sym, info))

    # Sort by information content descending.
    candidates.sort(key=lambda c: c[2], reverse=True)
    return [((pos - 1) * PTR_SIZE, sym) for pos, sym, _ in candidates[:n]]


def fast_anchor_check(
    chunk: bytes,
    offset: int,
    anchors: list[tuple[int, str]],
    classifier: FieldTypeClassifier,
    min_matches: int = 2,
) -> bool:
    """Check anchor slots without classifying the full window.

    Only reads 8 bytes per anchor — much faster than full classify_sequence.
    """
    if not anchors:
        return True
    matches = 0
    for byte_off, expected_sym in anchors:
        pos = offset + byte_off
        if pos + PTR_SIZE > len(chunk):
            continue
        slot = chunk[pos : pos + PTR_SIZE]
        observed = classifier.classify_slot(slot)
        obs = observed.value
        if obs == expected_sym or (expected_sym == "L" and obs == "P"):
            matches += 1
            if matches >= min_matches:
                return True
    return False


def scan_dump_for_struct(
    dump: MemoryDump,
    model: ProfileHMMModel,
    classifier: FieldTypeClassifier,
    scan_start: int,
    scan_end: int,
    stride: int = 64,
) -> ScanResult:
    """Scan a physical address range for instances of one struct type.

    Uses a two-stage pipeline:
    1. Fast anchor check (classify 2-3 slots only) at every stride offset.
    2. Full Viterbi only on positions that pass the anchor filter.
    """
    result = ScanResult(
        struct_name=model.struct_name,
        model_length=model.length,
    )

    # Pre-compute anchor expectations using robust (PTR/LIST_HEAD) anchors.
    anchors = _build_robust_anchors(model, n=5)
    min_anchor_matches = min(2, max(1, len(anchors)))

    # Window size: 2x model length in bytes (8 bytes per slot), capped.
    window_bytes = model.length * PTR_SIZE * 2
    window_bytes = min(window_bytes, 8192)  # cap at 8KB

    # Read in chunks.
    chunk_size = 4 * 1024 * 1024  # 4MB chunks
    total_bytes = scan_end - scan_start
    result.bytes_scanned = total_bytes

    t0 = time.monotonic()
    phys = scan_start
    positions_checked = 0
    anchor_passes = 0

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

            # Stage 1: Fast anchor check (only reads 2-3 × 8 bytes).
            if not fast_anchor_check(chunk, offset, anchors, classifier,
                                     min_anchor_matches):
                offset += stride
                continue

            anchor_passes += 1

            # Stage 2: Classify full window + Viterbi.
            window = chunk[offset : offset + window_bytes]
            symbols = classifier.classify_sequence(window)
            result.windows_evaluated += 1

            vr = viterbi(symbols, model)

            if vr.bit_score > model.effective_threshold:
                hit_phys = phys + offset
                db_size = total_bytes // PTR_SIZE
                ev = compute_evalue(vr.bit_score, model, max(db_size, 1))
                conf = evalue_to_confidence(ev)

                hit = HMMHit(
                    phys_addr=hit_phys,
                    bit_score=vr.bit_score,
                    matched_positions=vr.matched_positions,
                    model_start=vr.model_start,
                    model_end=vr.model_end,
                    match_fraction=vr.match_fraction,
                    evalue=ev,
                    confidence=conf,
                )
                result.hits.append(hit)

                # Skip past this hit.
                offset += max(model.length * PTR_SIZE, stride)
                continue

            offset += stride

        # Progress report per chunk.
        elapsed = time.monotonic() - t0
        scanned_mb = (phys + read_size - scan_start) / (1024 * 1024)
        total_mb = total_bytes / (1024 * 1024)
        print(f"    {model.struct_name}: scanned {scanned_mb:.0f}/{total_mb:.0f} MB, "
              f"anchors passed {anchor_passes}/{positions_checked}, "
              f"hits {len(result.hits)}, {elapsed:.1f}s")

        phys += read_size

    result.scan_time_s = time.monotonic() - t0

    # Sort hits by score (descending).
    result.hits.sort(key=lambda h: h.bit_score, reverse=True)

    return result


def scan_dump(
    dump: MemoryDump,
    models: dict[str, ProfileHMMModel],
    classifier: FieldTypeClassifier,
    scan_size_mb: int,
    hint_phys: int | None = None,
) -> dict[str, ScanResult]:
    """Scan the dump for all loaded struct types.

    If *hint_phys* is given (e.g. from init_task discovery), centres
    the scan window around that physical address instead of the low
    kernel .rodata region.
    """
    print(f"\n--- Phase 2: Scan dump ({scan_size_mb} MB) ---")

    half = (scan_size_mb * 1024 * 1024) // 2
    if hint_phys is not None:
        # Centre around the hint address.
        scan_start = max(0, hint_phys - half)
        scan_end = hint_phys + half
        print(f"  Centred on init_task hint {hint_phys:#x}")
    else:
        scan_start = 0x0100_0000  # 16 MB
        scan_end = scan_start + scan_size_mb * 1024 * 1024

    # Clamp to physical ranges available in the dump.
    phys_ranges = dump.format.physical_ranges()
    if phys_ranges:
        max_phys = max(end for _, end in phys_ranges)
        scan_end = min(scan_end, max_phys)

    print(f"  Scan range: {scan_start:#x} - {scan_end:#x} "
          f"({(scan_end - scan_start) / (1024*1024):.0f} MB)")

    results: dict[str, ScanResult] = {}

    for struct_name, model in models.items():
        print(f"\n  Scanning for {struct_name} (M={model.length})...")
        result = scan_dump_for_struct(
            dump, model, classifier, scan_start, scan_end,
        )
        results[struct_name] = result
        print(f"    Hits: {len(result.hits)}")
        print(f"    Windows evaluated: {result.windows_evaluated}")
        print(f"    Time: {result.scan_time_s:.1f}s")

        # Print top 5 hits.
        for i, hit in enumerate(result.hits[:5]):
            print(f"    #{i+1}: phys={hit.phys_addr:#x} "
                  f"score={hit.bit_score:.1f} "
                  f"matched={hit.matched_positions}/{model.length} "
                  f"E={hit.evalue:.2e} "
                  f"conf={hit.confidence:.2f}")

    return results


# ---------------------------------------------------------------------------
# Phase 3: Find ground truth instances via init_task
# ---------------------------------------------------------------------------


def find_swapper_comm(
    dump: MemoryDump,
    comm_offset: int,
    pid_offset: int,
    task_size: int,
    scan_start: int,
    scan_end: int,
) -> list[tuple[int, str]]:
    """Search for the init_task by looking for 'swapper' comm string.

    Returns list of (task_struct_phys_addr, comm_string) candidates.
    """
    candidates: list[tuple[int, str]] = []
    search_patterns = [b"swapper/0\x00", b"swapper\x00"]

    chunk_size = 16 * 1024 * 1024  # 16MB chunks
    phys = scan_start

    while phys < scan_end:
        read_size = min(chunk_size, scan_end - phys)
        try:
            chunk = dump.read_chunk(phys, read_size)
        except Exception:
            phys += read_size
            continue

        for pattern in search_patterns:
            pos = 0
            while True:
                idx = chunk.find(pattern, pos)
                if idx == -1:
                    break

                # The comm field is at comm_offset within task_struct.
                # So the task_struct starts at (found_addr - comm_offset).
                comm_phys = phys + idx
                task_phys = comm_phys - comm_offset

                if task_phys < 0:
                    pos = idx + 1
                    continue

                # Verify PID = 0 at the pid_offset.
                try:
                    pid_data = dump.read(task_phys + pid_offset, 4)
                    pid_val = struct.unpack("<i", pid_data)[0]
                    if pid_val == 0:
                        comm_str = pattern.rstrip(b"\x00").decode("ascii", errors="replace")
                        candidates.append((task_phys, comm_str))
                except Exception:
                    pass

                pos = idx + 1

        phys += read_size

    return candidates


def walk_task_list(
    dump: MemoryDump,
    init_task_phys: int,
    tasks_offset: int,
    comm_offset: int,
    page_offset_base: int,
    max_entries: int = 500,
) -> list[GroundTruthInstance]:
    """Walk the tasks linked list starting from init_task.

    The tasks field is a list_head with next/prev pointers.
    tasks.next points to the next task_struct's tasks field.
    """
    instances: list[GroundTruthInstance] = []
    visited: set[int] = set()

    # Read comm for init_task.
    try:
        comm_data = dump.read(init_task_phys + comm_offset, 16)
        null_idx = comm_data.find(b"\x00")
        comm = comm_data[:null_idx].decode("ascii", errors="replace") if null_idx >= 0 else "?"
    except Exception:
        comm = "swapper"

    instances.append(GroundTruthInstance(phys_addr=init_task_phys, comm=comm))
    visited.add(init_task_phys)

    # Read tasks.next pointer from init_task.
    current_phys = init_task_phys
    for _ in range(max_entries):
        try:
            next_ptr_data = dump.read(current_phys + tasks_offset, PTR_SIZE)
            next_va = struct.unpack("<Q", next_ptr_data)[0]
        except Exception:
            break

        # Convert VA to physical.
        if next_va < page_offset_base:
            break

        next_tasks_phys = next_va - page_offset_base
        next_task_phys = next_tasks_phys - tasks_offset

        # Check for loop back to init_task.
        if next_task_phys in visited:
            break

        if next_task_phys < 0 or next_task_phys > 0x8_0000_0000:
            break

        # Read comm to verify this looks like a task_struct.
        try:
            comm_data = dump.read(next_task_phys + comm_offset, 16)
            null_idx = comm_data.find(b"\x00")
            comm = comm_data[:null_idx].decode("ascii", errors="replace") if null_idx >= 0 else "?"
            # Sanity check: comm should be printable ASCII.
            if not all(32 <= ord(c) <= 126 for c in comm if c):
                break
        except Exception:
            break

        instances.append(GroundTruthInstance(phys_addr=next_task_phys, comm=comm))
        visited.add(next_task_phys)
        current_phys = next_task_phys

    return instances


def find_ground_truth(
    dump: MemoryDump,
    gt_info: dict[str, Any],
) -> list[GroundTruthInstance]:
    """Find ground truth task_struct instances in the dump."""
    print(f"\n--- Phase 3: Find ground truth instances ---")

    comm_offset = gt_info.get("comm_offset", -1)
    pid_offset = gt_info.get("pid_offset", -1)
    tasks_offset = gt_info.get("tasks_offset", -1)
    task_size = gt_info.get("task_struct_size", 0)

    if comm_offset < 0 or pid_offset < 0:
        print("  ERROR: Missing comm or pid offset from ISF. Cannot find init_task.")
        return []

    # Scan the kernel region for swapper comm string.
    print(f"  Searching for 'swapper' comm string (comm_offset={comm_offset:#x})...")
    scan_start = 0x0000_0000
    scan_end = 0x2_0000_0000  # First 8 GB

    # Clamp to physical ranges.
    phys_ranges = dump.format.physical_ranges()
    if phys_ranges:
        max_phys = max(end for _, end in phys_ranges)
        scan_end = min(scan_end, max_phys)

    candidates = find_swapper_comm(
        dump, comm_offset, pid_offset, task_size, scan_start, scan_end,
    )

    if not candidates:
        print("  No init_task candidates found.")
        return []

    print(f"  Found {len(candidates)} init_task candidates:")
    for addr, comm in candidates[:10]:
        print(f"    phys={addr:#x} comm='{comm}'")

    # Try each candidate with each page_offset_base.
    if tasks_offset < 0:
        print("  WARNING: Missing tasks offset. Cannot walk task list.")
        # Return just the candidates without list walking.
        return [GroundTruthInstance(phys_addr=addr, comm=comm)
                for addr, comm in candidates]

    best_instances: list[GroundTruthInstance] = []
    best_page_offset: int = 0

    for page_offset in PAGE_OFFSET_CANDIDATES:
        for task_phys, comm in candidates[:5]:  # Try top 5 candidates
            print(f"  Trying init_task={task_phys:#x} with "
                  f"page_offset_base={page_offset:#x}...")
            instances = walk_task_list(
                dump, task_phys, tasks_offset, comm_offset,
                page_offset, max_entries=500,
            )
            print(f"    Found {len(instances)} tasks in list")
            if len(instances) > len(best_instances):
                best_instances = instances
                best_page_offset = page_offset

    if best_instances:
        print(f"\n  Best result: {len(best_instances)} tasks "
              f"(page_offset_base={best_page_offset:#x})")
        print(f"  Sample tasks:")
        for inst in best_instances[:10]:
            print(f"    phys={inst.phys_addr:#x} comm='{inst.comm}'")
        if len(best_instances) > 10:
            print(f"    ... and {len(best_instances) - 10} more")
    else:
        print("  Could not walk task list with any page_offset_base candidate.")

    return best_instances


# ---------------------------------------------------------------------------
# Phase 4: Compare HMM hits vs ground truth
# ---------------------------------------------------------------------------


def compare_hits_to_ground_truth(
    scan_results: dict[str, ScanResult],
    ground_truth: list[GroundTruthInstance],
    tolerance: int = 64,
) -> ComparisonResult | None:
    """Compare task_struct HMM hits against ground truth instances."""
    print(f"\n--- Phase 4: Compare HMM hits vs ground truth ---")

    if not ground_truth:
        print("  No ground truth available. Skipping comparison.")
        return None

    task_result = scan_results.get("task_struct")
    if task_result is None or not task_result.hits:
        print("  No task_struct HMM hits to compare.")
        return ComparisonResult(
            false_negatives=len(ground_truth),
            tolerance_bytes=tolerance,
        )

    gt_addrs = {inst.phys_addr for inst in ground_truth}
    hit_addrs = {hit.phys_addr for hit in task_result.hits}

    comparison = ComparisonResult(tolerance_bytes=tolerance)
    matched_gt: set[int] = set()
    matched_hits: set[int] = set()

    # For each ground truth instance, check for nearby HMM hits.
    for gt_addr in gt_addrs:
        found = False
        for hit_addr in hit_addrs:
            if abs(hit_addr - gt_addr) <= tolerance:
                found = True
                matched_gt.add(gt_addr)
                matched_hits.add(hit_addr)
                break
        if found:
            comparison.true_positives += 1
        else:
            comparison.false_negatives += 1

    # Hits not matched to any ground truth instance.
    for hit_addr in hit_addrs:
        if hit_addr not in matched_hits:
            comparison.false_positives += 1

    print(f"  Ground truth instances: {len(ground_truth)}")
    print(f"  HMM hits:              {len(task_result.hits)}")
    print(f"  Tolerance:             +/- {tolerance} bytes")
    print(f"  True positives:        {comparison.true_positives}")
    print(f"  False positives:       {comparison.false_positives}")
    print(f"  False negatives:       {comparison.false_negatives}")
    print(f"  Precision:             {comparison.precision:.3f}")
    print(f"  Recall:                {comparison.recall:.3f}")
    print(f"  F1:                    {comparison.f1:.3f}")

    return comparison


# ---------------------------------------------------------------------------
# Phase 5: Field-level comparison
# ---------------------------------------------------------------------------


def field_level_comparison(
    dump: MemoryDump,
    scan_results: dict[str, ScanResult],
    gt_info: dict[str, Any],
    classifier: FieldTypeClassifier,
    model: ProfileHMMModel | None,
) -> list[dict[str, Any]]:
    """Compare HMM state paths against ground truth field layout."""
    print(f"\n--- Phase 5: Field-level comparison ---")

    if model is None:
        print("  No task_struct model available. Skipping.")
        return []

    task_result = scan_results.get("task_struct")
    if task_result is None or not task_result.hits:
        print("  No task_struct hits for field comparison.")
        return []

    # Extract ground truth field sequence from ISF.
    isf_data = gt_info.get("isf_data", {})
    extractor = ISFExtractor()
    layouts = extractor.extract_from_dict(isf_data)
    task_layout = layouts.get("task_struct")

    if task_layout is None:
        print("  Could not extract task_struct layout from ISF.")
        return []

    gt_symbols = [rec.symbol for rec in task_layout.fields]
    gt_field_names = [rec.name for rec in task_layout.fields]

    print(f"  Ground truth: {len(gt_symbols)} fields, "
          f"{task_layout.total_size} bytes")

    results: list[dict[str, Any]] = []
    top_hits = task_result.hits[:10]

    for i, hit in enumerate(top_hits):
        # Read memory at hit location and classify.
        window_bytes = model.length * PTR_SIZE * 2
        try:
            data = dump.read_chunk(hit.phys_addr, window_bytes)
        except Exception as e:
            print(f"  Hit #{i+1}: Could not read at {hit.phys_addr:#x}: {e}")
            continue

        symbols = classifier.classify_sequence(data)
        if not symbols:
            continue

        vr = viterbi(symbols, model)

        # Count how many match-state symbols agree with ground truth.
        matches = 0
        total_compared = 0
        for step in vr.state_path:
            if step.symbol is not None and step.model_pos <= len(gt_symbols):
                total_compared += 1
                gt_idx = step.model_pos - 1
                if gt_idx < len(gt_symbols) and step.symbol == gt_symbols[gt_idx]:
                    matches += 1

        accuracy = matches / total_compared if total_compared > 0 else 0.0

        hit_result = {
            "hit_index": i + 1,
            "phys_addr": hit.phys_addr,
            "bit_score": hit.bit_score,
            "fields_compared": total_compared,
            "fields_matched": matches,
            "field_accuracy": accuracy,
        }
        results.append(hit_result)

        print(f"  Hit #{i+1} (phys={hit.phys_addr:#x}, score={hit.bit_score:.1f}): "
              f"{matches}/{total_compared} fields match ({accuracy:.1%})")

    return results


# ---------------------------------------------------------------------------
# Results serialization
# ---------------------------------------------------------------------------


def serialize_results(
    scan_results: dict[str, ScanResult],
    ground_truth: list[GroundTruthInstance],
    comparison: ComparisonResult | None,
    field_results: list[dict[str, Any]],
    phase_times: dict[str, float],
    output_path: Path,
) -> None:
    """Save detailed results to JSON."""
    output_path.parent.mkdir(parents=True, exist_ok=True)

    data: dict[str, Any] = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "phase_times": phase_times,
        "scan_results": {},
        "ground_truth": {
            "count": len(ground_truth),
            "instances": [
                {"phys_addr": f"{inst.phys_addr:#x}", "comm": inst.comm}
                for inst in ground_truth
            ],
        },
        "field_comparison": field_results,
    }

    # Serialize scan results.
    for name, result in scan_results.items():
        data["scan_results"][name] = {
            "model_length": result.model_length,
            "num_hits": len(result.hits),
            "scan_time_s": result.scan_time_s,
            "bytes_scanned": result.bytes_scanned,
            "windows_evaluated": result.windows_evaluated,
            "top_hits": [
                {
                    "phys_addr": f"{h.phys_addr:#x}",
                    "bit_score": h.bit_score,
                    "matched_positions": h.matched_positions,
                    "model_range": f"{h.model_start}-{h.model_end}",
                    "match_fraction": h.match_fraction,
                    "evalue": h.evalue,
                    "confidence": h.confidence,
                }
                for h in result.hits[:50]
            ],
        }

    # Serialize comparison results.
    if comparison is not None:
        data["comparison"] = {
            "tolerance_bytes": comparison.tolerance_bytes,
            "true_positives": comparison.true_positives,
            "false_positives": comparison.false_positives,
            "false_negatives": comparison.false_negatives,
            "precision": comparison.precision,
            "recall": comparison.recall,
            "f1": comparison.f1,
        }

    output_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    print(f"\n  Detailed results saved to {output_path}")


# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------


def print_summary(
    scan_results: dict[str, ScanResult],
    ground_truth: list[GroundTruthInstance],
    comparison: ComparisonResult | None,
    phase_times: dict[str, float],
) -> None:
    """Print final summary."""
    print("\n" + "=" * 72)
    print("VALIDATION SUMMARY")
    print("=" * 72)

    # Per-struct hit counts.
    print(f"\n{'Struct':<20} {'Hits':>6} {'Top Score':>10} {'Time (s)':>10}")
    print("-" * 50)
    for name, result in scan_results.items():
        top_score = result.hits[0].bit_score if result.hits else 0.0
        print(f"{name:<20} {len(result.hits):>6} {top_score:>10.1f} "
              f"{result.scan_time_s:>10.1f}")

    # Ground truth comparison.
    if comparison is not None:
        print(f"\nGround Truth Comparison (task_struct):")
        print(f"  Known instances:  {len(ground_truth)}")
        print(f"  True positives:   {comparison.true_positives}")
        print(f"  False positives:  {comparison.false_positives}")
        print(f"  False negatives:  {comparison.false_negatives}")
        print(f"  Precision:        {comparison.precision:.3f}")
        print(f"  Recall:           {comparison.recall:.3f}")
        print(f"  F1 Score:         {comparison.f1:.3f}")

    # Timing.
    print(f"\n{'Phase':<40} {'Time (s)':>10}")
    print("-" * 52)
    total = 0.0
    for phase, elapsed in phase_times.items():
        print(f"{phase:<40} {elapsed:>10.1f}")
        total += elapsed
    print("-" * 52)
    print(f"{'Total':<40} {total:>10.1f}")
    print("=" * 72)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def parse_args() -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Validate Profile HMM models against a real memory dump.",
    )
    parser.add_argument(
        "--dump",
        type=Path,
        required=True,
        help="Path to the memory dump (LiME, RAW, or ELF core)",
    )
    parser.add_argument(
        "--isf",
        type=Path,
        required=True,
        help="Path to the known ISF profile (ground truth)",
    )
    parser.add_argument(
        "--models",
        type=Path,
        default=Path("data/hmm_profiles"),
        help="Directory containing trained HMM models (default: data/hmm_profiles)",
    )
    parser.add_argument(
        "--scan-size",
        type=int,
        default=256,
        help="MB to scan from the kernel region (default: 256)",
    )
    parser.add_argument(
        "--structs",
        nargs="+",
        default=list(FAST_SCAN_STRUCTS),
        help=f"Struct types to scan (default: {' '.join(FAST_SCAN_STRUCTS)})",
    )
    parser.add_argument(
        "--tolerance",
        type=int,
        default=64,
        help="Address tolerance in bytes for matching hits to ground truth (default: 64)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("experiments/comparison/results/real_dump_validation.json"),
        help="Path for detailed JSON results",
    )
    return parser.parse_args()


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main() -> None:
    """Run the full validation pipeline."""
    args = parse_args()
    phase_times: dict[str, float] = {}

    print("=" * 72)
    print("Profile HMM Real Dump Validation")
    print("=" * 72)
    print(f"  Dump:       {args.dump}")
    print(f"  ISF:        {args.isf}")
    print(f"  Models:     {args.models}")
    print(f"  Scan size:  {args.scan_size} MB")
    print(f"  Structs:    {args.structs}")
    print(f"  Tolerance:  {args.tolerance} bytes")
    print(f"  Output:     {args.output}")

    # Validate inputs.
    if not args.dump.exists():
        print(f"\nERROR: Dump file not found: {args.dump}")
        sys.exit(1)
    if not args.isf.exists():
        print(f"\nERROR: ISF file not found: {args.isf}")
        sys.exit(1)
    if not args.models.is_dir():
        print(f"\nERROR: Models directory not found: {args.models}")
        sys.exit(1)

    # Phase 1: Load ground truth.
    t0 = time.monotonic()
    gt_info = load_ground_truth_isf(args.isf)
    phase_times["1. Load ground truth"] = time.monotonic() - t0

    # Load models.
    print(f"\n  Loading HMM models...")
    struct_names = tuple(args.structs)
    models = load_models(args.models, struct_names)
    if not models:
        print("\nERROR: No models loaded. Exiting.")
        sys.exit(1)

    # Set up classifier with FULL kernel VA range (not just text section).
    # On x86_64, all kernel pointers have bits 63:47 set (canonical high half).
    # The narrow kernel_text_vaddr_range only covers 0xFFFFFFFF80000000-C0000000,
    # but struct fields contain pointers to direct mapping (0xFFFF888...),
    # vmalloc, module space, etc.  Use the full range.
    KERNEL_VA_LO = 0xFFFF_8000_0000_0000
    KERNEL_VA_HI = 0xFFFF_FFFF_FFFF_FFFF
    classifier = FieldTypeClassifier(
        va_lo=KERNEL_VA_LO, va_hi=KERNEL_VA_HI, endian_prefix="<",
    )

    with MemoryDump(args.dump) as dump:
        # Phase 3 first: Find ground truth to get init_task location.
        t0 = time.monotonic()
        ground_truth = find_ground_truth(dump, gt_info)
        phase_times["3. Find ground truth"] = time.monotonic() - t0

        # Use init_task location as scan hint.
        hint_phys: int | None = None
        if ground_truth:
            hint_phys = ground_truth[0].phys_addr
            print(f"\n  Using init_task at {hint_phys:#x} as scan centre")

        # Phase 2: Scan dump around init_task.
        t0 = time.monotonic()
        scan_results = scan_dump(
            dump, models, classifier, args.scan_size, hint_phys=hint_phys,
        )
        phase_times["2. Scan dump"] = time.monotonic() - t0

        # Phase 4: Compare.
        t0 = time.monotonic()
        comparison = compare_hits_to_ground_truth(
            scan_results, ground_truth, tolerance=args.tolerance,
        )
        phase_times["4. Compare hits"] = time.monotonic() - t0

        # Phase 5: Field-level comparison.
        t0 = time.monotonic()
        task_model = models.get("task_struct")
        field_results = field_level_comparison(
            dump, scan_results, gt_info, classifier, task_model,
        )
        phase_times["5. Field comparison"] = time.monotonic() - t0

    # Save results.
    serialize_results(
        scan_results, ground_truth, comparison,
        field_results, phase_times, args.output,
    )

    # Print summary.
    print_summary(scan_results, ground_truth, comparison, phase_times)


if __name__ == "__main__":
    main()
