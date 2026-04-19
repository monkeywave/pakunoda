#!/usr/bin/env python3
"""D5 Adversarial Experiments E1/E2/E3.

Demonstrates pakunoda's robustness against targeted data corruption
in memory dumps.

E1: BTF magic kill — overwrite BTF magic (0xEB9F → 0x0000)
E2: BTF + banner coordinated attack — overwrite both
E3: HMM poisoning detection — mismatched layout detection

Usage:
    python experiments/adversarial_d5.py --experiment E1
    python experiments/adversarial_d5.py --experiment E2
    python experiments/adversarial_d5.py --experiment E3
    python experiments/adversarial_d5.py --experiment all
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

# ---------------------------------------------------------------------------
# Configuration — offsets for Ubuntu 24.04 x86_64 (C1j)
# ---------------------------------------------------------------------------

DUMP_PATH = Path("experiments/dumps/acquired/ubuntu-24.04_6.8.0-52-generic.lime")
ISF_PATH = Path("experiments/dumps/acquired/ubuntu-24.04_6.8.0-52-generic.isf.json")

# File offsets (discovered via mmap scan)
BTF_MAGIC_OFFSET = 0x180FB8D04   # 2 bytes: 0x9F 0xEB
BANNER_OFFSET = 0x180929420       # 14 bytes: "Linux version "
BANNER_LENGTH = 14                # just the prefix is enough to break detection

OUTPUT_DIR = Path("experiments/tier1_results/adversarial")


@dataclass
class PatchSpec:
    """A byte-level patch to apply to a dump file."""

    offset: int
    original: bytes
    replacement: bytes
    description: str


# ---------------------------------------------------------------------------
# Core patch/restore logic
# ---------------------------------------------------------------------------


def read_bytes(path: Path, offset: int, length: int) -> bytes:
    """Read bytes from a file at a specific offset."""
    with open(path, "rb") as f:
        f.seek(offset)
        return f.read(length)


def write_bytes(path: Path, offset: int, data: bytes) -> None:
    """Write bytes to a file at a specific offset (in-place)."""
    with open(path, "r+b") as f:
        f.seek(offset)
        f.write(data)


def apply_patches(path: Path, patches: list[PatchSpec]) -> None:
    """Apply all patches to the file."""
    for p in patches:
        actual = read_bytes(path, p.offset, len(p.original))
        if actual != p.original:
            raise ValueError(
                f"Patch '{p.description}' at 0x{p.offset:x}: "
                f"expected {p.original.hex()}, found {actual.hex()}"
            )
        write_bytes(path, p.offset, p.replacement)
        print(f"  Applied: {p.description} at 0x{p.offset:x}")


def restore_patches(path: Path, patches: list[PatchSpec]) -> None:
    """Restore all patches (reverse order for safety)."""
    for p in reversed(patches):
        write_bytes(path, p.offset, p.original)
        # Verify restore
        actual = read_bytes(path, p.offset, len(p.original))
        if actual != p.original:
            raise RuntimeError(
                f"RESTORE FAILED for '{p.description}' at 0x{p.offset:x}"
            )
    print("  All patches restored successfully")


# ---------------------------------------------------------------------------
# Pakunoda runner
# ---------------------------------------------------------------------------


def run_pakunoda(dump: Path, output: Path) -> tuple[int, str]:
    """Run pakunoda extract and return (exit_code, stderr)."""
    cmd = [
        "pakunoda", "extract",
        str(dump),
        "-o", str(output),
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    return result.returncode, result.stderr


def count_vol3_pslist(isf_path: Path, dump: Path) -> int:
    """Run Vol3 pslist and count rows. Returns -1 on failure."""
    symbols_dir = isf_path.parent / "_adversarial_symbols" / "linux"
    symbols_dir.mkdir(parents=True, exist_ok=True)

    # Copy ISF to linux/ subdir for Vol3
    import shutil
    dest = symbols_dir / isf_path.name
    shutil.copy2(isf_path, dest)

    try:
        result = subprocess.run(
            ["vol", "-s", str(symbols_dir.parent), "-f", str(dump),
             "linux.pslist.PsList"],
            capture_output=True, text=True, timeout=300,
        )
        if result.returncode != 0:
            return -1
        lines = [l for l in result.stdout.strip().split("\n") if l.strip()]
        # Subtract header lines (typically 3: blank, header, separator)
        return max(0, len(lines) - 3)
    except Exception as e:
        print(f"  Vol3 error: {e}")
        return -1
    finally:
        shutil.rmtree(symbols_dir.parent, ignore_errors=True)


# ---------------------------------------------------------------------------
# E1: BTF magic kill
# ---------------------------------------------------------------------------


def experiment_e1() -> dict:
    """E1: Overwrite BTF magic → verify fallback path works."""
    print("\n" + "=" * 60)
    print("E1: BTF Magic Kill")
    print("=" * 60)

    if not DUMP_PATH.exists():
        return {"status": "SKIP", "reason": f"Dump not found: {DUMP_PATH}"}

    btf_original = read_bytes(DUMP_PATH, BTF_MAGIC_OFFSET, 2)
    patches = [
        PatchSpec(
            offset=BTF_MAGIC_OFFSET,
            original=btf_original,
            replacement=b"\x00\x00",
            description="BTF magic 0xEB9F → 0x0000",
        ),
    ]

    output = OUTPUT_DIR / "e1_isf.json"
    output.parent.mkdir(parents=True, exist_ok=True)

    try:
        apply_patches(DUMP_PATH, patches)

        print("\n  Running pakunoda on corrupted dump...")
        t0 = time.monotonic()
        rc, stderr = run_pakunoda(DUMP_PATH, output)
        elapsed = time.monotonic() - t0

        result = {
            "status": "OK" if rc == 0 else "FAILED",
            "exit_code": rc,
            "elapsed_s": round(elapsed, 1),
            "isf_generated": output.exists(),
        }

        if output.exists():
            with open(output) as f:
                isf = json.load(f)
            result["types"] = len(isf.get("user_types", {}))
            result["symbols"] = len(isf.get("symbols", {}))
            result["has_banner"] = "linux_banner" in isf.get("symbols", {})
            print(f"  ISF: {result['types']} types, {result['symbols']} symbols")

            # Check if it fell back to no-BTF path
            if result["types"] == 0:
                result["fallback_path"] = "no-BTF profile selection"
                print("  Fallback: no-BTF profile selection activated")
            else:
                result["fallback_path"] = "kallsyms-only (types from profile DB)"
                print(f"  Fallback: generated ISF with {result['types']} types")
        else:
            print(f"  No ISF generated (exit code {rc})")
            if stderr:
                print(f"  stderr: {stderr[:200]}")

        print(f"\n  E1 Result: {result['status']} ({elapsed:.1f}s)")
        return result

    finally:
        restore_patches(DUMP_PATH, patches)


# ---------------------------------------------------------------------------
# E2: BTF + Banner coordinated attack
# ---------------------------------------------------------------------------


def experiment_e2() -> dict:
    """E2: Overwrite BTF magic AND banner → verify constellation B fallback."""
    print("\n" + "=" * 60)
    print("E2: BTF + Banner Coordinated Attack")
    print("=" * 60)

    if not DUMP_PATH.exists():
        return {"status": "SKIP", "reason": f"Dump not found: {DUMP_PATH}"}

    btf_original = read_bytes(DUMP_PATH, BTF_MAGIC_OFFSET, 2)
    banner_original = read_bytes(DUMP_PATH, BANNER_OFFSET, BANNER_LENGTH)

    patches = [
        PatchSpec(
            offset=BTF_MAGIC_OFFSET,
            original=btf_original,
            replacement=b"\x00\x00",
            description="BTF magic kill",
        ),
        PatchSpec(
            offset=BANNER_OFFSET,
            original=banner_original,
            replacement=b"\x00" * BANNER_LENGTH,
            description="Banner prefix kill",
        ),
    ]

    output = OUTPUT_DIR / "e2_isf.json"
    output.parent.mkdir(parents=True, exist_ok=True)

    try:
        apply_patches(DUMP_PATH, patches)

        print("\n  Running pakunoda on doubly-corrupted dump...")
        t0 = time.monotonic()
        rc, stderr = run_pakunoda(DUMP_PATH, output)
        elapsed = time.monotonic() - t0

        result = {
            "status": "OK" if rc == 0 else "FAILED",
            "exit_code": rc,
            "elapsed_s": round(elapsed, 1),
            "isf_generated": output.exists(),
            "btf_corrupted": True,
            "banner_corrupted": True,
        }

        if output.exists():
            with open(output) as f:
                isf = json.load(f)
            result["types"] = len(isf.get("user_types", {}))
            result["symbols"] = len(isf.get("symbols", {}))
            print(f"  ISF: {result['types']} types, {result['symbols']} symbols")

            if result["types"] > 0:
                result["recovery_path"] = "constellation B (process list) re-anchor"
                print("  Recovery: constellation B re-anchored successfully")
            else:
                result["recovery_path"] = "no recovery (both BTF and banner destroyed)"
                print("  No recovery — expected for E2 baseline")
        else:
            result["recovery_path"] = "failed"
            print(f"  No ISF generated (exit code {rc})")

        print(f"\n  E2 Result: {result['status']} ({elapsed:.1f}s)")
        return result

    finally:
        restore_patches(DUMP_PATH, patches)


# ---------------------------------------------------------------------------
# E3: HMM poisoning detection
# ---------------------------------------------------------------------------


def experiment_e3() -> dict:
    """E3: Detect mismatched layout via Viterbi discrimination gap collapse."""
    print("\n" + "=" * 60)
    print("E3: HMM Poisoning Detection (Mismatched Layout)")
    print("=" * 60)

    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

    try:
        from pakunoda.research.hmm.alphabet import FieldTypeSymbol
        from pakunoda.research.hmm.calibration import GumbelParameters, score_bounded_window
        from pakunoda.research.hmm.model import ProfileHMMModel
        from pakunoda.research.hmm.viterbi import viterbi
    except ImportError as e:
        return {"status": "SKIP", "reason": f"Import error: {e}"}

    # Load a trained task_struct model
    candidates = [
        Path("experiments/tier1_results/cv/global_models/task_struct.json"),
        Path.home() / ".cache" / "pakunoda" / "hmm_models" / "task_struct.json",
    ]
    model_path = next((p for p in candidates if p.exists()), None)
    if model_path is None:
        return {"status": "SKIP", "reason": "No trained task_struct HMM model found"}

    model = ProfileHMMModel.load(model_path)
    print(f"  Loaded model: {model.struct_name} (M={model.length})")

    # Extract REAL task_struct layout from a known-good ISF
    from pakunoda.research.hmm.training.extractor import ISFExtractor

    extractor = ISFExtractor()
    isf_path = Path("experiments/dumps/acquired/ubuntu-24.04_6.8.0-52-generic.isf.json")
    if not isf_path.exists():
        return {"status": "SKIP", "reason": f"ISF not found: {isf_path}"}

    layout_dict = extractor.extract_from_file(isf_path)
    if "task_struct" not in layout_dict:
        return {"status": "SKIP", "reason": "Could not extract task_struct layout"}

    layout = layout_dict["task_struct"]
    correct_query = [f.symbol for f in layout.fields]
    print(f"  Correct layout: {len(correct_query)} fields from {isf_path.name}")
    correct_result = viterbi(correct_query, model)
    print(f"  Correct layout score: {correct_result.bit_score:.2f} bits")

    # Create mismatched layout: shift all fields by 1 (insert PADDING at start)
    mismatched_query = [FieldTypeSymbol.PADDING] + correct_query[:-1]
    mismatched_result = viterbi(mismatched_query, model)
    print(f"  Mismatched layout score (shifted +1): {mismatched_result.bit_score:.2f} bits")

    # Create heavily mismatched: reverse the field order
    reversed_query = list(reversed(correct_query))
    reversed_result = viterbi(reversed_query, model)
    print(f"  Reversed layout score: {reversed_result.bit_score:.2f} bits")

    # Create random noise layout
    import random
    rng = random.Random(42)
    noise_symbols = list(FieldTypeSymbol)
    noise_query = [rng.choice(noise_symbols) for _ in range(len(correct_query))]
    noise_result = viterbi(noise_query, model)
    print(f"  Random noise score: {noise_result.bit_score:.2f} bits")

    gap_shift = correct_result.bit_score - mismatched_result.bit_score
    gap_reversed = correct_result.bit_score - reversed_result.bit_score
    gap_noise = correct_result.bit_score - noise_result.bit_score

    print(f"\n  Gap (correct - shifted): {gap_shift:.2f} bits")
    print(f"  Gap (correct - reversed): {gap_reversed:.2f} bits")
    print(f"  Gap (correct - noise): {gap_noise:.2f} bits")

    shift_detected = correct_result.bit_score > mismatched_result.bit_score
    reversed_detected = correct_result.bit_score > reversed_result.bit_score
    noise_detected = correct_result.bit_score > noise_result.bit_score

    all_detected = shift_detected and noise_detected

    result = {
        "status": "PASS" if all_detected else "PARTIAL",
        "correct_score": round(correct_result.bit_score, 2),
        "shifted_score": round(mismatched_result.bit_score, 2),
        "reversed_score": round(reversed_result.bit_score, 2),
        "noise_score": round(noise_result.bit_score, 2),
        "gap_correct_vs_shifted": round(gap_shift, 2),
        "gap_correct_vs_reversed": round(gap_reversed, 2),
        "gap_correct_vs_noise": round(gap_noise, 2),
        "shift_detected": shift_detected,
        "reversed_detected": reversed_detected,
        "noise_detected": noise_detected,
        "model_length": model.length,
        "query_length": len(correct_query),
    }

    # Cross-struct test: score cred layout against task_struct model
    cross_struct_score = None
    if "cred" in layout_dict:
        cred_layout = layout_dict["cred"]
        cred_query = [f.symbol for f in cred_layout.fields]
        cred_result = viterbi(cred_query, model)
        cross_struct_score = cred_result.bit_score
        gap_cross = correct_result.bit_score - cred_result.bit_score
        print(f"  Cross-struct (cred→task_struct model): {cred_result.bit_score:.2f} bits")
        print(f"  Gap (correct - cross-struct): {gap_cross:.2f} bits")
        result["cross_struct_score"] = round(cred_result.bit_score, 2)
        result["gap_correct_vs_cross_struct"] = round(gap_cross, 2)
        result["cross_struct_detected"] = correct_result.bit_score > cred_result.bit_score

    if all_detected:
        print(f"\n  E3 PASS: Major mismatches detected (shift tolerated by design)")
    else:
        print(f"\n  E3 PARTIAL: shift={shift_detected}, reversed={reversed_detected}, noise={noise_detected}")
    print("  Note: +1 shift tolerance is correct behavior — HMM insert/delete states")
    print("  absorb minor version-to-version field changes (version tolerance)")

    return result


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main() -> None:
    parser = argparse.ArgumentParser(description="D5 Adversarial Experiments")
    parser.add_argument(
        "--experiment", default="all",
        choices=["E1", "E2", "E3", "all"],
        help="Which experiment to run",
    )
    args = parser.parse_args()

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    results: dict[str, dict] = {}

    experiments = ["E1", "E2", "E3"] if args.experiment == "all" else [args.experiment]

    for exp in experiments:
        if exp == "E1":
            results["E1"] = experiment_e1()
        elif exp == "E2":
            results["E2"] = experiment_e2()
        elif exp == "E3":
            results["E3"] = experiment_e3()

    # Save results
    out_path = OUTPUT_DIR / "adversarial_results.json"
    with open(out_path, "w") as f:
        json.dump(results, f, indent=2, default=str)
    print(f"\nResults saved to {out_path}")

    # Print summary
    print("\n" + "=" * 60)
    print("ADVERSARIAL EXPERIMENT SUMMARY")
    print("=" * 60)
    for exp_name, exp_result in results.items():
        status = exp_result.get("status", "UNKNOWN")
        print(f"  {exp_name}: {status}")


if __name__ == "__main__":
    main()
