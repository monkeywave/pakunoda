"""Step 1.3 acceptance: `recover_static_anchors` against ground truth on real no-BTF images.

Read-only. Kallsyms and the image delta come from `anchor_spike` (same
scanner, same banner-validated delta, same cached JSON); memory is read
through the real `ImageReads` (Tier A) and, when its self-test passes,
`WalkerReads` (Tier B, which the live-list and ``kthreadd`` checks need).
Ground truth (``module.dwarf`` or a dwarf2json ISF) is used only to *score*
the claims, never to find anything.

Every EXACT or ORDINAL claim must equal the ground-truth offset; one that
does not is a false pin and fails the run. BOUND claims must not be smaller
than the true size.

Usage::

    python experiments/layout_spikes/anchor_acceptance.py --cache-dir <dir> [--only <id>]
    python experiments/layout_spikes/anchor_acceptance.py --dump <path> --gt <path> --cache <json>
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))
sys.path.insert(0, str(HERE))

from anchor_spike import pick_delta, scan_kallsyms  # noqa: E402

from pakunoda.arch.registry import get_arch  # noqa: E402
from pakunoda.core.layout_claims import LayoutClaim, LayoutTier  # noqa: E402
from pakunoda.core.memory_dump import MemoryDump  # noqa: E402
from pakunoda.recovery.layout.anchors import recover_static_anchors  # noqa: E402
from pakunoda.recovery.layout.reads import image_reads_for, walker_reads_for  # noqa: E402
from pakunoda.recovery.module_symbols import WordReads  # noqa: E402

DUMPS = REPO_ROOT.parent / "pakunoda_spielwiese" / "dumps"

#: id -> (dump, ground truth, cache file name)
CORPUS: dict[str, tuple[Path, Path, str]] = {
    "centos7_3.10.0-1062": (
        DUMPS / "centos7_x86_64_3_10_0-1062_el7" / "dump.mem",
        DUMPS / "centos7_x86_64_3_10_0-1062_el7" / "module.dwarf",
        "centos7_ks.json",
    ),
    "centos7_3.10.0-1160": (
        DUMPS / "centos7_x86_64_3_10_0-1160_el7" / "centos-7_3.10.0-1160.el7.lime",
        DUMPS / "centos7_x86_64_3_10_0-1160_el7" / "centos-7_3.10.0-1160.el7.gt.isf.json",
        "centos7_1160_ks.json",
    ),
    "debian10_4.19.0-27": (
        DUMPS / "debian10_x86_64_4_19_0-27-cloud-amd64" / "debian-10_4.19.0-27-amd64.lime",
        DUMPS / "debian10_x86_64_4_19_0-27-cloud-amd64" / "debian-10_4.19.0-27-amd64.gt.isf.json",
        "debian10_ks.json",
    ),
    "ubuntu1804_4.15.0-213": (
        DUMPS / "ubuntu1804_x86_64_4_15_0-212-generic" / "ubuntu-18.04_4.15.0-213-generic.lime",
        DUMPS / "ubuntu1804_x86_64_4_15_0-212-generic" / "ubuntu-18.04_4.15.0-213-generic.gt.isf.json",
        "ubuntu1804_ks.json",
    ),
}

STRUCTS = ["task_struct", "mm_struct", "nsproxy", "cred", "pid", "files_struct", "fdtable"]


# --------------------------------------------------------------------------
# ground truth
# --------------------------------------------------------------------------

def _flatten(isf: dict[str, Any], fields: dict[str, Any], base: int = 0) -> dict[str, int]:
    out: dict[str, int] = {}
    for member, info in fields.items():
        kind = info["type"].get("kind")
        if info.get("anonymous") and kind in ("struct", "union"):
            out.update(_flatten(isf, isf["user_types"][info["type"]["name"]]["fields"], base + info["offset"]))
        else:
            out[member] = base + info["offset"]
    return out


def load_gt(path: Path) -> dict[str, tuple[int | None, dict[str, int]]]:
    if path.suffix == ".json":
        isf = json.loads(path.read_text())
        return {
            name: (t["size"], _flatten(isf, t["fields"]))
            for name in STRUCTS if (t := isf["user_types"].get(name))
        }
    from pakunoda.recovery.dwarfdump_profile import load_dwarfdump, struct_layout
    profile = load_dwarfdump(path)
    out = {}
    for name in STRUCTS:
        size, members = struct_layout(profile, name)
        if size is not None or members:
            out[name] = (size, dict(members))
    return out


# --------------------------------------------------------------------------
# scoring
# --------------------------------------------------------------------------

@dataclass
class Score:
    exact: int = 0
    ordinal: int = 0
    bound: int = 0
    false_pins: list[str] = None  # type: ignore[assignment]
    unscored: list[str] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        self.false_pins, self.unscored = [], []


def score_claim(claim: LayoutClaim, gt: dict[str, tuple[int | None, dict[str, int]]], score: Score) -> str:
    size, members = gt.get(claim.struct, (None, {}))
    if claim.is_size_claim:
        score.bound += 1
        if size is not None and claim.width is not None and claim.width < size:
            score.false_pins.append(f"sizeof({claim.struct}) bound {claim.width} < GT {size}")
            return f"{claim.width:#x} FALSE (GT {size:#x})"
        return f"<= {claim.width:#x} ok (GT {size})"
    truth = members.get(claim.member or "")
    if truth is None:
        score.unscored.append(claim.describe())
        return "GT has no such member"
    if claim.tier is LayoutTier.EXACT:
        score.exact += 1
    else:
        score.ordinal += 1
    if truth == claim.offset:
        return "ok"
    score.false_pins.append(f"{claim.describe()} claimed {claim.offset:#x}, GT {truth:#x}")
    return f"FALSE (GT {truth:#x})"


# --------------------------------------------------------------------------
# one dump
# --------------------------------------------------------------------------

def kernel_version_from_banner(reads: WordReads, syms: dict[str, int]) -> str | None:
    raw = reads.raw(syms["linux_banner"], 128) if "linux_banner" in syms else None
    match = re.match(rb"Linux version (\S+)", raw or b"")
    return match.group(1).decode(errors="replace") if match else None


def run_dump(label: str, dump_path: Path, gt_path: Path, cache: Path) -> Score:
    print(f"\n=== {label}: {dump_path.name} ===")
    ks = scan_kallsyms(dump_path, cache)
    syms = {k: int(v) for k, v in ks["symbols"].items()}
    print(f"kallsyms: {len(syms)} symbols, confidence {ks['confidence']}")
    gt = load_gt(gt_path)
    arch = get_arch("x86_64")
    assert arch is not None
    with MemoryDump(dump_path) as dump:
        delta, _ = pick_delta(dump, syms)
        image, image_report = image_reads_for(dump, arch, syms, syms["init_task"] - delta)
        print(f"ImageReads: delta={image_report.va_pa_delta:#x} banner={image_report.banner.name} "
              f"accepted={image_report.accepted}")
        if image is None:
            raise SystemExit("Tier A refused")
        walker, walker_report = walker_reads_for(image, syms, syms["init_task"] - delta)
        print(f"WalkerReads: dtb={walker_report.dtb_symbol} self_test={walker_report.self_test.name}")
        reads: WordReads = walker or image
        version = kernel_version_from_banner(image, syms)
        print(f"kernel version from banner: {version}")
        t0 = time.time()
        claims, refusals = recover_static_anchors(
            reads=reads, arch=arch, symbols=syms, kernel_version=version
        )
        elapsed = time.time() - t0
    return report(claims, refusals, gt, elapsed)


def report(claims: tuple[LayoutClaim, ...], refusals: tuple[str, ...],
           gt: dict[str, tuple[int | None, dict[str, int]]], elapsed: float) -> Score:
    score = Score()
    print(f"\n  {'claim':34} {'tier':8} {'offset':>8} {'GT':>8}  verdict   evidence")
    for claim in claims:
        verdict = score_claim(claim, gt, score)
        truth = gt.get(claim.struct, (None, {}))[1].get(claim.member or "")
        offset = "-" if claim.offset is None else f"{claim.offset:#x}"
        truth_s = "-" if truth is None else f"{truth:#x}"
        print(f"  {claim.describe():34} {claim.tier.value:8} {offset:>8} {truth_s:>8}  "
              f"{verdict:9} {claim.evidence[0]} [w={claim.witnesses}]")
    print(f"\n  refusals ({len(refusals)}):")
    for refusal in refusals:
        print(f"    {refusal}")
    pinned = sorted(c.describe() for c in claims if not c.is_size_claim)
    print(f"\n  pinned ({len(pinned)}): {' '.join(pinned)}")
    print(f"  counts: exact={score.exact} ordinal={score.ordinal} bound={score.bound} "
          f"refused={len(refusals)} unscored={len(score.unscored)} false_pins={len(score.false_pins)} "
          f"solve={elapsed:.2f}s")
    for false in score.false_pins:
        print(f"  FALSE PIN: {false}")
    return score


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache-dir", type=Path, default=HERE)
    ap.add_argument("--only", action="append", default=[])
    ap.add_argument("--dump", type=Path)
    ap.add_argument("--gt", type=Path)
    ap.add_argument("--cache", type=Path)
    args = ap.parse_args()
    if args.dump:
        return 1 if run_dump(args.dump.stem, args.dump, args.gt, args.cache).false_pins else 0
    total_false = 0
    summary = []
    for label, (dump, gt, cache_name) in CORPUS.items():
        if args.only and label not in args.only:
            continue
        score = run_dump(label, dump, gt, args.cache_dir / cache_name)
        total_false += len(score.false_pins)
        summary.append((label, score))
    print("\n=== summary ===")
    for label, score in summary:
        print(f"  {label:24} exact={score.exact:3} ordinal={score.ordinal:3} bound={score.bound} "
              f"false_pins={len(score.false_pins)}")
    print(f"  total false pins: {total_false}")
    return 1 if total_false else 0


if __name__ == "__main__":
    raise SystemExit(main())
