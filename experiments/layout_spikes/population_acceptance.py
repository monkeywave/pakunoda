"""Step 1.5 acceptance: the population rules against ground truth, read-only.

Runs `recover_population_layout` on a no-BTF x86_64 image with the anchor
leg *isolated*: the ground-truth offsets of ``tasks``/``comm``/``group_leader``/
``real_parent``/``parent``/``real_cred``/``cred`` are fed in as the ``anchors``
input, so a wrong pin here is the population rules' own. Every claim is then
compared to ground truth; the acceptance bar is ``pid``/``tgid``/``mm``/
``active_mm``/``flags``/``cred.uid`` exact and zero false pins.

Kallsyms comes from ``KallsymsScanner`` (cached as JSON next to this script
under ``cache/``), ``init_task`` is placed physically by
``find_init_task_blind`` with the ground-truth ``comm`` offset (falling back to
the banner delta validated by ``swapper/0``), and memory is read through
Tier A (`image_reads_for`) then Tier B (`walker_reads_for`).

Usage::

    python experiments/layout_spikes/population_acceptance.py <dump> \
        --gt <module.dwarf | *.isf.json> [--arch x86_64] [--cache <kallsyms.json>]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

from pakunoda.arch.base import ArchDefinition  # noqa: E402
from pakunoda.arch.registry import get_arch  # noqa: E402
from pakunoda.config import PakunodaConfig  # noqa: E402
from pakunoda.core.layout_claims import LayoutClaim  # noqa: E402
from pakunoda.core.memory_dump import MemoryDump  # noqa: E402
from pakunoda.init_task import TaskStructLayout, find_init_task_blind  # noqa: E402
from pakunoda.profile_probe import max_physical_address  # noqa: E402
from pakunoda.recovery.layout.population import recover_population_layout  # noqa: E402
from pakunoda.recovery.layout.reads import image_reads_for, walker_reads_for  # noqa: E402
from pakunoda.scanners.base import ScanRegion  # noqa: E402
from pakunoda.scanners.kallsyms_scanner import KallsymsScanner  # noqa: E402

ANCHOR_MEMBERS = ("tasks", "comm", "group_leader", "real_parent", "parent", "real_cred", "cred")
ACCEPTANCE = (("task_struct", "pid"), ("task_struct", "tgid"), ("task_struct", "mm"),
              ("task_struct", "active_mm"), ("task_struct", "flags"), ("cred", "uid"))
CACHE_DIR = Path(__file__).resolve().parent / "cache"


# --------------------------------------------------------------------------
# kallsyms
# --------------------------------------------------------------------------

def scan_kallsyms(dump_path: Path, arch: ArchDefinition, cache: Path) -> dict[str, Any]:
    if cache.exists():
        return json.loads(cache.read_text())
    t0 = time.time()
    with MemoryDump(dump_path) as dump:
        results = KallsymsScanner().scan(dump, arch, PakunodaConfig())
    best = max(results, key=lambda r: r.confidence)
    out = {
        "elapsed_s": round(time.time() - t0, 1),
        "confidence": best.confidence,
        "symbols": best.metadata.get("symbols") or {},
    }
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text(json.dumps(out))
    return out


# --------------------------------------------------------------------------
# ground truth
# --------------------------------------------------------------------------

def _flatten(isf: dict[str, Any], fields: dict[str, Any], base: int = 0) -> dict[str, int]:
    out: dict[str, int] = {}
    for name, field in fields.items():
        kind = field["type"].get("kind")
        if field.get("anonymous") and kind in ("struct", "union"):
            out.update(_flatten(isf, isf["user_types"][field["type"]["name"]]["fields"],
                                base + field["offset"]))
        else:
            out[name] = base + field["offset"]
    return out


def load_gt(path: Path) -> dict[str, dict[str, int]]:
    """``{struct: {member: offset}}`` for task_struct and cred."""
    wanted = ("task_struct", "cred")
    if path.suffix == ".json":
        isf = json.loads(path.read_text())
        return {n: _flatten(isf, isf["user_types"][n]["fields"]) for n in wanted}
    from pakunoda.recovery.dwarfdump_profile import load_dwarfdump, struct_layout
    prof = load_dwarfdump(path)
    return {n: dict(struct_layout(prof, n)[1]) for n in wanted}


# --------------------------------------------------------------------------
# init_task placement
# --------------------------------------------------------------------------

def banner_delta_init_task(dump: MemoryDump, syms: dict[str, int]) -> int | None:
    """``init_task`` physical from the banner delta that reads swapper/0 inside it."""
    region = [ScanRegion(start=0, end=max_physical_address(dump), alignment=1, description="b")]
    for phys in dump.scan_pattern(b"Linux version ", region, max_results=64):
        if not re.match(rb"[0-9]\.[0-9]", dump.read(phys + 14, 4)):
            continue
        candidate = syms["init_task"] - (syms["linux_banner"] - phys)
        try:
            blob = dump.read(candidate, 16 * 1024)
        except Exception:  # noqa: BLE001
            continue
        if b"swapper/0\x00" in blob:
            return candidate
    return None


def place_init_task(dump: MemoryDump, arch: ArchDefinition, syms: dict[str, int],
                    gt_task: dict[str, int]) -> tuple[int, str]:
    """``init_task``'s physical address: the first candidate Tier A's banner check accepts.

    `find_init_task_blind` can settle on a decoy ``swapper/0`` (CentOS 7 1062
    carries one, and its A12 tie-break has no kallsyms anchor here), which the
    Tier A self-test then rejects; the banner delta is the fallback.
    """
    layout = TaskStructLayout(comm_offset=gt_task["comm"], pid_offset=gt_task["pid"],
                              tasks_offset=gt_task["tasks"])
    candidates = (
        (find_init_task_blind(dump, arch, dict(syms), layout=layout), "find_init_task_blind"),
        (banner_delta_init_task(dump, syms), "banner delta"),
    )
    for phys, how in candidates:
        if phys is not None and image_reads_for(dump, arch, syms, phys)[1].accepted:
            return phys, how
    raise SystemExit("init_task could not be placed: " + ", ".join(
        f"{how} -> {phys if phys is None else hex(phys)}" for phys, how in candidates))


# --------------------------------------------------------------------------
# report
# --------------------------------------------------------------------------

def gt_offset(gt: dict[str, dict[str, int]], claim: LayoutClaim) -> int | None:
    return gt.get(claim.struct, {}).get(claim.member or "")


def report(claims: tuple[LayoutClaim, ...], refusals: tuple[str, ...],
           gt: dict[str, dict[str, int]]) -> bool:
    print(f"\n  {'member':24} {'GT':>7} {'claim':>7}  {'tier':11} {'wit':>5}  verdict")
    false_pins = 0
    by_key = {(c.struct, c.member): c for c in claims}
    for claim in claims:
        expected = gt_offset(gt, claim)
        exact = expected == claim.offset
        false_pins += not exact
        verdict = "exact" if exact else f"WRONG (gt {expected})"
        print(f"  {claim.describe():24} {expected if expected is not None else '-':>7} "
              f"{claim.offset:>7}  {claim.tier.value:11} {claim.witnesses:>5}  {verdict}")
        print(f"      {claim.evidence[0]}")
    missing = [f"{s}.{m}" for s, m in ACCEPTANCE if (s, m) not in by_key]
    for refusal in refusals:
        print(f"  refusal: {refusal}")
    ok = not false_pins and not missing
    print(f"\n  acceptance: {'PASS' if ok else 'FAIL'} -- false pins {false_pins}, "
          f"missing {missing or 'none'}")
    return ok


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("dump", type=Path)
    ap.add_argument("--gt", type=Path, required=True)
    ap.add_argument("--arch", default="x86_64")
    ap.add_argument("--cache", type=Path)
    args = ap.parse_args()
    arch = get_arch(args.arch)
    assert arch is not None
    cache = args.cache or CACHE_DIR / f"{args.dump.stem}.kallsyms.json"
    ks = scan_kallsyms(args.dump, arch, cache)
    syms = {k: int(v) for k, v in ks["symbols"].items()}
    print(f"kallsyms: {len(syms)} symbols, confidence {ks['confidence']}, scan {ks['elapsed_s']}s")
    gt = load_gt(args.gt)
    anchors = {("task_struct", m): gt["task_struct"][m] for m in ANCHOR_MEMBERS}
    print("anchors (GT): " + ", ".join(f"{m}={o:#x}" for (_, m), o in anchors.items()))

    with MemoryDump(args.dump) as dump:
        t0 = time.time()
        init_task_phys, how = place_init_task(dump, arch, syms, gt["task_struct"])
        print(f"init_task phys {init_task_phys:#x} ({how}, {time.time() - t0:.1f}s)")
        image, a_report = image_reads_for(dump, arch, syms, init_task_phys)
        print(f"Tier A: {a_report}")
        if image is None:
            return 2
        walker, b_report = walker_reads_for(image, syms, init_task_phys)
        print(f"Tier B: {b_report}")
        if walker is None:
            return 2
        t1 = time.time()
        claims, refusals = recover_population_layout(
            reads=walker, arch=arch, symbols=syms, anchors=anchors)
        elapsed = time.time() - t1
        ring = next((c.witnesses for c in claims if c.member == "pid"), None)
        print(f"solver: {elapsed:.2f}s, {len(claims)} claims, {len(refusals)} refusals, "
              f"ring witnesses {ring}")
        ok = report(claims, refusals, gt)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
