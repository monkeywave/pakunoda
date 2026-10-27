#!/usr/bin/env python3
"""BTF-ablation scorer for the no-BTF layout leg (plan step 1.8).

For every selected corpus dump the pipeline runs with ``--no-btf --no-donor``,
so the layout leg (``Pipeline._try_layout_types``, metadata key
``layout_types``) is the only type source. Its claims are then scored one by
one against the dump's ground-truth ISF -- the dwarf2json profile beside the
dump, or a BTF-built one where that is all the corpus has -- and the emitted
profile is handed to the right Volatility 3 checkout for ``pslist``/``pstree``
row parity against the same ground truth.

Scoring vocabulary, per ``(struct, member)``:

``exact``
    claimed offset equals the ground truth.
``off_by``
    claimed and wrong -- recorded with both offsets and the delta. Every
    ``off_by`` on a member claim is also a ``false_pin``: the leg pins, it
    does not estimate, so a wrong pin is the defect this harness exists to
    count. A size claim at the BOUND tier is an upper bound and is a false pin
    only when the true size exceeds it.
``missing``
    in the pslist/pstree contract (`core.vol3_contract.PLUGIN_CONTRACTS`) but
    not claimed by the leg.
``false_pin``
    the number that must be 0 across the sweep.

Mirrors ``score_kallsyms_leg.py`` in spirit (one leg, measured in isolation,
JSON per run) and borrows the corpus conventions of ``run_plugin_coverage.py``
(``<corpus>/<id>/metadata.json``, ``*.gt.isf.json``). One JSON per dump lands
under ``experiments/layout_eval/<dump_id>/merged.json``; ``aggregate.py`` in
the same directory turns them into ``summary.md`` and ``summary.tex``.

Usage::

    python experiments/score_layout_leg.py --list
    python experiments/score_layout_leg.py --only centos7_x86_64_3_10_0-1062_el7 \\
        --gt /path/to/centos1062.gt.isf.json
    python experiments/score_layout_leg.py --no-btf-only --limit 4
    python experiments/score_layout_leg.py --btf-only --time-budget 5400
    python experiments/score_layout_leg.py --only centos7_x86_64_3_10_0-1062_el7 --with-donor
    python experiments/score_layout_leg.py --no-layout-leg --with-donor --limit 2
    python experiments/score_layout_leg.py --only windows_x86_64_negative-control --no-vol3

``--with-donor`` lets the donor rung run after the layout leg, ``--no-layout-leg``
switches the leg off; both are recorded in ``run.json``'s ``harness`` block and
``merged.json`` says which leg produced the profile (``profile_leg``). The
negative control in `SKIP_IDS` is scored only when ``--only`` names it.

Runs are resumable: a dump whose ``run.json`` already exists is scored from it
unless ``--rerun`` is given, and Volatility rows for the ground truth are
cached per dump.
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from _shared import (
    ARM64_VOL3_PATH,
    REPO_ROOT,
    X86_64_VOL3_PATH,
    git_commit,
    sanitize_path,
    utc_timestamp,
    vol3_location_args,
)

sys.path.insert(0, str(REPO_ROOT / "src"))
from pakunoda.core.isf_flatten import flatten_isf_fields  # noqa: E402
from pakunoda.core.vol3_contract import PLUGIN_CONTRACTS  # noqa: E402
from pakunoda.pipeline_stages.keys import (  # noqa: E402
    DONOR_RELEASE_KEY,
    LAYOUT_TYPES_KEY,
    VMCOREINFO_TYPES_PROVENANCE_KEY,
    WS8_RECOVERY_KEY,
)
from pakunoda.pipeline_stages.layout_leg import is_allocation_stride  # noqa: E402
from pakunoda.profile_selector import PROFILE_SELECTION_TIER_KEY  # noqa: E402

DEFAULT_CORPUS = REPO_ROOT.parent / "pakunoda_spielwiese" / "dumps"
DEFAULT_OUT = REPO_ROOT / "experiments" / "layout_eval"

#: The plugins whose contracts define "missing" here.
CONTRACT_PLUGINS = ("linux.pslist.PsList", "linux.pstree.PsTree")

#: Tiers in the order the summary prints them.
TIERS = ("exact", "ordinal", "population", "bound")
#: The verdicts that count as verified in a per-tier cell (as `aggregate.tier_cell`).
VERIFIED_VERDICTS = ("exact", "bound_holds", "stride_holds")

#: Preference order for a dump's ground truth, by ``metadata.json`` kind.
GT_KIND_PREFERENCE = ("isf_dwarf2json", "isf_pakunoda")

#: Corpus entries that are not Linux or carry no usable kernel at all. Skipped
#: by discovery unless named explicitly in ``--only`` (negative control).
SKIP_IDS = frozenset({"windows_x86_64_negative-control"})

#: The two opt-in harness flags: ``run.json["harness"]`` field name (also the
#: argparse dest and the ``**flags`` keyword) -> worker argv token, appended
#: after the positionals.
WORKER_FLAGS = {"with_donor": "--with-donor", "no_layout_leg": "--no-layout-leg"}

#: A Volatility data row: an optional pstree indent, then an address column.
VOL3_ROW = re.compile(r"^(\*+ )?0x[0-9a-fA-F]+\s")

DUMP_SUFFIXES = (".lime", ".elf", ".vmem", ".mem", ".raw", ".img")


# ---------------------------------------------------------------------------
# Corpus discovery
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DumpEntry:
    """One corpus dump, its metadata and the ground truth chosen for it."""

    dump_id: str
    dump: Path
    arch: str
    kernel: str
    btf: bool | None
    gt: Path | None
    gt_kind: str | None
    metadata: dict[str, Any] = field(default_factory=dict, compare=False)


def _ground_truth_for(directory: Path, metadata: dict[str, Any]) -> tuple[Path | None, str | None]:
    """The preferred ground-truth ISF named by ``metadata.json``, or a ``*.gt.isf.json``."""
    entries = metadata.get("ground_truth") or []
    for kind in GT_KIND_PREFERENCE:
        for entry in entries:
            if entry.get("kind") == kind and (directory / entry["filename"]).exists():
                return directory / entry["filename"], kind
    for candidate in sorted(directory.glob("*.gt.isf.json")):
        return candidate, "isf_dwarf2json"
    return None, None


def load_entry(directory: Path) -> DumpEntry | None:
    """A `DumpEntry` for a corpus directory carrying ``metadata.json``, else None."""
    meta_path = directory / "metadata.json"
    if not meta_path.exists():
        return None
    metadata = json.loads(meta_path.read_text(encoding="utf-8"))
    dump = directory / metadata["dump"]["filename"]
    if not dump.exists():
        return None
    gt, gt_kind = _ground_truth_for(directory, metadata)
    return DumpEntry(
        dump_id=metadata.get("id", directory.name),
        dump=dump,
        arch=metadata.get("architecture", "unknown"),
        kernel=metadata.get("kernel", {}).get("release") or "unknown",
        btf=metadata.get("features", {}).get("btf"),
        gt=gt,
        gt_kind=gt_kind,
        metadata=metadata,
    )


def discover(corpus: Path, include: frozenset[str] = frozenset()) -> list[DumpEntry]:
    """Every scoreable corpus dump, in directory order.

    *include* names `SKIP_IDS` entries to load anyway -- the ids ``--only``
    spelled out, so a negative control is scored only on explicit request.
    """
    entries = []
    for directory in sorted(p for p in corpus.iterdir() if p.is_dir()):
        if directory.name in SKIP_IDS and directory.name not in include:
            continue
        entry = load_entry(directory)
        if entry is not None:
            entries.append(entry)
    return entries


def adhoc_entry(dump: Path, gt: Path | None, arch: str, dump_id: str | None) -> DumpEntry:
    """A `DumpEntry` for a dump outside the corpus (``--dump``)."""
    return DumpEntry(
        dump_id=dump_id or dump.stem,
        dump=dump,
        arch=arch,
        kernel="unknown",
        btf=None,
        gt=gt,
        gt_kind="explicit" if gt else None,
    )


# ---------------------------------------------------------------------------
# Running the pipeline
# ---------------------------------------------------------------------------


def worker_command(entry: DumpEntry, out_dir: Path, timeout: float, **flags: bool) -> list[str]:
    """Spawn this script as an in-process pipeline worker (memory-isolated, killable).

    The CLI's ``--json`` failure payload drops ``metadata`` and ``timings``,
    which on a decline is exactly the record this harness scores; the worker
    runs `Pipeline.run` itself and writes the full result either way. The
    `WORKER_FLAGS` that are set follow the positionals so older invocations
    parse unchanged.
    """
    script = str(Path(__file__).resolve())
    positionals = [str(entry.dump), entry.arch, str(out_dir), str(timeout)]
    tokens = [tok for name, tok in WORKER_FLAGS.items() if flags.get(name)]
    return [sys.executable, script, "--worker", *positionals, *tokens]


def _run_worker(cmd: list[str], out_dir: Path, timeout: float) -> tuple[int, str]:
    """Run the worker, write its stderr to ``run.log`` and return ``(exit_code, stderr)``."""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 120, check=False)
        stderr, code = proc.stderr, proc.returncode
    except subprocess.TimeoutExpired as exc:
        stderr, code = f"harness timeout after {timeout + 120}s\n{exc.stderr or ''}", -1
    (out_dir / "run.log").write_text(stderr if isinstance(stderr, str) else stderr.decode(), encoding="utf-8")
    return code, stderr


def run_pipeline(entry: DumpEntry, out_dir: Path, timeout: float, **flags: bool) -> dict[str, Any]:
    """Run the pipeline in a worker subprocess and return its ``run.json`` payload.

    ``run.log`` is the worker's stderr. A worker that wrote no ``run.json``
    (crash, timeout) yields a payload with ``harness_error``. The ``harness``
    block records the `WORKER_FLAGS` so the run's provenance is self-contained.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    run_json = out_dir / "run.json"
    if run_json.exists():
        run_json.unlink()
    cmd = worker_command(entry, out_dir, timeout, **flags)
    started = time.monotonic()
    code, stderr = _run_worker(cmd, out_dir, timeout)
    wall = time.monotonic() - started
    payload = _load_json(run_json) or {"harness_error": f"worker wrote no run.json (exit {code})", "stderr_tail": str(stderr)[-2000:]}
    command = [sanitize_path(c) for c in cmd]
    payload["harness"] = {"exit_code": code, "wall_s": round(wall, 2), "command": command, **flags}
    run_json.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    return payload


def _worker_config(arch: str, timeout: float, **flags: bool) -> Any:
    """BTF always ablated; the donor rung and layout leg follow the `WORKER_FLAGS`."""
    from pakunoda.config import PakunodaConfig

    return PakunodaConfig(arch=arch if arch in ("x86_64", "aarch64", "x86_32") else "auto",
                          skip_btf=True, skip_donor=not flags.get("with_donor"),
                          layout_leg=not flags.get("no_layout_leg"), scan_timeout_seconds=timeout)


def worker_main(dump: Path, arch: str, out_dir: Path, timeout: float, **flags: bool) -> int:
    """In-process pipeline run; writes ``ours.isf.json`` (if emitted) and ``run.json``.

    ``with_donor`` lets the donor rung run after the layout leg;
    ``no_layout_leg`` switches the layout leg off entirely (`WORKER_FLAGS`).
    """
    from pakunoda.cli import (
        _blocking_verdict,
        _echo_progress,
        _extract_payload,
        _setup_logging,
        _write_isf,
    )
    from pakunoda.pipeline import Pipeline

    _setup_logging(verbose=False)
    config = _worker_config(arch, timeout, **flags)
    result = Pipeline().run(dump, config, progress=_echo_progress)
    if result.isf_json is None:
        payload: dict[str, Any] = {
            "success": False, "output_path": None, "unusable_reason": "no profile emitted",
            "kernel_version": result.kernel_version, "architecture": result.measured_arch,
            "timed_out": result.timed_out, "errors": result.errors, "warnings": result.warnings,
            "timings": {k: round(v, 3) for k, v in result.timings.items()}, "metadata": result.metadata,
        }
    else:
        final_path = _write_isf(result.isf_json, out_dir / "ours.isf.json", config.output_indent)
        payload = dict(_extract_payload(result, final_path, blocker=_blocking_verdict(result.loadability)))
    (out_dir / "run.json").write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    return 0


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------


def contract_members() -> dict[str, dict[str, set[str]]]:
    """``{plugin: {struct: {member, ...}}}`` for the Stage-1 plugins."""
    out: dict[str, dict[str, set[str]]] = {}
    for plugin in CONTRACT_PLUGINS:
        per_struct: dict[str, set[str]] = {}
        for type_req in PLUGIN_CONTRACTS[plugin].types:
            struct = type_req.alternatives[0]
            for member in type_req.members:
                per_struct.setdefault(struct, set()).update(member.alternatives)
        out[plugin] = per_struct
    return out


def gt_layout(gt_isf: dict[str, Any], structs: set[str]) -> dict[str, dict[str, Any]]:
    """Flattened member offsets and sizes for *structs* from the ground-truth ISF."""
    user_types = gt_isf.get("user_types", {})
    layout: dict[str, dict[str, Any]] = {}
    for struct in structs:
        fields = flatten_isf_fields(user_types, struct)
        size = user_types.get(struct, {}).get("size") if isinstance(user_types.get(struct), dict) else None
        layout[struct] = {
            "size": size,
            "members": {name: (m.get("offset"), _width_of(m, gt_isf)) for name, m in fields.items()},
        }
    return layout


def _width_of(member: dict[str, Any], isf: dict[str, Any]) -> int | None:
    """The byte width of a member's type where the ISF states it (base, struct, pointer)."""
    descriptor = member.get("type", {})
    kind = descriptor.get("kind")
    if kind == "pointer":
        return isf.get("base_types", {}).get("pointer", {}).get("size")
    section = {"base": "base_types", "struct": "user_types", "union": "user_types", "enum": "enums"}.get(kind)
    if section is None:
        return None
    entry = isf.get(section, {}).get(descriptor.get("name"))
    return entry.get("size") if isinstance(entry, dict) else None


def score_claim(
    claim: dict[str, Any], layout: dict[str, dict[str, Any]], pinned_end: int | None = None
) -> dict[str, Any]:
    """One claim against the ground truth: ``verdict`` plus both offsets.

    *pinned_end* is the furthest GT member end (offset + width) among the
    members this row's claims pin in the claim's struct; only a stride size
    claim reads it (`_score_size_claim`).
    """
    struct, member = claim["struct"], claim.get("member")
    record = {k: claim.get(k) for k in ("struct", "member", "offset", "width", "tier", "source", "witnesses", "evidence")}
    gt_struct = layout.get(struct)
    if gt_struct is None or (member is not None and member not in gt_struct["members"]):
        record.update(verdict="unverifiable", gt_offset=None)
        return record
    if member is None:
        return _score_size_claim(record, claim, gt_struct, pinned_end)
    gt_offset, gt_width = gt_struct["members"][member]
    record["gt_offset"], record["gt_width"] = gt_offset, gt_width
    if gt_offset == claim["offset"]:
        record["verdict"] = "exact"
    else:
        record.update(verdict="off_by", delta=claim["offset"] - gt_offset, false_pin=True)
    return record


#: How far above the static ``sizeof`` a slab stride may sit: the allocator
#: rounds to the cache's alignment (2.6.26: stride 1056 against sizeof 1052).
STRIDE_SLACK = 64


def _score_size_claim(
    record: dict[str, Any], claim: dict[str, Any], gt_struct: dict[str, Any],
    pinned_end: int | None = None,
) -> dict[str, Any]:
    """A size claim: exact, at BOUND an upper bound, or an allocation stride.

    A stride is the runtime ``arch_task_struct_size``, below the static
    ``sizeof`` on x86 >= 4.14 (S2: 6656 against 9856), so equality is the
    wrong test. It holds when it covers every member the row pinned and does
    not exceed ``sizeof`` by more than slab alignment (`STRIDE_SLACK`).
    """
    gt_size = gt_struct["size"]
    record["gt_size"] = gt_size
    claimed = claim.get("width") if claim.get("offset") is None else claim.get("offset")
    record["claimed_size"] = claimed
    if gt_size is None or claimed is None:
        record["verdict"] = "unverifiable"
    elif gt_size == claimed:
        record["verdict"] = "exact"
    elif claim.get("tier") == "bound" and gt_size <= claimed:
        record["verdict"] = "bound_holds"
    elif is_allocation_stride(claim) and _stride_holds(claimed, gt_size, pinned_end):
        record.update(verdict="stride_holds", pinned_member_end=pinned_end)
    else:
        record.update(verdict="off_by", delta=claimed - gt_size, false_pin=True)
    return record


def _stride_holds(claimed: int, gt_size: int, pinned_end: int | None) -> bool:
    """``pinned_end <= claimed <= gt_size + STRIDE_SLACK``; no pinned member, no verdict."""
    return pinned_end is not None and pinned_end <= claimed <= gt_size + STRIDE_SLACK


def pinned_member_ends(
    claims: list[dict[str, Any]], layout: dict[str, dict[str, Any]]
) -> dict[str, int]:
    """Per struct, the furthest GT member end among the members *claims* pin."""
    ends: dict[str, int] = {}
    for claim in claims:
        gt = layout.get(claim["struct"], {}).get("members", {}).get(claim.get("member"))
        if gt is None or gt[0] is None or gt[1] is None:
            continue
        ends[claim["struct"]] = max(ends.get(claim["struct"], 0), gt[0] + gt[1])
    return ends


def score_claims(claims: list[dict[str, Any]], layout: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Per-claim verdicts with per-tier and total counts."""
    ends = pinned_member_ends(claims, layout)
    scored = [score_claim(c, layout, ends.get(c["struct"])) for c in claims]
    by_tier: dict[str, dict[str, int]] = {t: {"claims": 0, "exact": 0, "off_by": 0, "bound_holds": 0, "unverifiable": 0} for t in TIERS}
    for s in scored:
        bucket = by_tier.setdefault(s["tier"], {"claims": 0, "exact": 0, "off_by": 0, "bound_holds": 0, "unverifiable": 0})
        bucket["claims"] += 1
        bucket[s["verdict"]] = bucket.get(s["verdict"], 0) + 1
    return {
        "claims": scored,
        "by_tier": by_tier,
        "false_pins": [s for s in scored if s.get("false_pin")],
        "false_pin_count": sum(1 for s in scored if s.get("false_pin")),
    }


def score_contract(
    claims: list[dict[str, Any]], layout: dict[str, dict[str, Any]], ours_isf: dict[str, Any] | None
) -> dict[str, Any]:
    """Per plugin: which contract members the leg claimed, missed, or emitted wrongly."""
    claimed = {(c["struct"], c["member"]): c["offset"] for c in claims if c.get("member")}
    report: dict[str, Any] = {}
    for plugin, structs in contract_members().items():
        report[plugin] = _plugin_contract_report(structs, claimed, layout, ours_isf)
    return report


def _plugin_contract_report(
    structs: dict[str, set[str]],
    claimed: dict[tuple[str, str], int],
    layout: dict[str, dict[str, Any]],
    ours_isf: dict[str, Any] | None,
) -> dict[str, Any]:
    exact, off_by, missing, absent_in_gt = [], [], [], []
    emitted = _emitted_layout(ours_isf, set(structs))
    for struct, members in structs.items():
        for member in sorted(members):
            key = f"{struct}.{member}"
            gt = layout.get(struct, {}).get("members", {}).get(member)
            if gt is None:
                absent_in_gt.append(key)
                continue
            offset = claimed.get((struct, member), emitted.get(struct, {}).get(member))
            if offset is None:
                missing.append(key)
            elif offset == gt[0]:
                exact.append(key)
            else:
                off_by.append({"member": key, "ours": offset, "gt": gt[0]})
    return {"exact": exact, "off_by": off_by, "missing": missing, "absent_in_gt": absent_in_gt}


def _emitted_layout(ours_isf: dict[str, Any] | None, structs: set[str]) -> dict[str, dict[str, int]]:
    """Member offsets the emitted profile states, flattened like the ground truth."""
    if ours_isf is None:
        return {}
    user_types = ours_isf.get("user_types", {})
    return {
        struct: {name: m["offset"] for name, m in flatten_isf_fields(user_types, struct).items() if isinstance(m.get("offset"), int)}
        for struct in structs
    }


# ---------------------------------------------------------------------------
# Volatility 3 parity
# ---------------------------------------------------------------------------


def vol3_checkout(arch: str) -> Path:
    return ARM64_VOL3_PATH if arch == "aarch64" else X86_64_VOL3_PATH


def vol3_location(dump: Path) -> list[str]:
    """``-f`` for containers and VMware (``.vmsn`` beside), ``--single-location`` for raw."""
    if dump.suffix == ".vmem" and dump.with_suffix(".vmsn").exists():
        return ["-f", str(dump)]
    return vol3_location_args(dump)


def _link_profile(sym_dir: Path, isf: Path) -> Path:
    """Link ``isf`` into ``sym_dir``; a dangling link from a moved GT must be replaced, not tripped over."""
    link = sym_dir / isf.name
    target = isf.resolve()
    if link.is_symlink() or link.exists():
        if link.is_symlink() and link.resolve() == target:
            return link
        link.unlink()
    link.symlink_to(target)
    return link


def run_vol3(isf: Path, dump: Path, arch: str, plugin: str, work: Path, timeout: float) -> dict[str, Any]:
    """Row count and error tail for one plugin against one profile."""
    sym_dir = work / f"symbols_{isf.stem}"
    sym_dir.mkdir(parents=True, exist_ok=True)
    _link_profile(sym_dir, isf)
    cmd = ["python3", str(vol3_checkout(arch)), "-q", "-s", str(sym_dir), *vol3_location(dump), plugin]
    started = time.monotonic()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        out, err, code = proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired:
        out, err, code = "", f"timeout after {timeout}s", -1
    rows = sum(1 for line in out.splitlines() if VOL3_ROW.match(line))
    (work / f"{isf.stem}.{plugin}.txt").write_text(out, encoding="utf-8")
    return {"rows": rows, "exit_code": code, "wall_s": round(time.monotonic() - started, 1), "error": _error_tail(err, out)}


def _error_tail(err: str, out: str) -> str | None:
    lines = [ln for ln in (err + "\n" + out).splitlines() if re.search(r"Error|Traceback|Unsatisfied|exception", ln)]
    return lines[-1][:300] if lines else None


def vol3_parity(entry: DumpEntry, ours: Path | None, out_dir: Path, timeout: float, rerun: bool) -> dict[str, Any]:
    """``pslist``/``pstree`` rows for ours and the ground truth, GT rows cached."""
    work = out_dir / "vol3"
    work.mkdir(parents=True, exist_ok=True)
    gt_cache = out_dir / "gt_vol3.json"
    gt_rows = json.loads(gt_cache.read_text()) if gt_cache.exists() and not rerun else None
    if gt_rows is None and entry.gt is not None:
        gt_rows = {p: run_vol3(entry.gt, entry.dump, entry.arch, p, work, timeout) for p in CONTRACT_PLUGINS}
        gt_cache.write_text(json.dumps(gt_rows, indent=2), encoding="utf-8")
    ours_rows = {p: run_vol3(ours, entry.dump, entry.arch, p, work, timeout) for p in CONTRACT_PLUGINS} if ours else None
    return {"checkout": sanitize_path(vol3_checkout(entry.arch)), "ours": ours_rows, "gt": gt_rows}


# ---------------------------------------------------------------------------
# Per-dump orchestration
# ---------------------------------------------------------------------------


def leg_summary(payload: dict[str, Any]) -> dict[str, Any]:
    """The layout-leg, kcrctab and provenance records a reader wants first."""
    md = payload.get("metadata") or {}
    layout = md.get(LAYOUT_TYPES_KEY) or {}
    kcrctab = md.get("kcrctab") or {}
    anchors = kcrctab.get("anchors") or {}
    return {
        "accepted": "declined" not in layout and bool(layout.get("claims")),
        "declined": layout.get("declined"),
        "regime": layout.get("regime"),
        "claims_by_tier": layout.get("claims_by_tier"),
        "refusals": layout.get("refusals", []),
        "code_functions": layout.get("code_functions", []),
        "reads": layout.get("reads"),
        "task_struct_size": layout.get("task_struct_size"),
        "leg_timings": layout.get("timings"),
        "kcrctab": {
            "modversions": kcrctab.get("modversions"),
            "anchors_matched": len(anchors),
            "anchors_total": 11,
            "names_source": kcrctab.get("names_source"),
            "entry_count": kcrctab.get("entry_count"),
            "layout": kcrctab.get("layout"),
            "declined": kcrctab.get("declined"),
        },
        "type_provenance": md.get("type_provenance"),
        "layout_types_probe": md.get("layout_types_probe"),
    }


def profile_provenance(payload: dict[str, Any]) -> dict[str, Any]:
    """``profile_leg`` -- which leg produced the emitted profile -- with the donor's tier/release.

    The pipeline tries the legs in a fixed order and stops at the first that
    completes (`Pipeline._no_btf_type_legs`, then `_no_btf_donor_or_ws8`:
    the donor, then WS8): ``vmcoreinfo`` stamps `VMCOREINFO_TYPES_PROVENANCE_KEY` only when it
    emitted; the layout leg is `leg_summary`'s ``accepted`` when it emitted;
    the donor stamp (`PROFILE_SELECTION_TIER_KEY`) is written only once the
    gate kept a donor; WS8 sets `WS8_RECOVERY_KEY`. ``profile_leg`` is None
    when no profile was emitted; the layout leg's decline reason is
    ``leg.declined``, not repeated here.
    """
    md = payload.get("metadata") or {}
    stamped = (
        ("vmcoreinfo", VMCOREINFO_TYPES_PROVENANCE_KEY in md),
        ("layout_leg", leg_summary(payload)["accepted"]),
        ("donor", PROFILE_SELECTION_TIER_KEY in md),
        ("ws8", bool(md.get(WS8_RECOVERY_KEY))),
    )
    leg = next((name for name, hit in stamped if hit), None) if payload.get("output_path") else None
    donor = leg == "donor"
    return {
        "profile_leg": leg,
        "donor_tier": md.get(PROFILE_SELECTION_TIER_KEY) if donor else None,
        "donor_release": md.get(DONOR_RELEASE_KEY) if donor else None,
    }


def stage_timings(payload: dict[str, Any]) -> dict[str, float]:
    timings = payload.get("timings") or {}
    keys = ("discovery_wave", "no_btf_live_kallsyms", "kallsyms", "ksymtab", "kcrctab", "tracepoints", "layout_types", "total")
    return {k: round(float(timings[k]), 2) for k in keys if k in timings}


def gt_build_identity(gt_isf: dict[str, Any], entry: DumpEntry) -> dict[str, Any]:
    """Whether the ground truth describes the dump's own build, by banner.

    A sibling-build profile relates to the image by no single layout, so a
    disagreement against one is not evidence either way; the row says so.
    """
    constant = (gt_isf.get("symbols", {}).get("linux_banner") or {}).get("constant_data")
    gt_banner = base64.b64decode(constant).split(b"\0", 1)[0].decode("utf-8", "replace").strip() if constant else None
    dump_banner = (entry.metadata.get("kernel") or {}).get("banner")
    same = (gt_banner == dump_banner.strip()) if gt_banner and dump_banner else None
    return {"gt_banner": gt_banner, "dump_banner": dump_banner, "same_build": same}


_RELEASE_RE = re.compile(r"Linux version (\S+)")


def gt_build_mismatch(identity: dict[str, Any], payload: dict[str, Any]) -> dict[str, str] | None:
    """Both releases when the GT ISF describes a different build than the dump, else None.

    The banners decide when both are known. Without the corpus banner, the
    GT banner's release is compared with the run's own ``kernel_version``.
    An unknown on either side is not a mismatch: the row is scored as before.
    """
    gt_release = _release_of(identity.get("gt_banner"))
    if identity.get("same_build") is False:
        dump_release = _release_of(identity.get("dump_banner"))
    elif identity.get("same_build") is None:
        dump_release = payload.get("kernel_version") or None
    else:
        return None
    if gt_release and dump_release and gt_release != dump_release:
        return {"gt_release": gt_release, "dump_release": dump_release}
    if identity.get("same_build") is False:
        return {"gt_release": gt_release or "?", "dump_release": dump_release or "?"}
    return None


def _release_of(banner: str | None) -> str | None:
    match = _RELEASE_RE.match(banner or "")
    return match.group(1) if match else None


def _gt_scores(
    entry: DumpEntry, payload: dict[str, Any], gt_isf: dict[str, Any],
    claims: list[dict[str, Any]], ours_path: Path | None,
) -> dict[str, Any]:
    """The GT-dependent part of ``merged.json``; claims unscored on a sibling build.

    A sibling-build ISF relates to the image by no single layout, so every
    claim is ``unverifiable`` (no false pin either way) and the contract is
    not scored. Vol3 still runs on the GT; whatever it does is recorded.
    """
    identity = gt_build_identity(gt_isf, entry)
    mismatch = gt_build_mismatch(identity, payload)
    if mismatch is not None:
        return {
            "gt_identity": identity, "gt_build_mismatch": True, "gt_releases": mismatch,
            "scores": score_claims(claims, {}), "contract": None,
        }
    structs = {c["struct"] for c in claims} | {s for p in contract_members().values() for s in p}
    layout = gt_layout(gt_isf, structs)
    return {
        "gt_identity": identity,
        "scores": score_claims(claims, layout),
        "contract": score_contract(claims, layout, _load_json(ours_path)),
    }


def _load_json(path: Path | None) -> dict[str, Any] | None:
    if path is None or not path.exists():
        return None
    loaded: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return loaded


def score_dump(entry: DumpEntry, out_dir: Path, args: argparse.Namespace) -> dict[str, Any]:
    """Run (or reuse) the pipeline on *entry*, score it, and write ``merged.json``."""
    run_json = out_dir / "run.json"
    payload = _load_json(run_json) if run_json.exists() and not args.rerun else None
    if payload is None:
        flags = {name: getattr(args, name) for name in WORKER_FLAGS}
        payload = run_pipeline(entry, out_dir, args.pipeline_timeout, **flags)
    ours_path = Path(payload["output_path"]) if payload.get("output_path") and Path(payload["output_path"]).exists() else None
    merged = _merge(entry, payload, ours_path)
    if not args.no_vol3 and entry.gt is not None:
        merged["vol3"] = vol3_parity(entry, ours_path, out_dir, args.vol3_timeout, args.rerun)
    (out_dir / "merged.json").write_text(json.dumps(merged, indent=2, default=str), encoding="utf-8")
    return merged


def _merge(entry: DumpEntry, payload: dict[str, Any], ours_path: Path | None) -> dict[str, Any]:
    gt_isf = _load_json(entry.gt)
    claims = ((payload.get("metadata") or {}).get("layout_types") or {}).get("claims") or []
    merged: dict[str, Any] = {
        "generated": utc_timestamp(),
        "commit": git_commit(short=True),
        "dump_id": entry.dump_id,
        "dump": sanitize_path(entry.dump),
        "arch": entry.arch,
        "kernel": entry.kernel,
        "btf_in_image": entry.btf,
        "btf_ablated": bool(entry.btf),
        "ground_truth": sanitize_path(entry.gt) if entry.gt else None,
        "ground_truth_kind": entry.gt_kind,
        "legs": "merged",
        "pipeline": {
            "success": payload.get("success"),
            "unusable_reason": payload.get("unusable_reason"),
            "exit_code": (payload.get("harness") or {}).get("exit_code"),
            "harness_error": payload.get("harness_error"),
            "emitted_isf": sanitize_path(ours_path) if ours_path else None,
            "type_count": payload.get("type_count"),
            "symbol_count": payload.get("symbol_count"),
            "errors": payload.get("errors", []),
        },
        "leg": leg_summary(payload),
        **profile_provenance(payload),
        "timings": stage_timings(payload),
        "wall_s": (payload.get("harness") or {}).get("wall_s"),
    }
    if gt_isf is not None:
        merged.update(_gt_scores(entry, payload, gt_isf, claims, ours_path))
    else:
        merged["scores"] = None
        merged["contract"] = None
    return merged


def print_summary(merged: dict[str, Any]) -> None:
    """One block per dump on the console, false pins spelled out."""
    leg = merged["leg"]
    scores = merged.get("scores") or {}
    state = "accepted" if leg["accepted"] else f"declined: {leg['declined']}"
    tiers = scores.get("by_tier", {})
    tier_text = " ".join(
        f"{t}={sum(tiers.get(t, {}).get(v, 0) for v in VERIFIED_VERDICTS)}/{tiers.get(t, {}).get('claims', 0)}"
        for t in TIERS
    )
    print(f"{merged['dump_id']}: {state}; {tier_text}; false pins {scores.get('false_pin_count', 'n/a')}; "
          f"leg {merged['timings'].get('layout_types', '?')}s run {merged['timings'].get('total', '?')}s")
    for fp in scores.get("false_pins", []):
        print(f"  FALSE PIN {fp['struct']}.{fp['member']} ours {fp.get('offset', fp.get('claimed_size'))} "
              f"gt {fp.get('gt_offset', fp.get('gt_size'))} [{fp['tier']}/{fp['source']}] {fp['evidence']}")
    for plugin, rep in (merged.get("contract") or {}).items():
        if rep["missing"] or rep["off_by"]:
            print(f"  {plugin}: missing {rep['missing']} off_by {rep['off_by']}")
    vol3 = merged.get("vol3")
    if vol3:
        for p in CONTRACT_PLUGINS:
            ours = (vol3.get("ours") or {}).get(p, {}).get("rows", "-")
            gt = (vol3.get("gt") or {}).get(p, {}).get("rows", "-")
            print(f"  {p}: ours {ours} / gt {gt}")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--only", action="append", default=[], help="dump id (repeatable, comma-separated ok)")
    parser.add_argument("--skip", action="append", default=[], help="dump id to skip (repeatable)")
    parser.add_argument("--limit", type=int, default=None, help="score at most N dumps this invocation")
    parser.add_argument("--no-btf-only", action="store_true", help="only dumps whose image carries no BTF")
    parser.add_argument("--btf-only", action="store_true", help="only dumps whose image carries BTF (the ablation)")
    parser.add_argument("--arch-filter", default=None, help="x86_64 | aarch64 | x86_32")
    parser.add_argument("--dump", type=Path, default=None, help="score one dump outside the corpus")
    parser.add_argument("--gt", type=Path, default=None, help="ground-truth ISF override for --dump / --only")
    parser.add_argument("--arch", default="auto", help="architecture for --dump")
    parser.add_argument("--dump-id", default=None, help="output id for --dump")
    parser.add_argument("--rerun", action="store_true", help="ignore cached run.json / gt_vol3.json")
    parser.add_argument("--no-vol3", action="store_true", help="skip the Volatility parity pass")
    parser.add_argument("--pipeline-timeout", type=float, default=1800.0)
    parser.add_argument("--vol3-timeout", type=float, default=900.0)
    parser.add_argument("--time-budget", type=float, default=None, help="stop starting new dumps after S seconds")
    parser.add_argument("--list", action="store_true", help="list selectable dumps and exit")
    return _with_harness_flags(parser).parse_args(argv)


def _with_harness_flags(parser: argparse.ArgumentParser) -> argparse.ArgumentParser:
    """Add the `WORKER_FLAGS` as switches; argparse derives each dest from its token."""
    parser.add_argument(WORKER_FLAGS["with_donor"], action="store_true",
                        help="let the donor rung run after the layout leg")
    parser.add_argument(WORKER_FLAGS["no_layout_leg"], action="store_true",
                        help="switch the layout leg off (PakunodaConfig.layout_leg=False)")
    return parser


def _ids(groups: list[str]) -> frozenset[str]:
    """Dump ids from repeatable, comma-separated CLI groups."""
    return frozenset(i for group in groups for i in group.split(",") if i)


def select(entries: list[DumpEntry], args: argparse.Namespace) -> list[DumpEntry]:
    only = _ids(args.only)
    skip = _ids(args.skip)
    chosen = [e for e in entries if (not only or e.dump_id in only) and e.dump_id not in skip]
    if args.no_btf_only:
        chosen = [e for e in chosen if not e.btf]
    if args.btf_only:
        chosen = [e for e in chosen if e.btf]
    if args.arch_filter:
        chosen = [e for e in chosen if e.arch == args.arch_filter]
    return chosen


def _with_gt_override(entries: list[DumpEntry], gt: Path | None) -> list[DumpEntry]:
    if gt is None:
        return entries
    return [DumpEntry(**{**e.__dict__, "gt": gt, "gt_kind": "explicit"}) for e in entries]


def _corpus_entries(args: argparse.Namespace) -> list[DumpEntry]:
    """Discover then select; ``--only`` may name a `SKIP_IDS` entry (negative control)."""
    entries = discover(args.corpus, include=_ids(args.only))
    return _with_gt_override(select(entries, args), args.gt)


def _worker_from_argv(argv: list[str]) -> int:
    """``--worker DUMP ARCH OUT TIMEOUT [--with-donor] [--no-layout-leg]`` (`WORKER_FLAGS`)."""
    flags = {name: tok in argv[5:] for name, tok in WORKER_FLAGS.items()}
    return worker_main(Path(argv[1]), argv[2], Path(argv[3]), float(argv[4]), **flags)


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["--worker"]:
        return _worker_from_argv(argv)
    args = parse_args(argv)
    if args.dump is not None:
        entries = [adhoc_entry(args.dump, args.gt, args.arch, args.dump_id)]
    else:
        entries = _corpus_entries(args)
    if args.list:
        for e in entries:
            print(f"{e.dump_id:50} {e.arch:8} {e.kernel:32} btf={e.btf!s:5} gt={e.gt_kind} {e.gt.name if e.gt else '-'}")
        return 0
    started = time.monotonic()
    done = 0
    for entry in entries:
        if args.limit is not None and done >= args.limit:
            break
        if args.time_budget is not None and time.monotonic() - started > args.time_budget:
            print(f"time budget exhausted before {entry.dump_id}; resume with --only/--skip")
            break
        print(f"=== {entry.dump_id} ({entry.arch}, {entry.kernel}) gt={entry.gt_kind}", flush=True)
        merged = score_dump(entry, args.out / entry.dump_id, args)
        print_summary(merged)
        sys.stdout.flush()
        done += 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
