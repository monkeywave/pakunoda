#!/usr/bin/env python3
"""Task 0.1: do equal modversions CRCs imply equal struct layouts?  (corpus-scale measurement)

Offline experiment, stdlib only.  Streams every ISF in the corpus once, pulls the
``__crc_<anchor>`` values and the kcrctab bounds from ``symbols`` and the member
offsets of the structs each anchor is supposed to pin from ``user_types``, then
aggregates CRC-vs-layout agreement per (arch, distro family, anchor, struct).

Usage:
    measure_crc_discrimination.py --validate 5          # sequential, prints sample rows
    measure_crc_discrimination.py --workers 10          # full run, writes results/
    measure_crc_discrimination.py --aggregate-only results/raw_<date>.jsonl

The extracted-layouts pickles in ~/.cache/pakunoda are deliberately NOT used: their
StructLayout records carry only (kernel_version, distro='unknown'), which does not
identify a profile (5,274 distinct versions for 8,587 records), and they lack
path/net/nsproxy/pid_namespace.  Streaming the ISF once gives both sides.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import lzma
import os
import re
import statistics
import sys
import time
from collections import Counter, defaultdict
from multiprocessing import Pool
from pathlib import Path

CACHE = Path(os.path.expanduser("~/.cache/pakunoda"))
MANIFEST = CACHE / "profile_manifest.json"
ISF_DIR = CACHE / "isf_profiles"
HERE = Path(__file__).resolve().parent
# Results stay in the untracked experiments/ working set, not beside this tracked copy.
RESULTS = HERE.parents[1] / "experiments" / "crc_index" / "results"

ANCHORS = [
    "init_task", "module_layout", "init_net", "mmput", "get_task_mm", "d_alloc", "iput",
    "fput", "path_get", "vfs_getattr", "init_pid_ns", "init_user_ns", "init_uts_ns",
]
KCRCTAB_BOUNDS = ["__start___kcrctab", "__stop___kcrctab", "__start___kcrctab_gpl", "__stop___kcrctab_gpl"]

# struct -> members whose offsets form the layout tuple.  "a|b" = first present alternative.
STRUCT_MEMBERS: dict[str, list[str]] = {
    "task_struct": ["comm", "pid", "tgid", "tasks", "real_parent", "parent", "group_leader", "mm",
                    "active_mm", "cred", "files", "fs", "ptrace", "ptraced", "ptrace_entry",
                    "thread_pid", "signal", "sighand", "nsproxy", "stack", "flags", "__state|state",
                    "start_time"],
    "mm_struct": ["pgd", "mmap", "mm_mt", "start_code", "end_code", "start_brk", "brk", "start_stack",
                  "arg_start", "mm_users", "mm_count", "owner"],
    "module": ["name", "state", "list", "taints", "mkobj", "mem", "core_layout", "module_core", "init_layout"],
    "dentry": ["d_parent", "d_name", "d_inode", "d_op", "d_sb", "d_iname"],
    "inode": ["i_ino", "i_nlink", "i_size", "i_sb", "i_op", "i_fop", "i_count"],
    "file": ["f_path", "f_inode", "f_op", "f_mode", "f_count"],
    "path": ["mnt", "dentry"],
    "super_block": ["s_dev", "s_type", "s_op", "s_list", "s_root"],
    "net": ["ns", "list", "dev_base_head"],
    "cred": ["uid", "gid", "euid", "user", "user_ns", "group_info"],
    "nsproxy": ["uts_ns", "mnt_ns", "pid_ns_for_children", "net_ns"],
    "pid_namespace": ["level", "parent", "idr"],
}

# anchor -> [(struct, label)]
ANCHOR_STRUCTS: dict[str, list[tuple[str, str]]] = {
    "init_task": [("task_struct", "direct"), ("cred", "nested"), ("nsproxy", "nested"), ("pid_namespace", "nested")],
    "module_layout": [("module", "direct")],
    "init_net": [("net", "direct")],
    "mmput": [("mm_struct", "direct")],
    "get_task_mm": [("mm_struct", "direct")],
    "d_alloc": [("dentry", "direct")],
    "iput": [("inode", "direct")],
    "fput": [("file", "direct"), ("path", "direct")],
    "path_get": [("path", "direct")],
    "vfs_getattr": [("super_block", "via-kstat")],
    "init_pid_ns": [("pid_namespace", "direct")],
    "init_user_ns": [],   # user_namespace: no members listed -> skipped
    "init_uts_ns": [],    # uts_namespace: no members listed -> skipped
}

FAMILY = {"Ubuntu": "Ubuntu", "Debian": "Debian", "KaliLinux": "Debian", "AlmaLinux": "EL",
          "RockyLinux": "EL", "CentOS": "EL"}

_DECODER = json.JSONDecoder()


# --------------------------------------------------------------------------- extraction
def _key_pattern(key: str, require: str = "") -> re.Pattern:
    """Whitespace-tolerant ``"key": {require`` -- most ISFs are minified, the arm64 ones and
    one CentOS file are pretty-printed.  Group 1 starts at the object's ``{``."""
    tail = r"\s*" + re.escape(require) if require else ""
    return re.compile(r'"' + re.escape(key) + r'"\s*:\s*(\{)' + tail)


def _decode_at(text: str, key: str, require: str = "") -> dict | None:
    """raw_decode the object following the first occurrence of ``"key": {require``."""
    pat = _key_pattern(key, require)
    start = 0
    while True:
        m = pat.search(text, start)
        if m is None:
            return None
        try:
            obj, _ = _DECODER.raw_decode(text, m.start(1))
        except json.JSONDecodeError:
            start = m.start() + 1
            continue
        if isinstance(obj, dict):
            return obj
        start = m.start() + 1


def _symbol_address(text: str, name: str) -> int | None:
    sym = _decode_at(text, name)
    if sym is None:
        return None
    addr = sym.get("address")
    return int(addr) if isinstance(addr, int) else None


def _struct_layout(text: str, struct: str) -> dict | None:
    """Return {'size': N, 'offsets': {member: offset|None}} or None if the struct is absent."""
    pat = _key_pattern(struct, '"size"')
    start = 0
    while True:
        m = pat.search(text, start)
        if m is None:
            return None
        try:
            obj, _ = _DECODER.raw_decode(text, m.start(1))
        except json.JSONDecodeError:
            start = m.start() + 1
            continue
        if isinstance(obj, dict) and obj.get("kind") in ("struct", "union") and "fields" in obj:
            flat = _flatten_fields(text, obj["fields"], 0, depth=0)
            return {"size": obj.get("size"), "offsets": _member_offsets(flat, STRUCT_MEMBERS[struct])}
        start = m.start() + 1


def _flatten_fields(text: str, fields: dict, base: int, depth: int) -> dict[str, int]:
    """Member -> absolute offset, descending into anonymous struct/union members (dwarf2json
    names them ``unnamed_field_N`` with type ``unnamed_<hash>``) so that e.g. mm_struct's
    members wrapped in an anonymous struct since 5.x are still found."""
    flat: dict[str, int] = {}
    for name, field in fields.items():
        off = field.get("offset")
        if not isinstance(off, int):
            continue
        flat.setdefault(name, base + off)
        ftype = field.get("type", {})
        if depth < 3 and ftype.get("kind") in ("struct", "union") and str(ftype.get("name", "")).startswith("unnamed_"):
            inner = _decode_struct_by_name(text, ftype["name"])
            if inner is not None:
                for k, v in _flatten_fields(text, inner["fields"], base + off, depth + 1).items():
                    flat.setdefault(k, v)
    return flat


def _decode_struct_by_name(text: str, name: str) -> dict | None:
    pat = _key_pattern(name, '"size"')
    start = 0
    while True:
        m = pat.search(text, start)
        if m is None:
            return None
        try:
            obj, _ = _DECODER.raw_decode(text, m.start(1))
        except json.JSONDecodeError:
            start = m.start() + 1
            continue
        if isinstance(obj, dict) and "fields" in obj:
            return obj
        start = m.start() + 1


def _member_offsets(flat: dict[str, int], members: list[str]) -> dict[str, int | None]:
    out: dict[str, int | None] = {}
    for spec in members:
        chosen = None
        for alt in spec.split("|"):
            if alt in flat:
                chosen = flat[alt]
                break
        out[spec.split("|")[0]] = chosen
    return out


def classify_crc(value: int | None, bounds: dict[str, int | None]) -> str:
    if value is None:
        return "absent"
    if value >= 2**32:
        return "slot"
    lo, hi = bounds.get("__start___kcrctab"), bounds.get("__stop___kcrctab_gpl")
    if lo is not None and hi is not None and lo <= value < hi:
        return "slot"
    return "crc"


def _read_isf(path: str) -> str:
    """ISFs are .json.xz; one corpus file (CentOS 3.10) is plain JSON despite its name."""
    try:
        with lzma.open(path, "rb") as fh:
            return fh.read().decode("utf-8")
    except lzma.LZMAError:
        return Path(path).read_text(encoding="utf-8")


def extract_profile(row: dict) -> dict:
    """Worker: stream one ISF, return the per-profile record (JSON-serialisable)."""
    t0 = time.perf_counter()
    path = row["isf_path"]
    rec = {"filename": row["filename"], "arch": row["arch"], "distro": row["distro"],
           "family": FAMILY.get(row["distro"], row["distro"]), "kernel_version": row["kernel_version"],
           "kbucket": kernel_bucket(row["kernel_version"]), "error": None}
    try:
        text = _read_isf(path)
        bounds = {b: _symbol_address(text, b) for b in KCRCTAB_BOUNDS}
        crcs = {}
        for a in ANCHORS:
            v = _symbol_address(text, f"__crc_{a}")
            crcs[a] = {"value": v, "source": classify_crc(v, bounds)}
        rec["bounds"] = bounds
        rec["crcs"] = crcs
        rec["layouts"] = {s: _struct_layout(text, s) for s in STRUCT_MEMBERS}
        rec["isf_bytes"] = len(text)
    except Exception as exc:  # noqa: BLE001 - record and move on, this is a survey
        rec["error"] = f"{type(exc).__name__}: {exc}"
    rec["seconds"] = round(time.perf_counter() - t0, 3)
    return rec


# --------------------------------------------------------------------------- corpus
_VER_RE = re.compile(r"^(\d+)\.(\d+)")


def kernel_bucket(kernel_version: str) -> str:
    m = _VER_RE.match(kernel_version)
    return f"{m.group(1)}.{m.group(2)}" if m else "?"


def kernel_sort_key(bucket: str) -> tuple[int, int]:
    m = _VER_RE.match(bucket)
    return (int(m.group(1)), int(m.group(2))) if m else (999, 0)


def infer_arch(row: dict) -> str:
    if row.get("arch"):
        return row["arch"]
    name = row["filename"].lower()
    if "arm64" in name or "aarch64" in name:
        return "arm64"
    if "686" in name or "i386" in name:
        return "i386"
    return "x86_64"


def load_corpus() -> list[dict]:
    rows = json.load(open(MANIFEST))["profiles"]
    seen: dict[str, dict] = {}
    for r in rows:
        isf_path = r.get("isf_path") or str(ISF_DIR / r["filename"])
        if r["filename"] in seen or not os.path.exists(isf_path):
            continue
        seen[r["filename"]] = {"filename": r["filename"], "isf_path": isf_path, "arch": infer_arch(r),
                               "distro": r.get("distro", "?"), "kernel_version": r.get("kernel_version", "?")}
    return list(seen.values())


# --------------------------------------------------------------------------- aggregation
def layout_key(layout: dict | None) -> tuple | None:
    if layout is None:
        return None
    return tuple(sorted(layout["offsets"].items())) + (("__size__", layout["size"]),)


def layout_label(key: tuple) -> str:
    return ";".join(f"{m}={o}" for m, o in key)


def aggregate(records: list[dict]) -> dict:
    """Build the result tables.  Groups: (arch, family, anchor, struct) and (arch, anchor, struct)."""
    groups: dict[tuple, dict] = defaultdict(lambda: {"profiles": [], "crc_layouts": defaultdict(lambda: defaultdict(list)),
                                                      "layout_crcs": defaultdict(set)})
    for rec in records:
        if rec["error"]:
            continue
        for anchor, structs in ANCHOR_STRUCTS.items():
            crc = rec["crcs"][anchor]
            if crc["source"] != "crc":
                continue
            for struct, label in structs:
                lk = layout_key(rec["layouts"].get(struct))
                if lk is None:
                    continue
                for g in ((rec["arch"], rec["family"], anchor, struct, label), (rec["arch"], "*", anchor, struct, label)):
                    grp = groups[g]
                    grp["profiles"].append(rec["filename"])
                    grp["crc_layouts"][crc["value"]][lk].append((rec["filename"], rec["distro"]))
                    grp["layout_crcs"][lk].add(crc["value"])
    table = []
    conflicts = []
    for g in sorted(groups):
        grp = groups[g]
        multi = {c: lays for c, lays in grp["crc_layouts"].items() if len(lays) > 1}
        multi_offsets = {c for c, lays in multi.items() if len({k[:-1] for k in lays}) > 1}
        row = {"arch": g[0], "family": g[1], "anchor": g[2], "struct": g[3], "label": g[4],
               "profiles_with_crc": len(grp["profiles"]), "distinct_crcs": len(grp["crc_layouts"]),
               "distinct_layouts": len(grp["layout_crcs"]), "crc_with_multiple_layouts": len(multi),
               "crc_with_multiple_offset_layouts": len(multi_offsets),
               "layouts_with_multiple_crcs": sum(1 for s in grp["layout_crcs"].values() if len(s) > 1)}
        if g[1] == "*":
            row.update(cross_distro(grp))
        table.append(row)
        if g[1] == "*":
            for c, lays in multi.items():
                conflicts.append(describe_conflict(g, c, lays))
    return {"table": table, "conflicts": conflicts}


def cross_distro(grp: dict) -> dict:
    """Among CRCs seen in >=2 distros: how many map to exactly one layout?"""
    shared = agree = 0
    for lays in grp["crc_layouts"].values():
        distros = {d for members in lays.values() for _, d in members}
        if len(distros) >= 2:
            shared += 1
            agree += len(lays) == 1
    return {"crcs_shared_across_distros": shared, "cross_distro_same_layout": agree}


def describe_conflict(g: tuple, crc: int, lays: dict) -> dict:
    keys = list(lays)
    base = dict(keys[0])
    differing = sorted({m for k in keys[1:] for m, o in k if base.get(m) != o})
    return {"arch": g[0], "anchor": g[2], "struct": g[3], "crc": f"0x{crc:08x}", "n_layouts": len(keys),
            "differing_members": differing, "size_only": differing == ["__size__"],
            "layouts": [{"layout": layout_label(k), "profiles": sorted(f for f, _ in lays[k])} for k in keys]}


def source_by_bucket(records: list[dict]) -> dict:
    """slot/crc/absent counts for __crc_init_task per (family, kernel bucket) and per bucket."""
    per_bucket: dict[str, Counter] = defaultdict(Counter)
    per_fam_bucket: dict[str, Counter] = defaultdict(Counter)
    for rec in records:
        if rec["error"]:
            continue
        src = rec["crcs"]["init_task"]["source"]
        per_bucket[rec["kbucket"]][src] += 1
        per_fam_bucket[f"{rec['family']}/{rec['kbucket']}"][src] += 1
    return {"per_bucket": {k: dict(per_bucket[k]) for k in sorted(per_bucket, key=kernel_sort_key)},
            "per_family_bucket": {k: dict(per_fam_bucket[k]) for k in sorted(per_fam_bucket, key=lambda s: (s.split('/')[0], kernel_sort_key(s.split('/')[1])))}}


def timing(records: list[dict]) -> dict:
    secs = [r["seconds"] for r in records]
    return {"profiles": len(secs), "mean_s": round(statistics.mean(secs), 3), "median_s": round(statistics.median(secs), 3),
            "max_s": round(max(secs), 3), "sum_cpu_s": round(sum(secs), 1)}


# --------------------------------------------------------------------------- reporting
def markdown(summary: dict) -> str:
    lines = ["# CRC discrimination (Task 0.1)", "", f"Generated {summary['generated']}; {summary['n_profiles']} profiles, "
             f"{summary['n_errors']} errors; wall {summary['wall_s']} s; per-profile {summary['timing']}", ""]
    lines += ["## CRC source for `__crc_init_task` per kernel bucket", "", "| bucket | crc | slot | absent |", "|---|---|---|---|"]
    for b, c in summary["source_by_bucket"]["per_bucket"].items():
        lines.append(f"| {b} | {c.get('crc', 0)} | {c.get('slot', 0)} | {c.get('absent', 0)} |")
    lines += ["", "## Per (arch, family, anchor, struct)", "",
              "| arch | family | anchor | struct | label | #crc | distinct CRCs | distinct layouts | CRC->multi layouts | CRC->multi offsets (size ignored) | layout->multi CRCs | shared-distro CRCs | same layout |",
              "|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in summary["table"]:
        lines.append(f"| {r['arch']} | {r['family']} | {r['anchor']} | {r['struct']} | {r['label']} | {r['profiles_with_crc']} | "
                     f"{r['distinct_crcs']} | {r['distinct_layouts']} | {r['crc_with_multiple_layouts']} | {r['crc_with_multiple_offset_layouts']} | {r['layouts_with_multiple_crcs']} | "
                     f"{r.get('crcs_shared_across_distros', '')} | {r.get('cross_distro_same_layout', '')} |")
    lines += ["", f"## CRCs mapping to >1 layout: {len(summary['conflicts'])}", ""]
    for c in summary["conflicts"]:
        lines.append(f"- {c['arch']} {c['anchor']}->{c['struct']} crc {c['crc']}: {c['n_layouts']} layouts, differing members {c['differing_members']}"
                     f"{' (size only; listed offsets identical)' if c['size_only'] else ''}")
        for lay in c["layouts"]:
            lines.append(f"    - {len(lay['profiles'])} profiles e.g. {lay['profiles'][:3]} :: {lay['layout']}")
    return "\n".join(lines) + "\n"


def print_sample(rec: dict) -> None:
    short = {k: v for k, v in rec.items() if k not in ("layouts", "crcs")}
    print(json.dumps(short))
    print("  crcs:", json.dumps({a: (f"0x{c['value']:x}" if c["value"] is not None else None, c["source"]) for a, c in rec["crcs"].items()}))
    for s, lay in rec["layouts"].items():
        print(f"  {s}: {None if lay is None else json.dumps(lay)}")


def run(args: argparse.Namespace) -> None:
    corpus = load_corpus()
    print(f"corpus: {len(corpus)} ISFs; arch={Counter(r['arch'] for r in corpus)}; distro={Counter(r['distro'] for r in corpus)}", flush=True)
    if args.limit:
        corpus = corpus[:: max(1, len(corpus) // args.limit)][: args.limit]
    date = _dt.date.today().isoformat()
    RESULTS.mkdir(exist_ok=True)
    t0 = time.perf_counter()
    if args.validate:
        records = [extract_profile(r) for r in corpus[: args.validate]]
        for rec in records:
            print_sample(rec)
        raw_path = RESULTS / f"raw_validate_{date}.jsonl"
    else:
        raw_path = RESULTS / f"raw_{date}.jsonl"
        records = []
        with Pool(args.workers) as pool, open(raw_path, "w") as out:
            for i, rec in enumerate(pool.imap_unordered(extract_profile, corpus, chunksize=4), 1):
                records.append(rec)
                out.write(json.dumps(rec) + "\n")
                if i % 250 == 0 or i == len(corpus):
                    print(f"  {i}/{len(corpus)} done, {time.perf_counter() - t0:.0f}s elapsed", flush=True)
    finish(records, time.perf_counter() - t0, date, raw_path)


def finish(records: list[dict], wall: float, date: str, raw_path: Path) -> None:
    agg = aggregate(records)
    summary = {"generated": _dt.datetime.now().isoformat(timespec="seconds"), "n_profiles": len(records),
               "n_errors": sum(1 for r in records if r["error"]), "errors": [(r["filename"], r["error"]) for r in records if r["error"]][:50],
               "wall_s": round(wall, 1), "timing": timing(records), "source_by_bucket": source_by_bucket(records),
               "crc_source_totals": dict(Counter(r["crcs"]["init_task"]["source"] for r in records if not r["error"])),
               "table": agg["table"], "conflicts": agg["conflicts"], "raw": str(raw_path)}
    out_json = RESULTS / f"discrimination_{date}.json"
    out_md = RESULTS / f"discrimination_{date}.md"
    out_json.write_text(json.dumps(summary, indent=1))
    out_md.write_text(markdown(summary))
    print(markdown(summary))
    print(f"wrote {out_json}\nwrote {out_md}")


def refresh(raw_path: Path, workers: int) -> None:
    """Re-extract the records in an existing raw_*.jsonl that errored or found no task_struct
    (used after an extractor fix), rewrite the file in place and re-aggregate."""
    records = [json.loads(l) for l in open(raw_path)]
    broken = {r["filename"] for r in records if r["error"] or r.get("layouts", {}).get("task_struct") is None}
    corpus = {r["filename"]: r for r in load_corpus()}
    t0 = time.perf_counter()
    with Pool(workers) as pool:
        fixed = {rec["filename"]: rec for rec in pool.imap_unordered(extract_profile, [corpus[f] for f in sorted(broken)])}
    records = [fixed.get(r["filename"], r) for r in records]
    with open(raw_path, "w") as out:
        for rec in records:
            out.write(json.dumps(rec) + "\n")
    print(f"refreshed {len(fixed)} records in {time.perf_counter() - t0:.1f}s; "
          f"still without task_struct: {sum(1 for r in fixed.values() if r['layouts'].get('task_struct') is None)}")
    finish(records, 0.0, _dt.date.today().isoformat(), raw_path)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--validate", type=int, default=0, help="extract N files sequentially and print them")
    ap.add_argument("--workers", type=int, default=10)
    ap.add_argument("--limit", type=int, default=0, help="evenly sample this many ISFs from the corpus")
    ap.add_argument("--aggregate-only", type=Path, help="re-aggregate an existing raw_*.jsonl")
    ap.add_argument("--refresh", type=Path, help="re-extract errored/struct-less records of a raw_*.jsonl, then aggregate")
    args = ap.parse_args()
    if args.refresh:
        refresh(args.refresh, args.workers)
        return
    if args.aggregate_only:
        records = [json.loads(l) for l in open(args.aggregate_only)]
        finish(records, 0.0, _dt.date.today().isoformat(), args.aggregate_only)
        return
    run(args)


if __name__ == "__main__":
    main()
