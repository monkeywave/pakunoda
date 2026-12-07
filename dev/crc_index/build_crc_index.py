#!/usr/bin/env python3
"""Step 1.7, pass 1: build ``src/pakunoda/vendor/donor_crc_index.json.gz`` from cached ISFs.

For every cached ISF whose ``__crc_*`` values are true CRCs (kernels < 5.19, EL9 < 9.5;
classified by ``[__start___kcrctab, __stop___kcrctab_gpl)``) one row is emitted:
``{arch, distro, kernel_version, filename, compiler, anchors: {name: crc},
layouts: {struct: [offsets_digest, size]}}`` over the eleven anchors in
``donor_crc_index.CRC_ANCHOR_NAMES``.  Rows whose ``__crc_init_task`` is a slot address or
absent are listed, with the reason, in ``results/crc_index_excluded_<date>.json`` and are
not in the index.  Anchors classified "slot"/"absent" inside an otherwise good row are
simply left out of that row's ``anchors``.

The Phase 0 invariant (equal CRC => equal sampled offsets) is re-verified over the rows
being shipped; a violation aborts the build (`CrcIndexError`).  Size-only disagreements are
allowed and counted -- they are what `StructCertificate.size_uncertain` reports.

Usage:
    build_crc_index.py --from-raw results/raw_2026-10-10.jsonl     # reuse Phase 0 records
    build_crc_index.py --workers 10                                  # re-stream the corpus
    build_crc_index.py --limit 20 --out /tmp/x.json.gz               # smoke test

The extraction code is ``measure_crc_discrimination.extract_profile`` (shared, not copied);
``--from-raw`` only skips the streaming and re-joins each record with the manifest for the
banner's compiler (no ``isf_path`` is shipped: an absolute path is a fact about one machine).
"""
from __future__ import annotations

import argparse
import datetime as _dt
import gzip
import json
import os
import sys
import time
from collections import Counter
from multiprocessing import Pool
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO_ROOT / "src"))

from measure_crc_discrimination import (  # noqa: E402, I001
    ANCHOR_STRUCTS as MEASURED_ANCHOR_STRUCTS,
    MANIFEST,
    extract_profile,
    load_corpus,
)

from pakunoda.arch.registry import canonical_arch_name  # noqa: E402
from pakunoda.donor_crc_index import (  # noqa: E402
    ANCHOR_STRUCTS,
    BUNDLED_CRC_INDEX_PATH,
    CRC_ANCHOR_NAMES,
    CrcDonorRow,
    LayoutDigest,
    crc_index_document,
    layout_digest,
    verify_crc_classes,
    write_crc_index,
)

# Results stay in the untracked experiments/ working set, not beside this tracked copy.
RESULTS = REPO_ROOT / "experiments" / "crc_index" / "results"


# --------------------------------------------------------------------------- inputs
def manifest_by_filename() -> dict[str, dict]:
    """filename -> manifest row (banner, distro ...)."""
    rows = json.load(open(MANIFEST))["profiles"]
    return {r["filename"]: r for r in rows if r.get("filename")}


def compiler_from_banner(banner: str | None) -> str | None:
    """``clang`` / ``gcc`` / None, the way `profile_selector.compiler_from_banner` reads it."""
    if not banner:
        return None
    text = banner.lower()
    if "clang" in text:
        return "clang"
    if "gcc" in text:
        return "gcc"
    return None


# --------------------------------------------------------------------------- rows
def classify_record(rec: dict) -> str:
    """'crc' when the row can ship, else the reason it cannot."""
    if rec.get("error"):
        return f"error: {rec['error']}"
    source = rec["crcs"]["init_task"]["source"]
    if source != "crc":
        return source  # 'slot' or 'absent'
    if rec["layouts"].get("task_struct") is None:
        return "no task_struct in ISF"
    return "crc"


def row_from_record(rec: dict, manifest: dict[str, dict]) -> CrcDonorRow:
    entry = manifest.get(rec["filename"], {})
    anchors = {
        a: rec["crcs"][a]["value"] for a in CRC_ANCHOR_NAMES
        if rec["crcs"].get(a, {}).get("source") == "crc"
    }
    layouts = {
        struct: LayoutDigest(offsets=layout_digest(lay["offsets"]), size=lay["size"])
        for struct, lay in rec["layouts"].items() if lay is not None
    }
    arch = canonical_arch_name(rec["arch"]) or rec["arch"]
    return CrcDonorRow(
        arch=arch,
        distro=str(rec.get("distro") or ""),
        kernel_version=str(rec.get("kernel_version") or ""),
        filename=rec["filename"],
        isf_path=None,  # never shipped; the selector pairs the row with its manifest entry
        compiler=compiler_from_banner(entry.get("banner")),
        anchors=anchors,
        layouts=layouts,
    )


def build_rows(records: list[dict]) -> tuple[list[CrcDonorRow], list[dict]]:
    manifest = manifest_by_filename()
    rows: list[CrcDonorRow] = []
    excluded: list[dict] = []
    for rec in records:
        reason = classify_record(rec)
        if reason == "crc":
            rows.append(row_from_record(rec, manifest))
        else:
            excluded.append({"filename": rec["filename"], "arch": rec.get("arch"),
                             "kernel_version": rec.get("kernel_version"), "reason": reason})
    rows.sort(key=lambda r: (r.arch, r.distro, r.filename))
    return rows, excluded


# --------------------------------------------------------------------------- report
def build_report(rows: list[CrcDonorRow], excluded: list[dict], size_uncertain: frozenset,
                 out: Path, date: str, wall: float) -> str:
    per_arch = Counter(r.arch for r in rows)
    per_arch_distro = Counter((r.arch, r.distro) for r in rows)
    per_anchor = Counter(a for r in rows for a in r.anchors)
    classes = Counter((r.arch, a) for r in rows for a in r.anchors)
    distinct = Counter()
    for r in rows:
        for a, c in r.anchors.items():
            distinct[(r.arch, a, c)] += 1
    reasons = Counter(e["reason"].split(":")[0] for e in excluded)
    lines = [f"# CRC donor index build ({date})", "",
             f"Rows shipped: {len(rows)}; excluded: {len(excluded)} ({dict(reasons)}); "
             f"output {out} = {out.stat().st_size:,} bytes gz; wall {wall:.1f} s", "",
             "## Rows per arch", ""] + [f"- {a}: {n}" for a, n in sorted(per_arch.items())]
    lines += ["", "## Rows per (arch, distro)", ""]
    lines += [f"- {a} / {d}: {n}" for (a, d), n in sorted(per_arch_distro.items())]
    lines += ["", "## Anchors: rows carrying a true CRC / distinct CRC classes", ""]
    for a in CRC_ANCHOR_NAMES:
        n_classes = sum(1 for (arch, anchor, _c) in distinct if anchor == a)
        lines.append(f"- {a}: {per_anchor[a]} rows, {n_classes} classes "
                     f"({', '.join(f'{arch}={classes[(arch, a)]}' for arch in sorted(per_arch))})")
    lines += ["", f"## Size-uncertain (arch, anchor, crc, struct) classes: {len(size_uncertain)}", ""]
    for key in sorted(size_uncertain):
        lines.append(f"- {key[0]} __crc_{key[1]}={key[2]:#010x} -> {key[3]}")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- main
def collect_records(args: argparse.Namespace) -> list[dict]:
    if args.from_raw:
        return [json.loads(line) for line in open(args.from_raw)]
    corpus = load_corpus()
    if args.limit:
        corpus = corpus[:: max(1, len(corpus) // args.limit)][: args.limit]
    print(f"streaming {len(corpus)} ISFs with {args.workers} workers", flush=True)
    with Pool(args.workers) as pool:
        return list(pool.imap_unordered(extract_profile, corpus, chunksize=4))


def check_anchor_table() -> None:
    """The shipped table must say what the measurement measured."""
    measured = {a: tuple(v) for a, v in MEASURED_ANCHOR_STRUCTS.items() if v}
    shipped = {a: tuple(v) for a, v in ANCHOR_STRUCTS.items()}
    assert measured == shipped, f"ANCHOR_STRUCTS drifted from the measurement: {measured} != {shipped}"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--from-raw", type=Path, help="reuse a raw_<date>.jsonl from measure_crc_discrimination")
    ap.add_argument("--workers", type=int, default=10)
    ap.add_argument("--limit", type=int, default=0, help="evenly sample this many ISFs (streaming only)")
    ap.add_argument("--out", type=Path, default=BUNDLED_CRC_INDEX_PATH)
    args = ap.parse_args()
    check_anchor_table()
    t0 = time.perf_counter()
    date = _dt.date.today().isoformat()
    records = collect_records(args)
    rows, excluded = build_rows(records)
    verified, size_uncertain = verify_crc_classes(rows, refuse=True)   # raises CrcIndexError
    assert len(verified) == len(rows)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    write_crc_index(args.out, crc_index_document(verified))
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / f"crc_index_excluded_{date}.json").write_text(json.dumps(excluded, indent=1))
    report = build_report(verified, excluded, size_uncertain, args.out, date, time.perf_counter() - t0)
    (RESULTS / f"crc_index_build_{date}.md").write_text(report)
    print(report)
    with gzip.open(args.out, "rt") as fh:
        doc = json.load(fh)
    print(f"re-read {len(doc['rows'])} rows, schema {doc['schema_version']}; "
          f"raw json {os.path.getsize(args.out):,} bytes gz")


if __name__ == "__main__":
    main()
