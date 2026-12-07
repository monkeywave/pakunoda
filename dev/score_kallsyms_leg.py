#!/usr/bin/env python3
"""Score the kallsyms leg alone against a ``System.map``, frame-aware and gated.

The ground-truth harness scores the *emitted profile*, so it scores no image
that emits none.  Three corpus images do exactly that, and the kallsyms leg on
them was therefore measured by hand -- which is how the roadmap acquired an item
describing the i386 leg as decoding 87 % of its addresses wrong at
``confidence=0.6``.  That item is an artifact of the measurement.  This script
is the measurement done properly, so the next one does not have to be by hand.

Two corrections separate it from a naive scorer, and each is worth a
double-digit swing on a real image:

*Frames.*  ``System.map`` is the linker's record; a kernel loaded at a KASLR
slide publishes those addresses plus the slide.  Raw equality then measures the
slide.  Measured here: CentOS 7 3.10.0-1062 scores **0.35 %** raw and
**100.00 %** in frame (modal delta ``0x26e00000``), and Debian 4.19.0-12-686
scores **0.00 %** raw and **100.00 %** in frame (modal delta ``0x4000000``,
i.e. 35,885 of 35,885 shared names off by exactly 67,108,864).

*Build identity.*  A ``System.map`` from a sibling build of the same kernel
version relates to the image by no single translation at all, because functions
grew and shrank and every later symbol drifted.  Debian 2.6.26-2-686 is that
case: its modal delta covers **13.25 %** and the pairing spreads over hundreds
of difference classes, so the oracle is refused rather than scored.  The
``--witness`` pass then says which side the image itself agrees with.  On that
image, over 400 disagreeing text symbols, the reconstruction's addresses read a
function-entry byte pattern **83.75 %** of the time and the map's **13.75 %** --
chance.  So the leg was right and the oracle was the wrong build, which is the
exact inverse of what the roadmap item claims.

Usage::

    python experiments/score_kallsyms_leg.py \\
        --dump "$HOME/Downloads/temp_extract_dir 2/Ulysses/victoria-v8.memdump.img" \\
        --arch x86_32 \\
        --system-map ".../System.map-2.6.26-2-686" \\
        --witness

``--arch`` is mandatory and never guessed: this script measures one leg in
isolation and has no discovery wave to establish an architecture, and defaulting
it is how a 32-bit image gets scored through 64-bit structure sizes.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping

    from pakunoda.arch.base import ArchDefinition

from _shared import REPO_ROOT, ratio, sanitize_path, utc_timestamp
from oracle_frame import (
    FUNCTION_ENTRY_PATTERNS,
    ContentWitness,
    align_frames,
    content_witness,
    judge_oracle,
)
from system_map import SystemMap, load_system_map

sys.path.insert(0, str(REPO_ROOT / "src"))
from pakunoda.arch.registry import get_arch, list_archs  # noqa: E402
from pakunoda.config import PakunodaConfig  # noqa: E402
from pakunoda.core.memory_dump import MemoryDump  # noqa: E402
from pakunoda.scanners.kallsyms_scanner import KallsymsScanner  # noqa: E402

#: How many disagreeing symbols the content witness reads on each side.  Large
#: enough that a two-to-one margin is not noise and small enough that the pass
#: costs a fraction of a second on a 268 MB image; the measured victoria margin
#: (83.75 % against 13.75 %) is stable well below this.
WITNESS_SAMPLE = 400

#: kallsyms type letters naming symbols that live in kernel text.  Only those
#: are handed to the content witness: its byte patterns are function prologues,
#: and asking whether a data symbol's first bytes look like a ``push %ebp`` is a
#: question with no meaning either way.
TEXT_LETTERS = frozenset("TtWw")


def scan_kallsyms(dump_path: Path, arch_name: str) -> dict[str, Any]:
    """Drive `KallsymsScanner` over one image and return its best result's data.

    The highest-confidence result wins, which is the pipeline's own selection
    rule; measuring a lower-confidence table would score something the tool
    would never have adopted.
    """
    arch = _require_arch(arch_name)
    with MemoryDump(dump_path) as dump:
        results = KallsymsScanner().scan(dump, arch, PakunodaConfig())
    if not results:
        return {}
    best = max(results, key=lambda r: r.confidence)
    return {
        "confidence": best.confidence,
        "evidence": list(best.evidence),
        "symbols": best.metadata.get("symbols") or {},
        "symbol_types": best.metadata.get("symbol_types") or {},
        "decoded_entries": best.metadata.get("decoded_entries"),
        "relative_base": best.metadata.get("relative_base"),
        "base_strategy": best.metadata.get("base_strategy"),
        "base_frame": best.metadata.get("base_frame"),
    }


def _require_arch(arch_name: str) -> ArchDefinition:
    """The `ArchDefinition` *arch_name* names, or a hard failure.

    ``argparse`` already restricts the flag to `list_archs`, so a miss here
    means the registry and that list disagree -- which is worth a loud failure
    rather than a scan through a silently substituted architecture.
    """
    arch = get_arch(arch_name)
    if arch is None:
        raise SystemExit(f"unknown architecture {arch_name!r}")
    return arch


def _witness_translation(arch_name: str, override: int | None) -> int:
    """The constant `run_witness` subtracts from both claimed addresses.

    An architecture with no default linear-map base is not guessed at: the
    witness is refused with the flag that supplies one, because a wrong
    constant here does not bias the margin but an *unmapped* one destroys the
    sample entirely.
    """
    if override is not None:
        return override
    base = _require_arch(arch_name).default_linear_map_base()
    if base is None:
        raise SystemExit(
            f"{arch_name} publishes no default linear-map base; "
            "pass --virt-to-phys to run the content witness"
        )
    return int(base)


def score(pak_addresses: Mapping[str, int], gt: SystemMap) -> dict[str, Any]:
    """Raw and in-frame agreement for one pairing, with the oracle's verdict.

    Both figures are reported whatever the verdict, because the pair is the
    finding: a raw figure far below an in-frame one is the frame defect, and an
    in-frame figure that is also low is the pairing defect.  What the verdict
    governs is whether either may be *quoted as the leg's accuracy*, which is
    what ``oracle.usable`` says.

    Every key here has a counterpart in `ground_truth_harness.SymbolBuckets`
    under a different name -- ``raw_exact`` is its ``exact``, ``raw_agreement``
    its ``agreement``, and the in-frame pair and ``frame``/``oracle`` are
    shared outright.  The two are deliberately not one function: that one
    scores the *emitted profile* and needs a recall denominator, a text floor
    and a ``compare_symbols`` pass this one has no use for, and it is a private
    helper of a 2,000-line harness this script would otherwise have to import
    whole.  What the two do share is `oracle_frame`, which is the part that was
    worth extracting; the residual overlap is the raw-equality loop below.  If
    a third scorer appears, extract that loop rather than copying it again.
    """
    accepted = gt.addresses_by_name
    alignment = align_frames(pak_addresses, accepted)
    verdict = judge_oracle(alignment)

    raw_exact = sum(
        pak_addresses[name] in addresses
        for name, addresses in accepted.items()
        if name in pak_addresses
    )

    return {
        "pakunoda_symbols": len(pak_addresses),
        "ground_truth_names": len(accepted),
        "shared": alignment.shared,
        "raw_exact": raw_exact,
        "raw_agreement": round(ratio(raw_exact, alignment.shared), 4),
        "exact_in_frame": alignment.delta_names,
        "agreement_in_frame": round(alignment.delta_share, 4),
        "frame": alignment.as_dict(),
        "oracle": verdict.as_dict(),
    }


def disagreeing_text_symbols(
    pak_addresses: Mapping[str, int],
    symbol_types: Mapping[str, str],
    gt: SystemMap,
) -> list[str]:
    """Text symbols the two sides place differently, in a stable order.

    Restricted to names the map gives exactly one address, because a repeated
    name has no single "the oracle's answer" to read bytes at, and to text
    letters, because the witness's patterns are function prologues.
    """
    return sorted(
        name
        for name, address in pak_addresses.items()
        if symbol_types.get(name, "") in TEXT_LETTERS
        and len(gt.addresses_by_name.get(name, ())) == 1
        and address not in gt.addresses_by_name[name]
    )


def _sample(names: list[str], size: int) -> list[str]:
    """Up to *size* names spread evenly across *names*.

    Spread rather than the first *size*, because a kernel's symbol table is
    ordered by address and the leading run is the one region a sibling build
    still agrees with -- sampling only there would measure the agreement instead
    of the drift.
    """
    if len(names) <= size:
        return names
    step = len(names) / size
    return [names[int(i * step)] for i in range(size)]


def run_witness(
    dump_path: Path,
    pak_addresses: Mapping[str, int],
    symbol_types: Mapping[str, str],
    gt: SystemMap,
    virt_to_phys: int,
    patterns: tuple[bytes, ...],
) -> ContentWitness:
    """Ask the image which side of the disagreements it agrees with.

    *virt_to_phys* is subtracted from both sides' virtual addresses, so it
    cancels out of the comparison: whatever it is, the two hypotheses are read
    through the same translation and the margin between them is unaffected by
    getting it slightly wrong.  That is why a single constant is enough here and
    a page-table walk is not needed.
    """
    names = _sample(disagreeing_text_symbols(pak_addresses, symbol_types, gt), WITNESS_SAMPLE)

    def pairs() -> Iterator[tuple[int, int]]:
        for name in names:
            yield (
                pak_addresses[name] - virt_to_phys,
                gt.addresses_by_name[name][0] - virt_to_phys,
            )

    with MemoryDump(dump_path) as dump:
        return content_witness(dump.read, pairs(), patterns)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Command line for one image, one architecture, one oracle."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dump", type=Path, required=True)
    parser.add_argument("--arch", required=True, choices=list_archs(), help="never guessed")
    parser.add_argument("--system-map", type=Path, required=True)
    parser.add_argument(
        "--witness",
        action="store_true",
        help="attribute a refusal by reading the image at both claimed addresses",
    )
    parser.add_argument(
        "--virt-to-phys",
        type=lambda v: int(v, 0),
        default=None,
        help=(
            "constant subtracted from both sides for --witness; defaults to the "
            "architecture's default linear-map base. Cancels out of the margin"
        ),
    )
    parser.add_argument("--patterns", default="x86", choices=sorted(FUNCTION_ENTRY_PATTERNS))
    parser.add_argument("--json", type=Path, default=None, help="write the report here")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Scan, score, gate, optionally attribute, and print."""
    args = parse_args(argv)
    scan = scan_kallsyms(args.dump, args.arch)
    if not scan:
        print(f"no kallsyms table found in {args.dump}")
        return 1

    gt = load_system_map(args.system_map)
    report: dict[str, Any] = {
        "generated": utc_timestamp(),
        "dump": sanitize_path(args.dump),
        "arch": args.arch,
        "system_map": sanitize_path(args.system_map),
        "scan": {k: v for k, v in scan.items() if k not in ("symbols", "symbol_types")},
        **score(scan["symbols"], gt),
    }

    if args.witness and not report["oracle"]["usable"]:
        delta = _witness_translation(args.arch, args.virt_to_phys)
        witness = run_witness(
            args.dump,
            scan["symbols"],
            scan["symbol_types"],
            gt,
            delta,
            FUNCTION_ENTRY_PATTERNS[args.patterns],
        )
        report["content_witness"] = {"virt_to_phys": delta, **witness.as_dict()}

    _print_report(report)
    if args.json is not None:
        args.json.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return 0


def _print_report(report: dict[str, Any]) -> None:
    """One block per finding, raw beside in-frame so the pair is the reading."""
    frame = report["frame"]
    print(f"dump              {report['dump']}  ({report['arch']})")
    print(f"oracle            {report['system_map']}")
    print(
        f"kallsyms          {report['pakunoda_symbols']} symbols, "
        f"confidence {report['scan']['confidence']}, "
        f"{report['scan']['decoded_entries']} decoded entries, "
        f"base {report['scan']['base_strategy']}"
    )
    print(f"shared names      {report['shared']} of {report['ground_truth_names']}")
    print(f"raw agreement     {report['raw_agreement']:.4%}  ({report['raw_exact']})")
    print(
        f"frame delta       {frame['delta_hex']}  covering {frame['delta_share']:.4%} "
        f"over {frame['classes']} classes (cover {frame['translation_cover']:.4%})"
    )
    print(f"in-frame          {report['agreement_in_frame']:.4%}  ({report['exact_in_frame']})")
    # Printed separately because the in-frame figure above is the *modal* class
    # alone, and quoting it as the leg's accuracy undercounts by the size of the
    # section-relative population: on CentOS 7 the 296 per-CPU symbols are
    # `A`-typed and inside `__per_cpu_start`..`__per_cpu_end`, correctly at
    # delta 0 while the image sits at +0x26e00000, which is the difference
    # between 99.65 % and 100.00 %.
    if frame["delta"] and frame["zero_names"]:
        print(
            f"  + section-rel   {frame['zero_names']} at delta 0 -> "
            f"{frame['translation_cover']:.4%} of the overlap accounted for"
        )
    usable = report["oracle"]["usable"]
    print(f"oracle verdict    {'USABLE' if usable else 'REFUSED'}")
    if not usable:
        print(f"                  {report['oracle']['reason']}")
    if "content_witness" in report:
        w = report["content_witness"]
        print(
            f"content witness   reconstruction {w['reconstruction_rate']:.2%} vs "
            f"oracle {w['oracle_rate']:.2%} over {w['sampled']} symbols "
            f"-> favours the {w['favours']}"
        )


if __name__ == "__main__":
    raise SystemExit(main())
