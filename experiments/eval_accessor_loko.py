"""Leave-one-kernel-out evaluation of the code leg (leg B, job 2.8).

For every mined dump the accessor model is re-aggregated from the caches of
every *other* kernel (`mine_accessor_model.build_model`), the layout harness
runs that dump with BTF ablated and ``PAKUNODA_ACCESSOR_MODEL`` pointing at the
held-out model, and the code leg's claims are scored against ground truth.

Hold-out groups are keyed on ``kernel.release`` (so the arista, cumulus and
sonic acquisitions of one kernel leave together), and every
``6.1.128-pakunoda-*`` build forms one group. The two kernels the miner's
`MIN_LABEL_YIELD` text gate keeps out of every model are still targets: they
show whether the solver stays silent on text it reads wrongly.

Threshold analysis replays each function's alignment from the target's own
cache (labels named by the target's BTF), so a rejected function can be judged
"would have been correct". The replay sees only labelled observations, so its
pairs can differ slightly from the solver's; acceptance always comes from the
solver's own record, correctness from the replay.

Usage::

    env/bin/python experiments/eval_accessor_loko.py [--only ID]... [--limit N]
        [--rerun] [--score-only]

Outputs (gitignored): ``experiments/accessor_loko/<id>/model.json.gz``,
``experiments/accessor_loko/<id>/rows/<id>/merged.json``,
``experiments/accessor_loko/summary.md`` and ``summary.json``.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import mine_accessor_model as miner  # noqa: E402
from score_layout_leg import VERIFIED_VERDICTS  # noqa: E402

from pakunoda.recovery.accessor_model import load_accessor_model  # noqa: E402
from pakunoda.recovery.layout.accessor_align import (  # noqa: E402
    MIN_PAIRS,
    MIN_SCORE,
    MIN_TAU,
    Observed,
    align,
    votes,
)

REPO_ROOT = miner.REPO_ROOT
OUT_ROOT = REPO_ROOT / "experiments" / "accessor_loko"
LEG_A_ROOT = REPO_ROOT / "experiments" / "layout_eval"
HARNESS = REPO_ROOT / "experiments" / "score_layout_leg.py"
SUMMARY_MD = OUT_ROOT / "summary.md"
SUMMARY_JSON = OUT_ROOT / "summary.json"
MODEL_ENV = "PAKUNODA_ACCESSOR_MODEL"
GROUPED_PREFIX = "6.1.128-pakunoda-"
CODE = "code"

#: The Stage-1 contract; ``__state`` stands for ``state`` on pre-5.14 kernels.
STAGE1 = (
    "ptrace", "exit_state", "__state", "thread_pid", "signal", "sighand", "nsproxy",
    "files", "fs", "real_cred", "cred", "pid", "tgid", "comm", "tasks", "mm",
    "active_mm", "real_parent", "parent", "group_leader", "ptraced", "ptrace_entry",
)
MEMBER_ALIASES = {"state": "__state"}
#: Plan acceptance: these members covered on >= PLAN_COVERAGE of held-out x86_64 kernels.
PLAN_MEMBERS = ("ptrace", "exit_state", "signal", "sighand")
PLAN_COVERAGE = 0.8
#: The (MIN_SCORE, MIN_TAU) candidates the threshold grid reports.
GRID_SCORES = (0.4, 0.5, 0.6, 0.7, 0.8)
GRID_TAUS = (0.0, 0.25, 0.5, 0.75)
#: Substrings of the code leg's refusal templates (`recovery/layout/accessors.py`).
CODE_REFUSAL_MARKERS = ("code leg:", "functions disagree", "one function (",
                        "votes a negative offset", "internal dissent")


# --------------------------------------------------------------------------- hold-out


def group_key(cache: dict[str, Any]) -> str:
    """The hold-out group: the kernel release, with the custom 6.1.128 builds as one."""
    release = cache["release"]
    return GROUPED_PREFIX if release.startswith(GROUPED_PREFIX) else release


def all_caches() -> list[dict[str, Any]]:
    """Every cache file of the BTF corpus, mined or skipped."""
    everything = argparse.Namespace(only=[], exclude=[], limit=0)
    return miner.load_caches(miner.corpus_entries(everything))


def select_targets(caches: list[dict[str, Any]], args: argparse.Namespace) -> list[dict[str, Any]]:
    """Mined caches (in or gated out of the model), filtered by --only / --limit."""
    targets = [c for c in caches if "functions" in c and (not args.only or c["id"] in args.only)]
    return targets[: args.limit] if args.limit else targets


def target_dir(target_id: str) -> Path:
    return OUT_ROOT / target_id


def write_target_model(target: dict[str, Any], caches: list[dict[str, Any]],
                       memo: dict[str, bytes]) -> Path:
    """The held-out model for *target*; members of one group get the same bytes."""
    group, path = group_key(target), target_dir(target["id"]) / "model.json.gz"
    path.parent.mkdir(parents=True, exist_ok=True)
    if group in memo:
        path.write_bytes(memo[group])
        return path
    document = miner.build_model([c for c in caches if group_key(c) != group])
    leaked = [s["id"] for s in document["sources"] if s["release"] == target["release"]]
    assert not leaked, f"held-out model for {target['id']} contains {leaked}"
    miner.write_model(document, path)
    memo[group] = path.read_bytes()
    return path


def rows_dir(target_id: str) -> Path:
    return target_dir(target_id) / "rows"


def merged_path(target_id: str) -> Path:
    return rows_dir(target_id) / target_id / "merged.json"


def run_harness(target_id: str, model_path: Path) -> int:
    """One harness invocation with the held-out model; its console goes to ``harness.log``."""
    cmd = [sys.executable, str(HARNESS), "--only", target_id, "--out", str(rows_dir(target_id)),
           "--rerun", "--no-vol3"]
    env = {**os.environ, MODEL_ENV: str(model_path)}
    rows_dir(target_id).mkdir(parents=True, exist_ok=True)
    with open(target_dir(target_id) / "harness.log", "w", encoding="utf-8") as log:
        return subprocess.run(cmd, env=env, stdout=log, stderr=subprocess.STDOUT,
                              check=False).returncode


# --------------------------------------------------------------------------- claims


def load_json(path: Path) -> dict[str, Any] | None:
    return json.loads(path.read_text()) if path.is_file() else None


def scored_claims(merged: dict[str, Any] | None) -> list[dict[str, Any]]:
    """The harness's per-claim verdicts, or none when the row has no GT scores."""
    return ((merged or {}).get("scores") or {}).get("claims") or []


def has_code(claim: dict[str, Any]) -> bool:
    return CODE in (claim.get("source") or "").split("+")


def is_wrong(claim: dict[str, Any]) -> bool:
    """A claim the GT contradicts (the harness's false pin)."""
    return bool(claim.get("false_pin")) or claim.get("verdict") == "off_by"


def tally(claims: list[dict[str, Any]]) -> dict[str, int]:
    """``claims``, ``exact`` (verified), ``wrong`` and ``unverifiable`` counts."""
    return {
        "claims": len(claims),
        "exact": sum(c.get("verdict") in VERIFIED_VERDICTS for c in claims),
        "wrong": sum(is_wrong(c) for c in claims),
        "unverifiable": sum(c.get("verdict") == "unverifiable" for c in claims),
    }


def code_claim_report(claims: list[dict[str, Any]]) -> dict[str, Any]:
    """Code-sourced claims split into B-only and agreements, plus every wrong one."""
    code = [c for c in claims if has_code(c)]
    return {
        "b_only": tally([c for c in code if c.get("source") == CODE]),
        "agree": tally([c for c in code if c.get("source") != CODE]),
        "wrong_instances": [c for c in code if is_wrong(c)],
    }


def stage1_pins(claims: list[dict[str, Any]], b_only: bool = False) -> dict[str, str]:
    """Stage-1 member -> verdict for the task_struct claims (B-only claims when asked)."""
    pins = {}
    for claim in claims:
        name = MEMBER_ALIASES.get(claim.get("member") or "", claim.get("member"))
        if claim["struct"] != "task_struct" or name not in STAGE1:
            continue
        if not b_only or claim.get("source") == CODE:
            pins[name] = claim.get("verdict", "?")
    return pins


def coverage(claims: list[dict[str, Any]], leg_a: list[dict[str, Any]] | None) -> dict[str, Any]:
    """Which Stage-1 members leg A pinned alone, B newly pinned, and the merged run verified."""
    merged = stage1_pins(claims)
    return {
        "leg_a": sorted(stage1_pins(leg_a)) if leg_a is not None else None,
        "new_by_b": sorted(stage1_pins(claims, b_only=True)),
        "pinned": sorted(merged),
        "verified": sorted(m for m, v in merged.items() if v in VERIFIED_VERDICTS),
    }


# --------------------------------------------------------------------------- replay


def truth_map(cache: dict[str, Any]) -> dict[tuple[str, str], int]:
    """``(struct, member) -> offset`` the target's own BTF gave its labels (disp - sub).

    Mirrors the vote rule of ``accessor_align.votes`` over cached label rows, which
    carry no ``Observed`` to build its ``(Observed, AccessorLabel)`` pairs from.
    """
    seen: dict[tuple[str, str], set[int]] = {}
    for row in cache["functions"].values():
        for lab in row["labels"]:
            seen.setdefault((lab["struct"], lab["member"]), set()).add(lab["disp"] - lab["sub"])
    return {key: next(iter(found)) for key, found in seen.items() if len(found) == 1}


def replay_observed(labels: list[dict[str, Any]]) -> tuple[Observed, ...]:
    """The target's labelled observations, in instruction order, as solver input."""
    return tuple(Observed(lab["base"], lab["disp"], lab["width"], lab["kind"], order, 0)
                 for order, lab in enumerate(labels))


def replay_verdict(record: dict[str, Any], cache: dict[str, Any], model: Any,
                   truth: dict[tuple[str, str], int]) -> dict[str, Any]:
    """``replay`` (correct / wrong / no_votes / unknown) and ``pairs`` for the record's variant."""
    labels = (cache["functions"].get(record["name"]) or {}).get("labels") or []
    variants = model.variants_for(record["name"], cache["arch"], cache["release"])
    variant = next((v for v in variants if record["variant_release"] in v.releases), None)
    if not labels or variant is None:
        return {"replay": "unknown", "pairs": None}
    alignment = align(replay_observed(labels), variant.labels)
    return {"replay": vote_verdict(votes(alignment).offsets, truth),
            "pairs": len(alignment.pairs)}


def vote_verdict(offsets: Any, truth: dict[tuple[str, str], int]) -> str:
    """``wrong`` when any vote contradicts the BTF truth, ``correct`` when all are confirmed."""
    if not offsets:
        return "no_votes"
    if any(key in truth and truth[key] != at for key, at in offsets.items()):
        return "wrong"
    return "correct" if all(key in truth for key in offsets) else "unknown"


def function_rows(records: list[dict[str, Any]], cache: dict[str, Any],
                  model_path: Path) -> list[dict[str, Any]]:
    """Every aligned / below-threshold record with the replay's correctness verdict."""
    model, truth = load_accessor_model(model_path), truth_map(cache)
    return [{"name": r["name"], "status": r["status"], "score": r["score"], "tau": r["tau"],
             "variant_release": r["variant_release"],
             **replay_verdict(r, cache, model, truth)}
            for r in records if r["status"] in ("aligned", "below_threshold")]


# --------------------------------------------------------------------------- per target


def leg_a_row(target_id: str) -> dict[str, Any] | None:
    return load_json(LEG_A_ROOT / target_id / "merged.json")


def acceptance(merged: dict[str, Any] | None) -> dict[str, Any] | None:
    """``accepted``/``declined`` and the false-pin count of a harness row."""
    if merged is None:
        return None
    leg = merged.get("leg") or {}
    return {"accepted": leg.get("accepted"), "declined": leg.get("declined"),
            "false_pins": (merged.get("scores") or {}).get("false_pin_count")}


def leg_times(merged: dict[str, Any]) -> dict[str, float | None]:
    """The code stage's and the whole layout leg's seconds."""
    stages = (merged.get("leg") or {}).get("leg_timings") or {}
    code = stages.get(CODE)
    return {"code_s": round(code, 2) if code is not None else None,
            "layout_s": (merged.get("timings") or {}).get("layout_types"),
            "total_s": (merged.get("timings") or {}).get("total")}


def target_row(cache: dict[str, Any]) -> dict[str, Any] | None:
    """The scored row of one target, or None before its harness run finished."""
    merged = load_json(merged_path(cache["id"]))
    if merged is None:
        return None
    claims, leg_a = scored_claims(merged), leg_a_row(cache["id"])
    records = (merged.get("leg") or {}).get("code_functions") or []
    model_path = target_dir(cache["id"]) / "model.json.gz"
    return {
        "id": cache["id"], "arch": cache["arch"], "release": cache["release"],
        "in_model": miner.usable(cache), "label_yield": round(miner.label_yield(cache), 2),
        "loko": acceptance(merged), "leg_a": acceptance(leg_a),
        "gt_scored": merged.get("scores") is not None and not merged.get("gt_build_mismatch"),
        "code": code_claim_report(claims),
        "coverage": coverage(claims, scored_claims(leg_a) if leg_a else None),
        "status_histogram": dict(Counter(r["status"] for r in records)),
        "functions": function_rows(records, cache, model_path),
        "refusals_code": [r for r in (merged.get("leg") or {}).get("refusals", [])
                          if any(marker in r for marker in CODE_REFUSAL_MARKERS)],
        "times": leg_times(merged),
    }


# --------------------------------------------------------------------------- aggregate


def extreme(rows: list[dict[str, Any]], key: str, pick: Any) -> float | None:
    values = [r[key] for r in rows if r[key] is not None]
    return round(pick(values), 3) if values else None


def threshold_analysis(targets: list[dict[str, Any]]) -> dict[str, Any]:
    """Score/tau bounds of accepted-correct, rejected-correct and every wrong function."""
    rows = [dict(f, target=t["id"], in_model=t["in_model"]) for t in targets
            for f in t["functions"]]
    ok_in = [r for r in rows if r["status"] == "aligned" and r["replay"] == "correct"]
    ok_out = [r for r in rows if r["status"] == "below_threshold" and r["replay"] == "correct"]
    gated = [r for r in ok_out if rejection_cause(r) != "pairs"]
    return {
        "min_score": MIN_SCORE, "min_tau": MIN_TAU,
        "accepted_correct": len(ok_in), "rejected_correct": len(ok_out),
        "lowest_accepted_correct": {"score": extreme(ok_in, "score", min),
                                    "tau": extreme(ok_in, "tau", min)},
        "highest_rejected_correct": {"score": extreme(gated, "score", max),
                                     "tau": extreme(gated, "tau", max)},
        "rejected_correct_by_cause": dict(Counter(rejection_cause(r) for r in ok_out)),
        "wrong": [r for r in rows if r["replay"] == "wrong"],
        "replay_histogram": dict(Counter(f"{r['status']}/{r['replay']}" for r in rows)),
        "grid": threshold_grid(rows),
    }


def rejection_cause(row: dict[str, Any]) -> str:
    """Which gate a below-threshold function failed: pairs (replayed), score, tau or both."""
    if row["pairs"] is not None and row["pairs"] < MIN_PAIRS:
        return "pairs"
    low_score, low_tau = row["score"] < MIN_SCORE, row["tau"] < MIN_TAU
    return "score+tau" if low_score and low_tau else "score" if low_score else "tau"


def threshold_grid(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Correct / wrong functions a (score, tau) gate would accept, over a small grid.

    Pairs come from the replay; a row the replay could not judge is left out.
    """
    judged = [r for r in rows if r["replay"] in ("correct", "wrong")
              and r["pairs"] is not None and r["pairs"] >= MIN_PAIRS]
    return [{"score": s, "tau": t,
             **Counter(r["replay"] for r in judged if r["score"] >= s and r["tau"] >= t)}
            for s in GRID_SCORES for t in GRID_TAUS]


def plan_coverage(targets: list[dict[str, Any]]) -> dict[str, Any]:
    """Share of held-out x86_64 kernels (text-gate passing) with each plan member verified."""
    x86 = [t for t in targets if t["arch"] == "x86_64" and t["in_model"]]
    shares = {m: sum(m in t["coverage"]["verified"] for t in x86) / len(x86) if x86 else 0.0
              for m in PLAN_MEMBERS}
    return {"x86_64_targets": len(x86), "shares": shares,
            "met": bool(x86) and all(s >= PLAN_COVERAGE for s in shares.values())}


def aggregate(targets: list[dict[str, Any]]) -> dict[str, Any]:
    """Totals over every scored target plus the plan's two acceptance checks."""
    wrong = [dict(c, target=t["id"]) for t in targets for c in t["code"]["wrong_instances"]]
    sums = {part: Counter() for part in ("b_only", "agree")}
    for t in targets:
        for part, counter in sums.items():
            counter.update(t["code"][part])
    return {
        "targets": len(targets), "code_claims": {k: dict(v) for k, v in sums.items()},
        "wrong_but_confident": wrong, "plan_wrong_met": not wrong,
        "plan_coverage": plan_coverage(targets),
        "status_histogram": dict(sum((Counter(t["status_histogram"]) for t in targets),
                                     Counter())),
        "thresholds": threshold_analysis(targets),
    }


# --------------------------------------------------------------------------- report


def accepted_cell(acc: dict[str, Any] | None) -> str:
    if acc is None:
        return "n/a"
    state = "yes" if acc["accepted"] else f"no ({acc['declined']})"
    return f"{state}, fp {acc['false_pins']}"


def fraction(counts: dict[str, int]) -> str:
    return f"{counts['exact']}/{counts['claims']}"


def table_row(t: dict[str, Any]) -> str:
    """One Markdown row of the per-target table."""
    hist, cov = t["status_histogram"], t["coverage"]
    cells = [
        t["id"] + ("" if t["in_model"] else " (gated)"), t["arch"], t["release"],
        accepted_cell(t["loko"]), accepted_cell(t["leg_a"]),
        fraction(t["code"]["b_only"]), fraction(t["code"]["agree"]),
        str(len(t["code"]["wrong_instances"])), ", ".join(cov["new_by_b"]) or "-",
        f"{hist.get('aligned', 0)}/{sum(hist.values())}",
        str(t["times"]["code_s"]), str(t["times"]["layout_s"]),
    ]
    return "| " + " | ".join(cells) + " |"


TABLE_HEADER = (
    "| target | arch | release | LOKO accepted | leg-A accepted | B-only exact/claims "
    "| agree exact/claims | wrong | newly pinned by B (Stage 1) | aligned/functions "
    "| code s | layout s |\n|" + "---|" * 12
)


def wrong_lines(wrong: list[dict[str, Any]]) -> list[str]:
    """Every wrong-but-confident claim with its full evidence."""
    if not wrong:
        return ["None."]
    lines = []
    for c in wrong:
        lines.append(f"- `{c['target']}` {c['struct']}.{c['member']}: claimed {c['offset']}, "
                     f"GT {c.get('gt_offset')} [{c['tier']}/{c['source']}]")
        lines += [f"    - {e}" for e in c.get("evidence") or []]
    return lines


def threshold_lines(th: dict[str, Any]) -> list[str]:
    """The re-pinning numbers for `MIN_SCORE` / `MIN_TAU`."""
    lines = [
        f"Current thresholds: MIN_SCORE {th['min_score']}, MIN_TAU {th['min_tau']}.",
        f"- aligned and correct: {th['accepted_correct']}; lowest score "
        f"{th['lowest_accepted_correct']['score']}, lowest tau "
        f"{th['lowest_accepted_correct']['tau']}",
        f"- below threshold but would have been correct: {th['rejected_correct']}; among those "
        f"with >= {MIN_PAIRS} pairs, highest score "
        f"{th['highest_rejected_correct']['score']}, highest tau "
        f"{th['highest_rejected_correct']['tau']}",
        f"  (failed gate: {th['rejected_correct_by_cause']})",
        f"- status/replay histogram: {th['replay_histogram']}", "",
        *grid_lines(th["grid"]),
        "", "Functions whose votes the replay finds wrong (any status):", "",
    ]
    return lines + ([f"- `{r['target']}`{'' if r['in_model'] else ' (gated)'} {r['name']}: "
                     f"{r['status']}, score {r['score']:.3f}, tau {r['tau']:.3f}, "
                     f"variant {r['variant_release']}" for r in th["wrong"]] or ["None."])


def grid_lines(grid: list[dict[str, Any]]) -> list[str]:
    """The (score, tau) gate grid as a Markdown table of ``correct/wrong`` counts."""
    return [
        "Functions (>= 2 replayed pairs, replay-judged) a gate would accept, correct/wrong:", "",
        "| score >= | " + " | ".join(f"tau >= {t}" for t in GRID_TAUS) + " |",
        "|---|" + "---|" * len(GRID_TAUS),
        *(f"| {s} | " + " | ".join(grid_cell(grid, s, t) for t in GRID_TAUS) + " |"
          for s in GRID_SCORES),
    ]


def grid_cell(grid: list[dict[str, Any]], score: float, tau: float) -> str:
    cell = next(g for g in grid if g["score"] == score and g["tau"] == tau)
    return f"{cell.get('correct', 0)}/{cell.get('wrong', 0)}"


def coverage_lines(targets: list[dict[str, Any]]) -> list[str]:
    """Stage-1 member x {leg A alone, newly by B, verified in the LOKO run} counts."""
    lines = ["| member | leg A pinned | newly by B | verified (LOKO run) |", "|---|---|---|---|"]
    for member in STAGE1:
        leg_a = sum(member in (t["coverage"]["leg_a"] or []) for t in targets)
        new = sum(member in t["coverage"]["new_by_b"] for t in targets)
        ver = sum(member in t["coverage"]["verified"] for t in targets)
        lines.append(f"| {member} | {leg_a} | {new} | {ver}/{len(targets)} |")
    return lines


def summary_lines(targets: list[dict[str, Any]], agg: dict[str, Any], pending: int) -> list[str]:
    """The whole ``summary.md``."""
    plan = agg["plan_coverage"]
    return [
        "# Accessor model -- leave-one-kernel-out", "",
        f"{len(targets)} targets scored, {pending} pending. Code claims: B-only "
        f"{agg['code_claims']['b_only']}, agreements {agg['code_claims']['agree']}.", "",
        f"- wrong-but-confident: {len(agg['wrong_but_confident'])} "
        f"({'MET' if agg['plan_wrong_met'] else 'FAILED'}; target 0)",
        f"- plan coverage over {plan['x86_64_targets']} held-out x86_64 kernels: "
        + ", ".join(f"{m} {s:.0%}" for m, s in plan["shares"].items())
        + f" ({'MET' if plan['met'] else 'NOT MET'}; target >= {PLAN_COVERAGE:.0%} each)",
        f"- function status histogram: {agg['status_histogram']}", "",
        TABLE_HEADER, *(table_row(t) for t in targets), "",
        "## Wrong-but-confident claims", "", *wrong_lines(agg["wrong_but_confident"]), "",
        "## Thresholds", "", *threshold_lines(agg["thresholds"]), "",
        "## Stage-1 coverage", "", *coverage_lines(targets), "",
    ]


def write_summary(targets: list[dict[str, Any]], pending: int) -> dict[str, Any]:
    """Rewrite ``summary.md`` / ``summary.json`` from every scored target."""
    agg = aggregate(targets)
    OUT_ROOT.mkdir(parents=True, exist_ok=True)
    SUMMARY_MD.write_text("\n".join(summary_lines(targets, agg, pending)))
    SUMMARY_JSON.write_text(json.dumps({"aggregate": agg, "targets": targets}, indent=1,
                                       default=str))
    return agg


# --------------------------------------------------------------------------- main


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--only", action="append", default=[], help="target id (repeatable)")
    parser.add_argument("--limit", type=int, default=0, help="at most N targets")
    parser.add_argument("--rerun", action="store_true", help="re-run targets that have rows")
    parser.add_argument("--score-only", action="store_true", help="rescore existing rows only")
    return parser.parse_args()


def evaluate(target: dict[str, Any], caches: list[dict[str, Any]], memo: dict[str, bytes],
             rerun: bool) -> None:
    """Write the held-out model and, unless rows exist, run the harness on *target*."""
    model_path = write_target_model(target, caches, memo)
    if merged_path(target["id"]).is_file() and not rerun:
        print(f"[{target['id']}] rows exist, scoring only", flush=True)
        return
    start = time.monotonic()
    code = run_harness(target["id"], model_path)
    print(f"[{target['id']}] harness exit {code} in {time.monotonic() - start:.0f}s", flush=True)


def scored_rows(targets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [row for t in targets if (row := target_row(t)) is not None]


def main() -> int:
    args = parse_args()
    caches = all_caches()
    targets, memo = select_targets(caches, args), {}
    print(f"{len(targets)} targets", flush=True)
    for index, target in enumerate(targets):
        if not args.score_only:
            evaluate(target, caches, memo, args.rerun)
        agg = write_summary(scored_rows(targets[: index + 1]), len(targets) - index - 1)
        print(f"[{target['id']}] wrong-but-confident so far: "
              f"{len(agg['wrong_but_confident'])}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
