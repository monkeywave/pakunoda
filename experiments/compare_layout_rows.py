"""Compare layout_eval rows: a git baseline commit vs the working tree.
Usage: compare_rows.py BASE_COMMIT [ids...]   (run from the repo root)
Reads the baseline run.json/merged.json with `git show <commit>:<path>` so no snapshot is needed."""
import json, subprocess, sys, pathlib
ROOT = pathlib.Path("experiments/layout_eval")
KEYS = ["layout_types", "ksymtab_adopted", "kallsyms_anchors", "kcrctab", "tracepoints_adopted",
        "vmcoreinfo_adopted", "banner_copy", "kaslr_shift", "hardware_anchor", "ksymtab_delta_vet", "modules_sweep",
        "modules_symbol"]
def git_json(commit, rel):
    r = subprocess.run(["git", "show", f"{commit}:{rel}"], capture_output=True, text=True)
    return json.loads(r.stdout) if r.returncode == 0 else None
def cur_json(rel):
    p = pathlib.Path(rel)
    return json.load(open(p)) if p.exists() else None
def diff(a, b, path=""):
    out = []
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b)):
            if k not in a: out.append(f"  + {path}.{k} = {str(b[k])[:120]}")
            elif k not in b: out.append(f"  - {path}.{k} = {str(a[k])[:120]}")
            else: out += diff(a[k], b[k], f"{path}.{k}")
    elif a != b:
        out.append(f"  ~ {path}: {str(a)[:100]} -> {str(b)[:100]}")
    return out
base = sys.argv[1]
ids = sys.argv[2:] or sorted(p.name for p in ROOT.iterdir() if (p / "run.json").exists())
for i in ids:
    rel = f"{ROOT}/{i}/run.json"; mrel = f"{ROOT}/{i}/merged.json"
    a, b = git_json(base, rel), cur_json(rel)
    if a is None or b is None:
        print(f"## {i}: missing ({'base' if a is None else 'cur'})"); continue
    lines = []
    for k in KEYS:
        lines += diff(a["metadata"].get(k), b["metadata"].get(k), k)
    wa, wb = set(a.get("warnings", [])), set(b.get("warnings", []))
    lines += [f"  - warning: {w[:140]}" for w in sorted(wa - wb)]
    lines += [f"  + warning: {w[:140]}" for w in sorted(wb - wa)]
    lines += diff(a.get("success"), b.get("success"), "success")
    lines += diff(a.get("harness", {}).get("exit_code"), b.get("harness", {}).get("exit_code"), "harness.exit_code")
    ma, mb = git_json(base, mrel), cur_json(mrel)
    if ma and mb:
        va = {k: v.get("rows") for k, v in ((ma.get("vol3") or {}).get("ours") or {}).items()}
        vb = {k: v.get("rows") for k, v in ((mb.get("vol3") or {}).get("ours") or {}).items()}
        lines += diff(va, vb, "vol3.ours.rows")
        lines += diff(ma.get("scores"), mb.get("scores"), "scores")
    ta, tb = a.get("timings", {}), b.get("timings", {})
    tl = [f"{k}: {ta.get(k, 0):.0f}->{tb.get(k, 0):.0f}s" for k in sorted(set(ta) | set(tb))
          if abs(ta.get(k, 0) - tb.get(k, 0)) > 5]
    print(f"## {i}: {'IDENTICAL' if not lines else f'{len(lines)} differences'}  [{', '.join(tl)}]")
    print("\n".join(lines))
