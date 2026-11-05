# The ground-truth harness

`experiments/ground_truth/harness_results.json` is the only file this harness
produces that is tracked in git. If you are here because you found a number in
it and want to know whether to trust it, read *Reading one row* and stop there.
The rest of this document is about regenerating the artifact, which is expensive
and which you almost certainly do not need to do.

All figures below were measured on 2026-08-31 against the artifact and cache as
they stand at commit `56089fd`. Where a claim could not be verified from the
repository it is marked as such rather than repeated.

## What it is

`experiments/ground_truth_harness.py` runs `pakunoda extract` over a corpus of
memory images, scores each result against whatever ground truth that image has,
and writes one versioned JSON artifact. It is the measuring instrument the rest
of the roadmap is judged against, so it does not compute its own metrics: symbol
and type agreement come from `isf_agreement.compare_isfs` and
`isf_agreement.compare_symbols`, the same code every other experiment uses.

What it adds on top is bucketing (every ground-truth symbol lands in exactly one
of exact / present-but-wrong / absent, so `exact + present_but_wrong + absent ==
ground_truth_total` always holds), coincidence separators, and per-rung
attribution.

The flow is four functions deep and worth knowing by name:

| Function | Does |
|---|---|
| `main` | selects the corpus, loops, merges, writes |
| `full_corpus` = `default_corpus` + `acquired_corpus` | 5 validation images + every dump found on disk under `experiments/dumps/acquired` |
| `obtain_run` | a cached run, **or a fresh extraction** — see the footgun below |
| `measure_image` | scores one run and returns the artifact row |
| `build_artifact` | wraps the rows in the versioned envelope |

The corpus is 25 images today: 5 from `default_corpus` (hardcoded paths under
`~/Downloads`) and 20 discovered from `experiments/dumps/acquired`. The acquired
half is discovered from the filesystem rather than transcribed, because that
directory is gitignored and ships via Zenodo.

## The three ground-truth kinds

`CorpusImage.ground_truth_kind` decides what a row can ever be scored on. In the
current artifact: 17 `paired_isf`, 3 `system_map`, 5 `none`.

| Kind | Ground truth | Can score symbols | Can score types |
|---|---|---|---|
| `paired_isf` | a dwarf2json-built ISF for that exact kernel | yes | yes |
| `system_map` | a `System.map` file | yes | **never** |
| `none` | nothing | no | no |

A `System.map` carries names and addresses and no type layout whatsoever, so a
`system_map` row's `types.measured` is `false` by construction, with
`TYPE_GT_SYSTEM_MAP_REASON` stating why. That is not a gap in the corpus to be
closed by trying harder; it is what the file format contains. `centos7_dump_mem`
carries a different reason again (`TYPE_GT_ABSENT_REASON`): its only type ground
truth is a `module.dwarf`, and reading that would need `dwarf2json` or
`pyelftools`, neither of which is installed. The harness records the reason
rather than manufacturing a zero.

`none` covers two very different situations, which is the source of a defect
fixed on 2026-08-31 (below): `mem.raw` is a genuine negative control with no
Linux kernel in it, while four acquired dumps are ordinary Linux images that
simply never had a paired ISF produced for them.

## Reading one row

Two questions, in order, before you read any number on a row:

1. **`symbols.measured`** — if `false`, there is no symbol reading on this row at
   all, and `symbols.reason` says why. Withheld is not zero.
2. **`run.isf_is_fossil`** — if `true`, the profile beside the record is an
   *earlier* run's. Treat every reading on that row as absent, not as zero.

In the current artifact **18 of 25 rows** have `symbols.measured: true`. Of the
seven that do not:

- **1** is the genuine negative control (`mem_raw_windows`);
- **2** declined and wrote no profile (`victoria_v8_memdump_raw`,
  `victoria_v8_kcore_elf`, both `exit_code: 2`, `isf_written: false`);
- **4** are ordinary acquisitions with no paired ground truth
  (`arch_6.19.10-arch1-1`, `opensuse-leap-15.6_6.4.0-150600.23-default`,
  `opensuse-tumbleweed_6.14.0-1-default`,
  `ubuntu-22.04-x86_5.15.0-173-generic`).

Do not count those seven as reconstruction failures, and do not count them as
seven negative controls. `types.measured` is `true` on 17 rows — exactly the
`paired_isf` ones.

Two more columns that are routinely misread:

- **`agreement` and `recall` are never combined.** Agreement divides by what both
  sides carry ("of what we emitted, how much is right"). Recall divides by all of
  ground truth, and its ceiling is set by the source kernel's
  `CONFIG_KALLSYMS_ALL` — a low recall against a DWARF ISF is a fact about that
  kernel, not a reconstruction failure.
- **`exact` at the low end is mostly coincidence.** On the 32-bit x86 images three
  names match by chance because tiny absolute constants collide with anything,
  which is why `exact_above_text_floor` and `largest_delta_class` are printed
  beside every exact count.

## The rung ladder

The cascade is a ladder, and a per-dump verdict cannot say which rung paid for
it. `RUNGS` is a flat tuple of 16 `Rung` records, each naming the
`--json` metadata key the rung publishes and, when it publishes one, the field
holding the symbol names it contributed. `build_rung_reports` turns that into
one `RungReport` per rung per image, plus a 17th synthetic row,
`UNATTRIBUTED_RUNG`, for every emitted symbol no rung claims.

Two of those rows share one metadata key. `ksymtab` and `ksymtab_percpu` both
read `ksymtab_adopted`, because the carve produces addresses in two spaces --
a kernel VA and a byte offset into `.data..percpu` -- and one summed `answered`
would leave a reader unable to tell which of the two a five-digit value was.
They partition rather than double count: `adopt_gap_symbols` guarantees one
adopter per name.

Adding a rung means adding a row to `RUNGS`. No other part of the harness knows
the ladder's shape.

Each report carries **fired / answered / answered_correctly /
answered_incorrectly / answered_unverifiable**. The distinctions matter:

- **fired** is keyed on the metadata block being *present*, not on it being
  non-empty — so "ran and contributed nothing" is distinguishable from "never
  ran".
- **answered_unverifiable** is the third outcome a two-way split hides. A symbol
  a rung contributed that ground truth does not carry is neither right nor wrong.
  Charging it either way would turn the rung's score into a statement about
  ground-truth coverage. **This is also the grade a fabricated symbol gets** —
  see below.
- **`unattributed` is large and that is expected.** Per-symbol provenance does
  not exist yet (task T7); today most symbols come from BTF and kallsyms, which
  publish no provenance, and the harness declines to guess. In the current
  artifact `unattributed` fires on 22 of 25 rows.

Rungs that fire anywhere in the current artifact: `symbol_aliases` (18 rows),
`vmcoreinfo` (17), `donor_profile` (4), `no_btf_fallback` (4), then
`ksymtab`, `tracepoints`, `system_map`, `init_task_anchor` and
`synthesized_symbols` at one row each. Those counts predate `ksymtab_percpu`,
`btf_percpu` and `vmcoreinfo_layout`, which have never been measured -- they were added to `RUNGS`
after the current artifact was published, and until it is regenerated their
absence from this list means "not yet reported", not "did not fire". The
`ksymtab` row's own `answered 0` on all four images it fired on is a measured
fact and a separate one.

## The cache, and why it is not disposable

`experiments/ground_truth/isf_cache/` holds four files per image —
`<image_id>.isf.json`, `.run.json`, `.stdout.json`, `.stderr.log`. It is
gitignored. Today it holds 97 files (25 run records, 25 stdout, 25 stderr, and
22 ISFs — the three declining images wrote none) totalling **657 MB**.

**The source comment is misleading and this is the one thing to take away from
this document.** `experiments/ground_truth_harness.py` lines 95-97 describes the
cache as "fully regenerable, which is why only the artifact above is tracked",
and `isf_cache/.gitignore` repeats it. Regenerable in principle; in practice:

- The full rebuild on 2026-08-31 ran from **09:38:43 to 11:10:27** local —
  **91.7 minutes** wall, of which 89.1 minutes was inside the cascade.
- It requires **155.9 GB** of memory dumps (155,919,525,139 bytes summed over the
  25 `dump_bytes` fields) that **have no working download URL**.
  `scripts/download_dumps.sh` is a stub: it prints
  `Dumps are hosted at: [INSTITUTION URL PENDING]` and downloads nothing.

So the cache is cheap to *describe* as regenerable and expensive to actually
regenerate, and on a machine that is not this one it currently cannot be
regenerated at all. Treat it as irreplaceable working data, not as scratch.

Where the 91 minutes goes — five images account for 4,762.7 s of the 5,345.7 s
total (89 %), and the other twenty each finish in 73 s or less:

| Image | Wall (s) |
|---|---|
| `ubuntu-18.04_4.15.0-213-generic` | 2450.0 |
| `debian-10_4.19.0-27-amd64` | 909.4 |
| `mem_raw_windows` | 691.2 |
| `centos-7_3.10.0-1160.el7` | 479.5 |
| `centos7_dump_mem` (CentOS 7 `dump.mem`) | 232.6 |

`EXTRACT_TIMEOUT_SECONDS` is 5400 (90 minutes), and **no image in this cache
generation hit it** — the slowest run used 45 % of the ceiling and exited 0. That
ceiling is deliberately not a performance budget: an earlier half-hour ceiling
killed `ubuntu-18.04` mid-run and replaced a real measurement with a fabricated
failure.

A `--reuse-cache` pass over all 25 images costs minutes, not hours: it re-reads
the cached records and re-hashes the dumps. Hashing dominates, and hashing is
155.9 GB. Measured on this machine with the harness's own `sha256_file`, a
1.07 GB dump hashed at **2.11 GB/s**, which puts a floor of about **1.2 minutes**
on the hashing alone. (The orchestrator reports the full pass at about three
minutes; that end-to-end figure was not re-measured here.)

### `--reuse-cache` is not read-only

This is a live footgun. `obtain_run` (line 878) does not "use the cache or fail";
it calls `load_cached_run` and, **if that returns `None`, falls straight through
to `run_cascade`** — a real extraction of that image. `load_cached_run` returns
`None` whenever `<image_id>.run.json` is missing, unparseable, or lacks an
`exit_code` key (an exit code is required rather than inferred, because an
inferred one would silently pass the negative control).

And `run_cascade` is destructive: it stats the ISF before and after the
subprocess and, if a file is present that this run did not write, calls
`_drop_fossil_isf`, which **deletes it** unless the run timed out. So a single
corrupted `run.json` can turn a "just reuse the cache" invocation into a
multi-minute re-extraction that removes a cached ISF.

Safe pre-flight — assert all 25 records parse and carry an exit code:

```bash
env/bin/python - <<'EOF'
import json, pathlib
c = pathlib.Path("experiments/ground_truth/isf_cache")
bad = []
for r in sorted(c.glob("*.run.json")):
    try:
        d = json.loads(r.read_text())
    except Exception as e:
        bad.append((r.name, str(e))); continue
    if "exit_code" not in d:
        bad.append((r.name, "no exit_code"))
n = len(list(c.glob("*.run.json")))
print(f"{n} records, {len(bad)} unusable: {bad}")
EOF
```

It printed `25 records, 0 unusable` on 2026-08-31.

## Fossils

A cached ISF can be the **previous** run's. If a re-run times out or declines
while an older profile still sits beside the record, the harness would otherwise
credit this run with the earlier run's symbols and types — a mispairing the file
count cannot reveal, because 25 images of which 3 decline leave 22 ISFs whether
or not one of them is stale.

Detection is by **stat signature, not by exit code**. `_stat_signature` (line
697) reads `(st_mtime_ns, st_size, st_ino)` before the subprocess starts and
again after it exits; the run wrote the file if and only if the two readings
differ. All three fields together, because any one alone can survive a rewrite:
an in-place rewrite of identical length keeps the size, and an atomic write
through a temporary keeps neither mtime nor size but changes the inode.

Exit code would be the wrong key. `_negative_control`'s own docstring records
that a written-but-unusable ISF still counts as a decline — that file is the
run's own output, and keying deletion on a non-zero exit would delete legitimate
output.

Two outcomes:

- run wrote no ISF and did **not** time out → `_drop_fossil_isf` deletes the
  stale file, and the record says so on stderr;
- run wrote no ISF and **did** time out → the file is kept (a run that measured
  nothing has no standing to overturn the previous answer, and the cache costs
  minutes per image), and the record carries `isf_is_fossil: true`.

`measurable_isf` (line 1003) then declines to read that file, so the row reports
no counts and no buckets, with `FOSSIL_ISF_REASON` in place of them.

**If you see `isf_is_fossil: true`, treat that row's readings as absent, not as
zero.** No row in the current artifact carries it.

One caveat on the current cache generation: its `run.json` records were written
before the `isf_is_fossil` field existed and contain only
`{"exit_code", "wall_seconds", "timed_out"}`. `load_cached_run` defaults the
missing field to `false`, which happens also to be true of every run in this
generation, since none of them timed out.

## What the 2026-08-31 work bought

### A retired fabrication

`centos7_dump_mem`'s `isf_symbol_count` moved **84931 → 84930** between the
2026-08-30 artifact (`git show HEAD:experiments/ground_truth/harness_results.json`,
schema 1.0.0, commit `df2f78a…-dirty`) and the 2026-08-31 rebuild. Exactly one
symbol, and it matches the `ksymtab` rung's report on that row in the older
artifact:

```json
{"rung_id": "ksymtab", "fired": true, "answered": 1,
 "answered_correctly": 0, "answered_incorrectly": 0,
 "answered_unverifiable": 1,
 "detail": {"provenance": "__ksymtab carve", "layout": "abs64", "entry_count": 15}}
```

Fifteen entries spelling a single name. `src/pakunoda/recovery/ksymtab.py` now
names that shape in `_naming_is_sufficient`: *"Fifteen entries spelling one name
is the shape that once published a glibc symbol into a kernel profile."* The
naming floor (`_MIN_NAMED_EXPORTS`, plus the requirement that named symbols be a
majority of entries) rejects it.

Three hedges belong with that number and none of them are optional:

1. **The oracle did not catch it.** The harness graded the symbol
   `answered_unverifiable`, not incorrect — ground truth did not carry the name,
   so the harness declined to judge it. A human found the fabrication.
2. **The before/after is inference, not measurement.** The two artifacts are
   separated by a full cache rebuild *and* by code changes made at two different
   `-dirty` working trees (`66531fb…-dirty`, `cfca5be…-dirty`) before landing as
   commits. Attributing the one-symbol delta to the naming gate is the most
   plausible reading of it, not a controlled result.
3. **n is 2, not 25.** The `ksymtab` rung fired on **2 of 25** images before and
   **1 of 25** after. The honest phrasing is *gone from the one image that
   produced it*. "Gone from all 25" would inflate n with 23 images that never
   fired the rung.

The surviving `ksymtab` row is `debian-10_4.19.0-27-amd64`, `{"layout":
"prel32_v2", "entry_count": 1138}` — the corpus's only legitimate ksymtab record.

Not verified here: the specific identity of the fabricated symbol, the address it
was published at, and the section it was carved out of. Those details are not
recorded anywhere in the repository (`grep -rn` over `src/`, `experiments/`,
`tests/` and `docs/` finds no mention), and the cached ISF that carried it has
since been overwritten.

### Two artifact defects fixed, both of which made the artifact state untruths

**A declined run was scored as an empty reconstruction.** After the rebuild, both
`victoria_v8` rows had `exit_code: 2` and `isf_written: false`, yet carried
`symbols.measured: true` with `agreement: 0.0` and `absent: 28236` — a full
column of misses no run earned. (That reading is from the intermediate artifact
the harness produced at commit `cfca5be`, before the fix in `0d5f81b`; it never
reached the tracked file.) The cause was that `_score_against_ground_truth` guarded only on
`run.isf_is_fossil`, while `measurable_isf` declines for **two** reasons: a
fossil, and no profile at all. The second case now returns `ABSENT_ISF_REASON`,
and only for the symbol column — the ground-truth kinds already own the better
type reason.

**Four ordinary acquired dumps were labelled negative controls.** The `"none"`
branch hardcoded `TYPE_GT_NONE_REASON` ("negative control: no ground truth of any
kind") into the *symbol* column, and `_acquired_image` gives any acquisition with
no paired dwarf2json ISF the same `"none"` kind `mem.raw` has. So
`arch_6.19.10-arch1-1`, both `opensuse` rows and
`ubuntu-22.04-x86_5.15.0-173-generic` each simultaneously carried
`negative_control: null`, a correct `types.reason`
(`ACQUIRED_GT_ABSENT_REASON`), and a false `symbols.reason` calling them negative
controls. Both columns now take one reason, because having no ground-truth file
is one fact about the row rather than two about its columns.

Verify both in the current artifact:

```bash
env/bin/python -c "
import json
a = json.load(open('experiments/ground_truth/harness_results.json'))
for e in a['images']:
    if not e['symbols'].get('measured'):
        print(e['image_id'], '|', e['negative_control'], '|', e['symbols']['reason'][:60])
"
```

## Running it

```bash
env/bin/python experiments/ground_truth_harness.py                 # reuse cached ISFs (default)
env/bin/python experiments/ground_truth_harness.py --force-extract # re-run the cascade
env/bin/python experiments/ground_truth_harness.py --only memory_vmem
```

Flags, from `parse_args` (line 1342):

| Flag | Default | Notes |
|---|---|---|
| `--reuse-cache` | on | the default; sets `force_extract=False` |
| `--force-extract` | off | re-runs everything selected |
| `--only IMAGE_ID` | none | repeatable; exits 2 if nothing matches |
| `--cache-dir` | `experiments/ground_truth/isf_cache` | |
| `--output` | `experiments/ground_truth/harness_results.json` | also the file `_previous_entries` reads |
| `--no-hash` | hashing on | nulls `dump_sha256` on every row |
| `--downloads` | `~/Downloads` | relocates the five validation images |
| `--acquired-root` | `experiments/dumps/acquired` | |

The ones that bite:

- **`--force-extract` is not resumable, and leaves no per-entry provenance.**
  Interrupt it and the cache is silently half one generation and half another,
  with nothing in the records able to say which is which. There is no per-entry
  generation stamp; only the artifact envelope carries `generated` and `commit`,
  and it is written once, at the end. If a rebuild is interrupted, the honest
  recovery is to finish it, not to merge across it.
- **`--no-hash` buys very little.** It nulls `dump_sha256` on every row —
  destroying the one field that lets a reader confirm a row was measured against
  the file they have — to save a couple of minutes of hashing (see the measured
  throughput above). Use it while iterating, never for an artifact you intend to
  commit.
- **`--output` to a fresh path is safer than overwriting.** `_previous_entries`
  (line 1285) reads the *output* path. Point `--output` at a new file and
  `previous` is `[]`, so every row in the result is this run's and it is
  structurally impossible for `merge_entries` to carry a stale row through.
- **`acquired_corpus` returns `()` silently** when its root is not a directory
  (line 354, `if not base.is_dir(): return ()`). No warning, no error. Run with
  the Zenodo dumps unmounted and you measure five images, not 25 — and if you
  overwrite an existing artifact, `merge_entries` will fill the other twenty rows
  back in from the previous file, producing something that looks complete and is
  twenty rows stale.

### Merge semantics

`merge_entries` (line 1266) overlays the fresh rows onto the previous artifact's
rows by `image_id`, then orders the result by the corpus's own order; anything
not in the corpus order is kept at the end so a dropped image does not vanish
from history unannounced.

This exists for `--only`. Without it a one-image run would write an artifact
containing one image and silently drop the other 24 — the one thing a file that
later tasks diff against must never do. The cost is that the merge is invisible
in the output: a merged row is indistinguishable from a freshly measured one, so
a full-corpus run over a stale artifact and a `--only` run over the same artifact
produce files of the same shape. That is exactly why a fresh `--output` path is
the safer habit.

## `schema_version`, and diffing two artifacts

Currently **1.3.0**. The rule, from the `#:` comment above `SCHEMA_VERSION`: the
version is bumped *whenever a key is removed or its meaning changes*, so that a
reader diffing two artifacts can tell a changed number from a changed schema.

The field is **documentary only**. Nothing reads it back out of an artifact:
`_previous_entries` ignores it, `gate_compare.py` never touches it, and the one
test that mentions it compares against the imported constant. A bump therefore
records a change for a human reader; it cannot make any tool refuse a mismatched
diff.

**1.1.0 withholds two classes of reading that 1.0.0 reported:**

1. everything taken from a fossil profile, which is an earlier run's and not that
   row's;
2. the symbol buckets wherever no profile was written at all.

So a row that carried `exact` / `absent` / `agreement` under 1.0.0 may carry none
of them under 1.1.0, with a `reason` string instead.

Two things to know before diffing:

- **No 1.0.0 artifact remains in the working tree.** The tracked file at `HEAD`
  is still 1.0.0 (`git show HEAD:experiments/ground_truth/harness_results.json`),
  and older ones are recoverable from history. They are not safe to diff against
  naively: a 1.0.0 artifact's fossil rows report the fossil's own numbers *as
  though that run had produced them*, which is precisely the mispairing 1.1.0
  exists to stop.
- **The 1.1.0 range is not homogeneous.** The version was bumped in `cfca5be` for
  the fossil withholding; the absent-profile withholding landed afterwards, in
  `0d5f81b`, without a further bump. Two artifacts can therefore both declare
  `1.1.0` and disagree about whether a declined run's buckets are reported.
  **Diff on `commit` and `generated`, not on `schema_version` alone.**

**1.2.0 changes what `expected.cascade_should_decline` means.** It used to be an
assertion held only by the negative control; it is now also a pin on a known
defect. The `decline_is_a_defect` key beside it — and inside `negative_control` —
says which of the two a given row is. A reader diffing a 1.1.0 artifact against a
1.2.0 one must not take a `true` there for a claim that declining is correct
without reading that key first.

**1.3.0 carries two independent changes.**

1. `run` gains `profile_probe` and `profile_selection_tier`, both nullable and
   both always present. `profile_probe` is the donor-gate verdict dict
   (`accepted`, `anchor`, `init_task_phys`, `checks`), stamped on *every* gate
   outcome including refusal. `profile_selection_tier` is a string
   (`exact_banner`, `exact_release`, `nearest_build`, `closest_version`,
   `unknown`) stamped only when a donor is accepted. So **a null
   `profile_selection_tier` beside a non-null `profile_probe` means the gate
   refused** — that pairing is information, not a gap in the record. Both keys
   are emitted unconditionally rather than only when the cascade writes them,
   because `gate_compare._differing_paths` walks the union of baseline and
   current keys: a key that comes and goes would report `MISSING` churn on every
   run where donor selection moved.
2. `symbols.agreement` changes meaning on the `pixel7_android16_6.1.134` row.
   Ground truth is now de-shifted onto the link frame before scoring, which moved
   that row from `0.0000` to `1.0000` **without the cascade changing at all**.
   The same frame work adds a `ground_truth.frame` block to `system_map` rows and
   makes `exact_above_text_floor` and `text_floor` nullable — they are withheld
   on a row scored in the runtime frame. A reader diffing a 1.2.0 artifact
   against a 1.3.0 one must not read that agreement jump as a cascade
   improvement.

Adding the two `run` keys makes every row differ from a 1.2.0 baseline, so the
first `gate_compare` run after this change fails on all rows by construction. The
fix is to regenerate the baseline, not to relax the comparison.

**Regenerate with a full run, not `--only`.** `merge_entries` folds the previous
artifact's rows in verbatim, so a `--only` run over a 1.2.0 artifact carries the
untouched rows forward *without* the two new keys while still stamping
`schema_version: 1.3.0` on the envelope. That is the one place the rectangular-row
invariant does not hold, and since nothing reads `schema_version` back, the bump
cannot warn you about it.

A minimal row-level diff:

```bash
env/bin/python - <<'EOF'
import json, subprocess
cur = json.load(open("experiments/ground_truth/harness_results.json"))
old = json.loads(subprocess.run(
    ["git", "show", "HEAD:experiments/ground_truth/harness_results.json"],
    capture_output=True, text=True).stdout)
oldm = {e["image_id"]: e for e in old["images"]}
for e in cur["images"]:
    o = oldm.get(e["image_id"])
    if o and o["symbols"].get("measured") != e["symbols"].get("measured"):
        print(e["image_id"], o["symbols"].get("measured"), "->", e["symbols"].get("measured"))
EOF
```
