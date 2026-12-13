# The ground-truth harness

Of the files that the harness produces, only `experiments/ground_truth/harness_results.json` is
tracked in Git. If you want to interpret a measurement in that file, start with *Reading one
row*. The remaining sections explain how to regenerate the artifact. This is expensive and
rarely necessary.

The measurements in this document refer to the artifact and cache examined on 2026-08-31 at
commit `56089fd`. The line numbers and descriptions of the cache refer to that snapshot. We
identify claims that we could not verify from the repository.

## What it is

`experiments/ground_truth_harness.py` runs `pakunoda extract` on a corpus of memory images. It
compares each result with the ground truth available for that image and stores the results in a
single versioned JSON artifact.

We use these measurements to assess the other changes on the roadmap. To keep the results
comparable across experiments, the harness uses the same functions for type and symbol agreement
as the other experiments, `isf_agreement.compare_isfs` and `isf_agreement.compare_symbols`.

The harness assigns each ground-truth symbol to exactly one of three categories. A symbol can
match exactly, have the wrong address or be absent. Consequently,
`exact + present_but_wrong + absent == ground_truth_total` always holds. The harness also
reports indicators of coincidental matches and attributes results to individual rungs.

`main` coordinates four operations. The table lists the function responsible for each.

| Function | Purpose |
|---|---|
| `main` | Select the corpus, process the images, merge the results and write the artifact. |
| `full_corpus` = `default_corpus` + `acquired_corpus` | Combine the 5 validation images with all dumps found under `experiments/dumps/acquired`. |
| `obtain_run` | Load a cached run or **start a new extraction**. See the warning about cache reuse below. |
| `measure_image` | Score a single run and return the corresponding row. |
| `build_artifact` | Combine the rows in a versioned JSON document. |

The corpus comprised 25 images. For the 5 validation images in `default_corpus`, the harness
uses fixed paths under `~/Downloads`. It found the other 20 under `experiments/dumps/acquired`.
Since this directory is excluded from Git and distributed via Zenodo, the harness reads its
contents directly from the file system.

## The three ground-truth kinds

The field `CorpusImage.ground_truth_kind` determines which measurements are possible for an
image. The artifact contains 17 rows of kind `paired_isf`, 3 of kind `system_map` and 5 of kind
`none`.

| Kind | Ground truth | Can score symbols | Can score types |
|---|---|---|---|
| `paired_isf` | an ISF generated with dwarf2json for the exact kernel build | yes | yes |
| `system_map` | a `System.map` file | yes | **never** |
| `none` | nothing | no | no |

A `System.map` file lists names and addresses but contains no type layouts. Consequently,
`types.measured` is always `false` for a `system_map` row. The harness records
`TYPE_GT_SYSTEM_MAP_REASON` to explain this limitation of the file format.

For `centos7_dump_mem`, the only type reference is a `module.dwarf` file. Reading it would
require `dwarf2json` or `pyelftools`, neither of which was installed. The harness therefore
records `TYPE_GT_ABSENT_REASON` and leaves the measurement unavailable. A value of zero would
imply that a comparison took place.

The `none` category covers two distinct cases. Our negative control, `mem.raw`, contains no
Linux kernel. In the other four acquisitions, the kernel is present but the corresponding ISF is
missing. Treating these cases alike caused one of the defects corrected on 2026-08-31.

## Reading one row

Before interpreting any value in a row, check these two fields in order.

1. **`symbols.measured`**. If the value is `false`, the harness did not measure symbol
   agreement. Read `symbols.reason` to find out why. Do not assign a score of zero.
2. **`run.isf_is_fossil`**. If the value is `true`, the cached profile belongs to an earlier
   run. Treat all measurements in this row as missing.

In the artifact examined here, **18 of 25 rows** have `symbols.measured: true`. The other seven
fall into three groups.

- **1** is the negative control (`mem_raw_windows`).
- **2** runs declined to produce a profile (`victoria_v8_memdump_raw` and
  `victoria_v8_kcore_elf`). Both report `exit_code: 2` and `isf_written: false`.
- **4** acquisitions lack paired ground truth (`arch_6.19.10-arch1-1`,
  `opensuse-leap-15.6_6.4.0-150600.23-default`, `opensuse-tumbleweed_6.14.0-1-default` and
  `ubuntu-22.04-x86_5.15.0-173-generic`).

Do not count these seven rows as reconstruction failures or as seven negative controls. Only the
17 `paired_isf` rows have `types.measured` set to `true`.

Two further distinctions affect the interpretation of a row.

- **Read `agreement` and `recall` separately.** Agreement uses the symbols common to both
  profiles as its denominator. Recall uses all symbols in the ground truth. The source kernel's
  `CONFIG_KALLSYMS_ALL` setting limits the achievable recall. A low value against a DWARF ISF
  can therefore reflect the kernel configuration even when reconstruction succeeds.
- **Small `exact` counts can largely reflect coincidences.** On the 32-bit x86 images, three
  names match by chance because small absolute constants can coincide. To help identify such
  cases, the harness reports `exact_above_text_floor` and `largest_delta_class` alongside every
  exact count.

## The rung ladder

A verdict for the entire image cannot identify which step of the cascade supplied a particular
symbol. The tuple `RUNGS` contains 16 `Rung` records. Each record identifies the metadata key
that the rung publishes under `--json` and, where available, the field that lists its symbol
names.

For each image, `build_rung_reports` creates one `RungReport` per rung. A 17th, synthetic row
(`UNATTRIBUTED_RUNG`) collects all emitted symbols that no rung claims.

Both `ksymtab` and `ksymtab_percpu` read `ksymtab_adopted`. The carve can return a kernel VA or
a byte offset into `.data..percpu`. Combining both in one `answered` count would make it
difficult to interpret a five-digit value. The rows cover disjoint sets because
`adopt_gap_symbols` assigns each name to one adopter.

To define a new rung, append an entry to `RUNGS`. No other part of the harness depends on the
composition of the ladder.

Each report contains **fired**, **answered**, **answered_correctly**, **answered_incorrectly**
and **answered_unverifiable**. Interpret these fields as follows.

- **fired** indicates that the metadata block exists, even if it is empty. This distinguishes a
  rung that ran without contributing a symbol from one that never ran.
- **answered_unverifiable** applies if a rung supplies a name missing from the ground truth. A
  classification as correct or incorrect would make the score depend on the coverage of the
  reference. **A fabricated symbol can also receive this grade**, as the example below shows.
- **`unattributed` can contain many symbols.** The harness did not yet have per-symbol
  provenance (task T7). Most symbols came from BTF and kallsyms, which supplied no such
  information. The harness left the source unspecified, and `unattributed` had `fired` set to
  `true` for 22 of the 25 images.

In this artifact, `symbol_aliases` ran for 18 images, `vmcoreinfo` for 17, and `donor_profile`
and `no_btf_fallback` for 4 each. The summary lists one image each for `ksymtab`, `tracepoints`,
`system_map`, `init_task_anchor` and `synthesized_symbols`.

The counts predate the addition of `ksymtab_percpu`, `btf_percpu` and `vmcoreinfo_layout` to
`RUNGS`. Their absence means that the artifact does not yet report them. Only a new measurement
can show whether they ran.

The original notes separately report `answered 0` for all four images on which `ksymtab` ran.
This count of four conflicts with the single image listed in the summary above. The number of
symbols contributed and the number of images on which a rung ran are separate measurements.

## The cache, and why it is not disposable

The cache in `experiments/ground_truth/isf_cache/` can contain four files per image
(`<image_id>.isf.json`, `.run.json`, `.stdout.json` and `.stderr.log`). Git ignores this
directory. The cache examined here contained 97 files totalling **657 MB**. It held 25 run
records, 25 stdout files, 25 stderr logs and 22 ISFs. Three runs declined to write an ISF.

**Keep the cache.** Lines 95–97 of `experiments/ground_truth_harness.py` describe it as "fully
regenerable, which is why only the artifact above is tracked". The file `isf_cache/.gitignore`
repeats that statement. Although regeneration is possible in principle, two constraints matter
in practice.

- The full rebuild on 2026-08-31 ran from **09:38:43 to 11:10:27** local time. Of the
  **91.7 minutes** of wall-clock time, the cascade accounted for 89.1 minutes.
- Rebuilding requires **155.9 GB** of memory dumps (155,919,525,139 bytes across the 25
  `dump_bytes` fields). At the time of the measurement, there was **no working download URL**.
  The stub `scripts/download_dumps.sh` printed `Dumps are hosted at: [INSTITUTION URL PENDING]`
  without downloading any files.

Without the original dumps, another machine could not reproduce this cache. Treat it as
irreplaceable working data.

Five images accounted for 4,762.7 s of the 5,345.7 s spent in the cascade (89 %). Each of the
remaining twenty took at most 73 s.

| Image | Wall (s) |
|---|---|
| `ubuntu-18.04_4.15.0-213-generic` | 2450.0 |
| `debian-10_4.19.0-27-amd64` | 909.4 |
| `mem_raw_windows` | 691.2 |
| `centos-7_3.10.0-1160.el7` | 479.5 |
| `centos7_dump_mem` (CentOS 7 `dump.mem`) | 232.6 |

`EXTRACT_TIMEOUT_SECONDS` is 5400 (90 minutes). **No image reached this limit** during the
rebuild. The slowest run used 45 % of the available time and exited with status 0.

The timeout serves a different purpose from a performance target. An earlier limit of 30 minutes
interrupted `ubuntu-18.04` during extraction and caused the harness to report a failure in place
of a valid measurement.

A `--reuse-cache` pass over all 25 images takes a few minutes. The harness reads the cached
records and recalculates the hashes of 155.9 GB of dumps. Hashing accounts for most of the time.

On the measurement machine, `sha256_file` processed a 1.07 GB dump at **2.11 GB/s**. At that
rate, hashing the corpus alone takes at least **1.2 minutes**. The orchestrator reported
approximately three minutes for the full pass. We did not independently repeat that end-to-end
measurement.

### `--reuse-cache` is not read-only

**A cache miss starts a new extraction.** The function `obtain_run` (line 878) calls
`load_cached_run`. If the result is `None`, it immediately calls `run_cascade` for that image.

`load_cached_run` returns `None` if `<image_id>.run.json` is missing, cannot be parsed or lacks
an `exit_code` key. Inferring the exit code could silently pass the negative control, so the
harness requires an explicit value.

`run_cascade` compares the ISF file metadata before and after the subprocess runs. If an ISF
exists but the current run did not write it, `_drop_fossil_isf` **deletes the file** unless the
run timed out. A single corrupt `run.json` can therefore trigger several minutes of extraction
and the loss of a cached ISF, even with `--reuse-cache`.

Before reusing the cache, verify that all 25 records parse correctly and contain an exit code.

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

On 2026-08-31, the check returned `25 records, 0 unusable`.

## Fossils

If extraction times out or declines, a cached ISF may still belong to the **previous** run.
Using it would attribute the earlier run's symbols and types to the current one. Counting the
files cannot detect this mismatch. With 25 images and 3 declines, the cache can contain 22 ISFs
even if one of them is stale.

The harness uses a **stat signature** to identify stale files. Before and after the subprocess
runs, `_stat_signature` (line 697) reads `(st_mtime_ns, st_size, st_ino)`. The harness considers
the file newly written if and only if the two signatures differ.

A single field can remain unchanged during a rewrite. For example, an in-place rewrite can
preserve the file size. An atomic replacement through a temporary file changes the inode even if
the other fields do not distinguish the files.

The exit code alone is insufficient. As the `_negative_control` docstring explains, a run that
writes an unusable ISF still counts as a decline. Deleting the file on every non-zero exit would
discard legitimate output from that run.

If a previous ISF remains on disk and the current run writes no new one, the outcome depends on
whether the run timed out.

- **No timeout.** `_drop_fossil_isf` deletes the stale file and reports the deletion on stderr.
- **Timeout.** The harness keeps the previous file and sets `isf_is_fossil: true`. The
  interrupted run produced no measurement that could replace the earlier result, and rebuilding
  the cache can take several minutes per image.

`measurable_isf` (line 1003) refuses to read a stale file. The row contains `FOSSIL_ISF_REASON`
in place of the counts and categories.

**If `isf_is_fossil: true`, treat the measurements as missing. Do not assign zeros.** No row in
the artifact examined here has this flag set.

The `run.json` records in this cache predate `isf_is_fossil`. They contain only
`{"exit_code", "wall_seconds", "timed_out"}`. When the field is missing, `load_cached_run`
assumes `false`. This default is correct for this cache because none of the runs timed out.

## What the 2026-08-31 work bought

### A retired fabrication

Between the artifact from 2026-08-30
(`git show HEAD:experiments/ground_truth/harness_results.json`, schema 1.0.0, commit
`df2f78a…-dirty`) and the rebuild on 2026-08-31, `isf_symbol_count` for `centos7_dump_mem`
decreased by one (**84931 → 84930**). The difference matches the contribution recorded for the
`ksymtab` rung in the earlier artifact.

```json
{"rung_id": "ksymtab", "fired": true, "answered": 1,
 "answered_correctly": 0, "answered_incorrectly": 0,
 "answered_unverifiable": 1,
 "detail": {"provenance": "__ksymtab carve", "layout": "abs64", "entry_count": 15}}
```

All fifteen entries yielded the same name. The function `_naming_is_sufficient` in
`src/pakunoda/recovery/ksymtab.py` describes this case explicitly. *"Fifteen entries spelling
one name is the shape that once published a glibc symbol into a kernel profile."* The check now
requires both `_MIN_NAMED_EXPORTS` and a majority of named entries, which excludes this pattern.

Three qualifications are necessary when interpreting this difference.

1. **A human identified the fabricated symbol.** The reference did not contain the name, so the
   harness classified it as `answered_unverifiable`. The oracle could not detect the error.
2. **The cause remains an inference.** Between the two measurements, the cache was rebuilt and
   the code changed in two `-dirty` working trees (`66531fb…-dirty` and `cfca5be…-dirty`) before
   the changes were committed. The naming check is the most plausible explanation for the
   difference of one symbol, but the comparison did not isolate its effect.
3. **The sample size is two.** The `ksymtab` rung ran on **2 of 25** images before the change
   and **1 of 25** afterwards. The fabricated symbol disappeared from the one image that
   produced it. A claim covering all 25 would include 23 images on which the rung never ran.

The remaining `ksymtab` row belongs to `debian-10_4.19.0-27-amd64`. Its entry,
`{"layout": "prel32_v2", "entry_count": 1138}`, is the only legitimate ksymtab record in the
corpus.

We could not verify the fabricated symbol's name, its published address or the section from
which it was carved. A search with `grep -rn` across `src/`, `experiments/`, `tests/` and
`docs/` found no record of these details. The cached ISF containing the symbol had already been
overwritten.

### Two artifact defects fixed, both of which made the artifact state untruths

**The harness scored two declines as empty reconstructions.** After the rebuild, both
`victoria_v8` rows had `exit_code: 2` and `isf_written: false`. Nevertheless, they reported
`symbols.measured: true`, `agreement: 0.0` and `absent: 28236`. These values appeared in the
intermediate artifact from commit `cfca5be` before the fix in `0d5f81b`. They never appeared in
the tracked file.

The function `_score_against_ground_truth` checked only `run.isf_is_fossil`. However,
`measurable_isf` can decline for either of two reasons. The profile may be stale or missing
entirely. In the latter case, the symbol column now reports `ABSENT_ISF_REASON`. The
ground-truth kind already supplies a more specific reason for the type column.

**Four ordinary acquisitions were labelled as negative controls.** The `"none"` branch always
placed `TYPE_GT_NONE_REASON` ("negative control: no ground truth of any kind") in the symbol
column. The function `_acquired_image` assigns `"none"` to any acquisition without a paired
dwarf2json ISF, the same category used for `mem.raw`.

As a result, `arch_6.19.10-arch1-1`, both `opensuse` rows and
`ubuntu-22.04-x86_5.15.0-173-generic` contained `negative_control: null` and the correct
`types.reason` (`ACQUIRED_GT_ABSENT_REASON`). Their `symbols.reason` incorrectly identified them
as negative controls. Both columns now report the same reason for the missing ground truth.

Use the following check to verify both corrections in the artifact.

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

The function `parse_args` (line 1342) defines the following options.

| Flag | Default | Notes |
|---|---|---|
| `--reuse-cache` | on | Sets `force_extract=False` by default. |
| `--force-extract` | off | Repeats extraction for all selected images. |
| `--only IMAGE_ID` | none | Repeat this option to select several images. If none match, the harness exits with status 2. |
| `--cache-dir` | `experiments/ground_truth/isf_cache` | |
| `--output` | `experiments/ground_truth/harness_results.json` | `_previous_entries` also reads this file. |
| `--no-hash` | hashing on | Sets `dump_sha256` to null in every row. |
| `--downloads` | `~/Downloads` | Changes the location of the five validation images. |
| `--acquired-root` | `experiments/dumps/acquired` | |

Consider the following effects before running the harness.

- **A `--force-extract` run cannot resume.** Interrupting a rebuild leaves a mixture of cache
  generations without any indication of which run produced each entry. Only the artifact itself
  contains `generated` and `commit`, and the harness writes it once at the end. If a rebuild
  stops early, complete the rebuild before merging any results.
- **Use `--no-hash` only during development.** It saves a few minutes by setting `dump_sha256`
  to null in every row. This removes the only field that lets another reader verify that a
  measurement refers to the same file. Always retain hashes in artifacts that you intend to
  commit.
- **Use a new path for `--output`.** The function `_previous_entries` (line 1285) reads the
  output path. With a new file, `previous` is `[]`, so `merge_entries` cannot carry over any
  stale rows. Every row then belongs to this run.
- **Check the acquired corpus directory.** If the root is not a directory, `acquired_corpus`
  silently returns `()` (line 354, `if not base.is_dir(): return ()`). With the Zenodo dumps
  unmounted, the harness measures only five images. If you overwrite an existing artifact,
  `merge_entries` can restore the other twenty rows from the previous file. The resulting
  artifact looks complete even though twenty rows are stale.

### Merge semantics

`merge_entries` (line 1266) matches new rows to previous rows by `image_id` and replaces the
matching entries. It sorts the result in corpus order and appends any rows outside that order to
preserve the history of images removed from the corpus.

This behaviour allows you to run `--only` on one image without losing the previous results for
the other 24. However, the artifact does not indicate which rows the harness retained. A full
run and a `--only` run against the same previous artifact can therefore produce files with
identical structure. To exclude old rows, specify a new `--output` path.

## `schema_version`, and diffing two artifacts

This section describes schema **1.3.0**. The `#:` comment above `SCHEMA_VERSION` requires a
version change whenever a key is removed or its meaning changes. When comparing two artifacts,
this distinction helps you determine whether a difference comes from the measurements or the
schema.

The version is **documentary only**. Neither `_previous_entries` nor `gate_compare.py` reads it
from the artifact. The only test that refers to the version compares it with the imported
constant. Consequently, a version change informs the reader but cannot prevent a tool from
comparing incompatible schemas.

**Version 1.1.0 omits two classes of measurements that 1.0.0 reported.**

1. All measurements from a stale profile, since they belong to an earlier run.
2. Symbol counts by category for runs that wrote no profile.

A row containing `exact`, `absent` and `agreement` in 1.0.0 can therefore contain only a
`reason` string in their place in 1.1.0.

Before comparing artifacts, check both the source revision and the time of generation.

- **At the time of this analysis, the working tree contained no 1.0.0 artifact.** The tracked
  version at `HEAD` was still 1.0.0
  (`git show HEAD:experiments/ground_truth/harness_results.json`), and older versions were
  available in the history. Interpret those artifacts with care. Version 1.0.0 attributes the
  measurements of stale profiles to the current run. Version 1.1.0 prevents this mismatch.
- **Two artifacts marked 1.1.0 can report declines differently.** The change in `cfca5be`
  introduced withholding for stale profiles and increased the version. The subsequent change in
  `0d5f81b` also withheld measurements for missing profiles without increasing the version
  again. **Compare `commit` and `generated` in addition to `schema_version`.**

**Version 1.2.0 changes the meaning of `expected.cascade_should_decline`.** Previously, only the
negative control expected a decline. The same field can now also document a known defect. The
adjacent key `decline_is_a_defect`, which also appears in `negative_control`, distinguishes the
two cases. When comparing 1.1.0 with 1.2.0, check that key before interpreting `true` as the
correct outcome.

**Version 1.3.0 introduces two independent changes.**

1. Every `run` includes two nullable fields, `profile_probe` and `profile_selection_tier`. The
   `profile_probe` dictionary records the donor check (`accepted`, `anchor`, `init_task_phys`
   and `checks`), including refusals. Only an accepted donor receives a `profile_selection_tier`
   string (`exact_banner`, `exact_release`, `nearest_build`, `closest_version` or `unknown`).
   **If `profile_probe` has a value and `profile_selection_tier` is null, the gate refused the donor.**
   Both keys must always be present because `gate_compare._differing_paths` compares the union
   of keys in the baseline and the current artifact. Conditional keys would produce `MISSING`
   reports whenever donor selection changed.
2. The meaning of `symbols.agreement` changes for `pixel7_android16_6.1.134`. The harness now
   de-shifts the ground truth to the link frame before scoring it. This raised the reported
   agreement from `0.0000` to `1.0000` **without any change to the cascade**. The harness also
   adds `ground_truth.frame` to `system_map` rows. On rows scored in the runtime frame, it
   withholds `exact_above_text_floor` and `text_floor`, so both fields are now nullable. Account
   for the change of frame when comparing results from 1.2.0 and 1.3.0.

Adding the two `run` keys changes every row relative to a 1.2.0 baseline. The first
`gate_compare` run therefore fails on every row. Regenerate the baseline and retain the existing
comparison criteria.

**Regenerate the entire corpus.** A `--only` run on an artifact from 1.2.0 causes
`merge_entries` to copy untouched rows verbatim. These rows still lack the two new fields even
though the harness writes `schema_version: 1.3.0` for the artifact. This is the one exception to
the rule that all rows have the same keys. Since the tools do not read `schema_version`, they
cannot warn you about the mismatch.

The following example compares the symbol measurement flag for each row.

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
