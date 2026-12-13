# Donor ladder

If the kernel lacks BTF, Pakunoda can use a donor profile. This page describes how it selects
the donor and checks its layout against the image.

When Pakunoda finds no BTF blob, it first uses the offsets in the vmcoreinfo note. It then tries
the [layout-recovery leg](index.md) (legs A and B), unless you specify `--no-layout-leg`. Only
if these sources cannot complete the profile does Pakunoda try a donor (`donor_fallback`).

Structural recovery can follow this step with `--research` (see
[How it works](../how-it-works/index.md#without-btf)). The order changes if Pakunoda finds BTF
blobs but cannot parse any of them. In this case, the structural steps enabled by `--research`
precede the other recovery attempts (see
[Regime 4](../how-it-works/regimes.md#regime-4-no-btf)).

A donor is a Volatility 3 ISF for another kernel image. Ideally, both images contain the same
build. In practice, the closest available build can differ. Pakunoda uses the type layouts of
the donor. If it recovers a symbol table from the image, this table replaces the donor's entire
table. The section [Symbols on a donor](#symbols-on-a-donor) explains which donor symbols
Pakunoda can restore.

For instructions on how to register and fetch a donor, see [Donor profiles](../usage/donors.md).

## Where donors come from

Pakunoda first looks for profiles in the local cache that are compatible with the architecture
of the image. Only if no usable row exists does it consult the catalogue (see
[Which rows are ranked](#donor-rows)). It ranks the rows from one source at a time. The
`crc_certified` tier also uses the bundled CRC index, which can identify a donor outside this
set.

- **The local cache.** The [profile manifest](../reference/glossary.md#profile-manifest) lists
  donors registered with `pakunoda donor add` for an existing Volatility 3 ISF or with
  `pakunoda register-donor`. Downloading a file during a run or with `pakunoda donor fetch` does
  not add a manifest row. The catalogue fallback still provides access to these files.
- **The shipped catalogue.** The module
  [`donor_index.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_index.py)
  lists the ISFs that `dwarf2json` generated in the public `Abyss-W4tcher/volatility3-symbols`
  repository. It reads the copy saved by `pakunoda donor sync` if present. Otherwise, it uses
  `src/pakunoda/vendor/donor_index.json.gz`. The catalogue contains descriptions of the
  available files. When a selected file is missing from the cache,
  [`donor_fetch.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_fetch.py)
  downloads it. This is the only step in donor selection that opens an outbound connection. The
  module parses the file before saving it, so even an HTML error page with HTTP status 200
  cannot enter the cache as an ISF.

To register **Volatility 2 profiles**, use `register-donor`. The module
[`recovery/dwarfdump_profile.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/dwarfdump_profile.py)
reads `module.dwarf`, a text file produced by `dwarfdump`. It constructs a typed graph of names,
sizes, member offsets and enumerators. The parser supports the decimal notation from the gcc 4.x
builds in the corpus and the combination of number bases found in the gcc 8 builds. It does not
assume a single base for the entire file.

The module
[`generators/dwarfdump_isf.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/dwarfdump_isf.py)
passes the graph to the same ISF generator that Pakunoda uses for BTF. The accompanying
`System.map` supplies the symbols.

## The tiers

Before donor selection can start,
[`no_btf_fallback`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L2688)
needs a candidate for `init_task` from the search for `swapper/0` or `swapper` in `comm` and the
release from the banner. If either is missing, selection stops.

The list `_SELECTION_TIERS` in
[`profile_selector.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py)
orders the main tiers by the certainty with which they establish *build identity*. Pakunoda
records the successful tier as `profile_selection_tier`.

| Tier | Matches when | Settles build flavour |
|---|---|---|
| `exact_banner` | The two banners agree after ASCII decoding, removal of all NUL bytes and removal of surrounding whitespace. | Yes |
| `exact_release` | The release tokens agree, with or without architecture suffixes. The selector prefers the same distribution and resolves ties as described below. | Yes |
| `crc_certified` | The module version CRCs for `init_task` agree (see [Leg C](leg-c-crc-donors.md)). | Only if all anchor CRCs from the image match |
| `nearest_build` | A match on `X.Y.Z` scores 50 points and a match on `X.Y` alone scores 30. A matching distribution adds 25, the same patch variant 20 and the same ABI 15. The ABI distance, banner similarity and filename resolve ties. | No |
| `closest_version` | A separate pass selects the smallest weighted distance between major, minor and patch versions, even across different `X.Y` releases. | No |

The order in which Pakunoda tries the tiers depends on the available evidence. If the image
contains anchor CRCs, `_selection_order` tries `crc_certified` **first**. A matching CRC
supplies evidence about the layout itself. If several donors match the same number of anchors,
the `nearest_build` score favours a matching release and distribution.

Without anchor CRCs, the selector tries `exact_banner`, `exact_release` and `nearest_build` in
this order. For the last tier, both the major and minor versions must match.

The separate `closest_version` pass (`no_btf_best_effort_fallback`) runs only if none of the
preceding tiers selected a donor. If the selector found donors but could neither obtain nor read
a usable file, it stops. A less suitable donor could conceal a damaged file.

For a donor accepted on this pass, Pakunoda sets `best_effort` and issues the warning
*"Best-effort ISF: types from approximate profile …"*. All structures receive `version_matched`.

On x86_32, Debian ships `-686` and `-686-pae` builds with the same version number but different
page tables. If the tier cannot establish the build flavour, Pakunoda rejects the donor before
it probes `init_task`. The refusal identifies the tier (*"Profile '…' was matched at tier '…',
which scores version proximity and …"*).

The architecture specifies this condition in `ArchDefinition.unsettled_build_flavour`. The other
ports have no corresponding restriction. Only `--allow-unvalidated-profile` overrides this
refusal (see [The flavour gate](#gate-flavour)).

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    P{init_task found?} -->|yes| T0(crc_certified,<br/>only with anchor CRCs)
    P -->|no, or no release| X
    T0 -->|no CRCs or no match| T1(exact_banner, exact_release,<br/>nearest_build)
    T0 --> L(fetch if missing, then load<br/>up to 5 donors)
    T1 --> L
    T1 -->|none named| B(closest_version,<br/>best effort)
    B --> L
    L --> G{gates pass?}
    L -->|none loads| X
    G -->|yes| K[donor kept,<br/>provenance stamped]
    G -->|refused| X[declined]
    B -->|none| X
```

## Loading and fetching

The function `_load_first_loadable_donor` tries the highest-ranked donor. For a catalogue entry,
it first downloads the file if the cache lacks a copy. A failed download or an unreadable file
allows the selector to try another donor, up to `MAX_DONOR_LOAD_ATTEMPTS` = 5. Once a file
loads, a failed check against the image ends the search.

With `--offline`, Pakunoda still considers all eligible rows. If a file is missing, the fetch
step reports its name and the reason it cannot load it.

Use `--no-donor` to skip the index lookup, the cache check and donor selection. The run records
*"Donor profile selection skipped (--no-donor): no donor was considered for this dump."* This
message distinguishes a skipped search from a search that found no suitable profile. The
kallsyms scan still supplies symbols for structural recovery.

## The gate

A donor can resolve each member name and still supply a plausible but incorrect offset. For this
reason, `_gate_selected_profile` checks every selected donor, irrespective of its tier.

1. **The flavour gate** uses the selection result and requires no read from the image.
2. **The `init_task` probe**
   ([`profile_probe.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_probe.py))
   reads the image at the offsets given by the donor. The probe expects the idle task's name in
   `comm`, a PID of zero and, if the donor supplies the offset, a TGID of zero. It also checks
   for a NULL `mm` pointer and two kernel addresses in `tasks`. An unreadable field leaves the
   corresponding check inconclusive. On x86_64, the probe can also check whether the list
   closes. The physical address of the banner and the distance between `linux_banner` and
   `init_task` in kallsyms normally give the base independently of the donor. Otherwise, the
   probe uses the result of the search for `swapper/0` or `swapper`. Initially, this is a
   position near `pid`. Except on the `closest_version` pass, Pakunoda tries to establish the
   base from the recorded names and the donor's `comm` offset. Such an address depends on the
   donor. Without `init_task` in kallsyms, the probe cannot check the cycle. See
   [The `init_task` probe](#gate-init-task-probe) for the individual checks and limits.

If a check contradicts the image, Pakunoda reports *"Profile '…' contradicts the dump at
init_task (…): …. Profile refused — a wrong profile yields plausible but incorrect offsets.
Re-run with --allow-unvalidated-profile to inspect it anyway."* A `fields_present` refusal omits
*"at init_task (…)"* because it refers to the profile alone.

An `INCONCLUSIVE` check does not exclude the donor. When no check fails, Pakunoda logs the
verdict at INFO level if the probe obtained evidence. Otherwise, it logs *"accepted WITHOUT
structural validation"* at WARNING level. Neither log entry appears in the list of run warnings.
The metadata records the verdict under `profile_probe`.

Use `--allow-unvalidated-profile` only to inspect a donor that failed a check. This option keeps
the profile and preserves the reason for the refusal in a warning. A contradiction in the probe
adds *"Accepted anyway because --allow-unvalidated-profile was given; offsets are unreliable."*
A failure at the flavour gate adds *"… was given; the paging layer may be the wrong one."*

For an accepted donor, the run metadata gives the tier and source (`cache` or `index`). If the
run downloaded the file, the metadata also includes its URL and SHA-256 digest. The ISF
identifies the donor file, its SHA-256 digest on disk, the selection tier and any download URL.
For each structure, `type_provenance` records `crc_certified_expansion`,
`crc_certified_empirical` or `version_matched` (see
[Leg C](leg-c-crc-donors.md#per-struct-provenance)).

## Symbols on a donor

Pakunoda retains the donor's types. By default, the live kallsyms table of the image replaces
the donor's symbols. The resulting addresses are in the
[link frame](../reference/glossary.md#link-frame) only if the
[de-shift](../reference/glossary.md#de-shift) measured the slide. Volatility applies one slide
to the entire table. If it applies this slide to a link address from another build, the result
can appear plausible even when it points to the wrong object.

When the image supplies no symbols, Pakunoda keeps the donor's addresses. If the image provides
the banner bytes, it still updates `constant_data` for an existing `linux_banner` entry.

When the image supplies symbols,
[`donor_data_symbols.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_data_symbols.py)
can restore missing entries at the donor's link addresses. The evidence required depends on the
symbol.

1. **Five data symbols, each with a separate check.** A text-only kallsyms table often lacks
   `linux_banner`, `swapper_pg_dir`, `init_task`, `init_mm` and `init_files`. For each missing
   symbol, a read must confirm the expected value. The checks compare the banner bytes, the idle
   task's name in `comm`, the empty list head at `init_mm.mmlist`, the pointer from
   `init_files.fdt` to its own `fdtab` and the address of `swapper_pg_dir` in `init_mm.pgd`. The
   two self-references also provide measurements of the slide. One suffices, but all available
   measurements must agree, including any from the kallsyms de-shift. The slide must be
   non-negative and page-aligned. For a non-zero slide, the live table must already be in the
   link frame. All reads use the displacement from the banner and require no page-table walk.
   Volatility adds the slide to each restored link address.
2. **`pkmap_count`, by flavour.** Volatility uses the element count to select the 32-bit paging
   layer. Pakunoda can retain this symbol only if the selection tier established the build
   flavour.
3. **The remaining symbols, by build identity.** This step requires an `exact_banner` match, a
   measured slide and a live table in the link frame. A measured slide of zero also satisfies
   the last condition because the two frames then coincide. It assumes that the same linker run
   produced all the symbols, without checking each address separately. A symbol that failed its
   individual check in the first step remains excluded.

## Details

The following sections describe the candidate rows, the tiers in the order of selection, the
loading procedure and both checks. They also explain which properties Pakunoda verifies in the
image and which depend on the catalogue or the operator.

No donor cache was available when we prepared the examples. We did not measure the outcomes
described here. All addresses are illustrative. Where the thresholds table omits a constant, the
text indicates this explicitly.

![The banner address and kallsyms give the base of init_task. The probe reads comm, pid, tgid, mm and tasks at the correct offsets and at offsets eight bytes higher. On x86_64 it can also follow the tasks ring.](../assets/diagrams/donor-probe-reads.svg)

### Which rows are ranked {#donor-rows}

**What is read.** Selection starts with the profile manifest in the cache. If this file supplies
no usable rows, Pakunoda reads the catalogue. When the image provides anchor CRCs,
`crc_certified` also consults the bundled CRC index. This step requires no further reads from
the image.

**The check.** The function
[`_selectable_profiles`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L930)
keeps each manifest row that gives a `kernel_version` and passes
[`_arch_compatible`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L422).
A single such row suffices to restrict the search to the manifest, apart from the CRC index used
by `crc_certified`. Otherwise, the selector uses the catalogue entries for this architecture. It
never combines the manifest and catalogue.

A missing or unreadable manifest produces a warning. A manifest with versioned rows but no
compatible architecture also produces a warning before the fallback. If the manifest exists and
contains no versioned rows, the selector can use the catalogue without this warning.

The architecture check rejects a known mismatch and a row that specifies an unsupported
architecture. Otherwise, a missing architecture on either side is acceptable. If the image
architecture is unknown, the main selector tries to identify it from the banner. The
`closest_version` pass omits this step and can then consider rows for all supported
architectures.

**On the operator's word.** The selector uses the `banner`, `kernel_version` and `distro` of
each row. The `crc_certified` tier first compares the anchor CRCs. None of the tiers opens the
donor file to verify the information in the row. The following table shows where this
information comes from.

| Row written by | Banner on the row | What is checked |
|---|---|---|
| `register-donor --dump` | The banner recovered from the image | If the map is named `System.map-<release>`, its release must agree. The banner must contain the version supplied with `--kernel-version`, if given (see [`_require_consistent_release`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_registry.py#L222)). |
| `register-donor --banner` | The text supplied by the operator | The banner must contain the specified `--kernel-version`. A release in the map name must agree. |
| `donor add` | The `constant_data` of `linux_banner` in the profile, unless `--banner` or `--dump` overrides it | No comparison with the image |
| The shipped catalogue | The banner that the upstream catalogue associates with the file | The download size and Git blob hash, if present in the row (see [`_size_refusal`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_fetch.py#L477) and [`_hash_refusal`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_fetch.py#L496)) |

Unless `--banner` overrides it, `register-donor --dump` stores the banner of the image. A later
run that recovers the same banner therefore obtains an `exact_banner` match. Only the name of
the map can confirm the donor's release. If the map is missing or has a different name format,
registration continues with a warning. In this case, the check cannot associate `module.dwarf`
with the image.

**Pinned by.** [`TestIndexIsTheLastResort`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_donor_index_fallback.py#L100),
[`TestTheDonorReleaseCheck`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_donor_registry.py#L494)
and [`test_a_map_from_another_build_is_refused_before_anything_is_written`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_register_donor_cli.py#L484).

### `crc_certified` {#rung-crc-certified}

If the `__kcrctab` analysis recovered anchor CRCs,
[`_selection_order`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L822)
tries this tier first. Otherwise, it omits the tier. The
[modversions CRC](../reference/glossary.md#modversions-crc) for `init_task` must match the value
in a row of the bundled CRC index. The selected donor can therefore be absent from the manifest.
See [Leg C](leg-c-crc-donors.md#crc-route) for the procedure from table recovery to the
provenance record.

**Verified against the image.** Pakunoda compares the anchor CRCs. **On trust.** The index row
must describe the donor file associated with its filename.

### `exact_banner` {#rung-exact-banner}

**What is read.** The selector uses the banner bytes chosen for the image and the `banner` field
of each row.

**The check.** Before the comparison,
[`normalise_banner`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L368)
decodes byte strings as ASCII with replacement, removes all NUL characters and strips
surrounding whitespace. The selector
[`_select_exact_banner`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L576)
then compares the results. The normalised strings must agree exactly. If several rows qualify,
the first in candidate order wins.

**Verified against the image.** The comparison uses the banner from the image.
**On the operator's word.** The selector assumes that the other banner identifies the donor (see
[the table above](#donor-rows)). An `exact_banner` match also permits Pakunoda to retain further
donor symbols under the conditions described in [symbol carry](#gate-symbol-carry).
Consequently, an incorrect banner can affect the addresses in the resulting profile.

**Worked example** (illustrative). An image banner ends in
`… #1 SMP Debian 4.19.146-1 (2020-09-17)\n`. A row registered with `--dump` for this image
includes the same text and newline. Normalisation gives identical strings. The selector can
establish this match before opening the donor file.

**Pinned by.** [`TestTierSink`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_profile_selection_tier.py#L105)
for the tier name and
[`test_the_newline_difference_cannot_defeat_tier_t0`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_i386_donor_manifest.py#L198)
for the normalisation.

### `exact_release` {#rung-exact-release}

**The check.** For an exact release match,
[`_select_exact_release`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L583)
keeps rows whose release token agrees with that of the image, either directly or after removing
an architecture suffix such as `.x86_64` from both tokens. It prefers the distribution
identified in the image banner. To resolve ties,
[`_nearest`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L558)
compares the ABI distance, banner similarity and filename in this order.

**Why it settles the flavour.** The release token identifies the i386 flavour. For example,
`4.19.0-12-686` and `4.19.0-12-686-pae` differ in the suffix. This is why `exact_release`
belongs to `FLAVOUR_CERTAIN_TIERS`. **On the operator's word.** The selector relies on
`kernel_version` in the row. Several package builds can share this token, so the match alone
cannot justify retaining the remaining donor symbols.

### `nearest_build` {#rung-nearest-build}

**The check.**
[`_score_candidate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L537)
assigns 50 points for the same `X.Y.Z` or 30 points for the same `X.Y` with a different patch
level. If `X.Y` differs, the score is 0 and the tier excludes the row. A matching distribution
adds 25 points, the same patch variant adds 20 and the same ABI number adds 15. The selector
keeps the highest score. The function
[`_nearest`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L558)
resolves ties.

**Why these values.** The weights are heuristics without empirical calibration and have no
entries in the thresholds table. Once `X.Y` agrees, the distribution (25 points) contributes
more than a matching patch level (20 additional points) or variant (20 points). The ABI number
has the lowest weight (15 points).

For example, a different patch level from the same distribution gives 30 + 25 = 55 points. The
same `X.Y.Z` from another distribution gives 50. If the variant and ABI also match in both
cases, the scores increase to 90 and 85, respectively. The structural probe can detect a donor
that scores well but supplies incorrect offsets.

**Worked example** (illustrative). Consider an Ubuntu image with release `5.15.0-91-generic`.
The Ubuntu donor `5.15.0-89-generic` scores 50 + 25 + 20 = 95. A second Ubuntu donor,
`5.15.0-91-lowlatency`, has the same ABI number as the image but a different variant. It scores
50 + 25 + 15 = 90. The selector therefore chooses `-89-generic`.

**Pinned by.** [`TestSelectProfileFromManifest`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_profile_selection.py#L66).

### `closest_version` {#rung-closest-version}

**The check.** Only if none of the preceding tiers selected a donor does
[`_fallback_without_donor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L2947)
start this pass. A failed download or load of a selected donor cannot trigger the pass. For each
candidate,
[`_version_distance`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L1052)
calculates `10000·|Δmajor| + 100·|Δminor| + |Δpatch|`. The smallest distance wins. The selector
excludes releases that it cannot parse.

**Why these values.** The weights are heuristics without empirical calibration. They have no
entry in the thresholds table. As long as the differences in minor and patch versions remain
below 100, the distance gives priority to the major version, then to the minor version and
finally to the patch level.

**Verified against the image.** Only the checks below test the selected profile. Pakunoda marks
a retained donor as `best_effort` and assigns `version_matched` to every structure. On x86_32,
the flavour gate rejects this donor unless you specify `--allow-unvalidated-profile`.

**Pinned by.** [`TestBestEffortTier`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_profile_selection_tier.py#L253).

### Loading and fetching {#gate-load-walk}

**The check.** To start the search,
[`_load_first_loadable_donor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L2399)
requests the highest-ranked donor still under consideration. If the catalogue names a file that
is missing from the cache, Pakunoda downloads it before parsing it. A failed download or load
excludes the donor from the next selection.

The search ends when a file loads, when no candidate remains or after
[`MAX_DONOR_LOAD_ATTEMPTS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L2291)
= 5 unsuccessful attempts with distinct donors. If the selector returns a previously excluded
donor, a second failure for this donor also ends the search.

**Why this value.** The limit
[`MAX_DONOR_LOAD_ATTEMPTS`](../reference/thresholds.md#donor-max-load-attempts) is a heuristic
without empirical calibration. The code assumes that few files are damaged and that each
successive donor is less suitable. With a lower limit, one damaged cache entry and one failed
download could prevent the use of a valid profile. A higher limit would prolong the search if
the directory contained no files.

**Verified.** The file must parse as an ISF. For a download, Pakunoda also checks the size and
Git blob hash if the catalogue supplies them. **On trust.** The file at the specified path must
correspond to the donor described in the row.

**Pinned by.** [`TestAFailedFetchAdvancesToTheNextCandidate`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_donor_fetch_walk.py#L345),
including `test_repeated_failures_stop_at_the_attempt_bound`.

### The flavour gate {#gate-flavour}

**What is read.** The check uses only the tier, the CRC selection and the architecture.

**The check.** The function
[`_flavour_uncertain_refusal`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L1880)
rejects a donor if the architecture defines
[`unsettled_build_flavour`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_32.py#L201)
and the tier leaves the build flavour uncertain. Only x86_32 defines this condition. Both
`exact_banner` and `exact_release` establish the flavour. The `crc_certified` tier requires a
full match, while `nearest_build` and `closest_version` always leave the flavour uncertain.

With `--allow-unvalidated-profile`,
[`_flavour_gate_passes`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L1972)
keeps the donor and records the reason for the refusal as a warning.

**Why.** The page-table layouts of kernels with and without [PAE](../reference/glossary.md#pae)
differ. Volatility selects its 32-bit paging layer from the element count of `pkmap_count`. With
`CONFIG_X86_PAE`,
[`LAST_PKMAP`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_32_areas.h#L22)
sets this count to 512. Without PAE,
[`LAST_PKMAP`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_32_areas.h#L24)
sets it to 1,024.

**Verified against the image.** The gate reads no bytes from the image. **On trust.** A matching
banner or release token is assumed to identify the build flavour.

**Pinned by.** [`TestI386FlavourGuard`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_donor_index_fallback.py#L333),
including `test_allow_unvalidated_profile_overrides_the_refusal`, and
[`TestFlavourCertain`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_profile_selector_crc.py#L405)
for the `crc_certified` rule.

### The `init_task` probe {#gate-init-task-probe}

**What is read.** The probe reads `init_task` at the offsets that the donor gives for `comm`,
`pid`, `tgid`, `mm` and `tasks`. On x86_64, it can also follow the `tasks` ring. The figure
above shows both operations.

**The check.** With a known architecture,
[`probe_profile`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_probe.py#L246)
requires offsets for `comm`, `pid`, `tasks` and `mm` in the donor's `task_struct`. A missing
offset causes a `fields_present` failure. The probe checks `tgid` only if the donor supplies it.

For donor selection,
[`_resolve_anchor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_probe.py#L216)
adds the difference `init_task − linux_banner` from kallsyms to the physical address of the
chosen banner. The result must lie within the physical address bounds of the dump. If the probe
cannot obtain an address this way, it falls back to the search for `swapper/0` or `swapper`.
Without a layout, the initial result approximates the position of `pid` and can differ from the
structure base.

Before the gate runs,
[`_refine_init_task_with_donor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L2619)
tries to refine the fallback address from the `comm` offset in the donor. The `closest_version`
pass omits this step. Where the donor supplies the offsets,
[`_corroborates_init_task`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L331)
requires a zero `pid` and kernel addresses in both `tasks` pointers.

If the probe uses this refined address, the `comm`, `pid` and `tasks_pointers` checks repeat the
conditions used to select it. Only `tgid`, `mm` and `tasks_cycle` can then provide independent
evidence about the layout.

| Check | Passes when | Kernel fact |
|---|---|---|
| `comm` | The C string at `comm` is `swapper/0` or `swapper`. | The kernel initialises [`init_task.comm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L123) with `INIT_TASK_COMM` and can rename the task to `swapper/0` during boot on SMP systems. |
| `pid`, `tgid` | Each `u32` is 0. The probe checks `tgid` only if the donor gives its offset. | The initialiser of [`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) omits both fields, so both start at 0. |
| `mm` | The pointer-sized word is 0. | The initialiser sets [`init_task.mm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L83) to `NULL`. The next word, [`init_task.active_mm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L84), initially points to `init_mm`. |
| `tasks_pointers` | Both `tasks.next` and `tasks.prev` are kernel addresses. | [`init_task.tasks`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L96) is a list head. |
| `tasks_cycle` | Following `next` returns to `&init_task.tasks` within 16,384 hops. | For a non-empty list, the probe tries x86_64 direct-map bases in steps of 1 GiB to read the tasks in the slab. An empty list closes immediately on any architecture with a known list head. |

One `FAILED` check excludes the donor. A field that the probe cannot read usually gives
`INCONCLUSIVE`. During the list walk, however, an unreadable hop, a `next` pointer outside the
kernel address range or a repeated node other than the head causes a failure.

If kallsyms lacks `init_task`, the probe cannot identify the list head and `tasks_cycle` remains
inconclusive. The same applies if the first pointer is unreadable or the probe cannot determine
the direct-map base for a non-empty list. This includes other architectures and x86_64 images
with [LA57](../reference/glossary.md#la57).

With no architecture, no usable anchor or only inconclusive checks, the probe can accept a donor
without evidence. The log then states *"accepted WITHOUT structural validation"*. On the donor
ladder, both passes supply at least the original candidate from the `init_task` search, so an
anchor is available.

**Why these values.** The individual checks follow from the kernel properties in the table. The
limit of 16,384 hops
([`MAX_TASK_WALK`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_probe.py#L55),
[thresholds row](../reference/thresholds.md#donor-probe-max-task-walk)) is a heuristic without
empirical calibration. A smaller limit could exclude a correct donor on a busy system. A larger
one would require more reads for a corrupt list.

The limit is below the default
[`PID_MAX_DEFAULT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/threads.h#L28)
of 32,768. A process ring with more than 16,384 nodes can therefore cause `tasks_cycle` to
reject an otherwise correct donor.

**Verified against the image.** Only members that the probe reads contribute evidence. This
includes `tgid` only if its offset is available. **Not verified.** A donor can pass despite
incorrect offsets for other members or errors in other structures.

**Worked example** (illustrative, as in the figure). The banner starts at physical address
`0x01e00100`. In kallsyms, `init_task` lies `0xa0c040` bytes above `linux_banner`. The probe
therefore uses `0x0280c140` as the base of `init_task`. At `+0x7a8`, the first donor's offset
for `comm`, it reads `swapper/0`. A second donor places `comm` at `+0x7b0`. This offset yields
only `"0"`, so the probe rejects the second donor.

**Pinned by.** [`TestProbeRejectsWrongProfiles`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_profile_probe.py#L387)
and [`TestProbeWithoutEvidence`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_profile_probe.py#L426).

### Symbol carry {#gate-symbol-carry}

The function
[`_install_dump_symbols`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L1528)
installs the symbols from the image before the gates run. At this point, Pakunoda applies the
three rules described [above](#symbols-on-a-donor). A subsequent refusal discards the donor
profile. The metadata and warnings from these checks remain available, as does any slide that
the first rule published.

| Regime | Verified against the image | On trust |
|---|---|---|
| Five data symbols | A read at each address must give the value predicted by the donor's types. For `linux_banner` this follows from the choice of the banner as the reference address. The slide measurements must agree. Either the live table is in the link frame or the slide is 0. | The donor's types |
| `pkmap_count` | No read from the image. The element count must have a recognised value. | The build flavour established by the tier (see the [flavour gate](#gate-flavour)) |
| Other donor symbols | A measured [slide](../reference/glossary.md#slide) and a live table in the [link frame](../reference/glossary.md#link-frame), with both frames equivalent for a slide of zero | Build identity inferred from `exact_banner` alone (see [`_carry_donor_symbols`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L1618)) |

A row created with `register-donor --dump` has the greatest effect in the third case. The
`exact_banner` match can justify retaining symbols for which there is no individual check.

**Pinned by.** [`TestCarryingTheDonorsSymbolsIsWiredIn`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_donor_data_symbols.py#L1390),
including `test_only_the_exact_banner_tier_opens_the_gate`.

## Source

- [`profile_selector.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py),
  [`profile_probe.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_probe.py),
  [`donor_data_symbols.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_data_symbols.py)
- [`donor_index.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_index.py),
  [`donor_fetch.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_fetch.py),
  [`donor_registry.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_registry.py)
- [`recovery/dwarfdump_profile.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/dwarfdump_profile.py),
  [`generators/dwarfdump_isf.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/dwarfdump_isf.py)
- The tests are in `tests/unit/test_profile_selector_crc.py`,
  `tests/unit/test_no_donor_flag.py`, `tests/unit/test_donor_data_symbols.py`,
  `tests/unit/test_donor_fetch.py`, `tests/unit/recovery/test_dwarfdump_profile.py` and
  `tests/unit/generators/test_dwarfdump_isf.py`.

## Related pages

- [Donor profiles](../usage/donors.md), [Profile cache](../PROFILE_CACHE.md)
- [Leg C: CRC-certified donors](leg-c-crc-donors.md), [Layouts without BTF](index.md)
- [Kernel regimes](../how-it-works/regimes.md), [Linux banner](../how-it-works/banner.md),
  [KASLR](../how-it-works/kaslr.md)
