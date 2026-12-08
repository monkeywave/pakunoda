# Donor ladder

The order in which Pakunoda picks a donor profile for a kernel without BTF, and what a donor must
pass before it is kept.

When no BTF parses, the run first tries the layout sources that are this build's own: the
vmcoreinfo note's offsets, then the [layout-recovery leg](index.md) (legs A and B). Only when
those cannot complete the profile does it reach the donor rung (`donor_fallback`), and after that
only structural recovery is left (see [How it works](../how-it-works/index.md#without-btf)). A
donor is a Volatility 3 ISF built for some *other* image of a kernel: ideally the same build,
often a neighbour. Its struct layouts are borrowed; its symbols are replaced by the image's own
wherever the image has them.

This page describes how the donor is chosen and checked. How to register and fetch donors is on
[Donor profiles](../usage/donors.md).

## Where donors come from

Selection ranks rows of one of two kinds, filtered to the image's architecture. The shipped
catalogue is a fallback, never merged in: it is consulted only when the local cache has no usable
row for that architecture (see [Which rows are ranked](#donor-rows)).

- **The local cache.** Every donor on this machine is a row in the profile manifest. Rows come
  from `pakunoda donor add` (an existing Volatility 3 ISF) and from `pakunoda register-donor`.
- **The shipped catalogue.**
  [`donor_index.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_index.py)
  reads `src/pakunoda/vendor/donor_index.json.gz`, a catalogue of the dwarf2json-generated ISFs in
  the public `Abyss-W4tcher/volatility3-symbols` repository. It names what exists upstream; it
  holds no payload. When a catalogue row is selected,
  [`donor_fetch.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_fetch.py)
  downloads it into the cache. That module holds the only outbound connection selection ever
  makes. It parses the payload before keeping it, so an HTML error page served with HTTP 200 never
  enters the cache.

**Volatility 2 profiles** reach the cache through `register-donor`.
[`recovery/dwarfdump_profile.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/dwarfdump_profile.py)
parses the profile's `module.dwarf`, which is `dwarfdump` text rather than DWARF sections, into a
typed graph of names, sizes, member offsets and enumerators. It reads both dwarfdump dialects the
corpus contains (the decimal gcc-4.1 rendering and the mixed-radix gcc-8 one) without trusting a
file-level radix.
[`generators/dwarfdump_isf.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/dwarfdump_isf.py)
then hands that graph to the project's single ISF generator, so a converted donor obeys the same
ISF rules as a BTF-derived profile. The `System.map` passed beside it supplies the symbols.

## The tiers

`_SELECTION_TIERS` in
[`profile_selector.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py)
lists the tiers by how certainly each establishes *build identity*. The tier that matched is
recorded as `profile_selection_tier`.

| Tier | Matches when | Settles build flavour |
|---|---|---|
| `exact_banner` | the donor's banner compares equal to the image's (after ASCII decoding and trimming NULs and whitespace) | yes |
| `exact_release` | the release token matches, tolerating architecture suffixes; same distribution preferred, then banner similarity | yes |
| `crc_certified` | the donor's modversions CRC for `init_task` equals the image's; see [Leg C](leg-c-crc-donors.md) | only when every anchor CRC matched |
| `nearest_build` | scored proximity: `X.Y.Z` 50 or `X.Y` 30, distribution 25, patch variant 20, identical ABI 15; ties on ABI distance, banner similarity, filename | no |
| `closest_version` | best effort, separate pass: the smallest weighted major/minor/patch distance, even across major.minor | no |

The *attempt* order differs from that ranking in one place. When the image carries anchor CRCs,
`_selection_order` tries `crc_certified` **first**, because a proven layout beats a probable one,
and the tier's own ranking already prefers the exact release among equally certified donors.
Without CRCs the tier is dropped and the ladder is the plain banner, release, nearest order.
`nearest_build` returns nothing when no donor shares the image's major.minor.

`closest_version` is a separate leg, `no_btf_best_effort_fallback`. It runs only when no tier
named a donor at all. When donors matched but none of their files could be read, the leg stops
instead, because a looser match would hide a damaged payload behind a worse donor. A donor it
keeps is flagged `best_effort` with the warning *"Best-effort ISF: types from approximate
profile …"*, and every struct is `version_matched`.

Build flavour matters on x86_32. Debian ships `-686` and `-686-pae` builds with the same version
number but different page-table layouts. A donor picked at a tier that does not settle the flavour
is refused there, before the dump is read: *"Profile '…' was matched at tier '…', which scores
version proximity and …"*. The architecture states that clause
(`ArchDefinition.unsettled_build_flavour`); other ports have no such split.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    C{anchor CRCs?} -->|yes| T0(crc_certified)
    C -->|no| T1(exact_banner, exact_release,<br/>nearest_build)
    T0 -->|no init_task match| T1
    T0 --> L(load, fetch if missing;<br/>up to 5 donors)
    T1 --> L
    T1 -->|none named| B(closest_version,<br/>best effort)
    B --> L
    L --> G{gates pass?}
    L -->|none loads| X
    G -->|yes| K[donor kept,<br/>provenance stamped]
    G -->|refused| X[declined: structural<br/>recovery next]
    B -->|none| X
```

## Loading and fetching

The ladder hands back a ranked donor. `_load_first_loadable_donor` opens it, downloading it first
when it is a catalogue row not yet on disk, and walks on past any file it cannot read, up to
`MAX_DONOR_LOAD_ATTEMPTS` = 5 donors. Only a *load* failure is walked past. A donor the gate
refused is a verdict about the dump and is never re-selected around.

`--offline` threads into the fetch step and nowhere else: selection still runs over every row,
but a missing payload is refused with a reason that names the file, instead of downloaded.
`--no-donor` skips the whole rung: no index lookup, no cache probe, no selection. The run records
*"Donor profile selection skipped (--no-donor): no donor was considered for this dump."* so that
"no profile" cannot be misread as "the corpus had nothing". The kallsyms scan still runs and still
feeds structural recovery.

## The gate

A near-miss donor resolves every member name and yields plausible but wrong offsets. So every
selected donor, at every tier, passes `_gate_selected_profile`:

1. **The flavour gate** above, which needs no read.
2. **The `init_task` probe**
   ([`profile_probe.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_probe.py)).
   It reads the image at the offsets the donor claims and checks facts that hold on every running
   kernel: `init_task.comm` is the idle task's name, its PID and TGID are zero, its `mm` is NULL,
   its `tasks` pointers are kernel addresses, and, on x86_64 only, its `tasks` list closes. The
   anchor is `init_task`'s own symbol address, placed from the banner's physical address and the
   kallsyms distance between the two symbols, so it does not depend on the donor under test. When
   that delta cannot be formed, the `init_task` the `swapper/0` search found is used instead; the
   list-cycle check abstains when kallsyms does not name `init_task`. Every check and its limits
   are in [The `init_task` probe](#gate-init-task-probe).

A probe that contradicts the dump refuses the donor: *"Profile '…' contradicts the dump at
init_task (…): …. Profile refused — a wrong profile yields plausible but incorrect offsets."* An
`INCONCLUSIVE` verdict is not a refusal; the donor is kept with a warning, and an accept that no
check read the dump for is logged as *"accepted WITHOUT structural validation"*.

`--allow-unvalidated-profile` keeps a donor either gate refused. The warning still names what was
ignored (*"Accepted anyway because --allow-unvalidated-profile was given; offsets are
unreliable."*). Use it only to inspect a near miss.

A kept donor is stamped with its tier, its source (`cache` or `index`) and, when this run
downloaded it, the URL and sha256. `type_provenance` then records, per struct, whether it is
`crc_certified_expansion`, `crc_certified_empirical` or `version_matched`
(see [Leg C](leg-c-crc-donors.md#per-struct-provenance)).

## Symbols on a donor

The donor's types are kept; its symbol table is not, by default. The image's live kallsyms,
de-shifted into the link frame, replaces it. A donor's link address is a different image's, and
writing it into a profile that Volatility relocates by its own slide would place a symbol somewhere
plausible and wrong.

That changes once the displacement is measured.
[`donor_data_symbols.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_data_symbols.py)
re-bases donor symbols by a verified slide, under three separate proofs:

1. **Five data symbols, each witnessed.** On a text-only kallsyms table, `linux_banner`,
   `swapper_pg_dir`, `init_task`, `init_mm` and `init_files` are often missing. Each is derived
   only where the image lacks it, as the donor's link address plus the slide, and only when a read
   at the derived address confirms a value the donor's types predict: the banner bytes, `comm`
   reading the idle task's name, `init_mm.mmlist` an empty list head, `init_files.fdt` pointing at
   its own embedded `fdtab`, and `init_mm.pgd` naming `swapper_pg_dir`. The two self-referential
   checks also *measure* the slide, and they must agree with each other and with the kallsyms
   de-shift where it measured one. Every address goes through the banner displacement, so no page
   table walk is needed.
2. **`pkmap_count`, by flavour.** Its element count tells Volatility which 32-bit paging layer to
   build. It is carried only from a donor at a tier that settled the build flavour.
3. **The rest of the table, by identity.** Every remaining donor symbol is carried only when the
   donor matched at `exact_banner`, the slide is measured, and the live half of the table is
   already in the link frame. No entry has a witness of its own; the claim is that one linker run
   emitted them all. A name the first regime refused is excluded here, so a failed witness cannot
   reappear as a carried symbol.

## Details

The subsections follow the chart: which rows are ranked, each tier in the order the run tries it,
then loading and the two gates, and last what the kept donor's symbols rest on. Each one says what
it checks against the image and what it takes on the operator's word or the catalogue's. No donor
cache exists on the machine these pages were written on, so nothing here is a measured outcome;
every address is illustrative. Constants without a thresholds row are named as such.

![The init_task anchor formed from the banner's physical address and the kallsyms distance, the probe reading comm, pid, tgid, mm and tasks at a right donor's offsets and at a near-miss donor's offsets eight bytes higher, and the x86_64 tasks-ring walk](../assets/diagrams/donor-probe-reads.svg)

### Which rows are ranked {#donor-rows}

**What is read.** The profile manifest in the cache, and only when it has no usable row, the
shipped catalogue. Not the image.

**The check.** [`_selectable_profiles`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L930)
keeps the manifest rows that state a `kernel_version` and pass
[`_arch_compatible`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L422).
If at least one survives, those rows are the whole candidate list. Only when none does, the run
warns and ranks the catalogue's rows for the architecture instead. The two sources are never
merged. The architecture test is strict on a known mismatch and permissive when either side
states no architecture. A run that has no architecture reads one off the image's banner.

**On the operator's word.** A row's `banner`, `kernel_version` and `distro` are what every tier
ranks on, and no tier opens the donor file to check them. Where they come from:

| Row written by | Banner on the row | What is checked |
|---|---|---|
| `register-donor --dump` | the image's own banner, carved from the dump | the `System.map-<release>` filename must name the same release ([`_require_consistent_release`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_registry.py#L222)) |
| `register-donor --banner` | the text the operator typed | the banner must contain `--kernel-version`, and the map name must agree |
| `donor add` | the profile's own `linux_banner` `constant_data`, unless `--banner` or `--dump` overrides it | nothing against the image |
| the shipped catalogue | the banner upstream lists for the file | size and git blob hash of the download, when the row declares them ([`_size_refusal`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_fetch.py#L477), [`_hash_refusal`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_fetch.py#L496)) |

So `register-donor --dump` makes the row an `exact_banner` match for that image by construction.
Its only check on the donor's identity is the map's filename. A renamed map is accepted with a
warning, and then nothing ties the `module.dwarf` to the image.

**Pinned by.** [`TestIndexIsTheLastResort`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_donor_index_fallback.py#L100),
[`TestTheDonorReleaseCheck`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_donor_registry.py#L494)
and [`test_a_map_from_another_build_is_refused_before_anything_is_written`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_register_donor_cli.py#L484).

### `crc_certified` {#rung-crc-certified}

Tried first, and only when the image's `__kcrctab` carve recorded anchor CRCs
([`_selection_order`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L822)).
It needs a [modversions CRC](../reference/glossary.md#modversions-crc) for `init_task` equal to a
row's in the shipped CRC index. The tier can name a donor that no manifest row lists. Every step,
from carving the table to the provenance stamp, is on
[Leg C](leg-c-crc-donors.md#crc-route). **Verified against the image:** the anchor CRCs.
**On trust:** that the index row describes the file that loads by its filename.

### `exact_banner` {#rung-exact-banner}

**What is read.** The settled banner bytes of the image and each row's `banner` field.

**The check.** [`_select_exact_banner`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L576)
returns the first candidate whose banner equals the image's after
[`normalise_banner`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L368)
on both sides: ASCII decoding with replacement, every NUL removed, surrounding whitespace stripped.
There is no threshold. Two rows with one banner are not told apart; the first in candidate order
wins.

**Verified against the image.** The image's banner. **On the operator's word.** The row's banner,
which stands for the donor (see [the table above](#donor-rows)). This is the tier that also opens
the gate for carrying every donor symbol ([symbol carry](#gate-symbol-carry)), so the operator's
statement reaches furthest here.

**Worked example** (illustrative). An image banner ends `… #1 SMP Debian 4.19.146-1 (2020-09-17)\n`.
A row registered with `--dump` from that image stores the same text with its newline. Both
normalise to the same string, and the tier matches without reading the donor file.

**Pinned by.** [`TestTierSink`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_profile_selection_tier.py#L105).

### `exact_release` {#rung-exact-release}

**The check.** [`_select_exact_release`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L583)
keeps rows whose release token equals the image's, or equals it once an architecture suffix such as
`.x86_64` is stripped from both. It prefers rows of the image banner's distribution, then breaks
ties on ABI distance, banner similarity and filename
([`_nearest`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L558)).

**Why it settles the flavour.** Distributions spell the i386 flavour into the release token
(`4.19.0-12-686` against `4.19.0-12-686-pae`), so an equal token is the same flavour
(`FLAVOUR_CERTAIN_TIERS`). **On the operator's word.** The row's `kernel_version`. One token names
many package builds, which is why this tier cannot carry donor symbols.

### `nearest_build` {#rung-nearest-build}

**The check.** [`_score_candidate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L537)
scores a row 50 when `X.Y.Z` matches, 30 when only `X.Y` does, and 0 otherwise, which drops it.
It adds 25 for the image's distribution, 20 for the same patch variant and 15 for the same ABI
number. The best score wins, with ties broken by [`_nearest`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L558).

**Why these values.** A heuristic weighting, not calibrated, and the weights have no thresholds
rows. Their order is what matters: a version match outweighs everything else, then distribution,
variant and ABI. Weights that put distribution above the `X.Y.Z` match would prefer a same-distro
build of another patch level. The structural gate is what catches a pick that is close but wrong.

**Worked example** (illustrative). For an image `5.15.0-91-generic` on Ubuntu, a row
`5.15.0-89-generic` from Ubuntu scores 50 + 25 + 20 = 95. An Ubuntu `5.15.0-91-lowlatency` row
scores 50 + 25 + 15 = 90: the same ABI number, but another variant. The `-89-generic` row wins.

**Pinned by.** [`TestSelectProfileFromManifest`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_profile_selection.py#L66).

### `closest_version` {#rung-closest-version}

**The check.** Runs only when no tier named a donor and no named donor failed to load
([`_fallback_without_donor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L2947)).
[`_version_distance`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L1052)
is `10000·|Δmajor| + 100·|Δminor| + |Δpatch|`, and the smallest wins. A release that does not
parse is never chosen.

**Why these values.** A heuristic weighting, not calibrated, with no thresholds row. The weights
make the comparison lexicographic (major, then minor, then patch) as long as the minor and patch
differences stay below 100.

**Verified against the image.** Nothing beyond the gates below. The donor is flagged
`best_effort`, every struct is `version_matched`, and on x86_32 the flavour gate refuses it.

**Pinned by.** [`TestBestEffortTier`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_profile_selection_tier.py#L253).

### Loading and fetching {#gate-load-walk}

**The check.** [`_load_first_loadable_donor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L2399)
asks the selector for the best donor not yet declined, downloads it if it is a catalogue row that
is not on disk, and parses it. A donor that does not load, or whose download fails, is excluded and
the ladder re-runs. The walk ends after
[`MAX_DONOR_LOAD_ATTEMPTS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L2291)
= 5 declined donors, or when the selector hands back a donor it already declined.

**Why this value.** A heuristic bound, not calibrated, and it has no thresholds row. The code's
argument is that damage is sparse and rank degrades with each attempt. Smaller, one damaged cache
entry plus a failed download could end the walk before a good donor. Larger, an empty payload
directory walks more of the manifest before saying so.

**Verified.** That the file parses as an ISF, and for a download its size and git blob hash when
the catalogue row declares them. **On trust.** That the file at the row's path is the donor the
row describes.

**Pinned by.** [`TestAFailedFetchAdvancesToTheNextCandidate`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_donor_fetch_walk.py#L345),
including `test_repeated_failures_stop_at_the_attempt_bound`.

### The flavour gate {#gate-flavour}

**What is read.** Only the tier name, the CRC selection and the architecture.

**The check.** [`_flavour_uncertain_refusal`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L1880)
refuses when the architecture declares
[`unsettled_build_flavour`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_32.py#L201)
(only x86_32 does) and the tier did not settle the flavour. `exact_banner` and `exact_release`
settle it; `crc_certified` settles it only on a full anchor match; `nearest_build` and
`closest_version` never do.

**Why.** [PAE](../reference/glossary.md#pae) and non-PAE builds differ in page-table geometry, and
Volatility chooses its 32-bit paging layer from `pkmap_count`'s element count. That count is
[`LAST_PKMAP`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_32_areas.h#L22),
512 with `CONFIG_X86_PAE`, or [`LAST_PKMAP`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_32_areas.h#L24),
1024 without.

**Verified against the image.** Nothing: the gate reads no byte. **On trust.** That a matching
banner or release token implies the matching flavour.

**Pinned by.** [`TestI386FlavourGuard`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_donor_index_fallback.py#L333).

### The `init_task` probe {#gate-init-task-probe}

**What is read.** `init_task`'s bytes at the offsets the donor claims for `comm`, `pid`, `tgid`,
`mm` and `tasks`, and on x86_64 the whole `tasks` ring. The figure above shows both reads.

**The check.** [`probe_profile`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_probe.py#L246)
first requires the donor's `task_struct` to state `comm`, `pid`, `tasks` and `mm`; a missing one
fails as `fields_present`. The anchor comes from
[`_resolve_anchor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_probe.py#L216):
the banner copy's physical address plus `init_task − linux_banner` from kallsyms, rejected if it
lands at or past the end of physical memory. Without that delta it falls back to the `init_task`
the `swapper` search found. On this leg that address is re-derived from the donor's own `comm`
offset before the gate
([`_refine_init_task_with_donor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L2619)),
so on the fallback anchor `comm` reads the hit the base was derived from, and only the other
checks test the donor. The checks are:

| Check | Passes when | Kernel fact |
|---|---|---|
| `comm` | the C string at `comm` is `swapper/0` or `swapper` | [`init_task.comm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L123) is `INIT_TASK_COMM`, renamed `swapper/0` at boot |
| `pid`, `tgid` | each `u32` reads 0 | the initialiser of [`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) sets neither, so both are 0 |
| `mm` | the pointer-width word is 0 | [`init_task.mm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L83) is `NULL`; the next word, [`init_task.active_mm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L84), never is |
| `tasks_pointers` | `tasks.next` and `tasks.prev` are kernel addresses | [`init_task.tasks`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L96) is a list head |
| `tasks_cycle` | following `next` returns to `&init_task.tasks` within 16,384 hops | x86_64 only; slab tasks are read through a direct-map base tried in 1 GiB steps |

One `FAILED` check refuses the donor. A check that cannot read is `INCONCLUSIVE` and does not
refuse. `tasks_cycle` is inconclusive off x86_64, on an [LA57](../reference/glossary.md#la57)
image, and when kallsyms lacks `init_task`. With no anchor at all the donor is accepted on no
evidence, logged as *"accepted WITHOUT structural validation"*.

**Why these values.** The checked facts are kernel facts. The 16,384-hop bound
([`MAX_TASK_WALK`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_probe.py#L55))
is a heuristic, not calibrated, with no thresholds row. Smaller, a busy system fails a correct
donor. Larger, a corrupt list costs more reads. It sits below the default
[`PID_MAX_DEFAULT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/threads.h#L28) of
32,768, so an image with more than 16,384 processes on the ring would fail `tasks_cycle` and refuse
a correct donor.

**Verified against the image.** The five members the probe reads. **Not verified.** Every other
member and every other struct: a donor right about these five and wrong elsewhere passes.

**Worked example** (illustrative, as in the figure). The banner copy is at physical `0x01e00100`
and kallsyms puts `init_task` `0xa0c040` above `linux_banner`, so `init_task` is at `0x0280c140`.
A donor that claims `comm` at `+0x7a8` reads `swapper/0` there. A near miss that claims `+0x7b0`
reads `"0"` and is refused.

**Pinned by.** [`TestProbeRejectsWrongProfiles`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_profile_probe.py#L387)
and [`TestProbeWithoutEvidence`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_profile_probe.py#L426).

### Symbol carry {#gate-symbol-carry}

The image's symbols go into the donor before the gates run
([`_install_dump_symbols`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L1528)),
so the three regimes described [above](#symbols-on-a-donor) are decided on the selected donor and
discarded with it if a gate refuses. What each rests on:

| Regime | Verified against the image | On trust |
|---|---|---|
| five data symbols | a read at each derived address confirms a value the donor's types predict | nothing beyond the donor's types |
| `pkmap_count` | nothing; the count must be one Pakunoda recognises | the tier's flavour claim (the [flavour gate](#gate-flavour) rule) |
| every other donor symbol | the [slide](../reference/glossary.md#slide) and the [link frame](../reference/glossary.md#link-frame) of the live table | build identity, from `exact_banner` alone ([`_carry_donor_symbols`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L1618)) |

The third regime is where an `exact_banner` match made by `register-donor --dump` carries the
most weight: no carried entry has a witness of its own.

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
- Tests: `tests/unit/test_profile_selector_crc.py`, `tests/unit/test_no_donor_flag.py`,
  `tests/unit/test_donor_data_symbols.py`, `tests/unit/test_donor_fetch.py`,
  `tests/unit/recovery/test_dwarfdump_profile.py`, `tests/unit/generators/test_dwarfdump_isf.py`

## Related pages

- [Donor profiles](../usage/donors.md), [Profile cache](../PROFILE_CACHE.md)
- [Leg C: CRC-certified donors](leg-c-crc-donors.md), [Layouts without BTF](index.md)
- [Kernel regimes](../how-it-works/regimes.md), [Linux banner](../how-it-works/banner.md),
  [KASLR](../how-it-works/kaslr.md)
