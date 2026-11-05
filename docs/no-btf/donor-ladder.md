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

Selection ranks two kinds of rows together, filtered to the image's architecture:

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
flowchart TD
    S[no BTF, earlier legs declined] --> F{--no-donor?}
    F -->|yes| W[skipped, recorded;<br/>structural recovery next]
    F -->|no| C{anchor CRCs carved?}
    C -->|yes| T0[crc_certified]
    C -->|no| T1
    T0 -->|no init_task match| T1[exact_banner]
    T1 -->|none| T2[exact_release]
    T2 -->|none| T3[nearest_build]
    T3 -->|none| T4[closest_version<br/>best effort]
    T0 --> L
    T1 --> L
    T2 --> L
    T3 --> L
    T4 --> L[load ISF, fetch if missing<br/>up to 5 donors]
    L --> G{flavour gate,<br/>then init_task probe}
    G -->|pass| K[donor kept, provenance stamped]
    G -->|refused| W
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
   and its `tasks` list is circular. The anchor is `init_task`'s own symbol address, placed from
   the banner's physical address and the kallsyms distance between the two symbols, so it does not
   depend on the donor under test. When that delta cannot be formed, the `init_task` the
   `swapper/0` search found is used instead, and the list-cycle check abstains.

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
