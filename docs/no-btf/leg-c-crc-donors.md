# Leg C: CRC-certified donors

Struct layouts borrowed from a donor profile whose modversions CRCs prove they equal the image's.

A donor profile for a *near* build loads without complaint and resolves every member name. Whether
its offsets are this kernel's offsets is a separate question, and a version match cannot answer
it. Leg C answers it for the structs it can, with evidence the image itself carries: the CRCs a
`CONFIG_MODVERSIONS` kernel stamps on every exported symbol. Leg C is not a solver like legs A and
B. It is a tier of [donor selection](donor-ladder.md) plus a per-struct provenance record.

## What it is in the kernel

[`MODVERSIONS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/Kconfig#L161) lets the
module loader reject a module built against different type definitions. At build time,
`genksyms` computes a CRC32 for every `EXPORT_SYMBOL` over the symbol's *fully expanded* type:
[`expand_and_crc_sym`](https://elixir.bootlin.com/linux/v6.12/source/scripts/genksyms/genksyms.c#L528)
walks the definition token by token and recurses into every struct, union, enum and typedef it
names. Change one member of `struct task_struct`, or of a struct it points to, and the CRC of
[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L223) changes with it.
At load time [`check_version`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/version.c#L13)
compares a module's recorded CRCs against the kernel's, starting with
[`module_layout`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/version.c#L76).

The kernel keeps those CRCs in the
[`__kcrctab`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L497)
and `__kcrctab_gpl` sections. The linker script sorts them by symbol name, exactly as it sorts
`__ksymtab`, so entry *i* of `__kcrctab` belongs to entry *i* of `__ksymtab`.

How a CRC is stored changed in 5.19. Before it, each entry was a reference to an absolute
`__crc_<sym>` symbol whose *value* was the CRC
([`__CRC_SYMBOL`](https://elixir.bootlin.com/linux/v5.18/source/include/linux/export.h#L32) at
v5.18). From 5.19, modpost writes the value directly
([`SYMBOL_CRC`](https://elixir.bootlin.com/linux/v6.12/source/scripts/mod/modpost.c#L1815)), and
`__crc_<sym>` becomes a label *inside* `__kcrctab`
([`SYMBOL_CRC`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/export-internal.h#L65)).
The image's own table holds the CRC either way. What changes is what a DWARF-derived ISF records
under `__crc_<sym>`: the CRC before 5.19 (and before EL9.5 on Red Hat's backport), a slot address
from then on.

## The idea

Two kernels whose `init_task` CRCs agree gave genksyms the same `struct task_struct` definition,
as their preprocessor expanded it. So a donor whose recorded CRC equals the one carved from the
image has the image's `task_struct` member offsets, whatever its release string says. The struct
size can still differ: the shipped index has classes whose rows disagree on it (see
[the bundled index](#crc-index)).

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart LR
    subgraph image["Memory image"]
        KC["__kcrctab entry<br/>for init_task"]
    end
    subgraph build["At build time"]
        T["struct task_struct<br/>+ cred, nsproxy, pid_namespace"] --> G["genksyms: CRC32 over<br/>the expanded type"]
        G --> KC
    end
    subgraph index["Bundled CRC index"]
        D["donor row:<br/>__crc_init_task, layout digest"]
    end
    KC --> Q{CRCs equal?}
    D --> Q
    Q -->|yes| C["donor's task_struct offsets<br/>certified for this image"]
    Q -->|no| N["no certificate:<br/>version-matched at best"]
```

The invariant is checked, not assumed. A CRC class is one `(arch, anchor, CRC)` triple. The index
builder stops with an error when the donors of one class disagree on any sampled member offset. The loader
re-checks every shipped row with `verify_crc_classes` and drops an offending class with a warning
(*"CRC class … maps to differing offsets for … -- dropping the class from the CRC index"*). So an
edit that makes the rows of one class disagree cannot certify a layout. The check proves only that
each class is self-consistent.

## How Pakunoda finds it

1. **Carve the table.**
   [`recovery/kcrctab.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py)
   locates `__kcrctab` and `__kcrctab_gpl` one of two ways. Kallsyms can name all eight
   `__start_`/`__stop_` bounds of `__ksymtab`, `__ksymtab_gpl`, `__kcrctab` and `__kcrctab_gpl`.
   With those and a known image delta, the bounds give both runs exactly (`bounds_source: kallsyms`).
   The code does not ask for `CONFIG_KALLSYMS_ALL=y`: from v6.10 a text-only table keeps these
   [`__start_`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L215) and
   `__stop_` markers too. Otherwise, the table is the gap between the carved `__ksymtab_gpl` array and the
   `__ksymtab_strings` blob, and it is believed only when that gap is exactly one CRC per export
   (`bounds_source: adjacent`).
2. **Decode the entries.** Three encodings exist, recorded as `layout`: `abs32` (every kernel from
   5.19, from 4.10 on ports such as x86 and arm64 that never selected `CONFIG_MODULE_REL_CRCS`, and
   before 4.10 on 32-bit ports, whose `unsigned long` CRC is 4 bytes), `rel32` (4.10 to 5.18 on ports
   that selected `CONFIG_MODULE_REL_CRCS`, followed self-relatively), and `abs64` (before 4.10 on
   64-bit ports, where a CRC was an 8-byte `unsigned long`). The width is measured from the span, never assumed.
3. **Name each CRC.** Names come by position from the `__ksymtab` carve, or from the per-export
   `__ksymtab_<name>` kallsyms symbols. When both exist, every slot both name must agree. A delta
   used to read the table is vouched for first: each sampled `kernel_symbol` entry must read back
   its own name. The sample comes from the `__ksymtab_<name>` symbols. When kallsyms names none
   in a run, the delta goes unchecked for that run.
4. **Gate the content.** At least 99 % of entries non-zero, at most 1 % repeated values, values
   that look like the claimed encoding, and the anchors `init_task` and `module_layout` paired
   whenever the export table carries them. Each gate rejects the whole table rather than trimming
   it. An empty table is what a `CONFIG_MODVERSIONS=n` kernel leaves, and it is reported as
   `modversions=False`, not as a decline.
5. **Record the anchors.** The CRCs of eleven anchor exports (`CRC_ANCHOR_NAMES`) are stored under
   `kcrctab.anchors` in the run metadata.
6. **Certify.** `certify` in
   [`donor_crc_index.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_crc_index.py)
   looks up every donor row of the same architecture in `src/pakunoda/vendor/donor_crc_index.json.gz`
   that shares at least one anchor CRC, and lists which structs each match covers.
7. **Select.** The `crc_certified` tier of
   [`profile_selector.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py)
   keeps only donors whose `init_task` CRC matches, ranks them by number of anchors matched, then
   by version proximity, then by the fixed nearest-build tie-break. The chosen donor still passes
   the same structural probe as every other donor (see the [donor ladder](donor-ladder.md)).

### What one anchor certifies

The expansion is recursive, so one anchor covers the structs reached through its type.

| Anchor export | Structs certified | Label |
|---|---|---|
| `init_task` | `task_struct`; `cred`, `nsproxy`, `pid_namespace` | direct; nested |
| `module_layout` | `module` | direct |
| `init_net` | `net` | direct |
| `mmput`, `get_task_mm` | `mm_struct` | direct |
| `d_alloc` | `dentry` | direct |
| `iput` | `inode` | direct |
| `fput` | `file`, `path` | direct |
| `path_get` | `path` | direct |
| `vfs_getattr` | `super_block`, through `struct kstat` | via-kstat |
| `init_pid_ns` | `pid_namespace` | direct |

When two anchors cover one struct, a direct label is preferred over a nested one.

## Details

The five steps below follow the chart and the list above: locate the table, name and decode its
entries, gate the content, consult the bundled index, then certify and select. Each step says what
it checks against the image and what it takes on trust. Constants link to their rows in
[Thresholds](../reference/thresholds.md). Nothing here was run end to end for this page; the
worked examples use illustrative addresses, and the CRC index figures are read from the tracked
file `src/pakunoda/vendor/donor_crc_index.json.gz`.

![The __ksymtab and __kcrctab runs on a physical address line, entry i of each paired, and the init_task CRC 0x7cab427a looked up as a CRC class of 186 EL8 rows that certifies task_struct and three nested structs](../assets/diagrams/kcrctab-run-pairing.svg)

### Locating the table {#crc-carve-bounds}

**What is read.** The kernel keeps the CRCs in
[`__kcrctab`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L497)
and `__kcrctab_gpl`, between the export array and the `__ksymtab_strings` blob (top row of the
figure). The carve reads them through one of two bounds sources.

**The check.** [`carve_kcrctab`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py#L342)
takes the `kallsyms` source when all eight `__start/__stop` bound symbols are in the table, an
[image delta](../reference/glossary.md#image-delta) is known, and at least one slot can be named.
[`_locate_by_kallsyms`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py#L482)
then places each run at its own start bound minus the delta (`__start___kcrctab` or
`__start___kcrctab_gpl`). Before it trusts the delta,
[`_vouch_delta`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py#L574)
reads up to 64 of the run's `__ksymtab_<name>` entries at `va - delta`. It takes them in name order
and steps by the run's symbol count divided by 64, rounded down. Each must read back its own name,
compared for equality; one miss refuses with *"__kcrctab rejected: delta … is not vouched for by
…"*. A run in which kallsyms names no `__ksymtab_<name>` symbol gives no sample, and its delta
passes unchecked. The pipeline tries every candidate delta in turn and keeps the first
carve that passes
([`_carve_kcrctab_over_deltas`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/table_carves.py#L127)).
Without the bounds or a delta, [`_locate_adjacent`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py#L742)
uses the [`__ksymtab` carve](../no-kallsyms/index.md#ksymtab-carve). The gap between the end of the
carved array and the start of the strings blob must be empty, or hold exactly one entry per export,
aligned up to the entry width. The entry width is 4 bytes or the pointer width. The computed end must land within
[8 bytes](../reference/thresholds.md#kcrctab-adjacency-slack) of the blob start
([`_ends_on_strings`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py#L775)).
The split between the two runs is the carve's single ordering drop, `gpl_boundary`. A run larger
than [1 MiB](../reference/thresholds.md#kcrctab-max-table-bytes) is not read. The cap applies to
each run, so a table of two runs can hold up to 2 MiB.

**Why these values.** The 8-byte slack is a heuristic bound, not calibrated: the blob's carved
start can sit a few bytes early, so a smaller slack refuses a real table, and a larger one accepts
bytes that are not adjacent. The 1 MiB cap rests on the code comment on `_MAX_TABLE_BYTES`: the
largest table seen is under 100 KB. The repository does not track that measurement. The
[64-entry](../reference/thresholds.md#kcrctab-vouch-sample) vouch sample is a cost bound the code
states; a wrong delta fails on the first entry.

**Verified against the image.** The table's position. On the `kallsyms` path, also the delta that
reads it, when kallsyms names a `__ksymtab_<name>` symbol in each run. **On trust.** Nothing else:
both sources are read from the image.

**Worked example** (illustrative). The carve found 9,120 exports ending at physical `0x01f4a000`,
with the strings blob at `0x01f52e80`. The gap is `0x8e80` = 36,480 bytes, which is 9,120 × 4, so
the table is 4 bytes wide and starts at `0x01f4a000`.

**Pinned by.** [`TestAdjacentBounds`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kcrctab.py#L569)
and [`TestKallsymsNames`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kcrctab.py#L741),
including `test_a_wrong_delta_is_refused_before_anything_is_read`.

### Naming and decoding each entry {#crc-decode}

**What is read.** One CRC per export, paired by position (middle row of the figure). The linker
sorts `__ksymtab` and `__kcrctab` by the same symbol name, so CRC *i* belongs to export *i*.

**The check.** On the `kallsyms` path both name sources are used, and
[`_merge_names`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py#L672)
refuses the table if they name one slot differently. The entry width is the run's byte span divided
by its export count, and it must be 4 or the pointer width
([`_entry_width`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py#L709),
[`_crc_widths`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py#L724)).
Both runs must share it. [`_layout_for`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py#L783)
reads an entry as wide as a pointer, and wider than 4 bytes, as `abs64`. A 4-byte entry is `abs32`,
unless the port declares
[`modversions_relative_crcs_before`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L523)
and the banner's release is older than that version. Then it is `rel32`, and
[`_resolve_relative`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py#L849)
follows each signed displacement to the `u32` it names. An unknown release on such a port refuses.

**Why this value.** The relative encoding is a port decision in the kernel:
[`MODULE_REL_CRCS`](https://elixir.bootlin.com/linux/v5.10/source/arch/powerpc/Kconfig#L571) on
powerpc and [`MODULE_REL_CRCS`](https://elixir.bootlin.com/linux/v5.10/source/arch/s390/Kconfig#L594)
on s390 (both v5.10). No `ArchDefinition` in Pakunoda overrides `modversions_relative_crcs_before`,
so on x86_64, arm64 and x86_32 every 4-byte table is read as `abs32`. The `rel32` path is exercised
only by a test architecture.

**Verified against the image.** That the CRC run holds exactly one entry per export, and that the
two name sources agree. **On trust.** That the linker sorted both tables by the same key. The
kernel's linker script states it, and the code assumes it.

**Pinned by.** [`TestRel32Pairing`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kcrctab.py#L387),
[`TestAbs64`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kcrctab.py#L466),
[`TestCountGates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kcrctab.py#L493)
and, for the name check,
[`test_a_disagreement_between_the_sources_refuses`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kcrctab.py#L804).

### The content gates {#crc-content-gates}

**What is read.** The decoded values, all of them, before any is paired with a name.

**The check.** [`_content_refusal`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py#L902)
applies, in order, and the first failure refuses the whole table:

1. at least [99 %](../reference/thresholds.md#kcrctab-nonzero-fraction) of entries non-zero;
2. at most [1 %](../reference/thresholds.md#kcrctab-duplicate-fraction) of entries repeating
   another entry's value;
3. on `abs64`, every value fits in 32 bits;
4. on an absolute layout, fewer than [99 %](../reference/thresholds.md#kcrctab-encoding-agreement)
   of the values, read as `s32`, lie within ±[256 MiB](../reference/thresholds.md#kcrctab-relative-reach)
   ([`_absolute_refusal`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py#L920)).

On `rel32`, the reverse check runs earlier, per run, while
[`_resolve_relative`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py#L849)
decodes it: at least 99 % of the stored displacements must lie within ±256 MiB.

After pairing, [`_anchor_refusal`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py#L934)
refuses the table if `init_task` or `module_layout` is in the export table but no CRC was paired
with it. An export table without `module_layout` (a `CONFIG_MODULES=n` build) is not a refusal.

**Why these values.** The code states each one as a probability or a size argument. A zero CRC
has probability 2^-32 per export. Genuine collisions among about 10,000 32-bit CRCs number in the
tens at most. A kernel image is far smaller than 256 MiB, so every `rel32` displacement lies inside
that reach, while a uniform 32-bit CRC lands inside it one time in eight.

**Verified against the image.** That the bytes look like CRCs, and that the two anchors the CRC
tier asks for first are paired. **On trust.** That a value which passes is the CRC genksyms
computed. Random 32-bit words pass every content gate, as the code itself notes, which is why the
delta is vouched for separately.

**Pinned by.** [`TestContentGates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kcrctab.py#L642)
(gates 1 and 2, and the anchor gate),
[`test_a_value_wider_than_32_bits_declines`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kcrctab.py#L481)
(gate 3), [`test_a_relative_table_read_as_absolute_declines`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kcrctab.py#L430)
(gate 4), [`test_an_absolute_table_read_as_relative_declines`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kcrctab.py#L441)
(the `rel32` check) and [`TestEmptyTable`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kcrctab.py#L533).

### The bundled index and its class check {#crc-index}

**What is read.** Nothing from the image. The loader parses the shipped CRC index once per process
([`_load_crc_index`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_crc_index.py#L443)).
Each row names a donor file, its architecture, its compiler, the eleven anchor CRCs from its ISF's
`__crc_<name>` symbols, and per certifiable struct a 12-hex-digit digest of sampled member offsets
plus the struct's size ([`layout_digest`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_crc_index.py#L256)).

**The check.** A *CRC class* is one `(arch, anchor, CRC)` triple.
[`verify_crc_classes`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_crc_index.py#L354)
compares, inside each class, the digests of every struct that anchor certifies. Two different
offsets digests drop the class from every row that carried it, with the warning quoted under
[The idea](#the-idea). Two different sizes with one offsets digest keep the class and mark that
struct `size_uncertain`. The builder runs the same check with `refuse=True` and raises instead.

**Why this value.** The [12 hex digits](../reference/thresholds.md#crc-index-digest-hex-len)
(48 bits) are the code's own collision argument: far past what a few hundred distinct layouts per
struct can collide on.

**Verified against the image.** Nothing. **On trust.** Everything the row says: that its anchor
values are true CRCs rather than 5.19-style slot addresses (the builder's classification), and that
its digests describe the donor file. The class check only proves the CRC index is self-consistent.
It cannot prove a row describes the file the run later loads. That file is found by `filename`
alone ([`resolve_profile_isf_path`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L1066)),
and nothing re-reads its `__crc_init_task` or re-computes its digest at load time.

**Worked example** (from the shipped CRC index). It holds 5,036 rows: 4,935 x86_64 and 101
aarch64, none x86_32, all built with gcc, from kernel 2.6 to 5.18. The x86_64 class
`init_task = 0x7cab427a` holds 186 rows, AlmaLinux and RockyLinux `4.18.0-240.el8` to
`4.18.0-553.111.1.el8_10`. All 186 share one `task_struct` offsets digest, while their sizes are
9,344 and 13,504 bytes. So the class survives the check, and `task_struct` is `size_uncertain` in
it (bottom row of the figure). `nsproxy` is `size_uncertain` in it too: one digest, sizes 56 and 72
bytes.

**Pinned by.** [`test_verify_refuses_an_offsets_collision_when_asked_to`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_donor_crc_index.py#L518),
[`test_verify_drops_the_colliding_class_and_warns_when_not_refusing`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_donor_crc_index.py#L524),
[`test_size_only_disagreement_is_tolerated_and_marked_uncertain`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_donor_crc_index.py#L562)
and [`test_shipped_catalogue_loads_without_losing_an_anchor`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_donor_crc_index.py#L655).

### Certification and selection {#crc-route}

**What is read.** The image's anchor CRCs, as recorded under `kcrctab.anchors`
([`_kcrctab_record`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kernel_tables.py#L99)),
and the image's architecture.

**The check.** [`certify`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_crc_index.py#L477)
collects every row of the same canonical architecture that shares at least one anchor CRC. An
unknown architecture yields no candidates. Per row,
[`_certified_structs`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_crc_index.py#L533)
lists the structs the matched anchors cover, only those the row has a digest for, preferring a
direct label over a nested one.
[`_certified_candidate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L655)
then drops every row whose `init_task` did not match and every donor already found unreadable.
[`_best_certified`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L677)
keeps the rows with the most matched anchors, then the best `nearest_build` score, then the
nearest ABI, banner similarity and filename. A row whose `filename` matches one of the ladder's
candidate rows takes that candidate whole, path included. The selection is a *full match* when the matched anchors equal every anchor the
image carried ([`full_match`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_crc_index.py#L234)).
Only a full match settles the build flavour
([`flavour_certain`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L789)).

After the donor passes the [gate](donor-ladder.md#gate-init-task-probe),
[`_crc_tier_cap`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L2197)
sets the provenance tier. It is `crc_certified_empirical` when the image banner's distribution is
one of `KABI_DISTROS`, or when the image and the donor name different compilers; otherwise
`crc_certified_expansion`. The image's compiler comes from its banner. The donor's comes from its
banner, else from the row's `compiler` field. When either is unknown, the compilers do not cap
the tier.

**Why this value.** `init_task` is required because it certifies `task_struct`, the struct the
gate probes and every process plugin reads. The recursion that makes one anchor cover nested structs
is genksyms' own: [`expand_and_crc_sym`](https://elixir.bootlin.com/linux/v6.12/source/scripts/genksyms/genksyms.c#L528)
feeds the expanded definition of every type it meets into the running CRC.

**Verified against the image.** That the image's anchor CRCs equal the row's. **On trust.** The
row's claim about its file (see above), and the label table `ANCHOR_STRUCTS`, which says what each
anchor's type reaches. The table is written in the code, not derived per kernel.

**Worked example** (CRC values from the shipped CRC index; the image is hypothetical). An x86_64
RockyLinux 8 image whose `init_task` CRC is `0x7cab427a` reaches the 186-row class above. Suppose
its eleven anchor CRCs are the eleven that 182 rows of that class share. Then those 182 rows tie on
the anchor count, the `nearest_build` score and then the nearest ABI pick one, and the match is
full. All twelve certifiable structs are certified, `pid_namespace` directly through
`init_pid_ns`. Each is stamped `crc_certified_empirical`, because RockyLinux is a kABI family.
`task_struct` and `nsproxy` carry `size_uncertain` from this class. `mm_struct`, `net` and
`super_block` carry it from the classes of `mmput`, `init_net` and `vfs_getattr`.

**Pinned by.** [`TestSelectCrcCertified`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_profile_selector_crc.py#L216),
[`TestLadderWithCrcTier`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_profile_selector_crc.py#L314),
[`TestFlavourCertain`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_profile_selector_crc.py#L405)
and [`TestStampTypeProvenance`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_profile_selector_crc.py#L522).

## Per-struct provenance

After the gate keeps a donor, `stamp_type_provenance` writes one record per struct the donor
supplies, under `type_provenance` in the run metadata:

| Tier | When |
|---|---|
| `crc_certified_expansion` | a matched anchor covers the struct and nothing caps the claim |
| `crc_certified_empirical` | a matched anchor covers it, but the image is from a kABI-maintained family (RHEL, CentOS, RockyLinux, AlmaLinux, SUSE), or the donor and image banners name different compilers (gcc against clang) |
| `version_matched` | no matched anchor covers the struct |

A certified record names the anchor, the CRC, the label and the donor. On kABI families the
distribution keeps a CRC stable across edits, so there the implication has only been observed in
the corpus rather than built in, which is what the empirical cap says. A compiler mismatch caps
it too, because a CRC proves the definition, not what the compiler made of it.

## What is never certified

- **Sizes on kABI-frozen trees.** Those families pad structs while keeping the CRC. A CRC class
  whose donors agree on offsets but not on size is marked `size_uncertain`, and the record says
  so. A CRC certifies offsets there, never `sizeof`. The mark does not depend on the
  distribution: of the 37 marked class entries in the shipped index, 28 hold Debian rows only.
- **Structs no anchor reaches.** They stay `version_matched`. The selection's uncertified list
  names only the twelve certifiable structs that no matched anchor covers, not every other struct.
- **Donors from 5.19 on, or from EL9.5 on, in the index.** Their ISFs store a slot address under
  `__crc_<sym>`, not the CRC. The index builder ships only values it classified as true CRCs. The
  shipped EL9 rows end at `5.14.0-427.42.1.el9_4`.
- **The build flavour, unless every anchor matched.** A donor matching `init_task` alone has proven
  `task_struct` and nothing about, say, PAE. Only a full match of every anchor the image carried
  lets this tier settle the flavour (`flavour_certain`).

## When it declines

The tier is silent, and the ladder continues with the next tier, when:

- the image carries no anchor CRCs: `CONFIG_MODVERSIONS=n`, or the carve was rejected with one of
  its *"__kcrctab rejected: …"* or *"__kcrctab not carved: …"* reasons, or failed with
  *"__kcrctab carve failed: …"*. The run's warning puts a second *"__kcrctab rejected: "* in front
  of the first two forms;
- the architecture is unknown, which yields no candidates rather than every architecture's;
- no donor row of the image's architecture matches `init_task`, even if it matches other anchors.
- the image is x86_32: the shipped CRC index holds x86_64 and aarch64 rows only (see
  [the bundled index](#crc-index)).

A CRC-selected donor that the structural probe contradicts is refused like any other, unless
`--allow-unvalidated-profile` was given.

## Source

- [`recovery/kcrctab.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py),
  [`donor_crc_index.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_crc_index.py),
  [`profile_selector.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py)
- Tests: `tests/unit/recovery/test_kcrctab.py`, `tests/unit/test_donor_crc_index.py`,
  `tests/unit/test_profile_selector_crc.py`, `tests/unit/test_pipeline_kcrctab.py`

## Related pages

- [Donor ladder](donor-ladder.md), [Donor profiles](../usage/donors.md)
- [Layouts without BTF](index.md), [Leg B: code-derived offsets](leg-b-code-offsets.md)
- [Kernel regimes](../how-it-works/regimes.md)
