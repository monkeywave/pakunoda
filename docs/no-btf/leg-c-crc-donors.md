# Leg C: CRC-certified donors

Leg C compares the module version CRCs in the memory image with those of donor profiles to
identify which member offsets a donor can supply.

A profile for a similar build can load successfully and resolve every member name, although the
offsets differ from those in the kernel under analysis. A version match alone cannot reveal this
difference.

With `CONFIG_MODVERSIONS`, the kernel records a CRC for each exported symbol. Leg C uses these
values in [donor selection](donor-ladder.md) and records the origin of the layout for each
structure. Legs A and B recover offsets directly from the image. Leg C selects a donor that
supplies them.

## What it is in the kernel

With [`MODVERSIONS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/Kconfig#L161),
the module loader can reject a module that was built with different type definitions. At build
time, `genksyms` calculates a CRC32 over the *fully expanded* type of each symbol that
`EXPORT_SYMBOL` exports. The function
[`expand_and_crc_sym`](https://elixir.bootlin.com/linux/v6.12/source/scripts/genksyms/genksyms.c#L528)
processes the definition token by token and recursively expands the structures, unions,
enumerations and typedefs it encounters.

A change to a member of `struct task_struct` can therefore change the CRC of
[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L223). The same
applies to a structure that `task_struct` references through a pointer. When the kernel loads a
module,
[`check_version`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/version.c#L13)
compares its recorded CRCs with those of the kernel, starting with
[`module_layout`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/version.c#L76).

The kernel stores the CRCs in
[`__kcrctab`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L497)
and `__kcrctab_gpl`. The linker script sorts the entries by symbol name. As it uses the same
order for `__ksymtab`, entry *i* of `__kcrctab` belongs to entry *i* of `__ksymtab`.

Before v5.19, an entry referred to an absolute `__crc_<sym>` symbol whose value was the CRC (see
[`__CRC_SYMBOL`](https://elixir.bootlin.com/linux/v5.18/source/include/linux/export.h#L32) in
v5.18). From v5.19 onwards, `modpost` writes the value directly
([`SYMBOL_CRC`](https://elixir.bootlin.com/linux/v6.12/source/scripts/mod/modpost.c#L1815)). The
symbol `__crc_<sym>` now labels a slot in `__kcrctab`
([`SYMBOL_CRC`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/export-internal.h#L65)).

In both cases, the image contains the CRC. The distinction matters for an ISF derived from
DWARF. Before v5.19, the ISF records the CRC under `__crc_<sym>`. From v5.19 onwards, it records
the address of the slot. For Red Hat's backport, the corresponding change occurred in EL9.5.

## The idea

The CRC of `init_task` depends on the definition of `struct task_struct` after preprocessing and
type expansion. If the CRC in the image matches the value in a donor of the same architecture,
Pakunoda uses this agreement as evidence that the member offsets also match. The release strings
can differ.

Even when all sampled offsets agree, the size of the structure can differ. Several classes in
[the bundled index](#crc-index) illustrate this distinction.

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

Each combination of `(arch, anchor, CRC)` defines a *CRC class*. The index builder stops with an
error if donors in the same class disagree on sampled member offsets. When Pakunoda loads the
index, `verify_crc_classes` repeats the check for all rows. It removes an inconsistent class and
issues a warning (*"CRC class … maps to differing offsets for … -- dropping the class from the
CRC index"*).

A change that introduces conflicting offsets thus prevents the class from certifying a layout.
This check establishes only the internal consistency of the index.

## How Pakunoda finds it

1. **Carve the table.** The module
   [`recovery/kcrctab.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py)
   locates `__kcrctab` and `__kcrctab_gpl`. If kallsyms supplies the eight `__start_` and
   `__stop_` symbols for `__ksymtab`, `__ksymtab_gpl`, `__kcrctab` and `__kcrctab_gpl`, the
   image delta gives the physical bounds of both runs (`bounds_source: kallsyms`). Since v6.10,
   even a text-only table retains these
   [`__start_`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L215) and
   `__stop_` markers. The check therefore does not require `CONFIG_KALLSYMS_ALL=y`. Without the
   bounds or the delta, Pakunoda examines the gap between the recovered `__ksymtab_gpl` array
   and `__ksymtab_strings` (`bounds_source: adjacent`). A non-empty table must contain one CRC
   per export.
2. **Decode the entries.** Pakunoda determines the width from the span of the table and records
   the encoding in `layout`. Before v4.10, the kernel used an `unsigned long` of 4 bytes
   (`abs32`) on 32-bit architectures and 8 bytes (`abs64`) on 64-bit architectures. From v4.10
   to v5.18, ports with `CONFIG_MODULE_REL_CRCS` used a displacement relative to the entry
   itself (`rel32`). Other ports, including x86 and arm64, used `abs32`. From v5.19 onwards, all
   ports use `abs32`.
3. **Name each CRC.** The position in the recovered `__ksymtab` array or a corresponding
   `__ksymtab_<name>` symbol in kallsyms identifies the export. Where both sources name a slot,
   they must agree. To check the delta, Pakunoda samples the named `kernel_symbol` entries. Each
   must yield its own name. If kallsyms supplies no such symbols for a run, the delta remains
   unchecked for that run.
4. **Check the content.** At least 99 % of the entries must be non-zero. At most 1 % may repeat
   a value. The entries must also conform to the expected encoding, and each of the anchors
   `init_task` and `module_layout` must have a CRC if the export table includes it. A failed
   check invalidates the entire table. An empty table is a valid result for
   `CONFIG_MODVERSIONS=n`. Pakunoda records `modversions=False`.
5. **Record the anchors.** For the eleven exports in `CRC_ANCHOR_NAMES`, Pakunoda stores the
   available CRCs under `kcrctab.anchors` in the run metadata.
6. **Certify the offsets.** The function `certify` in
   [`donor_crc_index.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_crc_index.py)
   searches `src/pakunoda/vendor/donor_crc_index.json.gz` for donors of the same architecture
   with at least one matching anchor CRC. For each match, it lists the structures that the
   anchor covers.
7. **Select the donor.** The `crc_certified` tier in
   [`profile_selector.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py)
   requires a matching `init_task` CRC. It first selects the donors with the most matching
   anchors and then those with the highest `nearest_build` score. The same rule as for the
   nearest build resolves ties. The selected donor undergoes the usual structural probe (see the
   [donor ladder](donor-ladder.md)).

### What one anchor certifies

As `genksyms` expands types recursively, an anchor can also cover structures that its type
references.

| Anchor export | Structs certified | Label |
|---|---|---|
| `init_task` | `task_struct`, `cred`, `nsproxy` and `pid_namespace` | direct for `task_struct`, nested for the other three |
| `module_layout` | `module` | direct |
| `init_net` | `net` | direct |
| `mmput`, `get_task_mm` | `mm_struct` | direct |
| `d_alloc` | `dentry` | direct |
| `iput` | `inode` | direct |
| `fput` | `file`, `path` | direct |
| `path_get` | `path` | direct |
| `vfs_getattr` | `super_block`, through `struct kstat` | via-kstat |
| `init_pid_ns` | `pid_namespace` | direct |

If two anchors cover the same structure, Pakunoda prefers the direct label to the nested one.

## Details

The following sections distinguish the properties that Pakunoda verifies in the image from the
assumptions it makes when selecting a donor. The constants link to
[Thresholds](../reference/thresholds.md).

The examples use illustrative addresses. The figures for the CRC index come from
`src/pakunoda/vendor/donor_crc_index.json.gz`. We did not perform an end-to-end run for this
page.

![The __ksymtab and __kcrctab runs on a physical address line, entry i of each paired, and the init_task CRC 0x7cab427a looked up as a CRC class of 186 EL8 rows that certifies task_struct and three nested structs](../assets/diagrams/kcrctab-run-pairing.svg)

### Locating the table {#crc-carve-bounds}

**What is read.** The top row of the figure shows
[`__kcrctab`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L497)
and `__kcrctab_gpl` between the export array and `__ksymtab_strings`. Pakunoda can determine
their bounds from kallsyms or from the positions of the adjacent sections.

**The check.** The function
[`carve_kcrctab`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py#L342)
uses `kallsyms` if it has all eight `__start` and `__stop` symbols, a known
[image delta](../reference/glossary.md#image-delta) and at least one source of export names. For
each run,
[`_locate_by_kallsyms`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py#L482)
subtracts the delta from the corresponding start address (`__start___kcrctab` or
`__start___kcrctab_gpl`).

To verify this delta,
[`_vouch_delta`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py#L574)
sorts the `__ksymtab_<name>` symbols of the run by name. It divides their number by 64, rounds
down and uses at least 1 as the step size. At up to 64 positions, the entry at `va - delta` must
yield exactly the expected name. A single mismatch causes a refusal (*"__kcrctab rejected: delta
… is not vouched for by …"*). If the run contains no such symbols, this check cannot verify its
delta. The pipeline tries the candidate deltas in turn and keeps the first successful result
([`_carve_kcrctab_over_deltas`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/table_carves.py#L127)).

Without the bounds or a delta,
[`_locate_adjacent`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py#L742)
uses the [`__ksymtab` carve](../no-kallsyms/index.md#ksymtab-carve). The single decrease in the
alphabetical order of the names (`gpl_boundary`) separates the two runs. If the end of the
export array lies within 8 bytes of the start of the strings, Pakunoda treats the table as
empty. Otherwise, Pakunoda aligns the end of the array to the candidate entry width (4 bytes or
the pointer width) and allows one entry per export. In either case, the calculated end must lie
within [8 bytes](../reference/thresholds.md#kcrctab-adjacency-slack) of the start of the strings
([`_ends_on_strings`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py#L775)).

Pakunoda reads at most [1 MiB](../reference/thresholds.md#kcrctab-max-table-bytes) per run. It
rejects a longer run. Together, the two runs can occupy up to 2 MiB.

**Why these values.** The tolerance of 8 bytes is a heuristic without empirical calibration. The
recovered start of the strings can precede the actual start by a few bytes. A smaller tolerance
could exclude a valid table. A larger one could admit a table separated from the strings by
unrelated data.

According to the comment on `_MAX_TABLE_BYTES`, the largest table observed occupied less than
100 KB. This observation motivated the 1 MiB limit, although the repository contains no
supporting measurement. The [64-entry](../reference/thresholds.md#kcrctab-vouch-sample) sample
limits the cost of checking the delta. An incorrect delta can fail on the first entry.

**Verified against the image.** Both methods check the position of the table. With kallsyms, the
solver also checks the delta in every run for which it has `__ksymtab_<name>` symbols.
**On trust.** Both sources of bounds come from the image. No external location is required.

**Worked example** (illustrative). The array of 9,120 exports ends at physical address
`0x01f4a000`. With the strings starting at `0x01f52e80`, the gap is `0x8e80` bytes. This gives
36,480 bytes, or 9,120 × 4. Thus, the table starts at `0x01f4a000` and each entry occupies 4
bytes.

**Pinned by.** [`TestAdjacentBounds`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kcrctab.py#L569)
and [`TestKallsymsNames`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kcrctab.py#L741),
including `test_a_wrong_delta_is_refused_before_anything_is_read`.

### Naming and decoding each entry {#crc-decode}

**What is read.** For each export, the reader expects one CRC at the corresponding position
(middle row of the figure). Since the linker uses the same sort key for `__ksymtab` and
`__kcrctab`, CRC *i* belongs to export *i*.

**The check.** When kallsyms supplies the bounds,
[`_merge_names`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py#L672)
combines the available names. If the sources give different names for the same slot, Pakunoda
rejects the table. Dividing the byte length of a run by its export count must give an entry
width of 4 bytes or the pointer width (see
[`_entry_width`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py#L709)
and
[`_crc_widths`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py#L724)).
Both non-empty runs must have the same width.

The function
[`_layout_for`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py#L783)
selects `abs64` for a pointer-sized entry wider than 4 bytes. For a 4-byte entry, the default is
`abs32`. If the port specifies
[`modversions_relative_crcs_before`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L523),
the banner must give a known release. For releases before the specified version, the encoding is
`rel32`. In this case,
[`_resolve_relative`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py#L849)
adds each signed displacement to the address of the entry and reads a `u32` at the resulting
address.

**Why this value.** Each port determined whether to use relative CRCs. See
[`MODULE_REL_CRCS`](https://elixir.bootlin.com/linux/v5.10/source/arch/powerpc/Kconfig#L571) on
powerpc and
[`MODULE_REL_CRCS`](https://elixir.bootlin.com/linux/v5.10/source/arch/s390/Kconfig#L594) on
s390 in v5.10. None of the current Pakunoda ports overrides `modversions_relative_crcs_before`
in `ArchDefinition`. Consequently, x86_64, arm64 and x86_32 use `abs32` for all 4-byte entries.
Only a test architecture exercises `rel32`.

**Verified against the image.** Each non-empty run must contain one CRC per export. Where both
sources supply a name, they must agree. **On trust.** The code assumes that the linker used the
same sort key for both tables, as specified in the kernel's linker script.

**Pinned by.** [`TestRel32Pairing`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kcrctab.py#L387),
[`TestAbs64`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kcrctab.py#L466),
[`TestCountGates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kcrctab.py#L493)
and, for the name check,
[`test_a_disagreement_between_the_sources_refuses`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kcrctab.py#L804).

### The content gates {#crc-content-gates}

**What is read.** Before assigning a name to any CRC, Pakunoda examines all decoded values.

**The check.** The function
[`_content_refusal`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py#L902)
applies the following checks in order. The first failure invalidates the entire table.

1. At least [99 %](../reference/thresholds.md#kcrctab-nonzero-fraction) of the entries must be
   non-zero.
2. At most [1 %](../reference/thresholds.md#kcrctab-duplicate-fraction) may repeat an earlier
   value.
3. For `abs64`, every value must fit in 32 bits.
4. For an absolute encoding,
   [`_absolute_refusal`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py#L920)
   interprets the low 32 bits as an `s32`. Fewer than
   [99 %](../reference/thresholds.md#kcrctab-encoding-agreement) of the values may lie in the
   interval from −[256 MiB](../reference/thresholds.md#kcrctab-relative-reach) inclusive to +256
   MiB exclusive.

For `rel32`,
[`_resolve_relative`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py#L849)
checks each run during decoding. At least 99 % of the stored displacements must have an absolute
value below 256 MiB.

After assigning the names,
[`_anchor_refusal`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py#L934)
checks `init_task` and `module_layout`. If the export table includes either anchor, that anchor
must have a CRC. A kernel built with `CONFIG_MODULES=n` can omit `module_layout` without failing
this check.

**Why these values.** For a uniformly distributed 32-bit CRC, the probability of zero is 2^-32.
Two exports with identical types can also have the same CRC. For about 10,000 exports, the code
comments estimate at most a few tens of collisions.

The expected size of the kernel image is well below 256 MiB. A displacement between addresses in
such an image should fit this range. A uniformly distributed 32-bit CRC falls in the interval
used for absolute values with a probability of 1 in 8.

**Verified against the image.** The checks test whether the values are consistent with the
expected encoding and whether the two required anchors have a CRC when present. **On trust.**
Pakunoda assumes that `genksyms` calculated the values. Random 32-bit words can also pass these
checks. This is why the reader verifies the image delta separately.

**Pinned by.**
[`TestContentGates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kcrctab.py#L642)
covers the first two checks and the anchors. The tests
[`test_a_value_wider_than_32_bits_declines`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kcrctab.py#L481)
and
[`test_a_relative_table_read_as_absolute_declines`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kcrctab.py#L430)
cover checks 3 and 4. For `rel32` and empty tables, see
[`test_an_absolute_table_read_as_relative_declines`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kcrctab.py#L441)
and
[`TestEmptyTable`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kcrctab.py#L533).

### The bundled index and its class check {#crc-index}

**What is read.** The loader reads the bundled CRC index once per process
([`_load_crc_index`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_crc_index.py#L443)).
This step requires no bytes from the image. Each row identifies the donor file, architecture and
compiler. It also contains the eleven anchor CRCs from the `__crc_<name>` symbols in the ISF.
For each structure that the row can certify, it gives the size and a 12-digit hexadecimal digest
of the sampled member offsets
([`layout_digest`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_crc_index.py#L256)).

**The check.** Within each `(arch, anchor, CRC)` class,
[`verify_crc_classes`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_crc_index.py#L354)
compares the available digests for every structure that the anchor covers. If two digests for
the same structure differ, the loader removes that class from all affected rows and issues the
warning described under [The idea](#the-idea). The builder uses `refuse=True` and raises an
error instead.

If only the known sizes differ, the class remains available. The loader marks the corresponding
structure as `size_uncertain` for this class.

**Why this value.** The digest uses
[12 hex digits](../reference/thresholds.md#crc-index-digest-hex-len) (48 bits). With a few
hundred distinct layouts per structure, the code assumes that a collision is unlikely.

**Verified against the image.** This step checks only the internal consistency of the index.
**On trust.** The loader relies on the builder to distinguish CRCs from the slot addresses used
since v5.19. It also assumes that the digests describe the file that Pakunoda subsequently
loads.

The selector associates an index row with a candidate by `filename`. To locate the file,
[`resolve_profile_isf_path`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L1066)
uses the candidate's `isf_path` if available and otherwise the filename in the cache. Loading
the file neither reads its `__crc_init_task` again for comparison nor recalculates the layout
digest.

**Worked example** (from the bundled CRC index). Of the 5,036 rows, 4,935 refer to x86_64 and
101 to aarch64. The index contains no x86_32 rows. All builds used gcc and cover kernels from
v2.6 to v5.18.

On x86_64, the class `init_task = 0x7cab427a` contains 186 AlmaLinux and RockyLinux rows from
`4.18.0-240.el8` to `4.18.0-553.111.1.el8_10`. All 186 have the same digest for the offsets in
`task_struct`. However, the structure occupies either 9,344 or 13,504 bytes. The loader keeps
the class and marks `task_struct` as `size_uncertain` (bottom row of the figure). The same
applies to `nsproxy`, for which the rows give one digest and sizes of 56 and 72 bytes.

**Pinned by.** [`test_verify_refuses_an_offsets_collision_when_asked_to`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_donor_crc_index.py#L518),
[`test_verify_drops_the_colliding_class_and_warns_when_not_refusing`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_donor_crc_index.py#L524),
[`test_size_only_disagreement_is_tolerated_and_marked_uncertain`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_donor_crc_index.py#L562)
and [`test_shipped_catalogue_loads_without_losing_an_anchor`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_donor_crc_index.py#L655).

### Certification and selection {#crc-route}

**What is read.** The selector uses the architecture of the image and the anchor CRCs recorded
under `kcrctab.anchors` (see
[`_kcrctab_record`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kernel_tables.py#L99)).

**The check.** The function
[`certify`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_crc_index.py#L477)
retrieves rows with the same canonical architecture and at least one matching anchor CRC. An
unknown architecture yields no candidates. For each row,
[`_certified_structs`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_crc_index.py#L533)
lists the structures for which a matching anchor and a layout digest exist. A direct label takes
precedence over a nested one.

The function
[`_certified_candidate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L655)
requires a matching `init_task` CRC and excludes donors that the run already found unreadable.
If a candidate in the donor ladder has the same `filename` as an index row, the selector uses
the entire candidate, including its path.

Among the remaining candidates,
[`_best_certified`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L677)
first selects those with the most matching anchors and then those with the highest
`nearest_build` score. The nearest ABI, banner similarity and filename resolve ties, in that
order. A *full match* requires agreement on every known anchor in the image
([`full_match`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_crc_index.py#L234)).
Only then does this tier establish the build flavour
([`flavour_certain`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L789)).

Once the [gate](donor-ladder.md#gate-init-task-probe) retains the donor,
[`_crc_tier_cap`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L2197)
determines the highest provenance tier for its certified structures. If the image banner
identifies a distribution in `KABI_DISTROS`, or if the compilers differ, the tier is
`crc_certified_empirical`. Otherwise, it is `crc_certified_expansion`.

Pakunoda obtains the compiler of the image from its banner. For the donor, it uses the banner
first and then the `compiler` field of the index row. If either compiler is unknown, the
compiler comparison imposes no restriction.

**Why this value.** The structural probe and the process plugins use `task_struct`. For this
reason, the selector requires `init_task`, the anchor that certifies this structure. An anchor
also covers nested structures because
[`expand_and_crc_sym`](https://elixir.bootlin.com/linux/v6.12/source/scripts/genksyms/genksyms.c#L528)
includes the expanded definitions of the referenced types in the CRC.

**Verified against the image.** The selector compares the anchor CRCs in the image with those in
the row. **On trust.** It relies on the association between the row and its donor file, as
described above. The code defines which structures an anchor covers in `ANCHOR_STRUCTS`. It does
not derive this mapping for each kernel.

**Worked example** (hypothetical image with CRCs from the bundled index). Consider an x86_64
RockyLinux 8 image with the `init_task` CRC `0x7cab427a`. Of the 186 rows in this class, 182
share the same eleven anchor CRCs. Assume that the image contains these eleven values.

All 182 rows then have the same number of matching anchors. The `nearest_build` score and, where
necessary, the nearest ABI distinguish the candidates. The selected donor matches all anchors
and certifies all twelve structures, including `pid_namespace` directly through `init_pid_ns`.

Since Pakunoda lists RockyLinux in `KABI_DISTROS`, all twelve receive `crc_certified_empirical`.
The `init_task` class marks `task_struct` and `nsproxy` as `size_uncertain`. The classes for
`mmput`, `init_net` and `vfs_getattr` give the same qualification to `mm_struct`, `net` and
`super_block`, respectively.

**Pinned by.** [`TestSelectCrcCertified`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_profile_selector_crc.py#L216),
[`TestLadderWithCrcTier`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_profile_selector_crc.py#L314),
[`TestFlavourCertain`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_profile_selector_crc.py#L405)
and [`TestStampTypeProvenance`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_profile_selector_crc.py#L522).

## Per-struct provenance

When the gate retains a donor, including after an explicit override, `stamp_type_provenance`
adds an entry under `type_provenance` in the run metadata for each structure that the donor
supplies.

| Tier | When |
|---|---|
| `crc_certified_expansion` | A matching anchor covers the structure and neither restriction below applies. |
| `crc_certified_empirical` | A matching anchor covers the structure, but the image comes from a distribution that maintains the kABI (RHEL, CentOS, RockyLinux, AlmaLinux or SUSE) or the compilers differ (e.g. gcc and clang). |
| `version_matched` | The selected donor has no certificate for this structure. |

Each certificate identifies the anchor, CRC, label and donor. Distributions that maintain the
kABI can preserve a CRC across changes to a structure. In these cases, the evidence for matching
offsets comes from observations in the corpus. A difference in compilers also limits the claim,
as a CRC describes the expanded type while the compiler determines its layout.

## What is never certified

- **Sizes on kABI-frozen trees.** These distributions can add padding without changing the CRC.
  The certificate covers the offsets only. If the donors in a class agree on the sampled offsets
  but give different sizes, the record includes `size_uncertain`. This check applies to all
  distributions. Of the 37 class and structure combinations with this mark in the bundled index,
  28 contain Debian rows only.
- **Structs no anchor reaches.** These retain `version_matched`. The list of uncertified
  structures includes only those among the twelve certifiable structures for which the selection
  has no certificate.
- **Donors from v5.19 onwards or from EL9.5 onwards.** Their ISFs record a slot address under
  `__crc_<sym>`. The builder includes only values it identified as CRCs. The last EL9 entry in
  the bundled index is `5.14.0-427.42.1.el9_4`.
- **The build flavour without a full match.** Agreement on `init_task` can establish the offsets
  in `task_struct`. On its own, it gives no information about features such as PAE. This tier
  sets `flavour_certain` only if all known anchors in the image match.

## When it declines

The selector continues with the next tier without issuing a separate refusal for the CRC tier in
the following cases.

- The image supplies no anchor CRCs. This can occur with `CONFIG_MODVERSIONS=n`. Alternatively,
  the reader may report *"__kcrctab rejected: …"*, *"__kcrctab not carved: …"* or *"__kcrctab
  carve failed: …"*. The run prefixes the first two messages with an additional *"__kcrctab
  rejected: "*.
- The architecture is unknown. The selector then returns no candidates.
- No donor for this architecture matches `init_task`, even if other anchors agree.
- The image is x86_32. The bundled CRC index contains only x86_64 and aarch64 rows (see
  [the bundled index](#crc-index)).

As for any other donor, a contradiction in the structural probe prevents the use of a
CRC-selected profile unless the run specifies `--allow-unvalidated-profile`.

## Source

- [`recovery/kcrctab.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py),
  [`donor_crc_index.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_crc_index.py),
  [`profile_selector.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py)
- The tests are in `tests/unit/recovery/test_kcrctab.py`, `tests/unit/test_donor_crc_index.py`,
  `tests/unit/test_profile_selector_crc.py` and `tests/unit/test_pipeline_kcrctab.py`.

## Related pages

- [Donor ladder](donor-ladder.md), [Donor profiles](../usage/donors.md)
- [Layouts without BTF](index.md), [Leg B: code-derived offsets](leg-b-code-offsets.md)
- [Kernel regimes](../how-it-works/regimes.md)
