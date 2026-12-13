---
kernel_ref: v6.12
regimes: [KALLSYMS_ALL=n, KALLSYMS=n]
arch: [x86_64, aarch64]
technique: [data scan]
source:
  - src/pakunoda/symbol_synthesis/sysctl_root.py
  - src/pakunoda/recovery/sysctl_root.py
  - src/pakunoda/symbol_synthesis/windows.py
tests:
  - tests/unit/recovery/test_sysctl_root.py
  - tests/unit/recovery/test_scan.py
  - tests/unit/test_symbol_synthesis_binding.py
---

# `sysctl_table_root`

Linux exposes the sysctl tree through `/proc/sys`. The symbol `sysctl_table_root` identifies its
root. Pakunoda lists it among the filesystem symbols in a Volatility profile
(`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `static struct ctl_table_root sysctl_table_root` defined in [`sysctl_table_root`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_sysctl.c#L76) |
| Used when | With `KALLSYMS_ALL=n`, kallsyms omits this data object. The kernel declares it as `static` and does not export it. The same method works with `KALLSYMS=n` if BTF is available. The scan runs during symbol synthesis, but its result is [gap-only](../../reference/glossary.md#gap-only). |
| Architectures | x86_64 and aarch64. The scan has no architecture-specific checks. It requires BTF and a [linear window](../../reference/glossary.md#linear-window) for the data. |
| Kernel versions | Any release for which BTF describes `ctl_table_root` and the members `root`, `set`, `ctl_table` and `ctl_table_arg` of `default_set.dir.header`. |
| Pakunoda function | `recovery.sysctl_root.recover_sysctl_table_root`, run by `symbol_synthesis.sysctl_root.SysctlRootStep` |

## What it is in the kernel

The kernel declares
[`sysctl_table_root`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_sysctl.c#L76)
as a static
[`struct ctl_table_root`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L204).
Its first member,
[`default_set`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L205), has
type
[`struct ctl_table_set`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L199).
Within that set, the directory
[`dir`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L201) starts with a
[`header`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L195) of type
[`struct ctl_table_header`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L162).

The static initialiser assigns four pointers in this header.

- [`root`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_sysctl.c#L82) points to
  the object itself, `&sysctl_table_root`.
- [`set`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_sysctl.c#L83) points to its
  first member, `&sysctl_table_root.default_set`.
- [`ctl_table`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_sysctl.c#L80) and
  [`ctl_table_arg`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_sysctl.c#L81)
  both point to the separate static array
  [`root_table`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_sysctl.c#L70).

The search starts with the two pointers back into the object,
[`root`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L175) and
[`set`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L176).

## How Pakunoda finds it

Pakunoda scans the [data window](../../reference/glossary.md#data-window) for an object whose
address and contents satisfy the relationships in the initialiser.

1. **Select the range.** If `_etext` is available, try `[_etext, _etext + 32 MiB)` and shorten
   the range at `_end` if it lies within these bounds. This range must form a
   [linear window](../../reference/glossary.md#linear-window). If it is unavailable or fails the
   check, apply the same check to `[init_task - 8 MiB, init_task + 20 MiB)`. Without a suitable
   range, the scan stops here.
2. **Read the layout.** BTF supplies the size of `struct ctl_table_root` and five offsets. These
   locate `default_set` and the four members `root`, `set`, `ctl_table` and `ctl_table_arg` of
   `default_set.dir.header`. Only the test for a list ring in step 4 uses fixed positions (words
   0 and 1).
3. **Find self-pointers.** Read the window in overlapping chunks. Retain each pointer-aligned
   address `A` for which `header.root` contains `A`.
4. **Check the other pointers.** The value of `header.set` must equal
   `A + offsetof(default_set)`. Both `ctl_table` and `ctl_table_arg` must hold the same non-zero
   kernel address outside the candidate. Neither of the first two words may point into the
   object itself.
5. **Count distinct matches.** Exactly one address must remain.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(data window) --> B(BTF offsets of ctl_table_root)
    B --> C(fast pass: header.root == A)
    C --> D(header.set and root_table checks)
    D --> E(no self-ring in words 0 and 1)
    E --> F{one survivor?}
    F -->|yes| P[sysctl_table_root published]
    A -->|no linear window| X[declined]
    B -->|member missing| X
    F -->|0 or 2+| X
```

## Details

Pakunoda obtains each member offset from BTF. Symbol synthesis requires either this information
from the image or the research table supplied with `--research`. Without either table, another
source such as kallsyms or a [donor](../../reference/glossary.md#donor) must supply the name.
The constants below link to their entries in [Thresholds](../../reference/thresholds.md).

![At address A, header.root holds A and header.set points to default_set. Both table pointers refer to the external root_table. The second object also has two self-pointers and equal table pointers, but its table address and its first two words point inside the object.](../../assets/diagrams/sysctl-table-root-self-pointers.svg)

### The data window

**What is read.** Pakunoda looks up `_etext` and `_end` in the current symbol table. It also
uses the recovered address of `init_task` and translates the first and last bytes of each range
that it considers.

**The check.** When `_etext` is available,
[`_data_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/windows.py#L37)
first tries the runtime range `[_etext, _etext + span)`. The maximum span is 32 MiB
([`TABLE_SEARCH_SPAN`](../../reference/thresholds.md#table-search-span)). If `_end` lies above
`_etext`,
[`_image_data_span`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L1112)
limits the span to the smaller of 32 MiB and the distance between the symbols. To qualify as a
[linear window](../../reference/glossary.md#linear-window), the physical addresses of the first
and last bytes must differ by exactly `span - 1` in the same order
([`_search_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L1086)).

If this range fails or `_etext` is missing, as with `CONFIG_KALLSYMS=n`, Pakunoda tries
`[init_task - 8 MiB, init_task + 20 MiB)`
([`_INIT_MM_SCAN_RADIUS`](../../reference/thresholds.md#init-mm-scan-radius),
[`_SCAN_SPAN`](../../reference/thresholds.md#kobject-scan-span)). The same condition applies
here
([`linear_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/_reads.py#L143)).

If neither range qualifies,
[`_recover_sysctl_root_step`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sysctl_root.py#L22)
skips the scan. The message starts with `'sysctl_table_root' was not recovered: ` followed by
`DATA_WINDOW_UNAVAILABLE_WARNING`
([`windows.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/windows.py#L25)).
The step checks the window before it reads the BTF layout. Thus, if both are missing, the
message identifies the window.

**Why these values.** The writable static object `sysctl_table_root` lies in `.data`, after
`.text` and `.rodata` and before `_end`. Pakunoda uses the same 32 MiB limit as for
function-pointer tables. The available measurements concern an object in `.rodata`. Across 32
kernels, the largest distance from `_etext` to `socket_file_ops` was 3.3 MiB
(`etext_to_socket_file_ops` in `docs/_tools/measurements.json`). No corresponding measurement
exists for `sysctl_table_root`. For this symbol, 32 MiB is an uncalibrated heuristic.

A shorter span can exclude the part of `.data` that contains the root, leading to
`SYSCTL_TABLE_ROOT_NOT_FOUND_WARNING`. At the other extreme, a known `_end` limits the scan to
the image. Without this upper bound, a range that extends beyond the image can fail the
linearity check or require additional reads.

For the alternative range,
[`_data_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/windows.py#L37)
uses the `init_mm` search radius below `init_task` and the `module_kset` search span above it.
The former reaches the end of `.rodata` and the latter covers `.data`.

The linearity check originates in the search for function-pointer tables. There,
[`_Window.va_of`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L256)
computes virtual addresses from physical addresses by arithmetic, which requires a contiguous
region of the image. The sysctl scan translates virtual addresses one page at a time. Although
these reads do not depend on linearity, the shared check still determines whether the scan can
start.

**Pinned by.** See
[`TestDataWindowScansAreWired`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_static_recoveries.py#L345)
for the message about the missing window and
[`test_fingerprints_window_clamp.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_fingerprints_window_clamp.py)
for the limit at `_end`.

### BTF offsets of `ctl_table_root`

**What is read.** In the BTF record for
[`struct ctl_table_root`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L204),
Pakunoda follows
[`default_set`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L205) (a
[`struct ctl_table_set`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L199))
to [`dir`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L201) (a
[`struct ctl_dir`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L193)).
The directory starts with
[`header`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L195). From this
[`struct ctl_table_header`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L162),
the scan needs the offsets of
[`ctl_table`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L165),
[`ctl_table_arg`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L174),
[`root`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L175) and
[`set`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L176).

**The check.** The function
[`_root_layout`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sysctl_root.py#L141)
obtains the size of the structure and resolves all five member paths with
`btf_member_path_offset`. A size of 0 or a missing path results in
`SYSCTL_TABLE_ROOT_NO_BTF_WARNING`.

**Why.** The layout of the header varies between releases. An anonymous union contains the
structure with `ctl_table` and an alternative `rcu_head`. Linux v6.6 added
[`ctl_table_size`](https://elixir.bootlin.com/linux/v6.6/source/include/linux/sysctl.h#L177)
next to `ctl_table`. In v6.10, the
[`type`](https://elixir.bootlin.com/linux/v6.10/source/include/linux/sysctl.h#L190) enum moved
into the header, increasing the size of `struct ctl_table_root` on x86_64 from 0x78 to 0x80
bytes.

By reading the size and offsets from BTF, Pakunoda can use the same checks for these layouts.
Even though a comment in `struct ctl_dir` requires
[`header`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L195) to be the
first member, the scan resolves this offset as well.

The initialiser leaves the function pointers
[`lookup`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L206),
[`set_ownership`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L207) and
[`permissions`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L209)
unset. They provide no additional evidence. The scan reads neither these pointers nor the
directory's `rb_root`.

**Pinned by.** `test_missing_btf_member_declines` and `test_missing_btf_struct_declines` in
[`TestRecovery`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sysctl_root.py#L151).

### `header.root` points to the enclosing object {#fast-pass-headerroot-names-its-own-address}

**What is read.** Starting at the first pointer-aligned address,
[`iter_window_chunks`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/_scan.py#L81)
advances by 1 MiB ([`WINDOW_CHUNK`](../../reference/thresholds.md#window-chunk)) at a time. Each
read extends a further `sizeof(struct ctl_table_root)` bytes, up to the end of the window. At
the first unreadable page,
[`_VaReader.raw`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/readers.py#L130)
returns only the bytes read so far. The scan skips the rest of that chunk, or the whole chunk if
the first page is unreadable.

**The check.** For each chunk,
[`_self_root_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sysctl_root.py#L194)
uses one `struct.iter_unpack` pass with the architecture's byte order and pointer width. At each
pointer-aligned address `A`, the word at `A + offsetof(header.root)` must equal `A`. The
complete structure must fit in the bytes read for that chunk.

**Why.** The initialiser assigns `&sysctl_table_root` to
[`root`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_sysctl.c#L82). In ordinary
data, a word rarely points a fixed distance back from its own address. This comparison therefore
eliminates most slots before the scan has to decode the other fields.

A structure that straddles a chunk boundary fits in the earlier chunk because the reads overlap.
Pakunoda removes duplicate addresses before counting the matches. If all pages are readable, the
chunk size affects only how much data each read requests. Otherwise, changing the size can also
change the result, as the scan skips the remainder of a chunk after an unreadable page.

**Pinned by.** `test_finds_the_planted_root`, `test_root_straddling_a_chunk_boundary` and
`test_unmapped_chunks_are_skipped` in
[`TestRecovery`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sysctl_root.py#L151),
[`TestByteOrderAndWidth`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sysctl_root.py#L239),
and [`TestIterWindowChunks`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_scan.py#L351).

### `header.set` and the external `root_table`

**What is read.** For each candidate `A`, the scan reads three more words, `header.set`,
`header.ctl_table` and `header.ctl_table_arg`.

**The check.** The function
[`_is_sysctl_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sysctl_root.py#L213)
applies three conditions.

1. The value of `header.set` must equal `A + offsetof(default_set)`.
2. Both `header.ctl_table` and `header.ctl_table_arg` must contain the same non-zero kernel
   virtual address (`ArchDefinition.is_kernel_va`).
3. This address must lie outside `[A, A + sizeof(struct ctl_table_root))`.

**Why.** In the initialiser of
[`sysctl_table_root`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_sysctl.c#L76),
[`set`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_sysctl.c#L83) points to
`&sysctl_table_root.default_set`. Both
[`ctl_table`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_sysctl.c#L80) and
[`ctl_table_arg`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_sysctl.c#L81) refer
to [`root_table`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_sysctl.c#L70), a
separate array. The first entry has an empty `procname` for the root directory of `/proc/sys`.

The v5.4 initialiser already contains the same assignments (see
[`sysctl_table_root`](https://elixir.bootlin.com/linux/v5.4/source/fs/proc/proc_sysctl.c#L67)
and [`ctl_table_arg`](https://elixir.bootlin.com/linux/v5.4/source/fs/proc/proc_sysctl.c#L72)).
This allows Pakunoda to apply the same conditions across releases with BTF even if the offsets
change. The checks require no threshold.

As `default_set` is the first member, `offsetof(default_set)` is 0. Both `header.set` and
`header.root` therefore contain `A`. Checking the second pointer alone adds little information.
The two references to an external table help distinguish the root from other objects with the
same pair of pointers.

**Pinned by.** `test_ctl_table_mismatch_is_rejected`, `test_null_ctl_table_is_rejected`,
`test_non_kernel_ctl_table_is_rejected` and `test_wrong_set_pointer_is_rejected` in
[`TestRecovery`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sysctl_root.py#L151).

### No self-ring in words 0 and 1, and one survivor

**What is read.** Pakunoda examines the first two pointer-sized words at `A`.

**The check.** If either word points into `[A, A + sizeof(struct ctl_table_root))`,
[`_is_sysctl_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sysctl_root.py#L229)
rejects the candidate. At the end of the scan,
[`recover_sysctl_table_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sysctl_root.py#L107)
removes duplicates and sorts the remaining addresses.

With no match, the function reports `SYSCTL_TABLE_ROOT_NOT_FOUND_WARNING`. If several addresses
remain, `SYSCTL_TABLE_ROOT_AMBIGUOUS_WARNING` gives their number and lists up to the first
eight. Pakunoda then leaves the name [withheld](../../reference/glossary.md#withheld). For a
single match, the address is [de-shifted](../../reference/glossary.md#de-shift) and published.

**Why.** A [`list_head`](../../reference/glossary.md#list-head) occupies two words. As the
module docstring explains, the ring at `cgroup_roots` can resemble a root. Its `next` and `prev`
pointers can coincide with `root` and `set` and contain the expected address. In the example
above, both words at the start of the candidate point back into the object.

At the actual root, word 0 is `default_set.is_seen`, which the initialiser leaves NULL. Word 1
is `header.ctl_table` and points to the external `root_table`.

Only one static `ctl_table_root` is expected to satisfy all these conditions. With a second
match, the evidence no longer identifies the root.

**Worked example** (illustrative addresses and the x86_64 offsets shown in the figure). At
`0xffffffff83a1c2f0`, the scan reads `0xffffffff83a1c2c0`. The difference is `0x30`, the offset
of `header.root`. Thus, the candidate starts at `A = 0xffffffff83a1c2c0`. At `+0x38`, we find
the same address (`A + 0`).

Both `+0x08` and `+0x28` contain `0xffffffff83a1c240`. This address lies below `A` and thus
outside the 0x80-byte structure. Word 0 is zero and word 1 holds the table address. Since no
other candidate passes, subtracting the [slide](../../reference/glossary.md#slide) from
`0xffffffff83a1c2c0` gives the link-time address of `sysctl_table_root`.

**Pinned by.** `test_cgroup_roots_list_ring_decoy_is_rejected`,
`test_leading_word_into_own_extent_is_rejected`, `test_empty_window_finds_nothing` and
`test_two_genuine_looking_hits_refuse_and_list_both` in
[`TestRecovery`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sysctl_root.py#L151).

## Why the answer is unique

The kernel defines other static `ctl_table_root` objects, including
[`net_sysctl_root`](https://elixir.bootlin.com/linux/v6.12/source/net/sysctl_net.c#L72). What
distinguishes `sysctl_table_root` is the combination of two self-pointers and two references to
the same external table.

The two-node `list_head` ring in the `cgroup_roots` example illustrates why the first pair alone
is insufficient. At the offsets of `root` and `set`, the `next` and `prev` pointers can both
point back to the start of the candidate.

In this example, the apparent table address lies inside the candidate. This rules it out because
`root_table` is a separate array. The first two words also point into the object and would
independently exclude it. If two candidates still meet all the conditions, Pakunoda withholds
the symbol.

### When it declines

- The message `'sysctl_table_root' was not recovered: ` followed by
  `DATA_WINDOW_UNAVAILABLE_WARNING` means that Pakunoda could not establish a linear data
  window. The scan did not run.
- `SYSCTL_TABLE_ROOT_NO_BTF_WARNING` indicates that BTF lacks the size of
  `struct ctl_table_root` or the offsets needed to locate `default_set` and the header's `root`,
  `set`, `ctl_table` and `ctl_table_arg`.
- `SYSCTL_TABLE_ROOT_NOT_FOUND_WARNING` means that no address in the scanned data satisfies all
  the checks.
- `SYSCTL_TABLE_ROOT_AMBIGUOUS_WARNING` gives the number of matching addresses and lists up to
  eight of them.

See [regimes](../../how-it-works/regimes.md) for the conditions under which this method runs.
The [symbol index](index.md) lists the other symbols.

## Source and tests

- [`symbol_synthesis/sysctl_root.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sysctl_root.py)
- [`recovery/sysctl_root.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sysctl_root.py)
- [`symbol_synthesis/windows.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/windows.py)
- Tests: [`recovery/test_sysctl_root.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sysctl_root.py),
  [`recovery/test_scan.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_scan.py),
  [`test_symbol_synthesis_binding.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_symbol_synthesis_binding.py)
