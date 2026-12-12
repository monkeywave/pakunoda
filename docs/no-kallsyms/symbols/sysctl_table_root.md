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

`sysctl_table_root` is the root of the kernel's sysctl table tree, the tree behind `/proc/sys`.
Pakunoda's Volatility contract lists it among the filesystem symbols a profile carries
(`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `static struct ctl_table_root sysctl_table_root` defined in [`sysctl_table_root`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_sysctl.c#L76) |
| Used when | The symbol table does not name it. `KALLSYMS_ALL=n` leaves this data object out of kallsyms. The object is `static`, and nothing exports it. The step runs the same way under `KALLSYMS=n`, with BTF. The scan runs whenever the synthesis does, but its answer is [gap-only](../../reference/glossary.md#gap-only). |
| Architectures | x86_64 and aarch64. The scan has no architecture-specific step, and the step has no architecture gate. It needs BTF and a data window that is a [linear window](../../reference/glossary.md#linear-window). |
| Kernel versions | Every BTF kernel whose BTF describes `ctl_table_root` down to `default_set.dir.header`'s `root`, `set`, `ctl_table` and `ctl_table_arg`. |
| Pakunoda function | `recovery.sysctl_root.recover_sysctl_table_root`, run by `symbol_synthesis.sysctl_root.SysctlRootStep` |

## What it is in the kernel

[`sysctl_table_root`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_sysctl.c#L76) is a
static [`struct ctl_table_root`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L204).
Its first member is [`default_set`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L205),
a [`struct ctl_table_set`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L199)
whose [`dir`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L201) opens with a
[`header`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L195) of type
[`struct ctl_table_header`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L162).

The static initialiser makes the object describe itself:

- [`root`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_sysctl.c#L82) is set to
  `&sysctl_table_root`, its own address;
- [`set`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_sysctl.c#L83) is set to
  `&sysctl_table_root.default_set`, an address inside itself;
- [`ctl_table`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_sysctl.c#L80) and
  [`ctl_table_arg`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_sysctl.c#L81) both
  name the separate static array
  [`root_table`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_sysctl.c#L70).

The header's own [`root`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L175)
and [`set`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L176) members
hold the two self-pointers that the scan looks for.

## How Pakunoda finds it

Pakunoda finds the object by its own shape: a [data-window](../../reference/glossary.md#data-window)
scan for the one address that the initialiser's self-pointers name.

1. Take the shared data window. With `_etext` known, it is `[_etext, _etext + 32 MiB)`, cut at a
   known `_end`, if that span is a [linear window](../../reference/glossary.md#linear-window).
   Otherwise it is
   `[init_task - 8 MiB, init_task + 20 MiB)`, under the same test. Without a window, the step
   does not scan.
2. Resolve the size of `struct ctl_table_root` and the offsets of `default_set`,
   `default_set.dir.header.root`, `.set`, `.ctl_table` and `.ctl_table_arg` from BTF. Only the
   self-ring test in step 4 reads fixed positions: words 0 and 1.
3. Read the window in overlapping chunks. A fast pass keeps every pointer-aligned address `A`
   whose `header.root` word equals `A`.
4. For each survivor, check that `header.set` equals `A + offsetof(default_set)`. Check that
   `ctl_table` equals `ctl_table_arg` and is a non-zero kernel address outside the candidate.
   Check that neither of the candidate's first two words points into its own extent.
5. Exactly one address must survive.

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

The five subsections follow the chart. Every member offset comes from BTF. Without BTF, or the
research table under `--research`, the symbol synthesis does not run. A no-BTF image then gets the
name from another source, such as kallsyms or a [donor](../../reference/glossary.md#donor). Constants link to their rows in
[Thresholds](../../reference/thresholds.md).

![struct ctl_table_root at its own address A: header.root holds A, header.set holds A plus the offset of default_set, and ctl_table and ctl_table_arg both name the separate root_table; a decoy passes the self-pointer and equal-table checks but is rejected, because its table word and its first two words point into itself](../../assets/diagrams/sysctl-table-root-self-pointers.svg)

### The data window

**What is read.** The run's symbol table (for `_etext` and `_end`), the recovered `init_task`, and
the address translation of the window's two ends.

**The check** ([`_data_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/windows.py#L37)).
When the table names `_etext`, the window is `[_etext, _etext + span)` in runtime addresses. The
span is [`TABLE_SEARCH_SPAN`](../../reference/thresholds.md#table-search-span) (32 MiB), cut at
`_end` when the table names `_end` above `_etext`
([`_image_data_span`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L1112)).
The step uses that window only when it is a [linear window](../../reference/glossary.md#linear-window):
the first and last byte translate exactly `span - 1` bytes apart physically
([`_search_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L1086)).
Otherwise, and always under `CONFIG_KALLSYMS=n`, the window is
`[init_task - 8 MiB, init_task + 20 MiB)`
([`_INIT_MM_SCAN_RADIUS`](../../reference/thresholds.md#init-mm-scan-radius),
[`_SCAN_SPAN`](../../reference/thresholds.md#kobject-scan-span)), again only when it is linear
([`linear_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/_reads.py#L143)).
When neither is,
[`_recover_sysctl_root_step`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sysctl_root.py#L22)
does not scan and files *"'sysctl_table_root' was not recovered: "* followed by
`DATA_WINDOW_UNAVAILABLE_WARNING`
([`windows.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/windows.py#L25)).
The step checks the window before it reads BTF, so this refusal wins when both are missing.

**Why these values.** `sysctl_table_root` is a writable static, so it lies in `.data`, after
`.text` and `.rodata` and before `_end`. The 32 MiB span is shared with the function-pointer
table search. Its measured basis is a `.rodata` distance: the largest `_etext`-to-`socket_file_ops`
distance is 3.3 MiB across 32 kernels (`etext_to_socket_file_ops` in
`docs/_tools/measurements.json`). No `_etext`-to-`sysctl_table_root` distance is measured, so for
this symbol the span is a heuristic bound, not calibrated.

If the span is too small, `.data` falls outside it, and the scan reports
`SYSCTL_TABLE_ROOT_NOT_FOUND_WARNING`. If it is too large, the cut at `_end` already stops it at
the image's end. Without `_end`, a span past the image either fails the linearity test or reads more
bytes. The fallback's two halves are the `init_mm` radius below `init_task` and the `module_kset`
span above it. The radius below reaches the tail of `.rodata`, and the span above covers `.data`
([`_data_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/windows.py#L37)).

The linearity test comes with the shared window. The function-pointer table search converts physical addresses
to virtual addresses by arithmetic
([`_Window.va_of`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L256)),
which is only sound for one contiguous piece of the image. This scan reads by virtual address,
one page at a time, so its reads do not depend on the test. The test still decides whether a
window exists.

**Pinned by.** [`TestDataWindowScansAreWired`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_static_recoveries.py#L345)
(the refusal names the missing window) and
[`test_fingerprints_window_clamp.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_fingerprints_window_clamp.py)
(the cut at `_end`).

### BTF offsets of `ctl_table_root`

**What is read.** The BTF record of
[`struct ctl_table_root`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L204)
and the nested path to its header.
[`default_set`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L205) is a
[`struct ctl_table_set`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L199),
whose [`dir`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L201) is a
[`struct ctl_dir`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L193) that
opens with a [`header`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L195).
In that [`struct ctl_table_header`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L162)
the scan needs [`ctl_table`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L165),
[`ctl_table_arg`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L174),
[`root`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L175) and
[`set`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L176).

**The check.** [`_root_layout`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sysctl_root.py#L141)
resolves the struct's size and the five member paths through `btf_member_path_offset`. If the
size is 0 or any path is missing, the step refuses with `SYSCTL_TABLE_ROOT_NO_BTF_WARNING`.

**Why.** The header layout changes between releases. `ctl_table` shares an anonymous union with
an `rcu_head`. v6.6 adds a
[`ctl_table_size`](https://elixir.bootlin.com/linux/v6.6/source/include/linux/sysctl.h#L177)
beside it. v6.10 moves a [`type`](https://elixir.bootlin.com/linux/v6.10/source/include/linux/sysctl.h#L190)
enum into the header, so `struct ctl_table_root` grows from 0x78 to 0x80 bytes on x86_64. Reading
every member offset and the size from BTF makes the scan independent of those changes. The `struct ctl_dir` comment
([`header`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L195)) requires the
header at its start, but the code does not rely on that either.

The struct also carries the
[`lookup`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L206),
[`set_ownership`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L207) and
[`permissions`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L209)
function pointers and the directory's `rb_root`. The scan reads none of them. The static
initialiser leaves the three function pointers unset, so they hold no evidence here.

**Pinned by.** `test_missing_btf_member_declines` and `test_missing_btf_struct_declines` in
[`TestRecovery`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sysctl_root.py#L151).

### Fast pass: `header.root` names its own address

**What is read.** The window in chunks of [`WINDOW_CHUNK`](../../reference/thresholds.md#window-chunk)
(1 MiB), each read one `sizeof(struct ctl_table_root)` further than the step
([`iter_window_chunks`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/_scan.py#L81)).
The scan skips unreadable chunks. It reads a chunk up to its first unreadable page
([`_VaReader.raw`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/readers.py#L130))
and does not scan the rest of that chunk.

**The check** ([`_self_root_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sysctl_root.py#L194)).
One `struct.iter_unpack` pass over each chunk compares every pointer-aligned word with the address
it would have to name. The pass uses the architecture's byte order and pointer width. A word at
`A + offsetof(header.root)` that equals `A` makes `A` a candidate, as long as the whole struct
from `A` fits in the chunk.

**Why.** The initialiser sets
[`root`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_sysctl.c#L82) to
`&sysctl_table_root`, the object's own address. A word that equals the address a fixed distance
below it is rare in ordinary data. So this one comparison removes almost every slot before the
scan decodes any other word. The chunk overlap makes a candidate that straddles a chunk boundary
whole in the earlier chunk; the scan removes duplicates before counting. Where every page reads, the chunk
size changes only the read size, never the result. Past an unreadable page, the rest of its chunk
goes unscanned, so there the result can depend on the chunk size.

**Pinned by.** `test_finds_the_planted_root`, `test_root_straddling_a_chunk_boundary` and
`test_unmapped_chunks_are_skipped` in
[`TestRecovery`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sysctl_root.py#L151),
[`TestByteOrderAndWidth`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sysctl_root.py#L239),
and [`TestIterWindowChunks`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_scan.py#L351).

### `header.set` and the external `root_table`

**What is read.** Three more words at each candidate `A`: `header.set`, `header.ctl_table` and
`header.ctl_table_arg`.

**The check** ([`_is_sysctl_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sysctl_root.py#L213)).

1. `header.set == A + offsetof(default_set)`;
2. `header.ctl_table` is non-zero, equals `header.ctl_table_arg`, and is a kernel virtual address
   (`ArchDefinition.is_kernel_va`);
3. that table address lies outside `[A, A + sizeof(struct ctl_table_root))`.

**Why.** All three come straight from the initialiser at
[`sysctl_table_root`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_sysctl.c#L76):
[`set`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_sysctl.c#L83) is
`&sysctl_table_root.default_set`, and both the header's
[`ctl_table`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_sysctl.c#L80) and
[`ctl_table_arg`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_sysctl.c#L81) are
[`root_table`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_sysctl.c#L70). That is a
separate array whose first entry has the empty `procname` of the `/proc/sys` root directory. The
same initialiser stands at v5.4
([`sysctl_table_root`](https://elixir.bootlin.com/linux/v5.4/source/fs/proc/proc_sysctl.c#L67),
[`ctl_table_arg`](https://elixir.bootlin.com/linux/v5.4/source/fs/proc/proc_sysctl.c#L72)), so
the predicate holds across the BTF era; only the offsets move, and they come from BTF. No
threshold is involved.

`default_set` is the first member, so `offsetof(default_set)` is 0 and `header.set` equals `A`,
the same value as `header.root`. The second test therefore adds little on its own. The table
tests carry the weight.

**Pinned by.** `test_ctl_table_mismatch_is_rejected`, `test_null_ctl_table_is_rejected`,
`test_non_kernel_ctl_table_is_rejected` and `test_wrong_set_pointer_is_rejected` in
[`TestRecovery`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sysctl_root.py#L151).

### No self-ring in words 0 and 1, and one survivor

**What is read.** The candidate's first two pointer-sized words.

**The check.** A candidate fails when either word points into `[A, A + sizeof(struct ctl_table_root))`
([`_is_sysctl_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sysctl_root.py#L229)).
After the scan, the step removes duplicate addresses and sorts the survivors
([`recover_sysctl_table_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sysctl_root.py#L107)).
None files `SYSCTL_TABLE_ROOT_NOT_FOUND_WARNING`. Two or more file
`SYSCTL_TABLE_ROOT_AMBIGUOUS_WARNING` with the count and the first eight addresses, so the name
is [withheld](../../reference/glossary.md#withheld). The single survivor is
[de-shifted](../../reference/glossary.md#de-shift) and published.

**Why.** The module docstring names a decoy shape: a [`list_head`](../../reference/glossary.md#list-head)
ring around `cgroup_roots`. Its `next` and `prev` can sit where `root` and `set` would and name
the right address. That object's own first two words are a `list_head` that points back
into it. The real root never has this shape: word 0 is `default_set.is_seen`, which the
initialiser leaves NULL. Word 1 is `header.ctl_table`, which names the external `root_table`. "Two
words" is the size of a `list_head`.

There is only one static `ctl_table_root` of this shape. Any second survivor means that the
evidence is not unique, so the code refuses instead of choosing.

**Worked example** (illustrative values, x86_64 offsets as in the figure). The fast pass finds
`0xffffffff83a1c2c0` at `0xffffffff83a1c2f0` (`+0x30`). The word at `+0x38` is also
`0xffffffff83a1c2c0`, which equals `A + 0`. The words at `+0x08` and `+0x28` both read
`0xffffffff83a1c240`, below `A` and so outside its 0x80-byte extent. Word 0 is 0 and word 1 is
the table address. No other address in the window survives, so `sysctl_table_root` is
`0xffffffff83a1c2c0` minus the [slide](../../reference/glossary.md#slide).

**Pinned by.** `test_cgroup_roots_list_ring_decoy_is_rejected`,
`test_leading_word_into_own_extent_is_rejected`, `test_empty_window_finds_nothing` and
`test_two_genuine_looking_hits_refuse_and_list_both` in
[`TestRecovery`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sysctl_root.py#L151).

## Why the answer is unique

Other static `ctl_table_root` objects exist, such as
[`net_sysctl_root`](https://elixir.bootlin.com/linux/v6.12/source/net/sysctl_net.c#L72), but only
this one's initialiser plants two self-pointers that ordinary data does not hold. The two
self-pointers alone are not enough. The module docstring names a decoy shape, `cgroup_roots`. It
is a two-node `list_head` ring. Its `next` and `prev` point a fixed distance into the object and
can line up with `root` and `set`.

The external-table
test rejects it, because `root_table` is a separate array and the shared `ctl_table` and
`ctl_table_arg` value must lie outside the candidate. The self-ring test rejects it too: a
`list_head` that is its own ring points back into the candidate from its first two words. A
second survivor after all of this is a refusal, not a choice.

### When it declines

- `'sysctl_table_root' was not recovered: ` followed by `DATA_WINDOW_UNAVAILABLE_WARNING`: no
  linearly mapped data window could be established, so the scan was not run.
- `SYSCTL_TABLE_ROOT_NO_BTF_WARNING`: BTF does not describe `struct ctl_table_root` down to the
  header's `root`, `set`, `ctl_table` and `ctl_table_arg` members.
- `SYSCTL_TABLE_ROOT_NOT_FOUND_WARNING`: no address in the window has the initialiser's shape.
- `SYSCTL_TABLE_ROOT_AMBIGUOUS_WARNING`: several addresses carry the shape; the refusal lists up to
  eight of them.

See [regimes](../../how-it-works/regimes.md) for when this recovery runs and the
[symbol index](index.md) for the other recovered symbols.

## Source and tests

- [`symbol_synthesis/sysctl_root.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sysctl_root.py)
- [`recovery/sysctl_root.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sysctl_root.py)
- [`symbol_synthesis/windows.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/windows.py)
- Tests: [`recovery/test_sysctl_root.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sysctl_root.py),
  [`recovery/test_scan.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_scan.py),
  [`test_symbol_synthesis_binding.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_symbol_synthesis_binding.py)
