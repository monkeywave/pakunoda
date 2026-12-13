---
kernel_ref: v6.12
regimes: [KALLSYMS_ALL=n, KALLSYMS=n]
arch: [x86_64, aarch64]
technique: [code-anchored, data scan]
source:
  - src/pakunoda/symbol_synthesis/mount_hash.py
  - src/pakunoda/recovery/mount_hash.py
  - src/pakunoda/recovery/mount_hash_scan.py
  - src/pakunoda/recovery/mount_namespace.py
tests:
  - tests/unit/recovery/test_mount_hash.py
  - tests/unit/recovery/test_mount_hash_helpers.py
  - tests/unit/recovery/test_mount_hash_loose.py
  - tests/unit/recovery/test_mount_hash_membership.py
  - tests/unit/recovery/test_mount_hash_membership_wiring.py
  - tests/unit/recovery/test_mount_hash_r249.py
  - tests/unit/recovery/test_mount_namespace.py
---

# `mount_hashtable` and `mountpoint_hashtable`

The VFS uses `mount_hashtable` to look up mounts and `mountpoint_hashtable` to look up mount
points. Both symbols are optional for Volatility's `linux.mountinfo.MountInfo`. The plugin
reaches the mounts through `task->fs->root`. Its contract includes the two tables for the sake
of a complete profile (see `core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `struct hlist_head *mount_hashtable` and `*mountpoint_hashtable`, declared in [`mount_hashtable`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L76) and [`mountpoint_hashtable`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L77) |
| Used when | The symbol table omits one or both names. With `KALLSYMS_ALL=n`, kallsyms excludes all six data variables. The kernel declares them as `static` and exports none of them. With text symbols, Pakunoda can examine the code. With `KALLSYMS=n`, it can still scan the data and check which nodes belong to each table. |
| Architectures | x86_64 and aarch64. The code analysis requires an instruction decoder. The scan and the membership check have no architecture-specific steps. To identify the tables, both require BTF or the research table that `--research` provides. |
| Kernel versions | From v3.14 onwards. This release introduced the shift and mask variables and the `hlist_head` buckets. None of the three methods can identify the older, fixed-size tables of `list_head` buckets. |
| Pakunoda function | `symbol_synthesis.mount_hash.MountHashStep` calls `recovery.mount_hash.recover_mount_hashtables`. |

## What it is in the kernel

In `fs/namespace.c`, the kernel declares six static variables. Two of them,
[`mount_hashtable`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L76) and
[`mountpoint_hashtable`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L77),
point to the tables. The remaining four describe their sizes. The mount table uses
[`m_hash_mask`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L43) and
[`m_hash_shift`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L44), the
mountpoint table
[`mp_hash_mask`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L45) and
[`mp_hash_shift`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L46).

In v6.12, all six variables have the attribute `__ro_after_init`. Up to v6.6, the kernel used
`__read_mostly` (see
[`mount_hashtable`](https://elixir.bootlin.com/linux/v6.6/source/fs/namespace.c#L71) in v6.6).
This change affects the section in which the linker places the variables.

Before v3.14,
[`mount_hashtable`](https://elixir.bootlin.com/linux/v3.13/source/fs/namespace.c#L39) and, from
v3.10 onwards,
[`mountpoint_hashtable`](https://elixir.bootlin.com/linux/v3.10/source/fs/namespace.c#L40) had a
fixed number of `list_head` buckets. There were no shift or mask variables.

The function [`mnt_init`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L5516)
calls
[`alloc_large_system_hash`](https://elixir.bootlin.com/linux/v6.12/source/mm/mm_init.c#L2340)
for each table. The allocator sets `mask == (1 << shift) - 1`. As `mnt_init` omits `HASH_EARLY`,
the memory comes from
[`vmalloc_huge`](https://elixir.bootlin.com/linux/v6.12/source/mm/mm_init.c#L2412) or, in the
[direct map](../../reference/glossary.md#direct-map), from
[`alloc_pages_exact`](https://elixir.bootlin.com/linux/v6.12/source/mm/mm_init.c#L2422). Both
allocations lie outside the kernel image.

Each of the functions
[`m_hash`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L222) and
[`mp_hash`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L230) reads the
corresponding shift, mask and table pointer. The lookup functions
[`__lookup_mnt`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L801) and
[`lookup_mountpoint`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L876) use
these two helpers, respectively. Compilers often inline `lookup_mountpoint` into
[`get_mountpoint`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L890).

Each bucket consists of a
[`struct hlist_head`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/types.h#L197)
and can refer to a chain of
[`struct hlist_node`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/types.h#L201)
members. The `pprev` field points to the word that holds the address of the current node. For
the first node, this word is in the bucket. For all other nodes, it is the predecessor's `next`
field. BTF supplies the offsets for the following checks.

- For [`struct mount`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L35), Pakunoda
  uses [`mnt_hash`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L36),
  [`mnt_parent`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L37) and `mnt.mnt_sb`
  through [`mnt`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L39).
- In [`struct mountpoint`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L28), it
  examines [`m_hash`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L29),
  [`m_dentry`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L30) and
  [`m_count`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L32).

## How Pakunoda finds it

Pakunoda uses three methods to locate the variables. None assumes a particular order in memory.
In the following, a *table pointer* refers to an address outside the kernel image that the
translator assigns to the direct map or to vmalloc space (`_table_pointer_predicate`).

1. **Examine the code (xref).** Decode `__lookup_mnt` for mounts and `lookup_mountpoint` or
   `get_mountpoint` for mount points. For each family, exactly one ordered pair of 4-byte load
   targets must satisfy `mask == (1 << shift) - 1` with `1 ≤ shift ≤ 31`. The values determine
   which word is the shift. Exactly one of the remaining targets of pointer-width loads must
   hold a table pointer.
2. **Check the rest of the function.** If the default decoder cannot identify a family, call
   `sweep_data_references` on the same functions. In this case, the table must also be a closed
   array of `hlist_head` buckets with nodes of the expected type (`_is_family_table`). For
   example, on aarch64 the default decoder can stop too early if it interprets a branch in
   Clang's output as a tail call.
3. **Scan the data.** Look for a single cluster in the
   [data window](../../reference/glossary.md#data-window). It starts at `_etext` and extends up
   to 32 MiB or to `_end` if that comes first. The alternative window surrounds `init_task`. A
   cluster needs two non-overlapping pairs of adjacent `u32` words, each a shift and a mask,
   within 64 bytes (`NEIGHBOURHOOD`). At least two table pointers must lie near both pairs.
   Classify each table from the first nodes of up to 16 chains. A `struct mount` has heap
   pointers in `mnt_parent` and `mnt.mnt_sb`. For a `struct mountpoint`, `m_dentry` must point
   into the heap and `m_count` must lie between 1 and `0xffff`, inclusive. At least two nodes
   must identify the same type and none the other type.
4. **Check membership.** Skip this check if the reader supplies any lookup function or if the
   scan found exactly one cluster. Otherwise, examine the live mounts. This can occur with
   `KALLSYMS=n`. Start at the recovered [`super_blocks`](super_blocks.md) ring, which can cover
   every namespace. If this gives no mounts, use `init_task.nsproxy->mnt_ns` for one namespace.
   Follow `pprev` from each hashed node to locate its bucket. The function `find_loose_groups`
   allows other words between shift and mask, as in the arm64 v6.8 layout in
   `test_mount_hash_loose.py`. The minimum shift corresponds to one page of buckets
   (`hash_shift_floor`).
5. **Check coverage.** A candidate table must account for at least 90 % of the hashed nodes of
   its type and at least three nodes (`MIN_COVERAGE_PERCENT` and `MIN_COVERED_NODES`). If the
   walk covered every namespace, also check the reverse direction. Each non-NULL slot must point
   to the first node of a chain that ended at that slot.
6. **Compare the results.** The code analysis identifies a family only if it can locate all
   three variables. If its result conflicts with the unique cluster from the scan, Pakunoda
   withholds all six names.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(xref: decode, else sweep) --> K{publish table?}
    C(cluster scan, classify buckets) --> K
    C -->|no lookup function and no unique cluster| M(membership witness)
    M --> K
    K -->|answer without conflict| P[table published]
    K -->|disagree, or no answer| X[withheld or not recovered]
```

The synthesis step publishes only the two table symbols. No plugin requires the four shift and
mask variables. If Pakunoda finds them, the debug log includes their addresses.

## Details

The function
[`recover_mount_hashtables`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash.py#L195)
performs the checks in the order given below. For the decoding step, see
[`modules`](modules.md#details). Here we describe how Pakunoda selects the mount and mountpoint
variables from the decoded references. The constants link to their entries in
[Thresholds](../../reference/thresholds.md#mount-hash).

![The six mount hash variables forming one cluster within 64 bytes, mount_hashtable pointing at an array of hlist_head buckets in the linear map, and one bucket's first node, a struct mount whose pprev points back at the bucket](../../assets/diagrams/mount-hash-buckets.svg)

### The xref route: one shift/mask pair and one table load

**What is read.** For mounts, Pakunoda reads
[`__lookup_mnt`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L801). For mount
points, it first tries
[`lookup_mountpoint`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L876) and
then [`get_mountpoint`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L890),
which often contains an inlined copy of `lookup_mountpoint` (see
[`M_HASH_FUNCTIONS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash.py#L69)
and
[`MP_HASH_FUNCTIONS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash.py#L70)).

When the compiler inlines
[`m_hash`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L222) or
[`mp_hash`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L230), the function
body contains loads of the shift, the mask and the table pointer. Pakunoda reads a `u32` at each
target of a 4-byte load and a pointer at each target of a pointer-width load.

**The check.** The function
[`_classify_refs`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash.py#L393)
tries both orders for each pair of distinct 4-byte load targets. Exactly one ordered pair
`(shift, mask)` must satisfy
[`is_shift_mask`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash_scan.py#L65),
i.e. `1 ≤ shift ≤ 31` and `mask == (1 << shift) - 1`. The order of the instructions is
immaterial.

Of the remaining targets of pointer-width loads, exactly one must contain a table pointer. This
value must be non-zero and lie outside the
[kernel-image window](../../reference/glossary.md#kernel-image-window). The function
[`_table_pointer_predicate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/code_reads.py#L220)
checks whether the translator places the value in the direct map or in vmalloc space.

If either count differs from one, the reason is
`<n> 4-byte load pairs satisfy mask == (1 << shift) - 1` or
`<n> pointer-width loads hold a table pointer`. If the two families share any variable address,
[`_shares_address`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash.py#L438)
invalidates both results.

**Why these values.** To size both tables,
[`mnt_init`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L5516-L5532) calls
[`alloc_large_system_hash`](https://elixir.bootlin.com/linux/v6.12/source/mm/mm_init.c#L2340).
This function writes `log2qty` to the word at
[`_hash_shift`](https://elixir.bootlin.com/linux/v6.12/source/mm/mm_init.c#L2435) and
`(1 << log2qty) - 1` to the word at
[`_hash_mask`](https://elixir.bootlin.com/linux/v6.12/source/mm/mm_init.c#L2437). The shift
specifies the number of bits in a table index. Pakunoda limits this value to 31 for the 32-bit
calculation.

The table comes from vmalloc or the page allocator. An address inside the image therefore cannot
point to the table. However, a static variable such as `mnt_cache` can also hold a heap address.
If two loads from distinct targets meet the condition, the default decoder cannot identify the
table.

As [LA57](../../reference/glossary.md#la57) changes the location of the direct map, Pakunoda
uses the translator's current address ranges. A fixed address prefix would exclude valid
pointers.

**Worked example.** The test in
[`test_mount_hash.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_hash.py#L48)
uses the bytes of `__lookup_mnt` from an x86_64 v6.1 image with LA57. At a load address of
`0xffffffffb76a5c40`, the three RIP-relative loads refer to `0xffffffffb92b29a8` (4 bytes),
`0xffffffffb92b2998` (8 bytes) and `0xffffffffb92b29ac` (4 bytes).

With the illustrative values 13 and `0x1fff`, only `(…29a8, …29ac)` satisfies the equation.
These addresses identify `m_hash_shift` and `m_hash_mask`, respectively. The word at `…2998`
holds a direct-map address and identifies `mount_hashtable`.

**Pinned by.** See `test_both_families_found`,
`test_get_mountpoint_stands_in_for_an_inlined_lookup_mountpoint`,
`test_shift_and_mask_are_classified_by_value_not_order`,
`test_image_va_table_pointer_is_refused`, `test_la57_values_fail_a_four_level_prefix_predicate`
and `test_shared_address_between_families_refuses_both` in
[`test_mount_hash.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_hash.py#L246).

### The sweep fallback

**What is read.** Only if the default decoder fails for every function of a family does
[`_xref_family`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash.py#L276)
call `ArchDefinition.sweep_data_references`. This second pass continues beyond the first exit,
up to the end of the 512-byte read
([`_FUNCTION_READ_LIMIT`](../../reference/thresholds.md#function-read-limit)). It can stop
earlier at padding before the next function or, on x86_64, at a decoding error.

**The check.** The function
[`_swept_family`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash.py#L317)
repeats the checks on the load targets. In addition,
[`_is_family_table`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash.py#L345)
requires a closed array of `hlist_head` buckets. Pakunoda must be able to read the first
`mask + 1` slots, up to a maximum of 4096
([`MAX_BUCKETS`](../../reference/thresholds.md#mount-hash-max-buckets)). For each non-NULL slot,
[`_is_closed_hlist_array`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash.py#L375)
checks whether the first node's `pprev` points back to the slot. This member follows `next` at
an offset of one pointer.

The classifier used in the data scan must also identify nodes of the expected type. If BTF lacks
the necessary members, the reason is `withheld: BTF lacks struct mount/mountpoint members`.

**Why it exists.** A second pass can reveal additional loads, e.g. from
[`kmalloc_caches`](https://elixir.bootlin.com/linux/v6.12/source/mm/slab_common.c#L691). The
array lies in the image, but its `kmem_cache` pointers refer to the slab and therefore pass the
address check. They fail the check on the buckets. A `kmem_cache` does not contain the expected
back-pointer.

The test in
[`test_mount_hash_r249.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_hash_r249.py#L1)
illustrates why this second pass is necessary. In `get_mountpoint` on a Clang-built arm64 v6.1
image, the default decoder interprets an unconditional `b` as a tail call. It stops before the
instructions that load the `mp_*` variables.

**Pinned by.** See `test_sweep_finds_the_loads_past_the_branch`,
`test_kmalloc_caches_tie_is_broken_for_the_mountpoint_table`,
`test_a_mount_table_is_the_wrong_kind_for_the_mountpoint_family` and
`test_kmem_cache_pointer_array_fails` in
[`test_mount_hash_r249.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_hash_r249.py#L176).

### The cluster scan

**What is read.** Pakunoda reads the [data window](../../reference/glossary.md#data-window) in 1
MiB chunks. Where the window permits, it includes 64 additional bytes on either side of each
chunk. If `_etext` is available, the first choice is `[_etext, _etext + 32 MiB)`
([`TABLE_SEARCH_SPAN`](../../reference/thresholds.md#table-search-span)). An `_end` within this
range shortens the window.

The alternative is `[init_task − 8 MiB, init_task + 20 MiB)` (see
[`_INIT_MM_SCAN_RADIUS`](../../reference/thresholds.md#init-mm-scan-radius) and
[`_SCAN_SPAN`](../../reference/thresholds.md#kobject-scan-span)). The function
[`_data_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/windows.py#L37)
tries this range if `_etext` is missing or the first range fails the test for a
[linear window](../../reference/glossary.md#linear-window). If neither range passes, the scan
cannot run. Unless the membership check supplies its own report, the reason is
`DATA_WINDOW_UNAVAILABLE_WARNING`.

**The check.** The function
[`find_clusters`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash_scan.py#L115)
looks for adjacent `u32` words on a 4-byte boundary. The two values must satisfy `is_shift_mask`
in either order (see
[`_pair_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash_scan.py#L157)).

For 31 shifts and two word orders, we obtain 61 distinct eight-byte sequences. With a shift of
1, the pair `(1, 1)` has the same encoding in either order. A single regular expression covers
all sequences. To find overlapping matches, the search resumes one byte after the start of each
hit.

Two pairs can form a cluster if they do not overlap and fit within 64 bytes
([`NEIGHBOURHOOD`](../../reference/thresholds.md#mount-hash-neighbourhood)). The function
[`_cluster_at`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash_scan.py#L204)
then collects the pointer-aligned words that hold table pointers. Each word must fit within 64
bytes of both pairs and overlap neither.

At least two such words must be present. If the window contains zero clusters or more than one,
the scan reports `<n> clusters in the window …`.

**Why these values.** In `fs/namespace.c`, the first group of declarations extends from
[`m_hash_mask`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L43) to
[`mp_hash_shift`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L46). The second
contains [`mount_hashtable`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L76)
and [`mountpoint_hashtable`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L77).
Both groups have the same section attribute. In the example below, the six variables occupy 32
bytes.

The 64-byte limit is a heuristic without empirical calibration. A smaller neighbourhood could
separate a pointer from its shift and mask. A larger one could include unrelated pointers.

Since v6.7, the kernel has marked all six variables as `__ro_after_init` (see
[`mount_hashtable`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L76) in v6.12).
Earlier versions used `__read_mostly` (see
[`mount_hashtable`](https://elixir.bootlin.com/linux/v6.6/source/fs/namespace.c#L71) in v6.6).
The generic linker script includes
[`RO_AFTER_INIT_DATA`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L455)
in the `.rodata` output section. With this layout, the variables lie near the end of `.rodata`,
below `init_task`. We have no measurements showing that the 8 MiB below `init_task` include
these variables.

**Worked example.** The layout in
[`test_mount_hash.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_hash.py#L1)
comes from a v6.1 image with LA57. At the base address `0xffffffffb92b2990` we find
`mountpoint_hashtable`, followed by `mount_hashtable` at offset `+8`. The `mp_*` pair occupies
offsets `+0x10` and `+0x14`, the `m_*` pair `+0x18` and `+0x1c`.

The pairs start 8 bytes apart. Each table pointer lies within 64 bytes of both pairs. These
variables alone would give us one cluster with two candidates. However, the test also places a
`kmem_cache` pointer just below the base. Like `mnt_cache`, it holds a heap address. The scan
thus finds three candidates in the cluster. We must therefore examine the buckets to identify
the two tables.

**Pinned by.** See `test_missing_functions_fall_back_to_the_scan`,
`test_decoy_heap_pointer_is_in_the_cluster_but_not_named`, `test_two_clusters_refuse`,
`test_cluster_found_across_a_chunk_boundary` and `test_big_endian_scan` in
[`test_mount_hash.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_hash.py#L306).

### Naming the tables by what their buckets hold

**What is read.** For each candidate, Pakunoda calculates `1 << shift` for both pairs and uses
the smaller bucket count. It examines at most 4096 buckets and samples up to 16 first nodes
([`MAX_NODES`](../../reference/thresholds.md#mount-hash-max-nodes)). The function
[`_first_nodes`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash_scan.py#L326)
accepts a node only if its `pprev` points back to the bucket. An unreadable bucket ends the
sample.

To obtain the address of the enclosing structure, Pakunoda subtracts the member offset from the
address of the embedded
[`hlist_node`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/types.h#L201). For
mounts, BTF supplies the offsets of
[`mount.mnt_hash`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L36),
[`mount.mnt_parent`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L37) and the
nested member `mount.mnt.mnt_sb` through
[`mnt`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L39) and
[`vfsmount.mnt_sb`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mount.h#L71).
The corresponding mountpoint members are
[`mountpoint.m_hash`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L29),
[`mountpoint.m_dentry`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L30) and
[`mountpoint.m_count`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L32).

**The check.** The function
[`classify_table`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash_scan.py#L303)
tests each node as both a mount and a mountpoint. In the first case, `mnt_parent` and
`mnt.mnt_sb` must hold heap pointers
([`_looks_like_mount`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash_scan.py#L350)).
In the second, `m_dentry` must point into the heap and `m_count` must lie between 1 and
[`MAX_M_COUNT`](../../reference/thresholds.md#mount-hash-max-m-count) (`0xffff`), inclusive
([`_looks_like_mountpoint`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash_scan.py#L355)).
For both tests, a heap pointer must pass the same address check as a table pointer.

A node counts only if it passes exactly one test. A table needs at least two votes
([`MIN_VOTES`](../../reference/thresholds.md#mount-hash-min-votes)) for one type and none for
the other. The function
[`_name_tables`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash.py#L475)
requires exactly one table of each type. Otherwise, the report reads
`names withheld: classifier found <m> mount and <n> mountpoint tables`.

**Why these values.** A hashed mount has a parent and a superblock. A mountpoint has a dentry
and a reference count. The other limits, i.e. 16 nodes, 4096 buckets, two votes and a maximum
count of `0xffff`, are heuristics without empirical calibration.

A single coincidental match could suffice if we required only one vote. With more than two, a
host with few mounts might supply too few samples. A lower maximum count could exclude a busy
mountpoint. A higher one could admit a pointer as a count.

**Pinned by.** See `test_classify_table_kinds`, `test_node_with_wrong_pprev_does_not_vote`,
`test_sample_stops_after_max_nodes`, `test_node_matching_both_shapes_does_not_vote`,
`test_reordered_layout_is_still_named_by_bucket_contents` and
`test_no_btf_reports_the_cluster_but_withholds_names` in
[`test_mount_hash.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_hash.py#L423).

### The membership witness

**When it runs.** The function
[`membership_gated`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash.py#L516)
requires that the code analysis found no family and that the reader could not supply any of the
three lookup functions. In addition, the scan must have found zero or several clusters or lacked
a data window. This can occur with `KALLSYMS=n`. If, for example, the reader supplies
`__lookup_mnt`, the membership check cannot run, even if the decoded loads failed the checks.

**What is read.** To enumerate the live mounts,
[`enumerate_mounts`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_namespace.py#L243)
starts at the recovered [`super_blocks`](super_blocks.md) ring and follows
`super_block.s_mounts` and `mount.mnt_instance`. A complete walk covers all namespaces. Even an
incomplete walk takes precedence if it yields any mounts.

Otherwise, Pakunoda uses `init_task.nsproxy->mnt_ns`. BTF determines the layout. Up to v6.7, the
namespace contains a [`list`](https://elixir.bootlin.com/linux/v6.7/source/fs/mount.h#L16) of
`mnt_list` nodes. From v6.8 onwards, it contains the
[`mounts`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L11) red-black tree.

The function
[`hashed_nodes`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_namespace.py#L276)
skips namespace roots. For each remaining mount it records the `mnt_hash` node of the mount and
the `m_hash` node of its mountpoint if their respective `pprev` pointers are readable and
non-NULL. Each mountpoint counts once.

The function
[`find_loose_groups`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash_scan.py#L712)
searches for a shift, a mask and nearby table pointers. Although other words can lie between the
shift and the mask, both must fit within 64 bytes. Pakunoda examines the data window and, when
available, a second window immediately after kernel text. The function
[`scan_windows`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash.py#L601)
limits each to 32 MiB and merges the ranges if they overlap or touch.

The second window requires three conditions. The symbol table must lack `_etext`, VMCOREINFO
must supply `_stext` and a verified page-table walk must establish the end of kernel text. This
window must also be linear. The value of `_end` does not limit it.

**The check.** Starting at each hashed node,
[`chain_head`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash_scan.py#L486)
follows `pprev` through the other nodes that the walk found. It reads at most 16 `pprev`
pointers (`MAX_NODES`). The final address must hold the address of the first known node in the
chain. Usually, this is the bucket. If the walk missed a predecessor, it can also be the
predecessor's `next` field, which lies outside the table.

For a candidate `(variable, table, mask)`, the bucket must occupy one of the `mask + 1`
pointer-aligned slots at `table`. The function
[`_by_nearest_base`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash_scan.py#L613)
assigns each bucket to the nearest candidate base at or below its address.

The function
[`_decide_kind`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash_scan.py#L572)
evaluates mounts and mount points separately. For each type, exactly one variable must qualify.
Its table must cover at least 90 % of the hashed nodes
([`MIN_COVERAGE_PERCENT`](../../reference/thresholds.md#mount-hash-min-coverage)), rounded up,
and at least three nodes
([`MIN_COVERED_NODES`](../../reference/thresholds.md#mount-hash-min-covered-nodes)).

If the walk covered every namespace, Pakunoda also checks the reverse direction. A table with
more than `2^20` slots
([`MAX_REVERSE_SLOTS`](../../reference/thresholds.md#mount-hash-max-reverse-slots)) fails before
the read. Otherwise,
[`_reverse_holds`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash_scan.py#L639)
reads the entire table. For each non-NULL entry, the slot must be the bucket at which a known
chain ended and must contain the address of its first node.

The minimum shift is `log2(page_size / pointer_size)`
([`hash_shift_floor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash_scan.py#L681)).
With 4 KiB pages and 8-byte pointers, this gives 9. Pakunoda can identify either type
independently. If both types qualify, the two variables must differ. The groups that contain all
selected variables must also supply two non-overlapping pairs. Otherwise, the check identifies
neither table.

**Why these values.** When `alloc_large_system_hash` determines the size automatically, it
allocates at least one page of buckets (see
[`numentries = PAGE_SIZE / bucketsize`](https://elixir.bootlin.com/linux/v6.12/source/mm/mm_init.c#L2383)).
An explicit size from `mhash_entries=` or `mphash_entries=` can bypass this step (see
[`mhash_entries`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L56)). The
membership check then misses a table smaller than one page. The code analysis and the cluster
scan impose no such minimum.

The limits of 90 %, three nodes and `2^20` slots are heuristics without empirical calibration. A
lower percentage could admit the wrong table. A higher one could exclude the correct table if a
few nodes were [smeared](../../reference/glossary.md#smear) during acquisition.

An unrelated table could appear to cover the correct buckets if we used a sufficiently large
mask from another table. The reverse check detects this case when it finds chains that the walk
never reached. For that reason, a walk of only one namespace or an incomplete walk of
`super_blocks` cannot support the reverse check. The missing mounts could cause the correct
table to fail.

**Pinned by.** For the coverage and reverse checks, see
`test_required_is_ninety_percent_with_a_floor`,
`test_borrowed_oversized_mask_does_not_qualify_the_lower_decoy`, `test_a_foreign_slot_fails` and
`test_oversized_table_is_refused_unread` in
[`test_mount_hash_membership.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_hash_membership.py#L150).
The tests `test_one_page_of_buckets`, `test_interleaved_window` and
`test_shift_floor_refuses_tables_below_one_page` are in
[`test_mount_hash_loose.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_hash_loose.py#L190).
See
[`test_mount_hash_membership_wiring.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_hash_membership_wiring.py#L102)
for the conditions under which the check runs.

### Reconciling the routes

**The check.** The function
[`_conflict`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash.py#L660)
compares each family from the code analysis with the unique cluster from the data scan, if
available. A cluster from the membership check also reaches this function, but only when the
code analysis found no family. The cluster must include the table variable among its candidates
and both integer addresses among its pairs. If the scan also identified the table by name, the
addresses of the variable must agree.

Any disagreement gives `MOUNT_HASH_CONFLICT` for all six names. Otherwise,
[`_publish`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash.py#L674)
returns each complete family from the code analysis and adds any tables that only the scan or
membership check identified. When the code analysis and the data scan identify the same table,
the note includes `corroborated by scan`.

**Why.** Each method can identify a table independently. A disagreement can indicate an error in
the analysis or the dump. The scan cannot assign names to the four integers, as their positions
do not establish which pair belongs to which table.

**Pinned by.** See `test_agreeing_routes_publish_all_six`,
`test_disagreeing_routes_refuse_everything` and
`test_scan_cluster_that_excludes_the_xref_table_conflicts` in
[`test_mount_hash.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_hash.py#L360).

## Why the answer is unique

The relation between the shift and the mask follows directly from `alloc_large_system_hash`.
Exactly one ordered pair of load targets must satisfy it. Of the remaining targets, only one may
supply a valid table pointer. A pointer to a static object inside the image cannot pass.

A sweep can also find loads from `kmalloc_caches`. For this reason, Pakunoda checks both the
back-pointers in the `hlist` array and the type of the nodes. An array of cache pointers fails
these checks.

The two tables can have the same size. Their size alone therefore tells us neither which table
is which nor which pair of integers belongs to each. The scan distinguishes the tables by the
contents of their buckets.

The membership check starts at the other end of the chain. Each hashed mount belongs to exactly
one bucket, which we can locate by following `pprev`. This avoids having to reproduce the hash
function and select a mixing constant for each kernel version. With complete coverage, the
reverse check can also reject a table whose mask spans the correct buckets but whose own chains
contain unrelated nodes.

### When it declines

For each missing table, `_mount_hash_refusal` combines the results in one message,
`'<name>' was not recovered: <xref note>; scan: <scan report>`.

- **Code analysis.** If the reader or decoder is missing, the message includes
  `xref route unavailable (no text reader or decoder)`. Otherwise, `not recovered by xref: `
  precedes the reasons for the individual functions. These include `<function>: no text symbol`,
  `<n> 4-byte load pairs satisfy mask == (1 << shift) - 1` and
  `<n> pointer-width loads hold a table pointer`. A failed sweep adds
  `; sweep fallback: <reason>`. Possible reasons include
  `withheld: BTF lacks struct mount/mountpoint members` and `no function to sweep`. If the
  families share an address, the message is
  `withheld: both xref families name a shared address`.
- **Data scan.** Without a linear data window, the reason is `DATA_WINDOW_UNAVAILABLE_WARNING`
  unless the membership check supplies a report. Otherwise, the report can include
  `<n> clusters in the window`, `names withheld: BTF lacks struct mount/mountpoint members` or
  `names withheld: classifier found <m> mount and <n> mountpoint tables`.
- **Membership check.** The report gives the result and the search ranges. It also indicates
  whether incomplete coverage of the namespaces prevented the reverse check. If Pakunoda cannot
  enumerate any mounts, the scan report remains unchanged.
- **Conflicting results.** For all six names, `MOUNT_HASH_CONFLICT` gives
  `withheld: the xref and scan routes disagree on the mount hash variables (<reason>)`.

If `mhash_entries=` or `mphash_entries=` on the kernel command line sets a table size below one
page, the membership check cannot find the table (see `hash_shift_floor`).

See [regimes](../../how-it-works/regimes.md) for the conditions under which this method runs.
The [symbol index](index.md) lists the other symbols.

## Source and tests

- [`symbol_synthesis/mount_hash.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/mount_hash.py)
- [`recovery/mount_hash.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash.py)
- [`recovery/mount_hash_scan.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash_scan.py)
- [`recovery/mount_namespace.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_namespace.py)
- Tests: [`test_mount_hash.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_hash.py),
  [`test_mount_hash_helpers.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_hash_helpers.py),
  [`test_mount_hash_loose.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_hash_loose.py),
  [`test_mount_hash_membership.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_hash_membership.py),
  [`test_mount_hash_membership_wiring.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_hash_membership_wiring.py),
  [`test_mount_hash_r249.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_hash_r249.py),
  [`test_mount_namespace.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_namespace.py)
