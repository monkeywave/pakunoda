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

`mount_hashtable` and `mountpoint_hashtable` are the two hash tables the VFS uses to look up
mounts and mount points. Volatility's `linux.mountinfo.MountInfo` lists both as optional symbols.
Its contract notes that the plugin reaches mounts through `task->fs->root`, and that the tables are
required for profile completeness (`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `struct hlist_head *mount_hashtable` and `*mountpoint_hashtable`, declared in [`mount_hashtable`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L76) and [`mountpoint_hashtable`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L77) |
| Used when | The symbol table does not name them. All six are data variables, so a `KALLSYMS_ALL=n` table lacks them, and they are `static`, so nothing exports them. With text symbols the code route runs; under `KALLSYMS=n` only the scan and the membership witness remain. |
| Architectures | x86_64 and aarch64. The code route needs an instruction decoder. The scan and the membership witness have no architecture-specific step but need BTF, or the research table under `--research`, to name the tables. |
| Kernel versions | From 3.14, the first release with the shift and mask variables and `hlist_head` buckets. Older kernels used a fixed-size `list_head` table; every route finds nothing there and refuses. |
| Pakunoda function | `recovery.mount_hash.recover_mount_hashtables`, run by `symbol_synthesis.mount_hash.MountHashStep` |

## What it is in the kernel

`fs/namespace.c` holds six static variables: the two table pointers
[`mount_hashtable`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L76) and
[`mountpoint_hashtable`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L77), and the
four sizes [`m_hash_mask`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L43),
[`m_hash_shift`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L44),
[`mp_hash_mask`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L45) and
[`mp_hash_shift`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L46). They are
`__ro_after_init` at v6.12 and were `__read_mostly` up to 6.6 ([`mount_hashtable`](https://elixir.bootlin.com/linux/v6.6/source/fs/namespace.c#L71)
at v6.6), so the section they land in
moved. Before 3.14
[`mount_hashtable`](https://elixir.bootlin.com/linux/v3.13/source/fs/namespace.c#L39) and, from
3.10, [`mountpoint_hashtable`](https://elixir.bootlin.com/linux/v3.10/source/fs/namespace.c#L40)
were fixed-size tables of `list_head` buckets, with no shift or mask variables.

[`mnt_init`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L5516) fills them with
[`alloc_large_system_hash`](https://elixir.bootlin.com/linux/v6.12/source/mm/mm_init.c#L2340),
which sets each pair so that `mask == (1 << shift) - 1`. `mnt_init` does not pass `HASH_EARLY`,
so the memory comes from
[`vmalloc_huge`](https://elixir.bootlin.com/linux/v6.12/source/mm/mm_init.c#L2412) or from
[`alloc_pages_exact`](https://elixir.bootlin.com/linux/v6.12/source/mm/mm_init.c#L2422) in the
[direct map](../../reference/glossary.md#direct-map), never from the image.
[`m_hash`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L222)
and [`mp_hash`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L230) read the shift,
the mask and the table; [`__lookup_mnt`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L801)
and [`lookup_mountpoint`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L876)
(often inlined into [`get_mountpoint`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L890))
use them.

Each bucket is a [`struct hlist_head`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/types.h#L197).
Its chain links [`struct hlist_node`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/types.h#L201)
members whose `pprev` points back at the bucket or the previous node. The bucket classifier reads
these members from BTF:

- [`struct mount`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L35):
  [`mnt_hash`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L36),
  [`mnt_parent`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L37) and `mnt.mnt_sb`
  through [`mnt`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L39);
- [`struct mountpoint`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L28):
  [`m_hash`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L29),
  [`m_dentry`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L30) and
  [`m_count`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L32).

## How Pakunoda finds it

Three routes find candidate addresses. None of them assumes the order in which the linker placed the six
variables. A "table pointer" below is a value that lies in the direct map or vmalloc space and
outside the kernel image (`_table_pointer_predicate`).

1. **Code route (xref).** Decode `__lookup_mnt` for the mount family, and `lookup_mountpoint` or
   `get_mountpoint` for the mountpoint family. Among the 4-byte loads, exactly one ordered pair of
   variables must satisfy `mask == (1 << shift) - 1`, with `shift` from 1 to 31. Values decide
   which word is the shift, never instruction order. Among the pointer-width loads, exactly one
   must hold a table pointer.
2. When no function answers that way, the same bodies are swept whole
   (`sweep_data_references`). A swept table must also be a closed `hlist_head` array whose chains
   hold the family's own node type (`_is_family_table`). This catches Clang on aarch64, where the
   default decoder stops early at a branch it reads as a tail call.
3. **Scan route.** Search the [data window](../../reference/glossary.md#data-window)
   (`[_etext, _etext + 32 MiB)` cut at `_end`, else the span around `init_task`) for clusters.
   A cluster is two non-overlapping shift/mask
   pairs, each two adjacent `u32` words, within 64 bytes (`NEIGHBOURHOOD`), with at least two
   table-pointer words near both. Exactly one cluster must
   exist. The bucket classifier then names the tables from up to 16 chained first nodes. A node
   votes `struct mount` when `mnt_parent` and `mnt.mnt_sb` are heap pointers. It votes
   `struct mountpoint` when `m_dentry` is a heap pointer and `m_count` is from 1 to `0xFFFF`. A table
   needs two votes and none for the other kind.
4. **Membership witness.** It runs only when no family function has a text symbol and the scan
   found zero or several clusters or did not run. That is the `KALLSYMS=n` case. It enumerates the live
   mounts, from the recovered [`super_blocks`](super_blocks.md) ring (every namespace) or else from
   `init_task.nsproxy->mnt_ns` (one namespace). Walking `pprev` back from every hashed node lands
   on bucket addresses. Candidates come from shift/mask pairs that need not be adjacent
   (`find_loose_groups`), because some builds interleave them (an arm64 6.8 layout that
   `test_mount_hash_loose.py` records). The shift must be at least one page of buckets
   (`hash_shift_floor`).
5. A candidate table must cover at least 90 % of the hashed nodes' buckets, and at least three
   (`MIN_COVERAGE_PERCENT`, `MIN_COVERED_NODES`). When every namespace was walked, the reverse check
   also applies: every non-NULL slot must be the first node of a walked chain.
6. **Reconcile.** A family is published only whole. If the code route and a unique scan cluster
   both answer and disagree, nothing is published.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(xref: decode, else sweep) --> K{routes agree?}
    C(cluster scan, classify buckets) --> K
    C -->|no unique cluster, no text| M(membership witness)
    M --> K
    K -->|yes| P[tables published]
    K -->|disagree, or no answer| X[withheld or not recovered]
```

The four shift and mask integers are logged, not published: no plugin requires them.

## Details

The six subsections follow the routes above in the order the code runs them
([`recover_mount_hashtables`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash.py#L195)). The code route reuses the
shared decode step that [`modules`](modules.md#details) explains; only the mount-specific
selection is described here. Constants link to their rows in
[Thresholds](../../reference/thresholds.md#mount-hash).

![The six mount hash variables forming one cluster within 64 bytes, mount_hashtable pointing at an array of hlist_head buckets in the linear map, and one bucket's first node, a struct mount whose pprev points back at the bucket](../../assets/diagrams/mount-hash-buckets.svg)

### The xref route: one shift/mask pair and one table load

**What is read.** The bodies of
[`__lookup_mnt`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L801) for the mount family, and of
[`lookup_mountpoint`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L876), else
[`get_mountpoint`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L890) into which it is often inlined, for the mountpoint
family ([`M_HASH_FUNCTIONS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash.py#L69) and [`MP_HASH_FUNCTIONS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash.py#L70)). Each body inlines
[`m_hash`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L222) or [`mp_hash`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L230), so it loads the
shift, the mask and the table pointer. Then, for each 4-byte load target, its `u32` value, and
for each pointer-width target, the pointer it holds.

**The check** ([`_classify_refs`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash.py#L393)). Among the 4-byte loads,
exactly one ordered pair `(shift, mask)` must satisfy
[`is_shift_mask`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash_scan.py#L65): `1 ≤ shift ≤ 31` and
`mask == (1 << shift) - 1`. Every ordering is tried, so the values decide which word is the
shift, never the instruction order. Among the pointer-width loads not used by the pair, exactly
one must hold a table pointer. A table pointer is a non-zero value outside the
[kernel-image window](../../reference/glossary.md#kernel-image-window) that the translator
places in the direct map or in vmalloc space
([`_table_pointer_predicate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/code_reads.py#L220)). Any other count
refuses the family with *"<n> 4-byte load pairs satisfy mask == (1 << shift) - 1"* or
*"<n> pointer-width loads hold a table pointer"*. If both families answer and name a common
address, both are refused ([`_shares_address`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash.py#L438)).

**Why these values.** The invariant is what the kernel writes.
[`mnt_init`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L5516-L5532) sizes both tables with
[`alloc_large_system_hash`](https://elixir.bootlin.com/linux/v6.12/source/mm/mm_init.c#L2340), which stores
[`_hash_shift`](https://elixir.bootlin.com/linux/v6.12/source/mm/mm_init.c#L2435) as `log2qty` and
[`_hash_mask`](https://elixir.bootlin.com/linux/v6.12/source/mm/mm_init.c#L2437) as `(1 << log2qty) - 1`. The shift is a `u32` count of
bits of a table index, so 31 is its largest meaningful value. The table comes from vmalloc or
the page allocator, never from the image, so a value inside the image cannot be a table pointer.
A static holding a heap address, such as `mnt_cache`, still passes; a second such load makes the
exactly-one count refuse the family. The predicate asks the
translator's live windows rather than testing an address prefix, because
[LA57](../../reference/glossary.md#la57) moves the direct map.

**Worked example** (from [`test_mount_hash.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_hash.py#L48), real
`__lookup_mnt` bytes from a 6.1 LA57 x86_64 image loaded at `0xffffffffb76a5c40`). Three
RIP-relative loads decode to `0xffffffffb92b29a8` (4 bytes), `0xffffffffb92b2998` (8 bytes)
and `0xffffffffb92b29ac` (4 bytes). With the test's illustrative values 13 and `0x1fff`, only
`(…29a8, …29ac)` passes the pair test, and `…2998` holds a direct-map address: `m_hash_shift`,
`m_hash_mask` and `mount_hashtable` respectively.

**Pinned by.** `test_both_families_found`, `test_get_mountpoint_stands_in_for_an_inlined_lookup_mountpoint`,
`test_shift_and_mask_are_classified_by_value_not_order`, `test_image_va_table_pointer_is_refused`,
`test_la57_values_fail_a_four_level_prefix_predicate` and
`test_shared_address_between_families_refuses_both` in
[`test_mount_hash.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_hash.py#L246).

### The sweep fallback

**What is read.** The same bodies, decoded again with `ArchDefinition.sweep_data_references`,
which runs past the first exit to the end of the 512-byte read
([`_FUNCTION_READ_LIMIT`](../../reference/thresholds.md#function-read-limit)). It stops earlier at
padding before the next function's entry, and on x86_64 at a decode error. It runs only when
no function of the family answered with the default decode
([`_xref_family`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash.py#L276)).

**The check** ([`_swept_family`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash.py#L317)). The swept body goes through
the same selection, with one more filter on the table candidates
([`_is_family_table`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash.py#L345)). The pointed-to table must be a closed
`hlist_head` array. Every slot among the first `mask + 1`, at most
[`MAX_BUCKETS`](../../reference/thresholds.md#mount-hash-max-buckets) (4096), must read. Every
non-NULL slot holds a node whose `pprev` (one pointer after `next`) points back at that slot
([`_is_closed_hlist_array`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash.py#L375)). The bucket classifier of the
scan route must also give the chains the family's own kind. Without the BTF members the
classifier needs, the sweep is withheld: *"withheld: BTF lacks struct mount/mountpoint members"*.

**Why it exists.** A sweep sees more loads than the default decode, among them loads from
[`kmalloc_caches`](https://elixir.bootlin.com/linux/v6.12/source/mm/slab_common.c#L691). That
array lives in the image, but its elements are `kmem_cache` pointers into the slab, so they pass
the table-pointer test. The closed-array test rejects them, because a `kmem_cache` holds no
nodes that point back.
[`test_mount_hash_r249.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_hash_r249.py#L1)
records the case the sweep was added for. On a Clang-built arm64 6.1 image the default decoder
stops `get_mountpoint` at an unconditional `b` that it takes for a tail call. It then never sees
the `mp_*` loads after that branch.

**Pinned by.** `test_sweep_finds_the_loads_past_the_branch`,
`test_kmalloc_caches_tie_is_broken_for_the_mountpoint_table`,
`test_a_mount_table_is_the_wrong_kind_for_the_mountpoint_family` and
`test_kmem_cache_pointer_array_fails` in [`test_mount_hash_r249.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_hash_r249.py#L176).

### The cluster scan

**What is read.** The [data window](../../reference/glossary.md#data-window) in 1 MiB chunks,
each with a 64-byte margin on both sides. The window is `[_etext, _etext + 32 MiB)` when the
table names `_etext`, cut at `_end` when it names that too
([`TABLE_SEARCH_SPAN`](../../reference/thresholds.md#table-search-span)), else
`[init_task − 8 MiB, init_task + 20 MiB)`
([`_INIT_MM_SCAN_RADIUS`](../../reference/thresholds.md#init-mm-scan-radius),
[`_SCAN_SPAN`](../../reference/thresholds.md#kobject-scan-span); [`_data_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/windows.py#L37)).
Each span must be a [linear window](../../reference/glossary.md#linear-window). When the `_etext`
span is not, the `init_task` span is tried. When neither is, the cluster scan does not run. The
refusal then says `DATA_WINDOW_UNAVAILABLE_WARNING`, unless the membership witness ran and left its
own report.

**The check** ([`find_clusters`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash_scan.py#L115)). A pair candidate is two
adjacent, 4-aligned `u32` words that satisfy `is_shift_mask` in either order
([`_pair_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash_scan.py#L157)).
One alternation search covers the 61 distinct eight-byte encodings and restarts one byte past each
hit. There are 31 shifts in two word orders, but shift 1 gives `(1, 1)`, which reads the same both
ways.

A cluster is two non-overlapping pairs whose bytes fit inside
[`NEIGHBOURHOOD`](../../reference/thresholds.md#mount-hash-neighbourhood) (64 bytes). It also
holds every pointer-aligned word within 64 bytes of both pairs that holds a table pointer. A cluster needs
at least two such table words ([`_cluster_at`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash_scan.py#L204)). Exactly
one cluster must exist in the window; otherwise the note reads *"<n> clusters in the window …"*.

**Why these values.** The 64-byte neighbourhood is a heuristic bound, not calibrated.
`fs/namespace.c` declares the six variables in two groups with the same section annotation
([`m_hash_mask`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L43) to
[`mp_hash_shift`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L46), then
[`mount_hashtable`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L76) and
[`mountpoint_hashtable`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L77)).
In the measured layout below they span 32 bytes. Too small a neighbourhood splits the
table pointers from their pairs; too large a one lets unrelated pointers join.

Where the variables live depends on the release: `__ro_after_init` since 6.7 (v6.12
[`mount_hashtable`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L76)), `__read_mostly` up to 6.6 (v6.6
[`mount_hashtable`](https://elixir.bootlin.com/linux/v6.6/source/fs/namespace.c#L71)). The
generic linker script puts [`RO_AFTER_INIT_DATA`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L455)
inside the `.rodata` output section. On 6.7 and later the variables therefore sit at the tail of
`.rodata`, below `init_task`. The fallback window reaches 8 MiB below `init_task`; no
measurement shows that this covers that placement.

**Worked example** (the layout [`test_mount_hash.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_hash.py#L1) records from a
6.1 LA57 image, base `0xffffffffb92b2990`). `mountpoint_hashtable` at +0, `mount_hashtable` at
+8, the `mp_*` pair at +0x10/+0x14 and the `m_*` pair at +0x18/+0x1c. The two pairs start 8
bytes apart, and both table words lie within 64 bytes of both. The scan therefore reports one
cluster with two table candidates. A `kmem_cache` pointer that the test plants just below the base (like
`mnt_cache`, a heap address) joins the cluster as a third candidate. That is why the next step is needed.

**Pinned by.** `test_missing_functions_fall_back_to_the_scan`,
`test_decoy_heap_pointer_is_in_the_cluster_but_not_named`, `test_two_clusters_refuse`,
`test_cluster_found_across_a_chunk_boundary` and `test_big_endian_scan` in
[`test_mount_hash.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_hash.py#L306).

### Naming the tables by what their buckets hold

**What is read.** For each table candidate in the cluster, the first nodes of its non-empty
buckets: at most [`MAX_NODES`](../../reference/thresholds.md#mount-hash-max-nodes) (16) nodes
from at most 4096 buckets. Only a node whose `pprev` names the bucket it hangs off counts
([`_first_nodes`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash_scan.py#L326)). The bucket count is the smaller of the
two pairs' `1 << shift`. Every member offset comes from BTF: [`mount.mnt_hash`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L36),
[`mount.mnt_parent`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L37), `mount.mnt.mnt_sb` through
[`mnt`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L39) and [`vfsmount.mnt_sb`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mount.h#L71),
[`mountpoint.m_hash`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L29), [`mountpoint.m_dentry`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L30) and
[`mountpoint.m_count`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L32). The node is the embedded
[`hlist_node`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/types.h#L201); the container is the node minus the member's
offset.

**The check** ([`classify_table`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash_scan.py#L303)). A node looks like a
mount when `mnt_parent` and `mnt.mnt_sb` both hold heap pointers
([`_looks_like_mount`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash_scan.py#L350)). It looks like a mountpoint when
`m_dentry` holds a heap pointer and `1 ≤ m_count ≤`
[`MAX_M_COUNT`](../../reference/thresholds.md#mount-hash-max-m-count) (`0xffff`)
([`_looks_like_mountpoint`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash_scan.py#L355)). "Heap" is the same
direct-map-or-vmalloc, not-image predicate as the table test. A node votes only when exactly one
shape holds. A table gets a kind with at least
[`MIN_VOTES`](../../reference/thresholds.md#mount-hash-min-votes) (2) votes for it and none for
the other kind. [`_name_tables`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash.py#L475)
names the cluster's tables only when exactly one candidate is a mount table and exactly one a
mountpoint table. Otherwise the note reads *"names withheld: classifier
found <m> mount and <n> mountpoint tables"*.

**Why these values.** The shapes are what the kernel stores. A hashed mount always has a parent
and a superblock, and a mountpoint has a dentry and a reference count. The 16 nodes, 4096
buckets, 2 votes and the `0xffff` count ceiling are heuristic bounds, not calibrated. Fewer
votes would let one coincidence classify a table; more would leave a quiet host's tables
unnamed. A lower count ceiling would fail a busy mountpoint; a higher one would let pointers
pass as counts.

**Pinned by.** `test_classify_table_kinds`, `test_node_with_wrong_pprev_does_not_vote`,
`test_sample_stops_after_max_nodes`, `test_node_matching_both_shapes_does_not_vote`,
`test_reordered_layout_is_still_named_by_bucket_contents` and
`test_no_btf_reports_the_cluster_but_withholds_names` in
[`test_mount_hash.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_hash.py#L423).

### The membership witness

**When it runs** ([`membership_gated`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash.py#L516)). The xref route found
nothing and every family function lacks a text symbol. The scan found zero clusters or
several, or did not run because no data window exists. That is the `KALLSYMS=n` case; a table that names `__lookup_mnt` never reaches it.

**What is read.** The live mounts
([`enumerate_mounts`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_namespace.py#L243)).
The first source is the recovered [`super_blocks`](super_blocks.md) ring, through
`super_block.s_mounts` and `mount.mnt_instance`, which sees every namespace. Else the mounts come
from `init_task.nsproxy->mnt_ns`, chosen by which members BTF has: a
[`list`](https://elixir.bootlin.com/linux/v6.7/source/fs/mount.h#L16) of `mnt_list` up to 6.7,
a [`mounts`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L11) rbtree from 6.8.
From each mount that is not a namespace root, the witness takes the `mnt_hash` node if it is
hashed. It also takes the `m_hash` node of that mount's mountpoint if hashed, once per mountpoint
([`hashed_nodes`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_namespace.py#L276)).

Candidates come from
[`find_loose_groups`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash_scan.py#L712): a mask word and a shift word within
one 64-byte neighbourhood, not necessarily adjacent, with the table words around them. The
witness seeks them in the data window and in the window just past the kernel text. It cuts both
at 32 MiB and merges them where they overlap or touch ([`scan_windows`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash.py#L601)).
The window past the text exists only when the table lacks `_etext`, VMCOREINFO gives `_stext` and
a verified page-table walker measured the text's end. It must be linear and is not cut at `_end`.

**The check.** The witness walks `pprev` back from each hashed node through other walked nodes,
with at most 16 `pprev` reads (`MAX_NODES`). It lands on the word that holds the chain's first
walked node: the bucket, or the `next` of an unwalked predecessor, which no table covers
([`chain_head`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash_scan.py#L486)). A candidate `(variable, table, mask)`
covers a node when that bucket is one of the table's `mask + 1` pointer-aligned slots. A
bucket counts only for the nearest candidate base at or below it
([`_by_nearest_base`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash_scan.py#L613)). Per kind, exactly one variable
must cover at least [`MIN_COVERAGE_PERCENT`](../../reference/thresholds.md#mount-hash-min-coverage)
(90 %) of the hashed nodes, rounded up, and at least
[`MIN_COVERED_NODES`](../../reference/thresholds.md#mount-hash-min-covered-nodes) (3)
([`_decide_kind`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash_scan.py#L572)).

When every namespace was walked, the
reverse check also applies. It reads the whole table, at most
[`MAX_REVERSE_SLOTS`](../../reference/thresholds.md#mount-hash-max-reverse-slots) (2^20) slots.
Every non-NULL slot must be a bucket that some walked chain ended on, and must hold that
chain's first node ([`_reverse_holds`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash_scan.py#L639)).

The shift must
also be at least one page of buckets,
`log2(page_size / pointer_size)`, 9 for 4 KiB pages and 8-byte pointers
([`hash_shift_floor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash_scan.py#L681)). Each kind is named on its own.
When both kinds accept a variable, the two must differ. The groups that hold every accepted
variable must also supply two non-overlapping pairs, or nothing is named.

**Why these values.** The page floor is a kernel fact. `alloc_large_system_hash` rounds an
auto-sized table up to one page ([`numentries = PAGE_SIZE / bucketsize`](https://elixir.bootlin.com/linux/v6.12/source/mm/mm_init.c#L2383)), so a smaller shift is
not one of these tables. A `mhash_entries=` or `mphash_entries=` boot parameter
([`mhash_entries`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L56)) skips that rounding. The witness then misses a table it sizes
below one page; the xref route and the cluster scan apply no such floor.

The 90 %, 3 and 2^20 are heuristic bounds, not calibrated. Below 90 %, a wrong table could
pass; above it, a capture with a few [smeared](../../reference/glossary.md#smear) nodes is
refused. The reverse check stops a decoy whose borrowed mask is large enough to span the real
buckets. The decoy's own slots hold chains that no walked node ended on. The reverse check is skipped when the walk did not cover every namespace: one
namespace only, or an incomplete `super_blocks` walk. The mounts the walk missed would then fail
it.

**Pinned by.** [`test_mount_hash_membership.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_hash_membership.py#L150)
(`test_required_is_ninety_percent_with_a_floor`,
`test_borrowed_oversized_mask_does_not_qualify_the_lower_decoy`, `test_a_foreign_slot_fails`,
`test_oversized_table_is_refused_unread`),
[`test_mount_hash_loose.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_hash_loose.py#L190) (`test_one_page_of_buckets`,
`test_interleaved_window`, `test_shift_floor_refuses_tables_below_one_page`) and
[`test_mount_hash_membership_wiring.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_hash_membership_wiring.py#L102) (the gate).

### Reconciling the routes

**The check** ([`_conflict`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash.py#L660)). When the scan produced a cluster
(from the cluster scan or from the witness), every xref family must fit it. A table the scan
named must equal the xref table. The xref table, shift and mask must lie inside the cluster.
Any mismatch files `MOUNT_HASH_CONFLICT` for all six names. Otherwise
[`_publish`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mount_hash.py#L674) publishes whole xref families first and then any
table only the scan or the witness named. It notes a table that both named as
*"corroborated by scan"*.

**Why.** Each route is complete on its own evidence. A disagreement is therefore a defect signal
about the tool or the dump, not a tie to break. The scan never names the four integers, because the
layout does not say which pair sizes which table.

**Pinned by.** `test_agreeing_routes_publish_all_six`, `test_disagreeing_routes_refuse_everything`
and `test_scan_cluster_that_excludes_the_xref_table_conflicts` in
[`test_mount_hash.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_hash.py#L360).

## Why the answer is unique

The shift/mask invariant is what `alloc_large_system_hash` writes, and the code route demands that
exactly one ordered pair of loaded words satisfies it. The table must then be the single
pointer-width load whose value is a kernel address outside the image. A pointer to a static
object therefore never qualifies. A swept body sees more loads, `kmalloc_caches` among them, so a swept
table must also be a closed `hlist` array of the family's own nodes. An array of cache pointers
fails that test.

Values alone cannot tell the mount table from the mountpoint table, since both can have the same
size. The scan route therefore names a table only from what its buckets hold. It never names
the four integers, because the layout does not say which pair sizes which table. The membership
witness decides from the other end: every hashed mount hangs in exactly one bucket, and its
`pprev` chain names that bucket structurally. No hash function is emulated, so no per-version
mixing constant is guessed. The reverse check stops a decoy whose mask merely spans the real
buckets, because its own slots hold chains that no walked node ended on.

### When it declines

The refusal for each table is one sentence: `'<name>' was not recovered: <xref note>; scan: <scan
report>` (`_mount_hash_refusal`). The parts it can carry:

- Code route: `xref route unavailable (no text reader or decoder)`; `<function>: no text symbol`;
  `<n> 4-byte load pairs satisfy mask == (1 << shift) - 1`; `<n> pointer-width loads hold a table
  pointer`; for the sweep, `withheld: BTF lacks struct mount/mountpoint members` or
  `no function to sweep`; and `withheld: both xref families name a shared address`. The function
  reasons follow `not recovered by xref: `, and a failed sweep adds `; sweep fallback: <reason>`.
- Scan route: `<n> clusters in the window`; `names withheld: BTF lacks struct mount/mountpoint
  members`; `names withheld: classifier found <m> mount and <n> mountpoint tables`; or
  `DATA_WINDOW_UNAVAILABLE_WARNING` when no linearly mapped data window could be established.
- Membership witness: the verdict and where it looked, including whether the reverse check was
  skipped because the mount walk did not cover every namespace. When no mount can be enumerated the
  witness has not run, and the scan's own report stands unchanged.
- `MOUNT_HASH_CONFLICT`: `withheld: the xref and scan routes disagree on the mount hash variables
  (<reason>)`, filed for all six names.

A command line with `mhash_entries=` or `mphash_entries=` can size a table below the one-page floor;
the membership witness then does not find it (`hash_shift_floor`).

See [regimes](../../how-it-works/regimes.md) for when this recovery runs and the
[symbol index](index.md) for the other recovered symbols.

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
