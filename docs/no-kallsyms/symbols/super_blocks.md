---
kernel_ref: v6.12
regimes: [KALLSYMS_ALL=n, KALLSYMS=n]
arch: [x86_64, aarch64]
technique: [list walk]
source:
  - src/pakunoda/symbol_synthesis/superblocks.py
  - src/pakunoda/recovery/list_sentinels.py
tests:
  - tests/unit/recovery/test_list_sentinels.py
  - tests/unit/recovery/test_list_sentinels_r249.py
  - tests/unit/recovery/test_walk_ring_tolerant.py
  - tests/unit/test_data_symbols_static_recoveries.py
  - tests/unit/test_symbol_synthesis_binding.py
---

# `super_blocks`

The static list head `super_blocks` links the `struct super_block` objects of mounted
filesystems. Pakunoda's Volatility contract lists this symbol as optional for
`linux.mountinfo.MountInfo` (`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `struct list_head super_blocks` defined in [`super_blocks`](https://elixir.bootlin.com/linux/v6.12/source/fs/super.c#L44) |
| Used when | The symbol table omits `super_blocks`, as with `KALLSYMS_ALL=n` or `KALLSYMS=n`. The step requires BTF or the research table that `--research` provides. The kernel declares this head as `static` and never exports it, so the `__ksymtab` carve cannot supply the address. |
| Architectures | x86_64 and aarch64. The walk has no architecture-specific steps. It needs BTF and a translator for [direct-map](../../reference/glossary.md#direct-map) addresses because the kernel allocates the superblocks from the slab. |
| Kernel versions | All kernels with the required BTF information. BTF supplies every offset except `list_head.next`, which is 0. |
| Pakunoda function | `symbol_synthesis.superblocks.SuperBlocksStep` calls `recovery.list_sentinels.recover_super_blocks`. |

## What it is in the kernel

In `fs/super.c`, the kernel declares
[`super_blocks`](https://elixir.bootlin.com/linux/v6.12/source/fs/super.c#L44) with
`static LIST_HEAD`. The head therefore lies in the kernel image. The function
[`alloc_super`](https://elixir.bootlin.com/linux/v6.12/source/fs/super.c#L315) allocates each
superblock from the slab. Either
[`sget_fc`](https://elixir.bootlin.com/linux/v6.12/source/fs/super.c#L730) or
[`sget`](https://elixir.bootlin.com/linux/v6.12/source/fs/super.c#L815) adds its
[`s_list`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fs.h#L1254) member to the
ring. Each filesystem instance, including proc, sysfs and tmpfs, contributes a node.

To reach the ring from the root filesystem, Pakunoda follows the fields below.

- Start at [`init_fs`](https://elixir.bootlin.com/linux/v6.12/source/fs/fs_struct.c#L163) and
  read its [`root`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fs_struct.h#L15)
  path (see [init_fs](init_fs.md)).
- Follow the [`mnt`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/path.h#L9)
  pointer in the path.
- Read the mount's
  [`mnt_sb`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mount.h#L71) pointer.
- Locate the [`s_list`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fs.h#L1254)
  member of the superblock and read the `next` and `prev` links of `struct list_head`.

## How Pakunoda finds it

As for [`net_namespace_list`](net_namespace_list.md), Pakunoda starts at a known member of the
ring and follows its links to the head. This head is the
[sentinel](../../reference/glossary.md#sentinel) and the only node in the kernel image.

1. **Locate [`init_fs`](init_fs.md).** If recovery of this symbol failed, stop here.
2. **Locate the starting node.** Read `init_fs.root.mnt` and then `mnt->mnt_sb`. Start at the
   `s_list` member of the root filesystem's superblock. BTF supplies the offsets of
   `fs_struct.root.mnt`, `vfsmount.mnt_sb`, `super_block.s_list` and `list_head.prev`.
3. **Walk the ring.** Follow `next` and check whether `next(n).prev == n` at each step. The walk
   must return to the start within 4096 nodes without revisiting any other node. If a
   [detached](../../reference/glossary.md#detached-list-head) node points back to itself, try
   the reverse direction through `prev`.
4. **Check for a [smear](../../reference/glossary.md#smear).** On a ring of `n` nodes, the
   forward walk accepts up to `max(2, int(n × 0.05))` inconsistent back-pointers. Each must
   point to a ring member or a detached list head. The reverse walk requires exactly one stale
   link to the detached node and must cover all nodes that preceded it on the forward walk.
5. **Identify the head.** Exclude the starting node. Exactly one other node must lie in the
   [kernel-image window](../../reference/glossary.md#kernel-image-window). Its address gives
   `super_blocks`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(init_fs root mount, mnt_sb) --> B(walk s_list by next, check prev)
    B -->|dead end on a detached node| C(walk by prev instead)
    B -->|closes| D{links acceptable?}
    C -->|bridge verified| D
    D -->|yes| E{1 other in image?}
    E -->|yes| P[super_blocks published]
    A -->|no BTF or unreadable| X[declined]
    B -->|open or past 4096| X
    C -->|otherwise| X
    D -->|no| X
    E -->|0 or 2+| X
```

## Details

The chart shows the walk and the checks on its result. Apart from `list_head.next` at offset 0,
all member offsets come from BTF. If neither BTF nor a research table under `--research` is
available, the pipeline skips symbol synthesis. It can still obtain the name from kallsyms or a
[donor](../../reference/glossary.md#donor). The constants link to their entries in
[Thresholds](../../reference/thresholds.md).

![A ring with three superblocks. The walk starts at the root superblock's s_list, reached through init_fs.root.mnt. The root, proc and sysfs superblocks lie in the slab. Only the static head super_blocks lies in the image. The inset shows how the reverse walk bypasses a detached node that a stale next pointer still references.](../../assets/diagrams/super-blocks-ring.svg)

### The start node: the root filesystem's `s_list`

**What is read.** Pakunoda obtains the runtime address of
[`init_fs`](https://elixir.bootlin.com/linux/v6.12/source/fs/fs_struct.c#L163) from
`init_task.fs` (see [`init_fs`](init_fs.md)). It follows the
[`mnt`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/path.h#L9) pointer in the
[`root`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fs_struct.h#L15) path and
reads [`mnt_sb`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mount.h#L71) from
the mount. The address of the embedded
[`s_list`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fs.h#L1254) member,
`mnt_sb + offsetof(super_block, s_list)`, is the starting node.

**The check.** If `init_fs` itself is missing,
[`_recover_super_blocks_step`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/superblocks.py#L79)
reports `SUPER_BLOCKS_NO_ANCHOR_WARNING` and appends the reason for the missing symbol.
Otherwise,
[`_root_super_block_node`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py#L239)
checks that BTF describes `fs_struct.root.mnt`, `vfsmount.mnt_sb`, `super_block.s_list` and
`list_head.prev`. A missing offset gives `SUPER_BLOCKS_NO_BTF_WARNING`.

Both pointers must be readable and non-zero. If either check fails, the result is
`SUPER_BLOCKS_NO_ANCHOR_WARNING`. As the mount and the superblocks are slab objects in the
[direct map](../../reference/glossary.md#direct-map), the reader uses the translator with
page-table support (see [page tables](../../how-it-works/page-tables.md)).

**Why this start.** At boot,
[`init_mount_tree`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L5485) sets
`init_fs.root` to the initial mount through
[`set_fs_root`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L5511). The root
can change before acquisition. Its superblock still belongs to the ring, and the walk excludes
this starting node when selecting the head.

This gives us a known member through an existing static object. Pakunoda uses no other
superblock as a starting point. In particular, the later step for sockfs operations locates the
sockfs superblock on the ring after Pakunoda has recovered the head.

**Pinned by.** See `test_unreadable_root_mount_has_no_anchor`,
`test_unreadable_mnt_sb_has_no_anchor` and `test_missing_btf_member_declines` in
[`TestSuperBlocks`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py#L302).
The case `test_no_init_fs_is_reported_as_the_missing_anchor` is in
[`TestSuperBlocksIsWired`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_static_recoveries.py#L238).

### Walking `next`, checking `prev`, bridging a detached node

**What is read.** For each node `n`, Pakunoda reads its `next` pointer and then the `prev`
pointer of the next node (see
[`list_head`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/types.h#L193)).

**The check.** The function
[`_walk_links`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py#L401)
also serves [`net_namespace_list`](net_namespace_list.md#walking-next-checking-prev). It records
`n` and reads `next` and `next.prev`. Both reads must succeed. If `next.prev` differs from `n`,
the walk records the unexpected value as a stray.

A link to the start closes the ring. A link to any other visited node stops the forward walk. If
neither occurs within 4096 nodes
([`_MAX_SUPER_BLOCKS`](../../reference/thresholds.md#super-block-ring)), the walk fails. The
limit includes the starting node and the sentinel, so a ring of exactly 4096 nodes can still
pass.

When the walk revisits a node other than the start,
[`_ring_nodes_bridged`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py#L434)
checks the last node reached. Both links must point to the node itself
([`_is_detached`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py#L226)).
Only then does Pakunoda start again in the reverse direction, following `prev` and checking
`next` at each step.

The reverse walk must close on the start and cover every node of the forward walk up to, but
excluding, the detached node. It must encounter exactly one stray, a pointer to that detached
node. If any condition fails, Pakunoda reports `SUPER_BLOCKS_UNREACHABLE_WARNING`.

**Why 4096.** The source comment estimates that a container host can have dozens to hundreds of
superblocks, including those of pseudo-filesystems. The limit is about an order of magnitude
higher and has no empirical calibration. A lower limit could exclude a host with many
filesystems. A higher one would increase the number of reads before an open chain fails. Either
way, the ring must close.

**Why the bridge.** The function
[`list_del_init`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/list.h#L285)
unlinks a node and calls
[`INIT_LIST_HEAD`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/list.h#L35),
which sets both links to the node's own address. The kernel does this in `__put_super` when it
releases a superblock (see
[`list_del_init`](https://elixir.bootlin.com/linux/v6.12/source/fs/super.c#L407)).

A live acquisition can read the neighbour's `next` pointer before removal and the superblock's
own links afterwards. The forward walk then reaches a node that points to itself. If the reverse
links already bypass that node, a walk through `prev` can close the ring and identify the stale
link.

**Pinned by.** In
[`TestSuperBlocks`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py#L302),
see `test_open_ring_is_unreachable`, `test_ring_past_the_cap_is_unreachable` and
`test_ring_beyond_the_default_cap_is_walked`. See also
`test_cycle_not_through_start_is_unreachable` in
[`TestSuperBlocksSmear`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py#L374)
and the cases in
[`TestSuperBlocksBridgedViaPrev`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels_r249.py#L129).

### Strays a smear explains

**What is read.** Pakunoda examines the strays recorded during the walk. If a stray points
outside the ring, the reader also checks the target's `next` and `prev` pointers.

**The check.** For a ring of `n` nodes,
[`_smear_bound`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py#L221)
computes `max(2, int(n × 0.05))`. The two constants are
[`_MAX_SMEARED_LINKS_FLOOR`](../../reference/thresholds.md#smeared-links-floor) and
[`_MAX_SMEARED_LINKS_FRACTION`](../../reference/thresholds.md#smeared-links-fraction). If the
number of strays exceeds this limit,
[`_smear_verdict`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py#L195)
reports `SUPER_BLOCKS_SMEARED_WARNING`.

Each stray must point to a ring member or a detached list head. Any other target gives
`SUPER_BLOCKS_STRAY_PREV_WARNING`. If Pakunoda accepts a ring with strays, it logs
`SUPER_BLOCKS_SMEAR_NOTE`.

**Why these values.** One list operation during acquisition can leave one inconsistent link. The
minimum of two allows for a second operation. We use 5 % of the ring size to allow for more
changes on a busy host. This fraction has no empirical calibration. A smaller value could
exclude a valid ring during an update. A larger one could admit a different ring that shares
some nodes.

The permitted targets follow from how the kernel updates a list. A partially observed insertion
or removal can leave a back-pointer to another ring member. After `list_del_init`, the removed
node points to itself. Even the sentinel's `prev` can still refer to that node, so accepting
only ring members would exclude some valid captures.

A newly allocated superblock differs in this respect. The function
[`alloc_super`](https://elixir.bootlin.com/linux/v6.12/source/fs/super.c#L315) leaves `s_list`
zeroed until [`list_add_tail`](https://elixir.bootlin.com/linux/v6.12/source/fs/super.c#L783)
links the node. A stray that points to this zeroed field gives
`SUPER_BLOCKS_STRAY_PREV_WARNING`. The walk also rejects `LIST_POISON2`. The kernel removes
superblocks with `list_del_init`, whereas it uses `list_del_rcu` for network namespaces.

**Pinned by.** In
[`TestSuperBlocksSmear`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py#L374),
see `test_one_detached_stray_is_accepted_with_a_note`,
`test_one_stray_naming_a_ring_member_is_accepted`, `test_mismatches_over_the_bound_are_refused`,
`test_stray_outside_the_ring_and_not_detached_is_refused`, `test_unreadable_stray_is_refused`
and `test_bound_has_a_floor_and_scales`.

### The one image-placed node

**What is read.** As for
[`net_namespace_list`](net_namespace_list.md#the-one-image-placed-node), Pakunoda tests the
addresses of the nodes with
[`VirtualTranslator.in_image_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L459).

**The check.** The function
[`_sole_static_super_block`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py#L176)
excludes the starting node and counts the remaining
[image-placed](../../reference/glossary.md#image-placed) nodes. Exactly one must qualify.
Otherwise, the step reports `SUPER_BLOCKS_AMBIGUOUS_WARNING` and the symbol is
[withheld](../../reference/glossary.md#withheld). For a single match, Pakunoda publishes the
[de-shifted](../../reference/glossary.md#de-shift) address.

**Why exactly one.** The kernel declares
[`super_blocks`](https://elixir.bootlin.com/linux/v6.12/source/fs/super.c#L44) as a
`static LIST_HEAD` in the image. For each superblock,
[`alloc_super`](https://elixir.bootlin.com/linux/v6.12/source/fs/super.c#L315) calls
[`kzalloc`](https://elixir.bootlin.com/linux/v6.12/source/fs/super.c#L318) to allocate a slab
object. The kernel links the object into the ring with
[`list_add_tail`](https://elixir.bootlin.com/linux/v6.12/source/fs/super.c#L783) in `sget_fc` or
[`list_add_tail`](https://elixir.bootlin.com/linux/v6.12/source/fs/super.c#L866) in `sget`.

No superblock is a static object. Thus, the ring has no static member comparable to `init_net`
in the namespace list. Pakunoda also excludes the starting node, so the root superblock can
never supply the answer. The allocation of the objects determines the expected count.

**Worked example.** The figure shows a ring with three superblocks and illustrative addresses.
Following `init_fs.root.mnt` leads to the root superblock. The walk starts at its `s_list`
member at `0xffff888103a4c000` and visits `0xffff888104d6f000` and `0xffff888102118800` in the
slab. The fourth node, `0xffffffff83b2e8c0`, points back to the start.

All reverse links agree. Only the fourth node lies in the image, so subtracting the slide from
`0xffffffff83b2e8c0` gives the address of `super_blocks` in the profile.

The actual ring contains the superblocks in creation order. In the v6.12 boot sequence linked
here, the first node after the head belongs to the tmpfs instance that
[`shmem_init`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L5546) mounts as
[`shm_mnt`](https://elixir.bootlin.com/linux/v6.12/source/mm/shmem.c#L4965). The figure omits
this and other slab nodes between the entries shown.

**Pinned by.** See `test_three_slab_superblocks_and_the_sentinel`,
`test_zero_image_nodes_is_ambiguous`, `test_two_image_nodes_is_ambiguous` and
`test_start_node_is_never_the_answer` in
[`TestSuperBlocks`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py#L302).
The test `test_walked_from_init_fs_and_de_shifted` in
[`TestSuperBlocksIsWired`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_static_recoveries.py#L238)
checks the conversion to the link frame.

## Why the answer is unique

The kernel allocates every `struct super_block` from the slab in the direct map. Only the static
`LIST_HEAD` in `fs/super.c` belongs to the kernel image. On the namespace ring, `init_net.list`
is a second static node. No such node exists on the superblock ring. The walk also excludes the
starting node.

To verify the ring, Pakunoda checks the reverse link at every step. A sequence of `next`
pointers that happens to lead back to the start is insufficient. Only a limited number of
mismatches consistent with a live capture can pass the checks.

### When it declines

- `SUPER_BLOCKS_NO_ANCHOR_WARNING` indicates that Pakunoda could not recover `init_fs` or follow
  `init_fs.root.mnt->mnt_sb`. In the first case, the warning includes the reason for the missing
  `init_fs`.
- If BTF lacks an offset for `fs_struct.root.mnt`, `vfsmount.mnt_sb`, `super_block.s_list` or
  `list_head.prev`, the step reports `SUPER_BLOCKS_NO_BTF_WARNING`.
- A walk that fails to close a doubly linked ring within the limit gives
  `SUPER_BLOCKS_UNREACHABLE_WARNING`.
- `SUPER_BLOCKS_SMEARED_WARNING` indicates that the number of mismatched links exceeds the limit
  for a live capture.
- If a mismatched back-pointer refers to neither a ring member nor a detached list head, the
  result is `SUPER_BLOCKS_STRAY_PREV_WARNING`.
- `SUPER_BLOCKS_AMBIGUOUS_WARNING` indicates that the ring passed the checks but, once Pakunoda
  excludes the start, the image contains no other node or more than one.

If the ring passes despite a smear, Pakunoda logs `SUPER_BLOCKS_SMEAR_NOTE` at INFO level. This
note gives the mismatch count and the ring size. Pakunoda still publishes the address.

See [regimes](../../how-it-works/regimes.md) for the conditions under which the step runs. The
[symbol index](index.md) lists the other symbols.

## Source and tests

- [`symbol_synthesis/superblocks.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/superblocks.py)
- [`recovery/list_sentinels.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py)
- Tests: [`recovery/test_list_sentinels.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py),
  [`recovery/test_list_sentinels_r249.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels_r249.py),
  [`recovery/test_walk_ring_tolerant.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_walk_ring_tolerant.py),
  [`test_data_symbols_static_recoveries.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_static_recoveries.py),
  [`test_symbol_synthesis_binding.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_symbol_synthesis_binding.py)
