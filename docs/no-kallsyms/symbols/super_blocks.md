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

`super_blocks` is the static list head that links every mounted filesystem's `struct super_block`.
Volatility's `linux.mountinfo.MountInfo` lists it as an optional symbol (`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `struct list_head super_blocks` defined in [`super_blocks`](https://elixir.bootlin.com/linux/v6.12/source/fs/super.c#L44) |
| Used when | The symbol table does not name `super_blocks`: `KALLSYMS_ALL=n` or `KALLSYMS=n`, with BTF or the research table under `--research`. The list head is `static`, so it is never exported and the `__ksymtab` carve cannot supply it. |
| Architectures | x86_64 and aarch64. The walk has no architecture-specific step, but it needs BTF and a translation for [direct-map](../../reference/glossary.md#direct-map) addresses, because every superblock lives in the slab. |
| Kernel versions | All BTF kernels; every offset except `list_head.next` (0) comes from BTF. |
| Pakunoda function | `recovery.list_sentinels.recover_super_blocks`, run by `symbol_synthesis.superblocks.SuperBlocksStep` |

## What it is in the kernel

[`super_blocks`](https://elixir.bootlin.com/linux/v6.12/source/fs/super.c#L44) is declared with
`static LIST_HEAD` in `fs/super.c`, so it sits in the kernel image. Each superblock is allocated by
[`alloc_super`](https://elixir.bootlin.com/linux/v6.12/source/fs/super.c#L315) from the slab and
then added to the ring through its
[`s_list`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fs.h#L1254) member by
[`sget_fc`](https://elixir.bootlin.com/linux/v6.12/source/fs/super.c#L730) or
[`sget`](https://elixir.bootlin.com/linux/v6.12/source/fs/super.c#L815). Proc, sysfs, tmpfs and
every other mounted instance each add one node.

Pakunoda reaches the ring from the root filesystem. It reads these members:

- [`init_fs`](https://elixir.bootlin.com/linux/v6.12/source/fs/fs_struct.c#L163) (see
  [init_fs](init_fs.md)) and its [`root`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fs_struct.h#L15)
  path;
- the path's [`mnt`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/path.h#L9);
- the mount's [`mnt_sb`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mount.h#L71);
- the superblock's [`s_list`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fs.h#L1254)
  and the `next`/`prev` pointers of `struct list_head`.

## How Pakunoda finds it

Pakunoda does not search for the list head. It walks to the head from a known member of its ring,
as for [`net_namespace_list`](net_namespace_list.md). The head is the ring's
[sentinel](../../reference/glossary.md#sentinel), the only node that is part of the kernel image.

1. Take the recovered [`init_fs`](init_fs.md). Without it the step refuses at once.
2. Read `init_fs.root.mnt`, then `mnt->mnt_sb`. The root filesystem's `s_list` is the start node.
   All four offsets (`fs_struct.root.mnt`, `vfsmount.mnt_sb`, `super_block.s_list`,
   `list_head.prev`) come from BTF.
3. Walk the ring by `next`, checking at each hop that `next(n).prev == n`. The walk must close on
   the start node within 4096 nodes and never revisit another node. If it dead-ends on a
   [detached](../../reference/glossary.md#detached-list-head) node, walk the ring by `prev` instead.
4. Tolerate a live-capture [smear](../../reference/glossary.md#smear): at most
   `max(2, 5 % of the ring)` back-pointers can disagree. Each must name a ring member or a
   detached (self-linked) list head.
5. Among the nodes other than the start node, exactly one must lie in the
   [kernel-image window](../../reference/glossary.md#kernel-image-window). That node is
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
    B -->|closes| D{strays a smear?}
    C -->|closes, one stray| D
    D -->|yes| E{one image node?}
    E -->|yes| P[super_blocks published]
    A -->|no BTF or unreadable| X[declined]
    B -->|open or past 4096| X
    C -->|otherwise| X
    D -->|no| X
    E -->|0 or 2+| X
```

## Details

The four subsections follow the chart. Every offset except `list_head.next`, which is 0, comes from
BTF. Without BTF, or the research table under `--research`, the symbol synthesis does not run.
A no-BTF image then gets the name from another
source, such as kallsyms or a [donor](../../reference/glossary.md#donor). Constants link to
their rows in [Thresholds](../../reference/thresholds.md).

![The superblock ring, shortened to three superblocks: init_fs.root.mnt leads to the root super_block, whose s_list is the start; proc and sysfs super_blocks in the slab; the static super_blocks head in the kernel image is the one image-placed node; an inset shows a stale next into a detached node bridged by the prev walk](../../assets/diagrams/super-blocks-ring.svg)

### The start node: the root filesystem's `s_list`

**What is read.** The runtime address of [`init_fs`](https://elixir.bootlin.com/linux/v6.12/source/fs/fs_struct.c#L163),
recovered from `init_task.fs` (see [`init_fs`](init_fs.md)), then two pointers: the
[`mnt`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/path.h#L9) of its
[`root`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fs_struct.h#L15) path, and that
mount's [`mnt_sb`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mount.h#L71). The
start node is `mnt_sb + offsetof(super_block, s_list)`
([`s_list`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fs.h#L1254)).

**The check** ([`_root_super_block_node`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py#L239)).
BTF must resolve `fs_struct.root.mnt`, `vfsmount.mnt_sb`, `super_block.s_list` and
`list_head.prev`, or the step refuses with `SUPER_BLOCKS_NO_BTF_WARNING`. Both pointers must read
and be non-zero, or it refuses with `SUPER_BLOCKS_NO_ANCHOR_WARNING`. When `init_fs` itself was not
recovered, [`_recover_super_blocks_step`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/superblocks.py#L79)
files `SUPER_BLOCKS_NO_ANCHOR_WARNING` with `init_fs`'s own refusal appended. Reads go through the
walking translator, because the mount and every superblock are slab objects in the
[direct map](../../reference/glossary.md#direct-map)
([page tables](../../how-it-works/page-tables.md)).

**Why this start.** The walk needs one superblock that is certainly on the ring. The root
filesystem's superblock is the one reachable from a static the run already has. At boot,
[`init_mount_tree`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L5485) points
`init_fs.root` at the initial mount
([`set_fs_root`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L5511)). Which
filesystem it names at capture time does not matter. Every mounted superblock is on the ring, and
the answer excludes the start node anyway. The code starts from no other superblock, sockfs
included; the sockfs-operations step later finds the sockfs superblock on the published ring.

**Pinned by.** `test_unreadable_root_mount_has_no_anchor`, `test_unreadable_mnt_sb_has_no_anchor`
and `test_missing_btf_member_declines` in
[`TestSuperBlocks`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py#L302),
and `test_no_init_fs_is_reported_as_the_missing_anchor` in
[`TestSuperBlocksIsWired`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_static_recoveries.py#L238).

### Walking `next`, checking `prev`, bridging a detached node

**What is read.** For each node `n`: its `next` word, then the `prev` word of the node it names
([`list_head`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/types.h#L193)).

**The check** ([`_walk_links`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py#L401),
the same walk as [`net_namespace_list`](net_namespace_list.md#walking-next-checking-prev)). The
walk records `n` and reads `next` and `next.prev`; it fails if either does not read. It collects
`next.prev` as a stray when that is not `n`. It stops when `next` is the start (closed) or a node
already seen (re-entered).
A walk that has not stopped after [`_MAX_SUPER_BLOCKS`](../../reference/thresholds.md#super-block-ring)
(4096) nodes fails. A ring of 4096 nodes, the start and the sentinel included, still closes.

[`_ring_nodes_bridged`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py#L434)
adds one rescue. When the forward walk re-enters a node other than the start, the last node it
reached must be detached. Its `next` and `prev` must both hold its own address
([`_is_detached`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py#L226)).
The code then walks the ring by `prev`, checking `next` at each hop. That walk must close, its
strays must be exactly the one detached node, and it must cover the forward walk's nodes before
the dead end. Anything else files `SUPER_BLOCKS_UNREACHABLE_WARNING`.

**Why 4096.** The basis is the code comment, not a measurement. Every mounted instance, pseudo
filesystems included, adds one superblock. The comment puts a container host at dozens to
hundreds, and 4096 is an order of magnitude past that. Too small, and a host with many mounts is
refused as unreachable. Too large, and a ring
that never closes costs more reads before it is refused; nothing wrong is published either way.

**Why the bridge.** [`list_del_init`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/list.h#L285)
unlinks a node and then re-initialises it with
[`INIT_LIST_HEAD`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/list.h#L35), so
it points at itself both ways. `__put_super` does exactly that to a dying superblock
([`list_del_init`](https://elixir.bootlin.com/linux/v6.12/source/fs/super.c#L407)). A live
capture reads pages at different instants, so a neighbour's `next` read before the removal can
still name the node read after it. The forward walk then circles on the self-loop. The `prev`
side does not pass through that node, so walking it closes the ring and shows the one stale link.

**Pinned by.** `test_open_ring_is_unreachable`, `test_ring_past_the_cap_is_unreachable` and
`test_ring_beyond_the_default_cap_is_walked` in
[`TestSuperBlocks`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py#L302),
`test_cycle_not_through_start_is_unreachable` in
[`TestSuperBlocksSmear`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py#L374),
and [`TestSuperBlocksBridgedViaPrev`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels_r249.py#L129).

### Strays a smear explains

**What is read.** The strays the walk collected, and for each one that is not a ring member its
own `next` and `prev`.

**The check** ([`_smear_verdict`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py#L195)).
The number of strays must not exceed
`max(`[`_MAX_SMEARED_LINKS_FLOOR`](../../reference/thresholds.md#smeared-links-floor)`,
int(ring size ×`[`_MAX_SMEARED_LINKS_FRACTION`](../../reference/thresholds.md#smeared-links-fraction)`))`,
that is `max(2, int(n × 0.05))`
([`_smear_bound`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py#L221)),
or the step refuses with `SUPER_BLOCKS_SMEARED_WARNING`. Every stray must be a ring member or a
detached list head, or it refuses with `SUPER_BLOCKS_STRAY_PREV_WARNING`. An accepted ring with
strays logs `SUPER_BLOCKS_SMEAR_NOTE`; that is a note, not a refusal.

**Why these values.** The floor of 2 has a code reason: one list operation in flight leaves one
mismatched hop, and two leaves margin for a second. The 5 % is a heuristic, not calibrated; it
scales the margin on a busy host. Too small, and a live capture of a busy host is refused. Too
large, and a different ring that merely shares nodes could pass.

The kinds of stray are the states a list operation passes through. A removal or insertion seen
from one side names a ring member, and a node after `list_del_init` is detached. The sentinel's
own `prev` can be such a node, so requiring ring membership alone would refuse genuine rings. A
superblock caught mid-insertion is not detached:
[`alloc_super`](https://elixir.bootlin.com/linux/v6.12/source/fs/super.c#L315) never initialises
its `s_list`, so it stays zeroed until
[`list_add_tail`](https://elixir.bootlin.com/linux/v6.12/source/fs/super.c#L783). A stray that
names such a superblock is refused with `SUPER_BLOCKS_STRAY_PREV_WARNING`. Unlike the namespace
ring, no `LIST_POISON2` is forgiven here: superblocks are removed with `list_del_init`, not
`list_del_rcu`.

**Pinned by.** [`TestSuperBlocksSmear`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py#L374)
(`test_one_detached_stray_is_accepted_with_a_note`, `test_one_stray_naming_a_ring_member_is_accepted`,
`test_mismatches_over_the_bound_are_refused`, `test_stray_outside_the_ring_and_not_detached_is_refused`,
`test_unreadable_stray_is_refused`, `test_bound_has_a_floor_and_scales`).

### The one image-placed node

**What is read.** The ring's nodes, each tested with
[`VirtualTranslator.in_image_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L459),
exactly as for [`net_namespace_list`](net_namespace_list.md#the-one-image-placed-node).

**The check** ([`_sole_static_super_block`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py#L176)).
Drop the start node, keep the [image-placed](../../reference/glossary.md#image-placed) nodes, and
require exactly one. Zero or several file `SUPER_BLOCKS_AMBIGUOUS_WARNING`, so the name is
[withheld](../../reference/glossary.md#withheld). The survivor is
[de-shifted](../../reference/glossary.md#de-shift) and published.

**Why exactly one.** [`super_blocks`](https://elixir.bootlin.com/linux/v6.12/source/fs/super.c#L44)
is a `static LIST_HEAD` in the image. Every superblock comes from
[`alloc_super`](https://elixir.bootlin.com/linux/v6.12/source/fs/super.c#L315), whose
[`kzalloc`](https://elixir.bootlin.com/linux/v6.12/source/fs/super.c#L318) takes it from the slab,
and joins the ring through
[`list_add_tail`](https://elixir.bootlin.com/linux/v6.12/source/fs/super.c#L783) in `sget_fc` or
[`list_add_tail`](https://elixir.bootlin.com/linux/v6.12/source/fs/super.c#L866) in `sget`. No superblock is a static,
so unlike the namespace ring there is no static member to set aside. The start node is excluded
as well, so the root superblock is never the answer. No count is tuned.

**Worked example** (illustrative values on a ring shortened to three superblocks, as in the figure).
`init_fs.root.mnt` leads to the root
superblock, whose `s_list` is at `0xffff888103a4c000`. The walk passes `0xffff888104d6f000` and
`0xffff888102118800`, both slab, then `0xffffffff83b2e8c0`, whose `next` is the start. Four nodes,
no strays, one image-placed besides the start: `super_blocks` is `0xffffffff83b2e8c0` minus the
slide. On a running kernel the ring holds every superblock in creation order. The first after the
head is the tmpfs that [`shmem_init`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L5546) mounts
as [`shm_mnt`](https://elixir.bootlin.com/linux/v6.12/source/mm/shmem.c#L4965), so more slab nodes lie between
the nodes shown.

**Pinned by.** `test_three_slab_superblocks_and_the_sentinel`, `test_zero_image_nodes_is_ambiguous`,
`test_two_image_nodes_is_ambiguous` and `test_start_node_is_never_the_answer` in
[`TestSuperBlocks`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py#L302),
and `test_walked_from_init_fs_and_de_shifted` (the de-shift) in
[`TestSuperBlocksIsWired`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_static_recoveries.py#L238).

## Why the answer is unique

Every `struct super_block` comes from the slab, so it lands in the direct map. The static
`LIST_HEAD` in `fs/super.c` is the only node of the ring that is part of the kernel image. Unlike
`net_namespace_list`, there is no static member to exclude, and the start node is never the
answer. The rule is a statement about how the kernel allocates, not a ranking by address. Checking
`prev` at every hop tests each step against the list's redundancy, so a chain of `next` pointers
that leads back only by chance is not accepted. Only a few disagreeing back-pointers,
of the kinds a smear explains, are tolerated.

### When it declines

- `SUPER_BLOCKS_NO_ANCHOR_WARNING`: `init_fs` was not recovered (the refusal then quotes why), or
  `init_fs.root.mnt->mnt_sb` could not be read.
- `SUPER_BLOCKS_NO_BTF_WARNING`: BTF does not describe `fs_struct.root.mnt`, `vfsmount.mnt_sb`,
  `super_block.s_list` or `list_head.prev`.
- `SUPER_BLOCKS_UNREACHABLE_WARNING`: the pointers do not close a doubly-linked ring, or the ring is
  longer than the ceiling.
- `SUPER_BLOCKS_SMEARED_WARNING`: more back-pointers disagree than a smear explains.
- `SUPER_BLOCKS_STRAY_PREV_WARNING`: a disagreeing back-pointer names something that is neither on
  the ring nor a detached list head.
- `SUPER_BLOCKS_AMBIGUOUS_WARNING`: the ring was accepted, but zero or several of its nodes other
  than the start node are image-placed.

When the ring is accepted despite a smear, Pakunoda logs `SUPER_BLOCKS_SMEAR_NOTE` at INFO, with
the mismatch count and the ring size. It is a note, not a refusal.

See [regimes](../../how-it-works/regimes.md) for when this recovery runs and the
[symbol index](index.md) for the other recovered symbols.

## Source and tests

- [`symbol_synthesis/superblocks.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/superblocks.py)
- [`recovery/list_sentinels.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py)
- Tests: [`recovery/test_list_sentinels.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py),
  [`recovery/test_list_sentinels_r249.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels_r249.py),
  [`recovery/test_walk_ring_tolerant.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_walk_ring_tolerant.py),
  [`test_data_symbols_static_recoveries.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_static_recoveries.py),
  [`test_symbol_synthesis_binding.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_symbol_synthesis_binding.py)
