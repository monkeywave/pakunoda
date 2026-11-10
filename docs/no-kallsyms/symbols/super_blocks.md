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
  - tests/unit/recovery/test_walk_ring_tolerant.py
  - tests/unit/test_symbol_synthesis_binding.py
---

# `super_blocks`

`super_blocks` is the static list head that links every mounted filesystem's `struct super_block`.
Volatility's `linux.mountinfo.MountInfo` lists it as an optional symbol (`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `struct list_head super_blocks` defined in [`super_blocks`](https://elixir.bootlin.com/linux/v6.12/source/fs/super.c#L44) |
| Used when | The symbol table does not name `super_blocks`: `KALLSYMS_ALL=n` or `KALLSYMS=n`, with BTF. The list head is `static`, so it is never exported and the `__ksymtab` carve cannot supply it. |
| Architectures | x86_64 and aarch64. The walk has no architecture-specific step, but it needs BTF and the verified page-table walker, because every superblock lives in the slab. |
| Kernel versions | All BTF kernels; every offset comes from BTF. |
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

The list head is not searched for. It is walked to from a known member of its ring, the same idea
as [`net_namespace_list`](net_namespace_list.md).

1. Take the recovered `init_fs`. Without it the step refuses at once.
2. Read `init_fs.root.mnt`, then `mnt->mnt_sb`. The root filesystem's `s_list` is the start node.
   All four offsets (`fs_struct.root.mnt`, `vfsmount.mnt_sb`, `super_block.s_list`,
   `list_head.prev`) come from BTF.
3. Walk the ring by `next`, checking at each hop that `next(n).prev == n`. The walk must close on the
   start node within 4096 nodes (`_MAX_SUPER_BLOCKS`) and never revisit another node.
4. Tolerate a live-capture smear. Back-pointers that disagree are collected. At most
   `max(2, 5 % of the ring)` may disagree, and each must name a ring member or a detached
   (self-linked) list head.
5. If the forward walk dead-ends on a detached node, walk the ring by `prev` instead. That walk
   must close, its single stray must be exactly the detached node, and it must cover every node the
   forward walk reached.
6. Among the nodes other than the start node, exactly one must lie in the kernel image window. That
   node is `super_blocks`.

```mermaid
flowchart TD
    A[init_fs] --> B[root.mnt then mnt_sb]
    B --> C{offsets in BTF and pointers readable?}
    C -->|no| R[refused]
    C -->|yes| D[walk s_list by next, check prev]
    D --> E{ring closes within 4096 nodes?}
    E -->|no| F{dead end is a detached node and the prev walk closes?}
    F -->|no| R
    F -->|yes| G
    E -->|yes| G{back-pointer mismatches explained by a smear?}
    G -->|no| R
    G -->|yes| H{exactly one image-resident node?}
    H -->|yes| P[super_blocks published]
    H -->|no| R
```

## Why the answer is unique

Every `struct super_block` comes from the slab, so it lands in the linear map. The static
`LIST_HEAD` in `fs/super.c` is the only node of the ring that is part of the kernel image. Unlike
`net_namespace_list`, there is no static member to exclude, and the start node is never the
answer. The rule is a statement about how the kernel allocates, not a ranking by address. Checking
`prev` at every hop makes each step prove itself against the list's own redundancy, so a chain of
`next` pointers that happens to lead back is not accepted.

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
- `SUPER_BLOCKS_AMBIGUOUS_WARNING`: the ring walked cleanly, but zero or several of its nodes are
  image-resident.

When the ring is accepted despite a smear, `SUPER_BLOCKS_SMEAR_NOTE` is logged with the address; it
is a note, not a refusal.

See [regimes](../../how-it-works/regimes.md) for when this recovery runs and the
[symbol index](index.md) for the other recovered symbols.

## Source and tests

- [`symbol_synthesis/superblocks.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/superblocks.py)
- [`recovery/list_sentinels.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/list_sentinels.py)
- Tests: [`recovery/test_list_sentinels.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_list_sentinels.py),
  [`recovery/test_walk_ring_tolerant.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_walk_ring_tolerant.py),
  [`test_symbol_synthesis_binding.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_symbol_synthesis_binding.py)
