---
kernel_ref: v6.12
regimes: [KALLSYMS_ALL=n, KALLSYMS=n]
arch: [x86_64, aarch64]
source:
  - src/pakunoda/symbol_synthesis/mount_hash.py
  - src/pakunoda/recovery/mount_hash.py
  - src/pakunoda/recovery/mount_hash_scan.py
  - src/pakunoda/recovery/mount_namespace.py
tests:
  - tests/unit/recovery/test_mount_hash.py
  - tests/unit/recovery/test_mount_hash_helpers.py
  - tests/unit/recovery/test_mount_hash_scan_route.py
  - tests/unit/recovery/test_mount_hash_loose.py
  - tests/unit/recovery/test_mount_hash_membership.py
  - tests/unit/recovery/test_mount_hash_membership_wiring.py
  - tests/unit/recovery/test_mount_hash_r249.py
  - tests/unit/recovery/test_mount_namespace.py
---

# `mount_hashtable` and `mountpoint_hashtable`

`mount_hashtable` and `mountpoint_hashtable` are the two hash tables the VFS uses to look up
mounts and mount points. Volatility's `linux.mountinfo.MountInfo` lists both as optional symbols;
its contract notes that the plugin reaches mounts through `task->fs->root` and that the tables are
required for profile completeness (`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `struct hlist_head *mount_hashtable` and `*mountpoint_hashtable`, declared in [`mount_hashtable`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L76) and [`mountpoint_hashtable`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L77) |
| Used when | The symbol table does not name them. All six variables are `static`, so `KALLSYMS_ALL=n` already hides them and nothing exports them. With text symbols the code route runs; under `KALLSYMS=n` only the scan and the membership witness remain. |
| Architectures | x86_64 and aarch64. The code route needs an instruction decoder. The scan and the membership witness have no architecture-specific step but need BTF to name the tables. |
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
[`mount_hashtable`](https://elixir.bootlin.com/linux/v3.13/source/fs/namespace.c#L39) and
`mountpoint_hashtable` were fixed-size tables of `list_head` buckets, with no shift or mask.

[`mnt_init`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L5516) fills them with
[`alloc_large_system_hash`](https://elixir.bootlin.com/linux/v6.12/source/mm/mm_init.c#L2340),
which sets each pair so that `mask == (1 << shift) - 1` and returns memblock or vmalloc memory,
never an image address. [`m_hash`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L222)
and [`mp_hash`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L230) read the table
and its mask; [`__lookup_mnt`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L801)
and [`lookup_mountpoint`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L876)
(often inlined into [`get_mountpoint`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L890))
use them.

Each bucket is a [`struct hlist_head`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/types.h#L197).
Its chain links [`struct hlist_node`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/types.h#L201)
members whose `pprev` points back at the bucket or the previous node. Pakunoda reads these members
from BTF:

- [`struct mount`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L35):
  [`mnt_hash`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L36),
  [`mnt_parent`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L37) and `mnt.mnt_sb`
  through [`mnt`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L39);
- [`struct mountpoint`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L28):
  [`m_hash`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L29),
  [`m_dentry`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L30) and
  [`m_count`](https://elixir.bootlin.com/linux/v6.12/source/fs/mount.h#L32).

## How Pakunoda finds it

Three routes nominate addresses. None of them assumes the order in which the linker placed the six
variables. A "table pointer" below is a value that lies in the linear map or vmalloc space and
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
3. **Scan route.** Search the data window (`[_etext, _etext + 32 MiB)`, or the span around
   `init_task` without `_etext`) for clusters: two adjacent shift/mask pairs within 64 bytes
   (`NEIGHBOURHOOD`), with at least two table-pointer words near both. Exactly one cluster must
   exist. The bucket classifier then names the tables: it reads up to 16 chained first nodes and
   votes each one `struct mount` (`mnt_parent` and `mnt.mnt_sb` are heap pointers) or
   `struct mountpoint` (`m_dentry` is a heap pointer and `m_count` is from 1 to `0xFFFF`). A table
   needs two votes and none for the other kind.
4. **Membership witness.** It runs only when no family function has a text symbol at all and the
   scan found zero or several clusters, which is the `KALLSYMS=n` case. It enumerates the live
   mounts, from the recovered [`super_blocks`](super_blocks.md) ring (every namespace) or else from
   `init_task.nsproxy->mnt_ns` (one namespace). Walking `pprev` back from every hashed node lands
   on bucket addresses. Candidates come from shift/mask pairs that need not be adjacent
   (`find_loose_groups`), because arm64 6.8 interleaves them, with the shift at least one page of
   buckets (`hash_shift_floor`).
5. A candidate table must cover at least 90 % of the hashed nodes' buckets, and at least three
   (`MIN_COVERAGE_PERCENT`, `MIN_COVERED_NODES`). When every namespace was walked, the reverse check
   also applies: every non-NULL slot must be the first node of a walked chain.
6. **Reconcile.** A family is published only whole. If the code route and a unique scan cluster
   both answer and disagree, nothing is published.

```mermaid
flowchart TD
    A{text symbols for the lookup functions?} -->|yes| X{one shift/mask pair and one table load?}
    X -->|no| SW{sweep finds a closed family table?}
    A -->|no| C
    X -->|yes| C[scan data window for clusters]
    SW --> C
    C --> U{exactly one cluster?}
    U -->|yes| N{classifier names one mount and one mountpoint table?}
    U -->|no, and no family function| M[membership witness over hashed mounts]
    M --> V{one variable covers 90 % of buckets and passes reverse check?}
    N --> K{routes agree?}
    V --> K
    K -->|yes| P[tables published]
    K -->|no| R[withheld]
```

The four shift and mask integers are logged, not published: no plugin requires them.

## Why the answer is unique

The shift/mask invariant is what `alloc_large_system_hash` writes, and the code route demands that
exactly one ordered pair of loaded words satisfies it. The table must then be the single
pointer-width load whose value is a non-image kernel address, which excludes every static object.
A swept body sees more loads, `kmalloc_caches` among them, so a swept table must also be a closed
`hlist` array of the family's own nodes; an array of cache pointers fails that test.

Values alone cannot tell the mount table from the mountpoint table, since both may have the same
size. The scan route therefore names a table only from what its buckets hold, and it never names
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
  pointer`; for the sweep, `withheld: BTF lacks struct mount/mountpoint members`; and
  `withheld: both xref families name a shared address`.
- Scan route: `<n> clusters in the window`; `names withheld: BTF lacks struct mount/mountpoint
  members`; `names withheld: classifier found <m> mount and <n> mountpoint tables`; or
  `DATA_WINDOW_UNAVAILABLE_WARNING` when no linearly mapped data window could be established.
- Membership witness: the verdict and where it looked, including whether the reverse check was
  skipped because the mount walk did not cover every namespace. When no mount can be enumerated the
  witness has not run, and the scan's own report stands unchanged.
- `MOUNT_HASH_CONFLICT`: `withheld: the xref and scan routes disagree on the mount hash variables`,
  filed for all six names.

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
  [`test_mount_hash_scan_route.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_hash_scan_route.py),
  [`test_mount_hash_loose.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_hash_loose.py),
  [`test_mount_hash_membership.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_hash_membership.py),
  [`test_mount_hash_membership_wiring.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_hash_membership_wiring.py),
  [`test_mount_hash_r249.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_hash_r249.py),
  [`test_mount_namespace.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mount_namespace.py)
