---
kernel_ref: v6.12
regimes: [KALLSYMS_ALL=n, KALLSYMS=n]
arch: [x86_64, aarch64]
technique: [fingerprint, pointer chain]
source:
  - src/pakunoda/symbol_synthesis/function_tables.py
  - src/pakunoda/recovery/fingerprints.py
  - src/pakunoda/symbol_synthesis/superblocks.py
  - src/pakunoda/recovery/sockfs_ops.py
tests:
  - tests/unit/recovery/test_fingerprints.py
  - tests/unit/recovery/test_fingerprints_window_clamp.py
  - tests/unit/recovery/test_sockfs_ops.py
  - tests/unit/recovery/test_r249_coverage_gaps.py
  - tests/unit/test_symbol_synthesis_binding.py
---

# `socket_file_ops` and `sockfs_dentry_operations`

`socket_file_ops` and `sockfs_dentry_operations` are the operation tables of socket files and of
sockfs dentries. Volatility's `linux.sockstat.Sockstat` requires `socket_file_ops` and reads
`sockfs_dentry_operations` on the next line; it uses both only as addresses to compare `f_op`
against (`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `static const struct file_operations socket_file_ops` defined in [`socket_file_ops`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L154); `static const struct dentry_operations sockfs_dentry_operations` defined in [`sockfs_dentry_operations`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L365) |
| Used when | The symbol table does not name them. Both are `static`, so `KALLSYMS_ALL=n` hides them. The fingerprint route needs the text symbols that `KALLSYMS_ALL=n` keeps. Under `KALLSYMS=n` only the sockfs walk can answer. |
| Architectures | x86_64 and aarch64. Neither route has an architecture-specific step; both need BTF, and the sockfs walk reads slab objects through the verified page-table walker. |
| Kernel versions | All BTF kernels. Members a kernel lacks drop out of the fingerprint (`sendpage` is gone from 6.5, `d_init` and `d_real` appear in 4.6). |
| Pakunoda function | `recovery.fingerprints.recover_table_symbols` (run by `FunctionTablesStep`), then `recovery.sockfs_ops.recover_sockfs_ops` (run by `SockfsOpsStep`) |

## What it is in the kernel

[`socket_file_ops`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L154) holds the
socket layer's private functions, such as
[`read_iter`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L156),
[`poll`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L158) and
[`release`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L165).
[`sock_alloc_file`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L461) passes it to
[`alloc_file_pseudo`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L468), so it becomes
the [`f_op`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fs.h#L1036) of every socket
file.

[`sockfs_dentry_operations`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L365) sets
one member, [`d_dname`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L366), to the
file-static [`sockfs_dname`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L359); the
others are NULL. [`sockfs_init_fs_context`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L411)
hands it to the pseudo filesystem
([`dops`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L417)), and
[`s_d_op`](https://elixir.bootlin.com/linux/v6.12/source/fs/libfs.c#L689) of the sockfs superblock
then holds it. That superblock carries [`SOCKFS_MAGIC`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/magic.h#L89)
in [`s_magic`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fs.h#L1266), a
user-visible constant that `statfs` reports.

The sockfs walk also reads [`f_inode`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fs.h#L1039),
[`private_data`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fs.h#L1038),
[`i_sb`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fs.h#L645),
[`socket.file`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/net.h#L124), and the
descriptor table: [`files`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1144),
[`fdt`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L46),
[`max_fds`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L27) and
[`fd`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L28).

## How Pakunoda finds it

Two routes run in order. The second only fills what the first left open.

**Fingerprint route** (`FunctionTablesStep`, needs a symbol table with `_etext`):

1. Build the search window `[_etext, _etext + 32 MiB)`, cut at `_end` when known. Both ends must
   translate so that the physical distance equals the virtual one.
2. Resolve each signature member to a BTF offset and the address it must hold. `socket_file_ops`
   expects `sock_read_iter`, `sock_write_iter`, `sock_poll`, `sock_close`, `sock_ioctl` and six
   more. `sockfs_dentry_operations` expects `sockfs_dname` in `d_dname` and NULL in twelve other
   members. A member without a BTF offset or an exported function drops out.
3. Search for an anchor member's packed address (`sock_read_iter` and the other three for
   `socket_file_ops`, `sockfs_dname` for the dentry table). An anchor with 64 or more hits is not a
   rare value, and the next anchor is tried.
4. A candidate base must carry at least `min_agreeing` members: 6 for `socket_file_ops`, 8 for
   `sockfs_dentry_operations`. Exactly one candidate must pass.

**Sockfs walk** (`SockfsOpsStep`, needs BTF, the recovered [`super_blocks`](super_blocks.md) and
the task ring):

5. Walk the `super_blocks` ring and keep the superblocks whose `s_magic` is `SOCKFS_MAGIC`. Exactly
   one must remain.
6. `sockfs_dentry_operations` is that superblock's `s_d_op`. It must be image-resident and its
   `d_dname` must be in kernel text.
7. For `socket_file_ops`, walk the tasks from `init_task` and read each distinct descriptor table.
   A socket file is one whose `f_inode->i_sb` is the sockfs superblock and whose `private_data`
   (the `struct socket`) points back at the file through `socket.file`.
8. At least two socket files (`MIN_SOCKET_FILES`) must share one `f_op`, and no file may disagree.
   That `f_op` must be image-resident with `poll` and `release` in kernel text.

```mermaid
flowchart TD
    A{symbol table with _etext?} -->|yes| F[search anchor addresses past _etext]
    F --> G{exactly one base carries min_agreeing members?}
    G -->|yes| P[published]
    G -->|no| S
    A -->|no| S{super_blocks recovered?}
    S -->|no| R[refused]
    S -->|yes| M{exactly one SOCKFS_MAGIC superblock?}
    M -->|no| R
    M -->|yes| D[s_d_op checked: image, d_dname in text]
    M -->|yes| T[walk tasks and descriptor tables]
    T --> V{2 or more socket files, one shared f_op in the image?}
    D --> P
    V -->|yes| P
    V -->|no| R
```

## Why the answer is unique

The fingerprint asks a content question with no score. A member either holds the address of the
function it is named for or it does not. Every `socket_file_ops` member points at a function
private to the socket layer, so a table holding `sock_read_iter`, `sock_poll` and `sock_close` at
the BTF offsets is the socket table and nothing else. `sockfs_dentry_operations` has the opposite
shape: `sockfs_dname` is stored in precisely one place, surrounded by an otherwise empty
`dentry_operations`. Uniqueness is half the evidence: two survivors mean the window holds two such
things, and the route refuses rather than pick by address.

The sockfs walk names each object by how live kernel state uses it. The kernel mounts exactly one
sockfs, so a second superblock with the magic is a refusal. Each socket file carries its own two
witnesses (its inode's superblock and its socket's back-pointer), and the vote over `f_op` must be
unanimous. The superblock's `s_inodes` list cannot replace the descriptor walk, because socket
inodes come from `new_inode_pseudo`, which never puts them on that list.

### When it declines

Fingerprint route:

- `FINGERPRINTS_NO_SYMBOLS_WARNING`: no symbol table was supplied, so the fingerprints were not
  attempted.
- `FINGERPRINT_NO_WINDOW_WARNING`: `_etext` is absent, or the window past it is not one linear
  physical range.
- `FINGERPRINT_UNDERDETERMINED_WARNING`: fewer members resolved than the threshold, or no anchor
  resolved.
- `FINGERPRINT_NO_MATCH_WARNING`: no candidate carried enough members.
- `FINGERPRINT_AMBIGUOUS_WARNING`: several candidates did.

Sockfs walk (its refusal is filed only when nothing earlier explained the absence, and its answer
supersedes the fingerprint's refusal):

- `SOCKFS_OPS_NO_BTF_WARNING`: BTF lacks one of the members the walk reads.
- `SOCKFS_OPS_NO_ANCHOR_WARNING`: `super_blocks` was not recovered.
- `SOCKFS_OPS_RING_WARNING`: the superblock ring did not close.
- `SOCKFS_OPS_NO_SOCKFS_WARNING`: zero or several superblocks carry `SOCKFS_MAGIC`.
- `SOCKFS_DENTRY_OPS_SHAPE_WARNING`: `s_d_op` is not image-resident or its `d_dname` is not text.
- `SOCKET_FILE_OPS_TOO_FEW_WARNING`: fewer than two socket files were found.
- `SOCKET_FILE_OPS_SPLIT_WARNING`: the socket files hold different `f_op` values.
- `SOCKET_FILE_OPS_SHAPE_WARNING`: the shared `f_op` is not image-resident or its `poll` and
  `release` are not text.

See [regimes](../../how-it-works/regimes.md) for when each route runs and the
[symbol index](index.md) for the other recovered symbols.

## Source and tests

- [`symbol_synthesis/function_tables.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/function_tables.py)
- [`recovery/fingerprints.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py)
- [`symbol_synthesis/superblocks.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/superblocks.py)
- [`recovery/sockfs_ops.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sockfs_ops.py)
- Tests: [`recovery/test_fingerprints.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_fingerprints.py),
  [`recovery/test_fingerprints_window_clamp.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_fingerprints_window_clamp.py),
  [`recovery/test_sockfs_ops.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sockfs_ops.py),
  [`recovery/test_r249_coverage_gaps.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_r249_coverage_gaps.py),
  [`test_symbol_synthesis_binding.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_symbol_synthesis_binding.py)
