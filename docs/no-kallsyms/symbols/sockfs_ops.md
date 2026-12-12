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
| Used when | The symbol table does not name them. Both are `static const` data, which `KALLSYMS_ALL=n` drops. The [fingerprint](../../reference/glossary.md#fingerprint) route needs the text symbols that `KALLSYMS_ALL=n` keeps. Under `KALLSYMS=n` only the sockfs walk can answer. |
| Architectures | x86_64 and aarch64. Neither route has an architecture-specific step; both need BTF, and the sockfs walk reads slab objects through the walking translator. That is the verified page-table walk when the run built one, and the arithmetic translator otherwise. |
| Kernel versions | All BTF kernels. A member drops out of the fingerprint when the kernel lacks it or its function. [`show_fdinfo`](https://elixir.bootlin.com/linux/v5.6/source/net/socket.c#L165) is set only from 5.6, and [`sendpage`](https://elixir.bootlin.com/linux/v6.4/source/net/socket.c#L165) is gone from 6.5. [`d_real`](https://elixir.bootlin.com/linux/v4.6/source/include/linux/dcache.h#L164) (4.6) and [`d_init`](https://elixir.bootlin.com/linux/v4.8/source/include/linux/dcache.h#L136) (4.8) are older than any BTF kernel. |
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
then holds it. Up to 5.2, `sockfs_mount` passes it to
[`mount_pseudo_xattr`](https://elixir.bootlin.com/linux/v5.2/source/net/socket.c#L359), which
sets [`s_d_op`](https://elixir.bootlin.com/linux/v5.2/source/fs/libfs.c#L282) the same way. That
superblock carries [`SOCKFS_MAGIC`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/magic.h#L89)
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
   translate, and their physical distance must equal the virtual one.
2. Resolve each signature member to a BTF offset and the address it must hold. `socket_file_ops`
   expects `sock_read_iter`, `sock_write_iter`, `sock_poll`, `sock_close`, `sock_ioctl` and six
   more. `sockfs_dentry_operations` expects `sockfs_dname` in `d_dname` and NULL in twelve other
   members. A member drops out when BTF lacks its offset, or when the symbol table does not name
   its function. A NULL member needs only its offset.
3. Search for an anchor member's packed address (`sock_read_iter` and the other three for
   `socket_file_ops`, `sockfs_dname` for the dentry table). An anchor with 64 or more hits is not a
   rare value, so the search moves on to the next anchor.
4. A candidate base must carry at least `min_agreeing` members: 6 for `socket_file_ops`, 8 for
   `sockfs_dentry_operations`. Exactly one candidate must pass.

**Sockfs walk** (`SockfsOpsStep`, needs BTF, the recovered [`super_blocks`](super_blocks.md) and
the [task ring](../../reference/glossary.md#task-ring)):

5. Walk the `super_blocks` ring and keep the superblocks whose `s_magic` is `SOCKFS_MAGIC`. Exactly
   one must remain.
6. `sockfs_dentry_operations` is that superblock's `s_d_op`. It must lie in the
   [kernel-image window](../../reference/glossary.md#kernel-image-window), and its `d_dname` must
   be in kernel text.
7. For `socket_file_ops`, walk the tasks from `init_task` and read each distinct descriptor table.
   A socket file is one whose `f_inode->i_sb` is the sockfs superblock and whose `private_data`
   (the `struct socket`) points back at the file through `socket.file`.
8. At least two socket files (`MIN_SOCKET_FILES`) must be found, and all of them must hold one
   `f_op`. That `f_op` must lie in the kernel-image window, with `poll` and `release` in kernel
   text.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    F(fingerprint past _etext) --> G{one base passes?}
    G -->|yes| P[published]
    G -->|no| S(find the one sockfs superblock)
    S --> W(s_d_op, socket-file vote)
    W --> V{all checks pass?}
    V -->|yes| P
    V -->|no| X[refused]
```

## Details

The fingerprint route shares its window, anchor search and scoring code with
[`sys_call_table`](sys_call_table.md#details); this page repeats only what differs. The sockfs walk
is specific to these two objects. The five steps follow the chart. Constants with a row in
[Thresholds](../../reference/thresholds.md) link to it.

### The fingerprint window

**What is read.** `_etext` and `_end` from the symbol table, and the 32 MiB after `_etext`, cut at
`_end` ([`TABLE_SEARCH_SPAN`](../../reference/thresholds.md#table-search-span)). Both ends must
translate and lie `span - 1` bytes apart physically. Otherwise the route refuses both names with
`FINGERPRINT_NO_WINDOW_WARNING`.

**Why this value.** Both tables are `static const`, so they sit in `.rodata` after `.text`. The
largest measured distance `socket_file_ops - _etext` is 3,451,648 bytes (3.3 MiB, an arm64 6.8
build) across 32 kernels (`etext_to_socket_file_ops` in `docs/_tools/measurements.json`). The
largest on x86_64 is 3.2 MiB across 23 kernels. That leaves about 9.7 times headroom. The
consequences of a smaller or larger span are on the
[`sys_call_table`](sys_call_table.md#the-search-window-after-_etext) page.

**Pinned by.** `test_table_below_etext_is_out_of_bounds`, `test_non_linear_window_is_refused` and
`test_window_running_off_the_mapped_range_is_refused` in
[`test_fingerprints.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_fingerprints.py#L279),
and [`test_fingerprints_window_clamp.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_fingerprints_window_clamp.py).

### Members, anchors and the agreement count

**What is read.** BTF gives each signature member's byte offset (`btf_member_offset` on
`file_operations` or `dentry_operations`). The symbol table gives the address of the function the
member must hold. A member missing either half drops out, but a NULL member needs
only its offset ([`_resolve_slots`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L1040)).
Then, for each anchor in turn, every pointer-aligned occurrence of its address in the window, and
the words at `base + offset` for every member.

| Table | Members compared (member → function) | Anchors | Needed |
|---|---|---|---|
| [`SOCKET_FILE_OPS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L272) | `read_iter` → `sock_read_iter`, `write_iter` → `sock_write_iter`, `poll` → `sock_poll`, `release` → `sock_close`, `unlocked_ioctl` → `sock_ioctl`, `compat_ioctl` → `compat_sock_ioctl`, `mmap` → `sock_mmap`, `fasync` → `sock_fasync`, `sendpage` → `sock_sendpage`, `splice_read` → `sock_splice_read`, `show_fdinfo` → `sock_show_fdinfo` | the first four | [6](../../reference/thresholds.md#table-min-agreeing) |
| [`SOCKFS_DENTRY_OPERATIONS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L298) | `d_dname` → `sockfs_dname`; NULL in `d_revalidate`, `d_weak_revalidate`, `d_hash`, `d_compare`, `d_delete`, `d_init`, `d_release`, `d_prune`, `d_iput`, `d_automount`, `d_manage`, `d_real` | `d_dname` | [8](../../reference/thresholds.md#sockfs-dentry-min-agreeing) |

**The check.** With fewer resolved members than the threshold, or no anchor, the route refuses
the table with `FINGERPRINT_UNDERDETERMINED_WARNING`
([`_match_signature`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L956)).
An anchor with 64 or more hits ([`_MAX_ANCHOR_HITS`](../../reference/thresholds.md#table-anchor-hits))
yields nothing, and the search moves on to the next anchor.

A base passes when at least the threshold of members hold exactly the expected word. A NULL member
agrees when the word is 0, and an unreadable word disagrees
([`_count_agreeing`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L1165)).
The anchor itself counts. The first anchor with any passing base decides. The route publishes one
base; several are `FINGERPRINT_AMBIGUOUS_WARNING`, and none is `FINGERPRINT_NO_MATCH_WARNING`. A
NULL member can never be an anchor: zero is everywhere.

**Why these members and counts.** The members are the kernel's initialiser:
[`read_iter`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L156),
[`write_iter`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L157),
[`poll`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L158),
[`unlocked_ioctl`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L159),
[`compat_ioctl`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L161) (only under
`CONFIG_COMPAT`), [`mmap`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L164),
[`release`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L165),
[`fasync`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L166),
[`splice_read`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L168) and
[`show_fdinfo`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L170). Each points at a
function private to the socket layer. The signature leaves out `splice_write`, because the code
notes that unrelated tables share its older target. `uring_cmd` and `splice_eof` are not in the
signature, and `sendpage` drops out by itself from 6.5. So a 6.12 kernel resolves nine or ten
members against a threshold of six, and one fewer without `CONFIG_PROC_FS`, which makes
[`sock_show_fdinfo`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L146) NULL.

Six is a heuristic bound, not calibrated: five corroborating members beyond the anchor. Higher
refuses a build that lacks some handlers; lower lets a coincidental run of pointers pass.

For the dentry table the kernel sets only
[`d_dname`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L366), so every other member
of [`dentry_operations`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/dcache.h#L138)
is NULL. NULL is weak evidence, and older kernels lack members: `d_real` exists only from 4.6 and
`d_init` only from 4.8. So the code asks for eight of thirteen rather than all. Both members are
older than any BTF kernel, however, so on the kernels this route reads, BTF gives all thirteen
offsets. That eight is also a heuristic bound. Higher refuses a kernel whose BTF lacks members;
lower lets an empty table that happens to hold `sockfs_dname`'s address once pass.

**Worked example** (illustrative). `sock_read_iter` is `0xffffffff81a3c2e0`. It occurs once in the
window, at `0xffffffff8230b0d0`. BTF gives `read_iter` at offset `0x28`, after `owner`,
`fop_flags`, `llseek`, `read` and `write`. So the base is `0xffffffff8230b0a8`. Ten members
resolve and all ten words match: one base, published.

On a kernel before 6.10, which added
[`fop_flags`](https://elixir.bootlin.com/linux/v6.10/source/include/linux/fs.h#L2001),
[`read_iter`](https://elixir.bootlin.com/linux/v6.9/source/include/linux/fs.h#L2011) sits at
`0x20` instead.

**Pinned by.** `TestRecovery`, `TestDropOut`, `test_too_few_members_resolve`,
`test_two_matching_tables_are_ambiguous`, `test_saturating_the_hit_cap_is_inconclusive` and
`test_null_member_cannot_anchor` in
[`test_fingerprints.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_fingerprints.py#L179).
No test pins the move to a second anchor, the exact 64-hit boundary or an unreadable word.

### The sockfs superblock

The fingerprint needs `sock_poll`, `sockfs_dname` and the other static functions by name, which a
`CONFIG_KALLSYMS=n` kernel does not give. The walk below needs no names
([`_recover_sockfs_ops_step`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/superblocks.py#L29)).
It runs for whichever of the two names is still missing, and its answer supersedes the fingerprint's
refusal.

![Left, the super_blocks ring holds one sockfs superblock, and its s_d_op points at sockfs_dentry_operations. Right, the descriptor walk goes from a task to each struct file. A socket file, whose inode lies on sockfs and whose socket points back at it, votes with its f_op for socket_file_ops.](../../assets/diagrams/sockfs-ops-chain.svg)

**What is read.** Seventeen BTF member offsets, listed in `SOCKFS_OPS_NO_BTF_WARNING`; if any is
missing, the walk refuses every name it still seeks. Then the ring from the recovered
[`super_blocks`](super_blocks.md) head, and each superblock's
[`s_magic`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fs.h#L1266) word.

**The check.** [`_sockfs_super_block`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sockfs_ops.py#L239)
walks the ring through `s_list`. The `next` chain must come back to the head within
[`MAX_SUPER_BLOCKS`](../../reference/thresholds.md#mount-namespace-max-super-blocks) (4,096)
nodes, and the walk must not visit a node twice. The walk accepts a
[smear](../../reference/glossary.md#smear): at most
[2](../../reference/thresholds.md#smeared-links-floor) back-pointers that do not point back, or
[5 %](../../reference/thresholds.md#smeared-links-fraction) of the ring if that is more. Each
stray `prev` must name a ring member or a
[detached list head](../../reference/glossary.md#detached-list-head). Otherwise the walk refuses with
`SOCKFS_OPS_RING_WARNING`.

Exactly one superblock must hold [`SOCKFS_MAGIC`](../../reference/thresholds.md#sockfs-magic)
(`0x534f434b`) in `s_magic`, compared as a whole word. Zero or several are
`SOCKFS_OPS_NO_SOCKFS_WARNING`.

**Why this value.** [`SOCKFS_MAGIC`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/magic.h#L89)
is user-visible ABI: `statfs` on a socket reports it, so it cannot change. The kernel mounts sockfs
once, at boot.

**Pinned by.** `test_no_sockfs_superblock_refuses_both`, `test_two_sockfs_superblocks_refuse_both`,
`test_magic_is_compared_as_a_whole_word` and `test_open_super_block_ring_refuses_both` in
[`test_sockfs_ops.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sockfs_ops.py#L212).

### `sockfs_dentry_operations` from `s_d_op`

**What is read.** The sockfs superblock's `s_d_op` pointer, and the `d_dname` word of the object it
points at.

**The check** ([`_dentry_ops`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sockfs_ops.py#L264)).
`s_d_op` is non-zero and lies in the [kernel-image window](../../reference/glossary.md#kernel-image-window),
and its `d_dname` is non-zero and in kernel text. Kernel text is `[_stext, _etext)` when the symbol
table bounds it, with `_text` in place of a missing `_stext`. Else it is the architecture's text
window intersected with the kernel-image window
([`_kernel_text_predicate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/code_reads.py#L336)).
If a check fails, the walk refuses with `SOCKFS_DENTRY_OPS_SHAPE_WARNING`.

**Why it works.** [`sockfs_init_fs_context`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L411)
hands the table to the pseudo filesystem ([`dops`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L417)),
which stores it in [`s_d_op`](https://elixir.bootlin.com/linux/v6.12/source/fs/libfs.c#L689). A
`static const` object is an image address, so a slab value is not it.

**Pinned by.** `test_unique_answer_publishes_both` and `test_dentry_ops_without_text_d_dname_refuses`
(a NULL `d_dname`) in [`test_sockfs_ops.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sockfs_ops.py#L194).

### `socket_file_ops` by a vote of socket files

**What is read.** From `init_task` along `tasks.next`, each task's `files`, its `fdt`, `max_fds` and
the `fd` array. For each open file, `f_inode`, that inode's `i_sb`, `private_data`, that socket's
`file`, and `f_op`. Then `poll` and `release` of the winning `f_op`.

**The check.** The task walk stops at `init_task`, a revisit, an unreadable link or a link whose
`prev` does not point back. It follows at most
[`MAX_TASKS`](../../reference/thresholds.md#sched-class-max-tasks) links past `init_task`
([`_tasks`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sockfs_ops.py#L417)).
This is the scheduling-class walk's constant, but here the cap only ends the walk.
The walk reads a `files_struct` that several tasks share only once. It skips a table with `max_fds`
above [`MAX_FDS_PER_TASK`](../../reference/thresholds.md#sockfs-max-fds-per-task) = 65,536, and it
reads at most [`MAX_FD_SLOTS`](../../reference/thresholds.md#sockfs-max-fd-slots) = 2^20 slots in
all ([`_open_files`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sockfs_ops.py#L347)).

A file counts once, and only when `f_inode->i_sb` is the sockfs superblock and
`private_data->file` is the file itself
([`_is_socket_file`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sockfs_ops.py#L336)).
Then [`_socket_file_ops`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sockfs_ops.py#L280)
requires at least [`MIN_SOCKET_FILES`](../../reference/thresholds.md#sockfs-min-socket-files) = 2
socket files, all with one `f_op` value. That value must lie in the kernel-image window, with
`poll` and `release` in kernel text ([`_is_file_operations`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sockfs_ops.py#L306)).
The refusals are `SOCKET_FILE_OPS_TOO_FEW_WARNING`, `SOCKET_FILE_OPS_SPLIT_WARNING` and
`SOCKET_FILE_OPS_SHAPE_WARNING`.

**Why these values.** [`sock_alloc_file`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L461)
gives every socket file this `f_op`
([`alloc_file_pseudo`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L468)), so the vote
must be unanimous. Each file carries two witnesses of its own: its inode's superblock and its
socket's [`file`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/net.h#L124)
back-pointer. A smeared task ring therefore costs only tasks, never a wrong answer. Two files is
the code's argument: one is an observation, two are a vote.

The two descriptor caps are bounds on work. The per-task cap of 65,536 is not derived: the walk
does not trust a larger table. The total cap of 2^20 stops a corrupt `max_fds` from turning the
walk into a sweep of the dump.

**Worked example** (illustrative). `sshd` holds descriptor 3, a file at `0xffff888104a2c300`. Its
`f_inode->i_sb` is the sockfs superblock, and its socket's `file` reads back `0xffff888104a2c300`.
Its `f_op` is `0xffffffff8230b0a8`. `systemd` holds four more socket files with the same `f_op`.
Five votes, one value inside the kernel-image window, `poll` and `release` in text: published.

**Pinned by.** `test_two_different_f_ops_refuse_socket_file_ops_only`,
`test_unlinked_socket_and_regular_files_do_not_vote`, `test_too_few_socket_files_refuse`,
`test_duplicate_descriptors_count_once`, `test_heap_resident_f_op_refuses`,
`test_f_op_without_text_release_refuses` (a NULL `release`) and
`test_smeared_task_ring_keeps_the_prefix` in
[`test_sockfs_ops.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sockfs_ops.py#L203),
and the descriptor caps in
[`test_r249_coverage_gaps.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_r249_coverage_gaps.py).

## Why the answer is unique

The fingerprint asks a content question with no score. A member either holds the address of the
function it is named for or it does not. Every member of the `socket_file_ops` signature points at
a function private to the socket layer. A table holding `sock_read_iter`, `sock_poll` and
`sock_close` at the BTF offsets is therefore the socket table and nothing else.
`sockfs_dentry_operations` has the opposite shape: the kernel stores `sockfs_dname` in one
initialiser only, inside an otherwise empty `dentry_operations`. Uniqueness is half the evidence:
two survivors mean the window holds two such things, and the route refuses rather than pick by
address.

The sockfs walk names each object by how live kernel state uses it. The kernel mounts exactly one
sockfs, so a second superblock with the magic is a refusal. Each socket file carries its own two
witnesses (its inode's superblock and its socket's back-pointer), and the vote over `f_op` must be
unanimous. The superblock's `s_inodes` list cannot replace the descriptor walk, because socket
inodes come from [`new_inode_pseudo`](https://elixir.bootlin.com/linux/v6.12/source/fs/inode.c#L1102),
which never puts them on that list.

### When it declines

Fingerprint route:

- `FINGERPRINTS_NO_SYMBOLS_WARNING`: the run has no symbol table, so the route does not try the
  fingerprints.
- `FINGERPRINT_NO_WINDOW_WARNING`: `_etext` is absent, or the window past it is not one linear
  physical range.
- `FINGERPRINT_UNDERDETERMINED_WARNING`: fewer members resolved than the threshold, or no anchor
  resolved.
- `FINGERPRINT_NO_MATCH_WARNING`: no candidate carried enough members.
- `FINGERPRINT_AMBIGUOUS_WARNING`: several candidates did.

Sockfs walk (it files its refusal only when nothing earlier explained the absence, and its answer
supersedes the fingerprint's refusal). In a pipeline run the fingerprint step always files a reason
first, so these reasons reach only a direct caller of `recover_sockfs_ops`:

- `SOCKFS_OPS_NO_BTF_WARNING`: BTF lacks one of the members the walk reads.
- `SOCKFS_OPS_NO_ANCHOR_WARNING`: `super_blocks` was not recovered.
- `SOCKFS_OPS_RING_WARNING`: the superblock ring did not close, or it has more stray back-pointers
  than a smear explains.
- `SOCKFS_OPS_NO_SOCKFS_WARNING`: zero or several superblocks carry `SOCKFS_MAGIC`.
- `SOCKFS_DENTRY_OPS_SHAPE_WARNING`: `s_d_op` lies outside the kernel-image window, or its
  `d_dname` is not text.
- `SOCKET_FILE_OPS_TOO_FEW_WARNING`: fewer than two socket files were found.
- `SOCKET_FILE_OPS_SPLIT_WARNING`: the socket files hold different `f_op` values.
- `SOCKET_FILE_OPS_SHAPE_WARNING`: the shared `f_op` lies outside the kernel-image window, or its
  `poll` or `release` is not text.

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
