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

The kernel stores the operations for socket files in `socket_file_ops` and those for sockfs
dentries in `sockfs_dentry_operations`. Volatility's `linux.sockstat.Sockstat` requires
`socket_file_ops` and looks up `sockfs_dentry_operations` on the next line. It uses both
addresses only to compare them with `f_op` (see `core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | See the definitions of `static const struct file_operations socket_file_ops` in [`socket_file_ops`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L154) and `static const struct dentry_operations sockfs_dentry_operations` in [`sockfs_dentry_operations`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L365). |
| Used when | The symbol table omits one or both names. With `KALLSYMS_ALL=n`, kallsyms excludes these `static const` objects but retains the text symbols needed for the [fingerprint](../../reference/glossary.md#fingerprint). With `KALLSYMS=n`, only the sockfs walk can locate them. |
| Architectures | x86_64 and aarch64. Both methods need BTF and have no architecture-specific steps. To read slab objects, the sockfs walk uses the verified page-table walk if available. Otherwise, it relies on address arithmetic. |
| Kernel versions | All BTF kernels. Pakunoda omits a member from the fingerprint if the member or its function is missing. In `socket_file_ops`, the kernel first set [`show_fdinfo`](https://elixir.bootlin.com/linux/v5.6/source/net/socket.c#L165) in v5.6 and removed [`sendpage`](https://elixir.bootlin.com/linux/v6.4/source/net/socket.c#L165) in v6.5. Both [`d_real`](https://elixir.bootlin.com/linux/v4.6/source/include/linux/dcache.h#L164) (v4.6) and [`d_init`](https://elixir.bootlin.com/linux/v4.8/source/include/linux/dcache.h#L136) (v4.8) predate upstream kernel BTF. |
| Pakunoda function | `FunctionTablesStep` calls `recovery.fingerprints.recover_table_symbols`. For missing names, `SockfsOpsStep` then calls `recovery.sockfs_ops.recover_sockfs_ops`. |

## What it is in the kernel

The table [`socket_file_ops`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L154)
contains pointers to functions of the socket layer, e.g. in
[`read_iter`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L156),
[`poll`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L158) and
[`release`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L165). The function
[`sock_alloc_file`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L461) passes the
table to [`alloc_file_pseudo`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L468).
Consequently, the
[`f_op`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fs.h#L1036) pointer of each
socket file refers to this table.

Only one member of
[`sockfs_dentry_operations`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L365)
has a non-NULL value. The field
[`d_dname`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L366) points to the
file-local function
[`sockfs_dname`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L359). Through the
[`dops`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L417) field,
[`sockfs_init_fs_context`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L411)
supplies the table to the pseudo-filesystem, which stores the pointer in
[`s_d_op`](https://elixir.bootlin.com/linux/v6.12/source/fs/libfs.c#L689) of the sockfs
superblock.

Up to v5.2, `sockfs_mount` passed the table to
[`mount_pseudo_xattr`](https://elixir.bootlin.com/linux/v5.2/source/net/socket.c#L359), which
set [`s_d_op`](https://elixir.bootlin.com/linux/v5.2/source/fs/libfs.c#L282) in the same way.
The superblock also contains
[`SOCKFS_MAGIC`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/magic.h#L89)
in [`s_magic`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fs.h#L1266). The
system call `statfs` reports this value to user space.

To identify a socket file, the walk reads
[`f_inode`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fs.h#L1039),
[`private_data`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fs.h#L1038),
[`i_sb`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fs.h#L645) and
[`socket.file`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/net.h#L124). It
reaches the open files through
[`files`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1144),
[`fdt`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L46),
[`max_fds`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L27) and
[`fd`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L28).

## How Pakunoda finds it

The chart shows the checks for each missing symbol. Pakunoda first examines the contents of the
corresponding table. For each symbol still missing, it then follows pointers from the sockfs
superblock or from open files.

**Fingerprint.** The step `FunctionTablesStep` requires a symbol table that contains `_etext`.

1. **Set the window.** Start with `[_etext, _etext + 32 MiB)` and shorten the range at `_end` if
   it lies within the interval. The first and last bytes must translate to physical addresses
   the same distance apart.
2. **Resolve the members.** For `socket_file_ops`, the signature includes `sock_read_iter`,
   `sock_write_iter`, `sock_poll`, `sock_close`, `sock_ioctl` and six further functions. For
   `sockfs_dentry_operations`, it requires `sockfs_dname` in `d_dname` and expects NULL in
   twelve other members. Skip a member if BTF lacks its offset or the table lacks the name of
   its function. For NULL, only the offset is necessary.
3. **Search for an anchor.** Look for the packed function address in the window. For
   `socket_file_ops`, try the first four functions above in order. For the dentry table, use
   `sockfs_dname`. If a function address occurs at least 64 times, try the next anchor.
4. **Compare the words.** At least `min_agreeing` members must match, i.e. 6 for
   `socket_file_ops` or 8 for `sockfs_dentry_operations`. Accept only a single qualifying base
   address for the first anchor that yields a match.

**Sockfs walk.** The step `SockfsOpsStep` needs BTF and the address of
[`super_blocks`](super_blocks.md). To recover the file operations, it also walks the
[task ring](../../reference/glossary.md#task-ring).

5. **Locate sockfs.** Walk the `super_blocks` ring. Exactly one superblock must have
   `s_magic == SOCKFS_MAGIC`.
6. **Check the dentry operations.** The `s_d_op` pointer gives the address of
   `sockfs_dentry_operations`. The table must lie in the
   [kernel-image window](../../reference/glossary.md#kernel-image-window) and `d_dname` must
   point into kernel text.
7. **Identify socket files.** Starting at `init_task`, follow the task list and examine each
   distinct descriptor table. For a socket file, `f_inode->i_sb` must point to the sockfs
   superblock. The `struct socket` at `private_data` must refer back to the file through
   `socket.file`.
8. **Compare the file operations.** At least two distinct socket files (`MIN_SOCKET_FILES`) must
   supply readable `f_op` values. They must all agree. This common address identifies
   `socket_file_ops` if it lies in the kernel-image window and both `poll` and `release` point
   into kernel text.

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
    S -->|unique| W(s_d_op or f_op)
    S -->|no unique sockfs| X[refused]
    W --> V{this table valid?}
    V -->|yes| P
    V -->|no| X
```

## Details

The fingerprint uses the same window, anchor search and comparison method as
[`sys_call_table`](sys_call_table.md#details). Here we describe the signatures of the two socket
tables and the additional checks on sockfs. The constants link to their entries in
[Thresholds](../../reference/thresholds.md).

### The fingerprint window

**What is read.** Pakunoda starts at the runtime address of `_etext` and searches up to 32 MiB
([`TABLE_SEARCH_SPAN`](../../reference/thresholds.md#table-search-span)). If the table supplies
an `_end` above `_etext`, this address limits the search. The first and last bytes must
translate to physical addresses `span - 1` bytes apart. If `_etext` is missing or either check
fails, Pakunoda reports `FINGERPRINT_NO_WINDOW_WARNING` for both symbols.

**Why this value.** The two `static const` tables lie in `.rodata` after `.text`. Across 32
kernels, the largest measured value of `socket_file_ops - _etext` was 3,451,648 bytes (3.3 MiB)
on an arm64 v6.8 build. For the 23 x86_64 kernels, the maximum was 3.2 MiB. See
`etext_to_socket_file_ops` in `docs/_tools/measurements.json`.

The 32 MiB window is about 9.7 times the largest measured distance. For the effect of a
different window size, see [`sys_call_table`](sys_call_table.md#the-search-window-after-_etext).

**Pinned by.** See `test_table_below_etext_is_out_of_bounds`,
`test_non_linear_window_is_refused` and `test_window_running_off_the_mapped_range_is_refused` in
[`test_fingerprints.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_fingerprints.py#L279).
The tests in
[`test_fingerprints_window_clamp.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_fingerprints_window_clamp.py)
cover the limit at `_end`.

### Members, anchors and the agreement count

**What is read.** For each signature member, `btf_member_offset` supplies the byte offset in
`file_operations` or `dentry_operations`. The symbol table supplies the function address, which
Pakunoda converts to the runtime frame. The function
[`_resolve_slots`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L1040)
skips any member for which either value is missing. A NULL member needs only an offset.

For each anchor, Pakunoda looks for pointer-aligned occurrences of the expected address.
Subtracting the member offset from a hit gives a candidate base. Pakunoda then reads the word at
`base + offset` for every resolved member.

| Table | Members compared (member → function) | Anchors | Needed |
|---|---|---|---|
| [`SOCKET_FILE_OPS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L272) | `read_iter` → `sock_read_iter`, `write_iter` → `sock_write_iter`, `poll` → `sock_poll`, `release` → `sock_close`, `unlocked_ioctl` → `sock_ioctl`, `compat_ioctl` → `compat_sock_ioctl`, `mmap` → `sock_mmap`, `fasync` → `sock_fasync`, `sendpage` → `sock_sendpage`, `splice_read` → `sock_splice_read`, `show_fdinfo` → `sock_show_fdinfo` | the first four | [6](../../reference/thresholds.md#table-min-agreeing) |
| [`SOCKFS_DENTRY_OPERATIONS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L298) | `d_dname` → `sockfs_dname`. Expect NULL in `d_revalidate`, `d_weak_revalidate`, `d_hash`, `d_compare`, `d_delete`, `d_init`, `d_release`, `d_prune`, `d_iput`, `d_automount`, `d_manage` and `d_real`. | `d_dname` | [8](../../reference/thresholds.md#sockfs-dentry-min-agreeing) |

**The check.** If too few members resolve or no anchor remains,
[`_match_signature`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L956)
reports `FINGERPRINT_UNDERDETERMINED_WARNING`. At 64 hits
([`_MAX_ANCHOR_HITS`](../../reference/thresholds.md#table-anchor-hits)), Pakunoda discards all
results for that anchor and tries the next one.

The function
[`_count_agreeing`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L1165)
counts exact matches, including the anchor itself. A NULL member matches a zero word. An
unreadable word contributes nothing.

Pakunoda stops at the first anchor for which at least one base reaches the required count. It
accepts a single base and reports `FINGERPRINT_AMBIGUOUS_WARNING` for several. If no anchor
yields a match, the reason is `FINGERPRINT_NO_MATCH_WARNING`. Since zero occurs frequently in
the image, a NULL member can never serve as an anchor.

**Why these members and counts.** The v6.12 initialiser sets
[`read_iter`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L156),
[`write_iter`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L157),
[`poll`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L158),
[`unlocked_ioctl`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L159),
[`compat_ioctl`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L161) (only with
`CONFIG_COMPAT`), [`mmap`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L164),
[`release`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L165),
[`fasync`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L166),
[`splice_read`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L168) and
[`show_fdinfo`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L170). The
corresponding functions belong to the socket layer. Older kernels used the same `splice_write`
target in unrelated tables, so the signature excludes this member. It also omits `uring_cmd` and
`splice_eof`. From v6.5 onwards, `sendpage` is absent.

Assuming the required function symbols are available, nine or ten members resolve on v6.12.
Without `CONFIG_PROC_FS`,
[`sock_show_fdinfo`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L146) is NULL
and the count decreases by one.

The minimum of six matches requires five members in addition to the anchor. This limit is a
heuristic without empirical calibration. A higher minimum could exclude a build that lacks some
handlers. A lower one could admit a coincidental sequence of pointers.

For the dentry table, the kernel sets only
[`d_dname`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L366). The remaining
members of
[`dentry_operations`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/dcache.h#L138)
are NULL. A zero word gives little evidence on its own. Also, `d_real` and `d_init` appeared
only in v4.6 and v4.8, respectively. Both predate upstream kernel BTF, so the layouts examined
here normally provide all thirteen offsets.

Pakunoda requires eight matches. This is also a heuristic. Requiring more could exclude a kernel
with incomplete BTF. A lower count could admit an otherwise empty table that happens to contain
the address of `sockfs_dname`.

**Worked example.** Suppose `sock_read_iter` has the address `0xffffffff81a3c2e0`. This value
occurs once in the window, at `0xffffffff8230b0d0`. In this example, BTF places `read_iter` at
offset `0x28`, after `owner`, `fop_flags`, `llseek`, `read` and `write`. Subtracting `0x28`
gives `0xffffffff8230b0a8`. All ten resolved members match. Pakunoda accepts this single base.

Before v6.10 introduced
[`fop_flags`](https://elixir.bootlin.com/linux/v6.10/source/include/linux/fs.h#L2001), the
corresponding offset of
[`read_iter`](https://elixir.bootlin.com/linux/v6.9/source/include/linux/fs.h#L2011) in this
64-bit layout was `0x20`.

**Pinned by.** In
[`test_fingerprints.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_fingerprints.py#L179),
see `TestRecovery`, `TestDropOut`, `test_too_few_members_resolve`,
`test_two_matching_tables_are_ambiguous`, `test_saturating_the_hit_cap_is_inconclusive` and
`test_null_member_cannot_anchor`. These tests do not cover the transition to a second anchor,
the exact boundary of 64 hits or an unreadable word.

### The sockfs superblock

To compare the members of the tables, Pakunoda needs the addresses of file-local functions such
as `sock_poll` and `sockfs_dname`. With `CONFIG_KALLSYMS=n`, the kernel supplies none of these
names. The sockfs walk in
[`_recover_sockfs_ops_step`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/superblocks.py#L29)
can locate the tables without them. It runs for each symbol that is still missing. A successful
walk replaces the earlier reason for the missing symbol.

![Left, the super_blocks ring holds one sockfs superblock, and its s_d_op points at sockfs_dentry_operations. Right, the descriptor walk goes from a task to each struct file. A socket file, whose inode lies on sockfs and whose socket points back at it, votes with its f_op for socket_file_ops.](../../assets/diagrams/sockfs-ops-chain.svg)

**What is read.** The walk requires all seventeen BTF offsets listed in
`SOCKFS_OPS_NO_BTF_WARNING`, even if only one symbol is missing. If BTF lacks an offset, the
walk stops. Otherwise, Pakunoda starts at the recovered [`super_blocks`](super_blocks.md) head
and reads the
[`s_magic`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fs.h#L1266) word of each
superblock on the ring.

**The check.** The function
[`_sockfs_super_block`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sockfs_ops.py#L239)
follows `s_list.next`. The walk must return to the head without revisiting any other node. It
can visit up to 4096 superblocks
([`MAX_SUPER_BLOCKS`](../../reference/thresholds.md#mount-namespace-max-super-blocks)) in
addition to the head.

A [smear](../../reference/glossary.md#smear) can affect up to
[2](../../reference/thresholds.md#smeared-links-floor) back-pointers or
[5 %](../../reference/thresholds.md#smeared-links-fraction) of the nodes, whichever is greater.
The count of nodes includes the head. Each inconsistent `prev` pointer must refer to a ring
member or a [detached list head](../../reference/glossary.md#detached-list-head). A failure of
any of these checks gives `SOCKFS_OPS_RING_WARNING`.

Pakunoda compares the entire `s_magic` word with
[`SOCKFS_MAGIC`](../../reference/thresholds.md#sockfs-magic) (`0x534f434b`). Exactly one
superblock must match. Otherwise, the result is `SOCKFS_OPS_NO_SOCKFS_WARNING`.

**Why this value.** The kernel mounts sockfs once at boot. As `statfs` reports
[`SOCKFS_MAGIC`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/magic.h#L89)
for a socket descriptor, this constant forms part of the user-space ABI and must remain stable.

**Pinned by.** See `test_no_sockfs_superblock_refuses_both`,
`test_two_sockfs_superblocks_refuse_both`, `test_magic_is_compared_as_a_whole_word` and
`test_open_super_block_ring_refuses_both` in
[`test_sockfs_ops.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sockfs_ops.py#L212).

### `sockfs_dentry_operations` from `s_d_op`

**What is read.** Pakunoda follows the `s_d_op` pointer of the sockfs superblock and reads
`d_dname` from the resulting table.

**The check.** The function
[`_dentry_ops`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sockfs_ops.py#L264)
requires two non-NULL pointers. Of these, `s_d_op` must lie in the
[kernel-image window](../../reference/glossary.md#kernel-image-window) and `d_dname` must point
into kernel text. If either check fails, Pakunoda reports `SOCKFS_DENTRY_OPS_SHAPE_WARNING`.

When the symbol table supplies valid bounds,
[`_kernel_text_predicate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/code_reads.py#L336)
uses the interval `[_stext, _etext)`. If `_stext` is missing, `_text` takes its place. Without
valid bounds, the address must lie within both the architecture's text window and the
kernel-image window.

**Why it works.** The function
[`sockfs_init_fs_context`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L411)
passes the table to the pseudo-filesystem through
[`dops`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L417). The pseudo-filesystem
stores the pointer in [`s_d_op`](https://elixir.bootlin.com/linux/v6.12/source/fs/libfs.c#L689).
As the kernel declares the table as `static const`, an address in the slab cannot identify this
object.

**Pinned by.** The tests `test_unique_answer_publishes_both` and
`test_dentry_ops_without_text_d_dname_refuses` in
[`test_sockfs_ops.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sockfs_ops.py#L194)
cover a successful recovery and a NULL `d_dname`, respectively.

### `socket_file_ops` by a vote of socket files

**What is read.** Starting at `init_task`, Pakunoda follows `tasks.next`. For each task, it
reads `files` and follows `fdt` to obtain `max_fds` and the `fd` array. It then examines
`f_inode`, the inode's `i_sb`, `private_data`, the socket's `file` pointer and `f_op`. Finally,
it reads `poll` and `release` from the table on which the files agree.

**The check.** The function
[`_tasks`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sockfs_ops.py#L417)
follows at most 65,536 links after `init_task`. It uses the same constant
([`MAX_TASKS`](../../reference/thresholds.md#sched-class-max-tasks)) as the search for
scheduling classes. Here, reaching the limit only ends the walk. The same applies if a link is
unreadable, a node has already been visited (including `init_task`) or `next.prev` fails to
point back to the current node.

Several tasks can share a `files_struct`. The function
[`_open_files`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sockfs_ops.py#L347)
reads each such structure once and skips a table if `max_fds` exceeds 65,536
([`MAX_FDS_PER_TASK`](../../reference/thresholds.md#sockfs-max-fds-per-task)). In total, the
walk examines at most `2^20` slots
([`MAX_FD_SLOTS`](../../reference/thresholds.md#sockfs-max-fd-slots)), including empty and
unreadable entries.

A file counts at most once, irrespective of how many descriptors refer to it. The function
[`_is_socket_file`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sockfs_ops.py#L336)
checks that `f_inode->i_sb` points to the sockfs superblock and that `private_data->file` points
back to the file.

The function
[`_socket_file_ops`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sockfs_ops.py#L280)
requires at least two such files
([`MIN_SOCKET_FILES`](../../reference/thresholds.md#sockfs-min-socket-files)) with readable
`f_op` values. All values must agree. The common address must lie in the kernel-image window,
and both `poll` and `release` must point into kernel text (see
[`_is_file_operations`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sockfs_ops.py#L306)).
The respective warnings are `SOCKET_FILE_OPS_TOO_FEW_WARNING`, `SOCKET_FILE_OPS_SPLIT_WARNING`
and `SOCKET_FILE_OPS_SHAPE_WARNING`.

**Why these values.** The function
[`sock_alloc_file`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L461) passes the
same table to
[`alloc_file_pseudo`](https://elixir.bootlin.com/linux/v6.12/source/net/socket.c#L468) for every
socket file. Consequently, all `f_op` values must agree. A single file gives us only one
observation. A second file lets us check the first.

For each file, Pakunoda checks both the inode's superblock and the socket's
[`file`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/net.h#L124) pointer. If a
smear interrupts the task walk, fewer files may be available. The files already found still have
to pass both checks.

Both descriptor limits restrict the number of reads. The per-table limit of 65,536 is a
heuristic. The overall limit of `2^20` slots prevents a corrupt `max_fds` from causing a scan of
the entire dump.

**Worked example.** Suppose descriptor 3 of `sshd` refers to a file at `0xffff888104a2c300`. Its
`f_inode->i_sb` points to the sockfs superblock. The socket's `file` pointer contains
`0xffff888104a2c300`, and `f_op` is `0xffffffff8230b0a8`.

Four other socket files, all open in `systemd`, have the same `f_op`. The five files agree, the
address lies in the kernel-image window and both `poll` and `release` point into kernel text.
The runtime address of `socket_file_ops` is therefore `0xffffffff8230b0a8`. Pakunoda subtracts
the KASLR slide before it publishes the symbol.

**Pinned by.** In
[`test_sockfs_ops.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sockfs_ops.py#L203),
see `test_two_different_f_ops_refuse_socket_file_ops_only`,
`test_unlinked_socket_and_regular_files_do_not_vote`, `test_too_few_socket_files_refuse`,
`test_duplicate_descriptors_count_once`, `test_heap_resident_f_op_refuses`,
`test_f_op_without_text_release_refuses` (a NULL `release`) and
`test_smeared_task_ring_keeps_the_prefix`. The tests in
[`test_r249_coverage_gaps.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_r249_coverage_gaps.py)
cover the descriptor limits.

## Why the answer is unique

The fingerprint counts exact matches. Each member of the `socket_file_ops` signature refers to a
function specific to the socket layer. For example, at the offsets that BTF gives for
`read_iter`, `poll` and `release`, we expect the addresses of `sock_read_iter`, `sock_poll` and
`sock_close`, respectively.

For `sockfs_dentry_operations`, only one member has a non-NULL value. The kernel uses
`sockfs_dname` in just one initialiser. In either case, if two bases meet the minimum count for
the deciding anchor, the fingerprint cannot distinguish them. Pakunoda accepts neither.

The sockfs walk uses the references to the two tables in kernel memory. As the kernel mounts
sockfs only once, two superblocks with the same magic value would make the result ambiguous. For
socket files, the inode and the socket's back-pointer establish the association with sockfs and
the file, respectively. The readable `f_op` values must also agree.

We cannot replace the descriptor walk with a walk of `s_inodes` on the superblock. The function
[`new_inode_pseudo`](https://elixir.bootlin.com/linux/v6.12/source/fs/inode.c#L1102) allocates
the socket inodes without adding them to this list.

### When it declines

The fingerprint can give the following reasons for a missing symbol.

- `FINGERPRINTS_NO_SYMBOLS_WARNING` indicates that no symbol table was available. Pakunoda
  skipped the fingerprints.
- `FINGERPRINT_NO_WINDOW_WARNING` indicates a missing `_etext` or a window that failed the
  translation or distance check.
- `FINGERPRINT_UNDERDETERMINED_WARNING` means that too few members resolved or no anchor
  resolved.
- `FINGERPRINT_NO_MATCH_WARNING` means that no candidate reached the minimum count.
- `FINGERPRINT_AMBIGUOUS_WARNING` indicates that several candidates reached it.

The sockfs walk replaces an earlier refusal if it recovers the symbol. On failure, it records a
reason only if none exists. As the fingerprint step already supplies one in the pipeline, only a
direct caller of `recover_sockfs_ops` sees the following reasons.

- `SOCKFS_OPS_NO_BTF_WARNING` indicates that BTF lacks at least one of the required members.
- `SOCKFS_OPS_NO_ANCHOR_WARNING` means that Pakunoda could not recover `super_blocks`.
- `SOCKFS_OPS_RING_WARNING` indicates that the ring failed to close or that the back-pointers
  failed the smear checks.
- `SOCKFS_OPS_NO_SOCKFS_WARNING` means that no superblock or more than one superblock had
  `SOCKFS_MAGIC`.
- `SOCKFS_DENTRY_OPS_SHAPE_WARNING` indicates an invalid `s_d_op` or `d_dname` pointer.
- `SOCKET_FILE_OPS_TOO_FEW_WARNING` means that fewer than two distinct socket files supplied
  readable `f_op` values.
- `SOCKET_FILE_OPS_SPLIT_WARNING` reports different `f_op` values.
- `SOCKET_FILE_OPS_SHAPE_WARNING` indicates that the shared `f_op` failed the image check or
  that `poll` or `release` failed the text check.

See [regimes](../../how-it-works/regimes.md) for the conditions under which each method runs.
The [symbol index](index.md) lists the other symbols.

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
