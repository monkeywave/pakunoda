---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/rules.py
  - src/pakunoda/recovery/layout/anchors.py
  - src/pakunoda/recovery/layout/derived.py
tests:
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_rules.py
  - tests/unit/recovery/layout/test_derived.py
---

# `files_struct.fdt`

The `fdt` pointer identifies the current descriptor table (`struct fdtable`) of a task. In
`init_files`, it normally points to an embedded table. The first pointer in that table also
refers to a location within `init_files`. Pakunoda uses this pair of pointers to recover the
offset of `fdt`.

The contract for `linux.lsof.Lsof` in `core/vol3_contract.py` requires `files_struct.fdt`.

## At a glance

| | |
|---|---|
| Kernel object | [`fdt`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L46) in [`struct files_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L38) |
| Used when | Without BTF, leg A uses `init_files` from kallsyms or rule E′. |
| Architectures | x86_64, aarch64 and x86_32. The pointer occupies 8 bytes on x86_64 and aarch64 and 4 bytes on x86_32. |
| Kernel versions | All releases supported by the layout leg. The rule specifies neither `since` nor `until`. |
| Tier | EXACT |
| Emitted to the ISF | No. The claim appears in the run metadata only. |
| Pakunoda function | `recovery.layout.anchors._resolve_files_interiors` |

Pakunoda records the claim under `layout_types`. The emitter writes fields for `task_struct` and
`list_head`. If the offset of `uid` is known, it also writes fields for `cred`. For other
structures, it can emit a name-only stub. The ISF therefore has no `fdt` member in
`files_struct` (see [what reaches the ISF](../index.md#what-reaches-the-isf)).

## What it is in the kernel

The boot task uses the static `files_struct`
[`init_files`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L454). Its initialiser
sets [`fdt`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L456) to
`&init_files.fdtab`. This embedded table immediately follows the pointer. Within the table,
[`fd`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L459) points to
`&init_files.fd_array[0]`.

When a task needs more than
[`NR_OPEN_DEFAULT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L24)
descriptors, `fdt` can point to a larger, separately allocated table. The task
[`kthreadd`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L725) shares `init_files`
with kernel threads through
[`CLONE_FILES`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kthread.c#L413). The
pointer in `init_files` retains its initial value unless a thread that shares the table expands
it (see the [symbol page](../../no-kallsyms/symbols/init_files.md)).

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart LR
    subgraph IF["init_files (struct files_struct)"]
        direction TB
        RW["resize_wait: self-pointing list, ignored"]
        FDT["fdt"]
        subgraph TAB["fdtab (struct fdtable)"]
            direction TB
            MAX["max_fds = NR_OPEN_DEFAULT"]
            FD["fd"]
        end
        ARR["fd_array[NR_OPEN_DEFAULT]"]
    end
    FDT -- "&init_files.fdtab" --> TAB
    FD -- "&init_files.fd_array[0]" --> ARR
```

## How Pakunoda finds it

The entry in `rules.ANCHOR_RULES` is
`AnchorRule("files_struct", "fdt", "init_files", "interior", ("init_files",))`. The `interior`
rule has no release limits (see [anchor rules](../reference/anchor-rules.md)). A single call to
`_resolve_files_interiors` determines the offsets of `fdt`, `fdtab`, `fdtable.fd` and
`fd_array`. The [leg A page](../leg-a-anchors.md#resolving-init_files) describes the complete
procedure.

1. Starting at `init_files`, `_scan_window` reads pointer-sized words up to the next symbol in
   the table or `WINDOW_CAP` (16 KiB). It applies `arch.mask_pointer` to non-NULL pointers.
2. The function `_interior_targets` retains words that point strictly inside this window. It
   excludes both words of a `list_head` that points to itself, e.g. the list head in the
   `resize_wait` wait queue.
3. For each remaining pointer, examine the word one pointer width after its target. If this word
   also points inside the window, the first pointer is a candidate for `fdt`.
4. A single candidate identifies `files_struct.fdt`. The claim has tier `EXACT`, the width of
   one pointer and the evidence `init_files+0x… == &init_files+0x…`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A{init_files placed?} -->|no| X[declined]
    A -->|yes| B(read its window, at most 16 KiB)
    B --> C(keep interior words, self-lists aside)
    C --> D(keep those whose target + 1 word is interior)
    D --> E{one candidate?}
    E -->|no| X
    E -->|yes| F[fdt = that word, EXACT]
```

The model for [Leg B](../leg-b-code-offsets.md) contains one x86_64 function and one aarch64
function that access `files_struct.fdt` (see
[accessor members](../reference/accessor-members.md)). A claim requires two functions on the
same architecture to agree. Thus, only the anchor can supply this offset.

## Details

All four members share the procedure described under
[`interior` rules](../leg-a-anchors.md#kind-interior) and
[how far the scan reads](../leg-a-anchors.md#anchor-window). In the following three steps, the
solver identifies `fdt`. From this result, it can determine the other three offsets.

### The `init_files` window

**What is read.** The function
[`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)
reads the [instance window](../../reference/glossary.md#instance-window) of
[`init_files`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L454) in aligned,
pointer-sized words. The window ends at the next indexed symbol or after
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB), whichever comes first.
For each readable word, the reader applies `canonical_pointer`. An unreadable word ends the
scan.

The base address comes from kallsyms or, on a text-only table, from rule E′ (see the
[`init_files` symbol page](../../no-kallsyms/symbols/init_files.md#details)).

**The check.** For `init_files`,
[`_solve_instance`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L279-L285)
calls `_resolve_files_interiors` once. It then skips the individual `interior` rules in
[`rules.py#L244-L247`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L244-L247).
If neither kallsyms nor the derivation supplies an address, the solver reports *"init_files: not
in kallsyms"* and skips the entire procedure.

**Why this value.** The shared upper bound accommodates a complete `task_struct`. A
`files_struct` is considerably smaller. On x86_64, for example, the 64 pointers in `fd_array`
occupy 512 bytes.

The function
[`window_length`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py#L74)
uses the next symbol in the index. On a text-only kernel, this index contains text symbols and,
since v6.10, the
[`__start_`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L215) and
`__stop_` section markers. It also contains symbols supplied or derived earlier in the run.

For a derived `init_files`, the window can extend to the full 16 KiB and include other static
objects. If their contents produce additional candidates, the solver lists the offsets and
withholds all four members.

![A full table limits the window to the next kallsyms symbol. With a text-only table, the 16 KiB window can extend beyond the structure.](../../assets/diagrams/anchor-window-bound.svg)

**Pinned by.**
[`test_a_word_past_an_unreadable_gap_is_outside_the_window`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L690)
checks the effect of an unreadable word in `init_cred`. The test
[`test_instance_window_equals_the_window_the_solver_reads`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L844)
compares the two window calculations for `init_task`.

### Interior words, self-lists aside

**What is read.** The solver compares each word with the address range of the window.

**The check.** For a word that satisfies `base < word < base + length`
([`Window.contains`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L137)),
[`_interior_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L796)
maps the offset of the word to the target offset `word - base`.

Both words of a self-referential [list head](../../reference/glossary.md#list-head) are
excluded. For this purpose,
[`_in_self_list`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L777)
tests for a `list_head` at the current offset and one pointer width before it. In either case,
`next` and `prev` must both contain the address of the list head.

**Why this value.** Since v5.1, the initialiser has set up
[`resize_wait`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L465) as a wait queue
whose list head points to itself (see
[`resize_wait`](https://elixir.bootlin.com/linux/v5.1/source/fs/file.c#L460) in v5.1). The
`next` pointer refers to its own address. One pointer width later, `prev` refers to the same
address. Without the exclusion, both words would qualify as candidates.

In v3.10,
[`struct files_struct`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/fdtable.h#L45)
had no such member. The kernel added
[`resize_wait`](https://elixir.bootlin.com/linux/v4.2/source/include/linux/fdtable.h#L51) in
v4.2, but the field remained zero in `init_files` before v5.1. For example, the v5.0 initialiser
of [`init_files`](https://elixir.bootlin.com/linux/v5.0/source/fs/file.c#L449) omits it. The
lower bound excludes the base address itself because no member of `init_files` points to the
start of the object.

**Pinned by.** In
[`test_init_files_interior_chain`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L549),
the list head in `resize_wait` at `+0x8` points to itself. The test confirms that the solver
still identifies `fdt` at `+0x18`.

### The one word whose target is followed by an interior word

**What is read.** The solver uses the pointers and target offsets from the preceding step. The
kernel declares
[`fdt`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L46) as a
`struct fdtable *` immediately before the embedded
[`fdtab`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L47). In
v2.6.26, the declaration of
[`fdt`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/fdtable.h#L46) already had
this form. The initialiser set
[`fdt`](https://elixir.bootlin.com/linux/v2.6.26/source/fs/file.c#L416) to `&init_files.fdtab`,
as it does for [`fdt`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L456) in v6.12.

**The check.** For a pointer to qualify,
[`_resolve_files_interiors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L782)
requires another interior pointer at `target + pointer_size`. Exactly one candidate must remain.
The function
[`_files_claims`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L805)
then assigns `files_struct.fdt` to its offset. The claim has tier `EXACT`, spans one pointer and
gives the evidence `init_files+<fdt> == &init_files+<fdtab>`.

For zero or several candidates, the solver reports *"files_struct.{fdt,fdtab}: expected 1
interior pointer whose pointee holds an interior pointer, found N (+…, +…)"*
([`FILES_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L89)).
It withholds all four members.

**Why this value.** The first member of
[`struct fdtable`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L26) is
the 32-bit
[`max_fds`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L27).
Alignment places the pointer
[`fd`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L28) one pointer
width from the start of the table. The initialiser points it back into `init_files`. Thus, `fdt`
normally provides the only candidate with a second interior pointer at the required position.
The following table explains how other values affect this check.

| Decoy | Its target, and the word after it |
|---|---|
| `fdtab.fd` | The target is `fd_array[0]`. The next entry, `fd_array[1]`, is NULL or points to a `struct file` outside `init_files`. |
| `close_on_exec`, `open_fds` | Each points to a one-word bitmap. The next word is another bitmap or `fd_array[0]`. |
| `full_fds_bits` (since v4.4, see [`full_fds_bits`](https://elixir.bootlin.com/linux/v4.4/source/include/linux/fdtable.h#L29)) | The word after its bitmap is `fd_array[0]`. |
| `resize_wait` (self-referential since v5.1) | The preceding step excludes the list head. |
| `fdt` pointing to a separately allocated table | The target lies outside the window. Without a candidate, the solver refuses the assignment. |
| Static objects following a derived `init_files` | Another pair that satisfies the rule makes the result ambiguous. The solver rejects both candidates. |

![Of the five interior pointers in init_files, only fdt points to a location followed by another interior pointer. The solver excludes the wait queue's list head.](../../assets/diagrams/anchor-init-files-interiors.svg)

**Worked example.** In the synthetic x86_64 kernel of the unit tests
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)),
the list head in `resize_wait` points to itself. The solver excludes its two words at `+0x8` and
`+0x10`. Four interior pointers remain. The pointer at `+0x18` refers to `+0x20`, and the one at
`+0x28` refers to `+0x50`. The bitmap pointers at `+0x30` and `+0x38` refer to `+0xa0` and
`+0xa8`, respectively.

Only the first target has an interior pointer one word later, at `+0x28`. The result is an
8-byte `EXACT` claim for `fdt` at `+0x18`. When the test adds a pointer at `+0xf0` that also
refers to `+0x20`, the solver reports *"found 2 (+0x18, +0xf0)"*.

**Pinned by.**
[`test_init_files_interior_chain`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L549)
checks the offset and the `EXACT` tier. No test asserts the width or evidence for `fdt`. The
tests
[`test_files_refuses_without_an_interior_chain`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L759)
and
[`test_files_refuses_two_interior_chains`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L767)
cover missing and ambiguous candidates. For 4-byte pointers, see
[`test_32_bit_pointers_scale_every_rule`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L584).

## Why the answer is unique

The embedded `fdtab` starts with `max_fds`, followed by `fd`. Since `fd` points to `fd_array`,
the pointer `fdt` satisfies the two conditions. The next entry after `fd_array[0]`, however, is
either NULL or a pointer to an open file.

The bitmap pointers refer to words followed by another bitmap or by `fd_array[0]`. Before v4.4,
the table had two such pointers (see
[`struct fdtable`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/fdtable.h#L24) in
v3.10). From v4.4 onwards, it has three. If several pointers satisfy the conditions, the solver
makes no assignment.

A text-only kallsyms table (`CONFIG_KALLSYMS_ALL=n`) lacks `init_files`. To derive its base,
rule E′ (`derived.derive_init_files`) imposes additional conditions. The function
`_fdtab_offset` checks offsets through `FDT_REACH` (64 bytes) for a pointer to the next word. At
this address, the 32-bit `max_fds` must equal `8 * pointer_size`. The target of `fd` must lie
strictly after `fdt` and less than `FD_ARRAY_REACH` (2,048 bytes) beyond it.

The anchor procedure then uses the derived base. It checks neither adjacency nor the value of
`max_fds`.

### When it declines

- *"files_struct.{fdt,fdtab}: expected 1 interior pointer whose pointee holds an interior
  pointer, found N (…)"* The solver found no unique candidate. It lists the offsets and
  withholds all four members.
- *"init_files: not in kallsyms"* The solver cannot obtain the address from the table or derive
  it, so it skips the search.
- *"init_files: not in kallsyms and expected 1 in-image pointer in init_task whose pointee holds
  the fdt -> fdtab signature (…)"* Rule E′ found no unique candidate.

The run records each refusal under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`derived.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
- [`test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py)
