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

The pointer from a task's open-file table to its current descriptor table (`struct fdtable`).
Pakunoda pins its offset from the one word of `init_files` that points back into `init_files` at
a spot followed by a second such pointer.

`core/vol3_contract.py` lists `files_struct.fdt` for `linux.lsof.Lsof`.

## At a glance

| | |
|---|---|
| Kernel object | [`fdt`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L46) in [`struct files_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L38) |
| Used when | no BTF; leg A anchors on `init_files`, named by kallsyms or derived by rule E′ |
| Architectures | x86_64, aarch64 and x86_32; one pointer, 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | every kernel the leg runs on; the rule has no `since` or `until` |
| Tier | EXACT |
| Emitted to the ISF | run metadata only |
| Pakunoda function | `recovery.layout.anchors._resolve_files_interiors` |

The claim is **run metadata only**: it is recorded under `layout_types` in the run metadata, but
the emitter writes only `task_struct`, `cred` and name-only stubs, so the ISF `files_struct` carries
no `fdt` member. See [what reaches the ISF](../index.md#what-reaches-the-isf).

## What it is in the kernel

[`init_files`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L454) is the static
`files_struct` of the boot task. Its initialiser sets
[`fdt`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L456) to `&init_files.fdtab`, the
table embedded right after it, and inside that table sets
[`fd`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L459) to `&init_files.fd_array[0]`.
At run time `fdt` moves to a larger, separately allocated table once a task outgrows
[`NR_OPEN_DEFAULT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L24)
descriptors. `init_files` keeps the static value unless a kernel thread outgrows it:
[`kthreadd`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L725) and every kernel
thread share it through [`CLONE_FILES`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kthread.c#L413).
([symbol page](../../no-kallsyms/symbols/init_files.md))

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

The rule is `AnchorRule("files_struct", "fdt", "init_files", "interior", ("init_files",))` in
`rules.ANCHOR_RULES`: kind `interior`, no version window
([anchor rules](../reference/anchor-rules.md)). Interior rules are not counted one by one;
`_resolve_files_interiors` settles `fdt`, `fdtab`, `fdtable.fd` and `fd_array` together. The
[leg A page](../leg-a-anchors.md#resolving-init_files) explains the solver in full.

1. `_scan_window` reads `init_files` from its base to the next symbol in the run's symbol table, capped at
   `WINDOW_CAP` (16 KiB), and masks every word with `arch.mask_pointer`.
2. `_interior_targets` keeps each word that points strictly inside the window, except both words
   of a self-pointing `list_head` (the list head inside the wait queue `resize_wait` is one).
3. A candidate is an interior word whose pointee, one pointer further on, holds another interior
   word.
4. Exactly one candidate must survive. Its offset is `files_struct.fdt`, an `EXACT` claim of
   pointer width, with the evidence `init_files+0x… == &init_files+0x…`.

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

The accessor model of [Leg B](../leg-b-code-offsets.md) names 1 x86_64 and 1 aarch64 function
that reads `files_struct.fdt` ([accessor members](../reference/accessor-members.md)). Leg B claims
a member only when two functions agree, so one modelled function cannot claim it on either
architecture, and the anchor claim stands alone.

## Details

The three subsections follow the chart. The resolver is shared by all four `init_files` members;
the leg A page describes it once under [`interior` rules](../leg-a-anchors.md#kind-interior), with
the window under [how far the scan reads](../leg-a-anchors.md#anchor-window). This section covers
what is specific to `fdt`, the one member the resolver searches for. The other three are read off
the `fdt` hit.

### The `init_files` window

**What is read.** The [instance window](../../reference/glossary.md#instance-window) of
[`init_files`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L454): its pointer-aligned
words from the base to the next indexed symbol, at most
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB), each through
`canonical_pointer` ([`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)).
The base comes from kallsyms, or from rule E′ on a text-only table; the
[`init_files` symbol page](../../no-kallsyms/symbols/init_files.md#details) walks rule E′.

**The check.** [`_solve_instance`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L279-L285)
calls `_resolve_files_interiors` once for the `init_files` window and then skips every rule of kind
`interior`, so the four rules at
[`rules.py#L244-L247`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L244-L247)
are never counted one by one. With no address, named or derived, the leg refuses
*"init_files: not in kallsyms"* and the resolver never runs.

**Why this value.** The cap is the leg's shared bound, sized for a whole `task_struct`; a
`files_struct` is far smaller (`fd_array` alone is 64 pointers, 512 bytes on x86_64). The
[`window_length`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py#L74)
stops at the next *indexed* symbol. On a text-only table the index holds text symbols and, from
v6.10, the [`__start_`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L215) and
`__stop_` section markers. It also holds names that an earlier step added, and the derived names.
A derived `init_files` can then get the full 16 KiB, which takes in the statics that follow it. Their words can pass the candidate test below, and the resolver refuses
with every candidate offset listed.

![Two address lines: with a full table the window stops at the next kallsyms symbol; with a text-only table it runs to the 16 KiB cap past the struct](../../assets/diagrams/anchor-window-bound.svg)

**Pinned by.** [`test_a_word_past_an_unreadable_gap_is_outside_the_window`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L690)
(shown on `init_cred`) and [`test_instance_window_equals_the_window_the_solver_reads`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L844)
(shown on `init_task`).

### Interior words, self-lists aside

**What is read.** Every word of the window, tested against the window's own address range.

**The check.** [`_interior_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L796)
keeps a word when `base < word < base + length`
([`Window.contains`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L137)),
and maps its offset to the target offset `word - base`. It drops both words of every
self-pointing [list head](../../reference/glossary.md#list-head)
([`_in_self_list`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L777)):
a word whose own offset, or the offset one pointer back, holds a `list_head` whose `next` and
`prev` both equal its own address.

**Why this value.** The exclusion is load-bearing. Since v5.1 the initialiser makes
[`resize_wait`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L465) a self-pointing wait
queue ([`resize_wait`](https://elixir.bootlin.com/linux/v5.1/source/fs/file.c#L460) in v5.1). Its
`next` word points at its own offset, and the `prev` word one pointer on points there too, so
without the exclusion both words would pass the candidate test. The member exists since v4.2
([`resize_wait`](https://elixir.bootlin.com/linux/v4.2/source/include/linux/fdtable.h#L51)), and
v3.10 has no such member at all
([`struct files_struct`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/fdtable.h#L45)).
Before v5.1 it stays zero in `init_files`: the v5.0
[`init_files`](https://elixir.bootlin.com/linux/v5.0/source/fs/file.c#L449) initialiser does not
set it.
A word equal to the base is not interior: nothing in `init_files` points at its own start.

**Pinned by.** [`test_init_files_interior_chain`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L549):
the synthetic `init_files` carries a self-pointing `resize_wait` at +0x8, and the test still finds
`fdt` at +0x18.

### The one word whose target is followed by an interior word

**What is read.** The interior words and their targets, from the previous step. The member is
[`fdt`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L46), a
`struct fdtable *` declared directly before the embedded
[`fdtab`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L47). The pair is
older than every kernel the leg runs on: v2.6.26 declares
[`fdt`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/fdtable.h#L46) the same way,
and its initialiser writes [`fdt`](https://elixir.bootlin.com/linux/v2.6.26/source/fs/file.c#L416)
`= &init_files.fdtab` as v6.12 does at
[`fdt`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L456).

**The check.** [`_resolve_files_interiors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L782)
keeps every interior word whose `target + pointer_size` is itself an interior word. Exactly one
must remain. It becomes `files_struct.fdt`, `EXACT`, one pointer wide, with the evidence
`init_files+<fdt> == &init_files+<fdtab>`
([`_files_claims`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L805)).
Zero or several give *"files_struct.{fdt,fdtab}: expected 1 interior pointer whose pointee holds
an interior pointer, found N (+…, +…)"*
([`FILES_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L89)),
and none of the four members is claimed. There is no tie-break.

**Why this value.** The discriminator comes from kernel source. Every
[`struct fdtable`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L26) opens
with the 32-bit [`max_fds`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L27),
so its pointer [`fd`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L28)
sits one pointer-aligned word in, and the initialiser points it back into `init_files`. `fdt` is
the one interior pointer whose target is followed by another. The decoys and what stops each:

| Decoy | Its target, and the word after it |
|---|---|
| `fdtab.fd` | `fd_array[0]`; `fd_array[1]` is NULL or a `struct file` outside `init_files` |
| `close_on_exec`, `open_fds` | their one-word bitmaps; the next word is another bitmap, or `fd_array[0]` |
| `full_fds_bits` (from v4.4, [`full_fds_bits`](https://elixir.bootlin.com/linux/v4.4/source/include/linux/fdtable.h#L29)) | its bitmap; the next word is `fd_array[0]` |
| `resize_wait` (from v5.1) | itself; excluded in the previous step |
| an `fdt` moved to an allocated table | outside the window: no candidate, so the resolver refuses |
| words of the statics after a derived `init_files` | any pair of words linked inside the window is a second candidate, and the resolver refuses |

![init_files' words: five interior pointers, of which only fdt's target is followed by another interior pointer; the wait-queue list head is excluded](../../assets/diagrams/anchor-init-files-interiors.svg)

**Worked example.** The synthetic x86_64 kernel of the unit tests
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py))
lays `init_files` out as `resize_wait` +0x8 (self-pointing), `fdt` +0x18 → +0x20, `fd` +0x28 →
+0x50, and two bitmap pointers +0x30 → +0xa0 and +0x38 → +0xa8. The self-list words at +0x8 and
+0x10 are dropped. Of the other four, only +0x18 has an interior word one pointer past its target
(+0x28), so `fdt` is +0x18, 8 bytes, `EXACT`. When the test adds a word at +0xf0 that also points at
+0x20, the resolver refuses with *"found 2 (+0x18, +0xf0)"*.

**Pinned by.** [`test_init_files_interior_chain`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L549)
(the offset and `EXACT`; no test asserts the width or the evidence),
[`test_files_refuses_without_an_interior_chain`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L759),
[`test_files_refuses_two_interior_chains`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L767)
and, for 4-byte pointers, [`test_32_bit_pointers_scale_every_rule`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L584).

## Why the answer is unique

Only `fdt` points at a member that is itself followed by a pointer into the same object:
`fdtab` opens with `max_fds` and then `fd`, which points at `fd_array`. The other interior words
of `init_files` fail the test: `fd` points at `fd_array[0]`, whose neighbour `fd_array[1]` is an
open file or NULL, and the bitmap pointers of `fdtab` (two before 4.4, as in the v3.10
[`struct fdtable`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/fdtable.h#L24),
three from 4.4) point at
bitmap words whose neighbours are bitmap words or `fd_array[0]`. The rule demands one candidate and takes no
tie-break.

On a text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`) `init_files` has no name. Rule E′,
`derived.derive_init_files`, then places it from the same structure with stricter checks:
`_fdtab_offset` wants a word at an offset of at most `FDT_REACH` (64) bytes that points at the
very next word, a 32-bit `max_fds` equal to `8 * pointer_size`, and an `fd` less than `FD_ARRAY_REACH`
(2048) bytes past `fdt`. The resolver then runs on that derived base. It checks neither
adjacency nor `max_fds` itself.

### When it declines

- *"files_struct.{fdt,fdtab}: expected 1 interior pointer whose pointee holds an interior
  pointer, found N (…)"*: none or several candidates. The candidate offsets are listed. All four
  `init_files` members are dropped.
- *"init_files: not in kallsyms"*: no address, named or derived, so the resolver never runs.
- *"init_files: not in kallsyms and expected 1 in-image pointer in init_task whose pointee holds
  the fdt -> fdtab signature (…)"*: rule E′ found no unique candidate.

Every refusal is recorded under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`derived.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
- [`test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py)
