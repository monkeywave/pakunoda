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
descriptors; `init_files` keeps the static value.
([symbol page](../../no-kallsyms/symbols/init_files.md))

```mermaid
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

1. `_scan_window` reads `init_files` from its base to the next kallsyms symbol, capped at
   `WINDOW_CAP` (16 KiB), and masks every word with `arch.mask_pointer`.
2. `_interior_targets` keeps each word that points strictly inside the window, except both words
   of a self-pointing `list_head` (the wait-queue head `resize_wait` is one).
3. A candidate is an interior word whose pointee, one pointer further on, holds another interior
   word.
4. Exactly one candidate must survive. Its offset is `files_struct.fdt`, an `EXACT` claim of
   pointer width, with the evidence `init_files+0x… == &init_files+0x…`.

```mermaid
flowchart TD
    A{init_files placed?} -->|no| R1[refused: init_files not in kallsyms]
    A -->|yes| B[read init_files up to the next symbol, at most 16 KiB]
    B --> C[keep words pointing inside it, self-lists aside]
    C --> D[keep those whose pointee + 1 pointer is interior too]
    D --> E{exactly 1?}
    E -->|no| R2[refused: expected 1 interior pointer, found n]
    E -->|yes| F[fdt at the word, EXACT]
```

The accessor model of [Leg B](../leg-b-code-offsets.md) names 1 x86_64 and 1 aarch64 function
that reads `files_struct.fdt` ([accessor members](../reference/accessor-members.md)). Leg B claims
a member only when two functions agree, so one modelled function cannot claim it on either
architecture, and the anchor claim stands alone.

## Why the answer is unique

Only `fdt` points at a member that is itself followed by a pointer into the same object:
`fdtab` opens with `max_fds` and then `fd`, which points at `fd_array`. The other interior words
of `init_files` fail the test: `fd` points at `fd_array[0]`, whose neighbour `fd_array[1]` is an
open file or NULL, and the three bitmap pointers of `fdtab` point at bitmap words whose neighbours
are bitmap words or `fd_array[0]`. The rule demands one candidate and takes no
tie-break.

On a text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`) `init_files` has no name. Rule E′,
`derived.derive_init_files`, then places it from the same structure with stricter checks:
`_fdtab_offset` wants, within the first `FDT_REACH` (64) bytes, a word pointing at the very next
word, a 32-bit `max_fds` equal to `8 * pointer_size`, and an `fd` less than `FD_ARRAY_REACH`
(2048) bytes past `fdt`. The resolver then runs on that derived base. It checks neither
adjacency nor `max_fds` itself.

### When it declines

- *"files_struct.{fdt,fdtab}: expected 1 interior pointer whose pointee holds an interior
  pointer, found N (…)"*: none or several candidates. The candidate offsets are listed. All four
  `init_files` members are dropped.
- *"init_files: not in kallsyms"*: no address, named or derived, so the resolver never runs.
- *"init_files: not in kallsyms and expected 1 in-image pointer in init_task whose pointee holds
  the fdt -> fdtab signature (…)"*: rule E′ found no unique candidate on a text-only table.

Every refusal is recorded under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`derived.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
- [`test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py)
