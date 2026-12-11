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

# `files_struct.fd_array`

The array of open-file pointers embedded in every `files_struct`, which the embedded table's `fd`
points at until the task outgrows it. Pakunoda pins its offset as the place `init_files.fdtab.fd`
points to.

`core/vol3_contract.py` lists `files_struct.fd_array` for `linux.lsof.Lsof`.

## At a glance

| | |
|---|---|
| Kernel object | [`fd_array`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L56) in [`struct files_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L38) |
| Used when | no BTF; leg A anchors on `init_files`, named by kallsyms or derived by rule E′ |
| Architectures | x86_64, aarch64 and x86_32; the claim is an offset only and carries no width |
| Kernel versions | every kernel the leg runs on; the rule has no `since` or `until` |
| Tier | ORDINAL |
| Emitted to the ISF | run metadata only |
| Pakunoda function | `recovery.layout.anchors._resolve_files_interiors` |

The claim is **run metadata only**: it is recorded under `layout_types` in the run metadata, but
the emitter writes only `task_struct`, `cred` and name-only stubs, so the ISF `files_struct` carries
no `fd_array` member. See [what reaches the ISF](../index.md#what-reaches-the-isf).

## What it is in the kernel

[`fd_array`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L56) holds
[`NR_OPEN_DEFAULT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L24)
(`BITS_PER_LONG`) `struct file` pointers and is the last member of `files_struct`. The
[`init_files`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L454) initialiser points
[`fdtab.fd`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L459) at
`&init_files.fd_array[0]`. ([symbol page](../../no-kallsyms/symbols/init_files.md))

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart LR
    subgraph IF["init_files (struct files_struct)"]
        direction TB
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

The rule is `AnchorRule("files_struct", "fd_array", "init_files", "interior", ("init_files",))` in
`rules.ANCHOR_RULES`: kind `interior`, no version window
([anchor rules](../reference/anchor-rules.md)). It is settled by the same pass as
[`files_struct.fdt`](files_struct.fdt.md); the
[leg A page](../leg-a-anchors.md#resolving-init_files) explains it in full.

1. `_scan_window` reads `init_files` up to the next symbol in the run's symbol table, at most 16 KiB.
2. `_interior_targets` maps every word pointing strictly inside the window to its pointee offset,
   leaving out self-pointing `list_head` words.
3. The one interior word whose pointee is followed, one pointer on, by another interior word is
   `fdt`; its pointee is `fdtab`.
4. The interior word one pointer past `fdtab` is taken as `fdtab.fd`. The offset it points to is
   `files_struct.fd_array`, an `ORDINAL` claim with no width, with the evidence
   `init_files+0x… == &init_files+0x… (first pointer of fdtab)`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A{init_files placed?} -->|no| X[declined]
    A -->|yes| B(collect interior words, self-lists aside)
    B --> C{one fdt candidate?}
    C -->|no| X
    C -->|yes| D(fdtab = the target of fdt)
    D --> E[fd_array = target of fdtab + 1 pointer, ORDINAL]
```

Leg B does not claim `files_struct.fd_array`: the bundled accessor model names no function that
reads it ([accessor members](../reference/accessor-members.md)).

## Details

The window, the interior words and the candidate test are the steps that place
[`files_struct.fdt`](files_struct.fdt.md#details), and `fdtab` is the target of `fdt`
([`files_struct.fdtab`](files_struct.fdtab.md#details)). The leg A page describes the resolver
under [`interior` rules](../leg-a-anchors.md#kind-interior). This section covers the last step.

### Placing `init_files`, `fdt` and `fdtab`

**What is read.** The `init_files` window, at most
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB), and its interior words
([`_interior_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L796)).
`init_files` is named by kallsyms or derived by
[rule E′](../../no-kallsyms/symbols/init_files.md#details).

**The check.** Exactly one interior word must have an interior word one pointer past its target
([`_resolve_files_interiors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L782));
that word is `fdt` and its target `fdtab`. Without a unique candidate the resolver refuses
*"files_struct.{fdt,fdtab}: expected 1 interior pointer whose pointee holds an interior pointer,
found N (…)"* and `fd_array` is dropped with the rest; the decoys are on the
[`fdt` page](files_struct.fdt.md#the-one-word-whose-target-is-followed-by-an-interior-word).

**Pinned by.** [`test_files_refuses_without_an_interior_chain`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L759),
which finds no `files_struct` or `fdtable` claim, and
[`test_files_refuses_two_interior_chains`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L767)
(shown on `fdt`).

### `fd_array` is the target of `fdtab`'s first pointer

**What is read.** No new memory: the target offset of the interior word at `fdtab + pointer_size`,
the word the [`fdtable.fd`](fdtable.fd.md#details) page names. The member is
[`fd_array`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L56),
`NR_OPEN_DEFAULT` (`BITS_PER_LONG`) `struct file` pointers and the last member of `files_struct`,
as it was in v2.6.26 ([`fd_array`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/fdtable.h#L55)).
The initialiser writes [`fd`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L459)
`= &init_files.fd_array[0]`. Its offset has changed: v4.2 added `resize_in_progress` and
[`resize_wait`](https://elixir.bootlin.com/linux/v4.2/source/include/linux/fdtable.h#L51) before
`fdt`, and v4.4 added
[`full_fds_bits_init`](https://elixir.bootlin.com/linux/v4.4/source/include/linux/fdtable.h#L63)
before `fd_array`. On x86_64 it moved from +0x58 in v3.10 to +0xa0 from v4.4; its place in the
chain did not change.

**The check.** `fd_array` is `interior[fdtab + pointer_size]`, an `ORDINAL` claim with no width and
the same evidence as `fdtable.fd`
([`_files_claims`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L816-L818)).
The word is already known to be interior, because the candidate test required it. The resolver sets
no bound on how far past `fdtab` the target can lie; rule E′ does, with
[`FD_ARRAY_REACH`](../../reference/thresholds.md#derived-fd-array-reach) (2 KiB past `fdt`), but
only when it derives the base.

**Why this value.** No threshold applies here. The claim is `ORDINAL` because the word it reads is
taken to be `fd` by declaration order (`max_fds`, then `fd`), not by a matched value; `fd` and
`fd_array` form one [ordinal set](../../reference/glossary.md#ordinal-set)
([ordinal sets](../leg-a-anchors.md#ordinal-sets)). It carries no width because the array length,
`BITS_PER_LONG`, is not read from memory.

![init_files' words: the fd word at +0x30 points at fd_array at +0xa0, after the cache-line-aligned lock and the three one-word bitmaps](../../assets/diagrams/anchor-init-files-interiors.svg)

**Worked example.** In the synthetic x86_64 kernel of the unit tests
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)),
`fdtab` is +0x20 and the word at +0x28 holds `&init_files+0x50`, so `files_struct.fd_array` is +0x50,
`ORDINAL`. In the figure's illustrative v6.12 layout it is +0xa0.

**Pinned by.** [`test_init_files_interior_chain`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L549)
(the offset only; no test asserts the `ORDINAL` tier of `fd_array`).

## Why the answer is unique

The offset is read from one word, the first pointer of the uniquely placed `fdtab`. It is
`ORDINAL`, not `EXACT`, because that word is taken to be `fd` from declaration order
(`max_fds`, then `fd`), not from a matched value. Its interior-ness is part of the candidate test
that placed `fdt`.

On a text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`) `init_files` has no name. Rule E′,
`derived.derive_init_files`, places it from the same structure and additionally requires `fd` to
land less than `FD_ARRAY_REACH` (2048) bytes past `fdt`. The resolver then runs on that derived
base.

### When it declines

- *"files_struct.{fdt,fdtab}: expected 1 interior pointer whose pointee holds an interior
  pointer, found N (…)"*: none or several candidates; all four `init_files` members are dropped.
- *"init_files: not in kallsyms"*: no address, named or derived.
- *"init_files: not in kallsyms and expected 1 in-image pointer in init_task whose pointee holds
  the fdt -> fdtab signature (…)"*: rule E′ found no unique candidate.
- *"files_struct.{fd_array}: withheld -- declaration order contradicted"*: the `task_struct` order
  witness fired and every `ORDINAL` claim is withheld.

Every refusal is recorded under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`derived.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
- [`test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py)
