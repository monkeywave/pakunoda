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

# `fdtable.fd`

The descriptor table's pointer to its array of open-file pointers. Pakunoda places it one
pointer into the `fdtable` embedded in `init_files`, the word that points at `fd_array`.

`core/vol3_contract.py` lists `fdtable.fd` for `linux.lsof.Lsof`.

## At a glance

| | |
|---|---|
| Kernel object | [`fd`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L28) in [`struct fdtable`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L26) |
| Used when | no BTF; leg A anchors on `init_files`, named by kallsyms or derived by rule E′ |
| Architectures | x86_64, aarch64 and x86_32; one pointer, so offset and width are 8 on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | every kernel the leg runs on; the rule has no `since` or `until` |
| Tier | ORDINAL |
| Emitted to the ISF | run metadata only |
| Pakunoda function | `recovery.layout.anchors._resolve_files_interiors` |

The claim is **run metadata only**: it is recorded under `layout_types` in the run metadata, but
the emitter writes only `task_struct`, `cred` and name-only stubs, so the ISF carries no
`fdtable` type with this member. See [what reaches the ISF](../index.md#what-reaches-the-isf).

## What it is in the kernel

[`struct fdtable`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L26)
opens with [`max_fds`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L27),
an `unsigned int`, followed by [`fd`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L28).
Pointer alignment puts `fd` at one pointer width. In
[`init_files`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L454) the embedded table
gets [`max_fds`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L458) =
[`NR_OPEN_DEFAULT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L24) and
[`fd`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L459) = `&init_files.fd_array[0]`.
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
        FDT["fdt"]
        subgraph TAB["fdtab (struct fdtable)"]
            direction TB
            MAX["+0: max_fds = NR_OPEN_DEFAULT"]
            FD["+1 pointer: fd"]
        end
        ARR["fd_array[NR_OPEN_DEFAULT]"]
    end
    FDT -- "&init_files.fdtab" --> TAB
    FD -- "&init_files.fd_array[0]" --> ARR
```

## How Pakunoda finds it

The rule is `AnchorRule("fdtable", "fd", "init_files", "interior", ("init_files",))` in
`rules.ANCHOR_RULES`: kind `interior`, no version window
([anchor rules](../reference/anchor-rules.md)). It is settled by the same pass as
[`files_struct.fdt`](files_struct.fdt.md); the
[leg A page](../leg-a-anchors.md#resolving-init_files) explains it in full.

1. `_scan_window` reads `init_files` up to the next symbol in the run's symbol table, at most 16 KiB.
2. `_interior_targets` maps every word pointing strictly inside the window to its pointee offset,
   leaving out self-pointing `list_head` words.
3. A candidate `fdt` is an interior word whose pointee `fdtab` has another interior word one
   pointer further on. Exactly one must survive.
4. That second word is `fdtable.fd`. The claim is `ORDINAL`, at offset `pointer_size` inside
   `fdtable` and of pointer width, with the evidence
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
    C -->|yes| D[fdtable.fd at one pointer, ORDINAL]
```

Leg B does not claim `fdtable.fd`: the bundled accessor model names no `fdtable` member
([accessor members](../reference/accessor-members.md)).

## Details

The window, the interior words and the candidate test are the steps that place
[`files_struct.fdt`](files_struct.fdt.md#details); the leg A page describes the resolver under
[`interior` rules](../leg-a-anchors.md#kind-interior). This section covers what is specific to
`fdtable.fd`: an offset that is assigned, not searched for.

### Placing `init_files` and its one `fdt` candidate

**What is read.** The `init_files` window, at most
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB), and its interior words
([`_interior_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L796)).
`init_files` is named by kallsyms or derived by
[rule E′](../../no-kallsyms/symbols/init_files.md#details).

**The check.** Exactly one interior word must have an interior word one pointer past its target
([`_resolve_files_interiors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L782)).
That second word is the one this page names. Without a unique candidate the resolver refuses
*"files_struct.{fdt,fdtab}: expected 1 interior pointer whose pointee holds an interior pointer,
found N (…)"* and `fdtable.fd` is dropped with the rest; the decoys are on the
[`fdt` page](files_struct.fdt.md#the-one-word-whose-target-is-followed-by-an-interior-word).

**Pinned by.** [`test_files_refuses_without_an_interior_chain`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L759).

### `fd` is the word one pointer into `fdtab`

**What is read.** No new memory. The member is
[`fd`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L28), declared right
after the `unsigned int` [`max_fds`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L27)
as the first pointer of [`struct fdtable`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L26).
The pair has opened the struct in that order since before every kernel the leg runs on
([`max_fds`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/fdtable.h#L30),
[`fd`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/fdtable.h#L31) in v2.6.26; the
`__rcu` annotation came later and does not change the layout). In `init_files` the initialiser
writes [`fd`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L459)
`= &init_files.fd_array[0]`.

**The check.** [`_files_claims`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L815)
claims `fdtable.fd` at offset `pointer_size` and width `pointer_size`, `ORDINAL`, with the evidence
`init_files+<fdtab + pointer_size> == &init_files+<fd_array> (first pointer of fdtab)`. The offset
does not depend on the image; the candidate test only required that word to be interior.

**Why this value.** Kernel source, not a threshold. A 4-byte `max_fds` followed by a pointer puts
the pointer at the next pointer-aligned offset: 8 on x86_64 and aarch64 (4 bytes of padding),
4 on x86_32. The claim is `ORDINAL`, a member of the `fd`/`fd_array` [ordinal set](../../reference/glossary.md#ordinal-set):
nothing in memory says that this word, rather than a later pointer of `fdtab`, is `fd`; only
declaration order does ([ordinal sets](../leg-a-anchors.md#ordinal-sets)). Like every `ORDINAL`
claim, it is withheld when the [order witness](../../reference/glossary.md#order-witness) finds the
`EXACT` `task_struct` pins out of declaration order
([`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)).

![init_files' words: fdtab at +0x28 opens with max_fds = 64, and the word at +0x30, one pointer in, is fd pointing at fd_array](../../assets/diagrams/anchor-init-files-interiors.svg)

**Worked example.** In the synthetic x86_64 kernel of the unit tests
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)),
`fdtab` is +0x20 and the word at +0x28 holds `&init_files+0x50`. The claim is `fdtable.fd` at 8,
8 bytes, `ORDINAL`, with the evidence `init_files+0x28 == &init_files+0x50 (first pointer of fdtab)`.
With 4-byte pointers the same layout gives offset 4.

**Pinned by.** [`test_init_files_interior_chain`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L549)
(offset 8, `ORDINAL`) and [`test_32_bit_pointers_scale_every_rule`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L584)
(offset 4).

## Why the answer is unique

The offset is not searched for. It is fixed at one pointer width, the slot after `max_fds` in
declaration order, and the candidate test that places `fdt` requires that slot to hold an
interior pointer. That is why the tier is `ORDINAL`. The unit tests confirm offset 8 with 8-byte
pointers and 4 with 4-byte pointers.

On a text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`) `init_files` has no name. Rule E′,
`derived.derive_init_files`, places it by checking this layout more strictly: `fdt` points at the
very next word, the 32-bit `max_fds` there equals `8 * pointer_size`, and the next pointer, `fd`,
lands less than 2048 bytes past `fdt`. The anchor resolver itself never reads `max_fds`.

### When it declines

- *"files_struct.{fdt,fdtab}: expected 1 interior pointer whose pointee holds an interior
  pointer, found N (…)"*: none or several candidates; all four `init_files` members are dropped.
- *"init_files: not in kallsyms"*: no address, named or derived.
- *"init_files: not in kallsyms and expected 1 in-image pointer in init_task whose pointee holds
  the fdt -> fdtab signature (…)"*: rule E′ found no unique candidate.
- *"fdtable.{fd}: withheld -- declaration order contradicted"*: the `task_struct` order witness
  fired and every `ORDINAL` claim is withheld.

Every refusal is recorded under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`derived.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
- [`test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py)
