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

1. `_scan_window` reads `init_files` up to the next kallsyms symbol, at most 16 KiB.
2. `_interior_targets` maps every word pointing strictly inside the window to its pointee offset,
   leaving out self-pointing `list_head` words.
3. A candidate `fdt` is an interior word whose pointee `fdtab` has another interior word one
   pointer further on. Exactly one must survive.
4. That second word is `fdtable.fd`. The claim is `ORDINAL`, at offset `pointer_size` inside
   `fdtable` and of pointer width, with the evidence
   `init_files+0x… == &init_files+0x… (first pointer of fdtab)`.

```mermaid
flowchart TD
    A{init_files placed?} -->|no| R1[refused: init_files not in kallsyms]
    A -->|yes| B[collect interior pointers in init_files]
    B --> C{exactly 1 whose pointee + 1 pointer is interior?}
    C -->|no| R2[refused: expected 1 interior pointer, found n]
    C -->|yes| D[fdtable.fd at offset pointer_size, ORDINAL]
```

Leg B does not claim `fdtable.fd`: the bundled accessor model names no `fdtable` member
([accessor members](../reference/accessor-members.md)).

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

Every refusal is recorded under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`derived.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
- [`test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py)
