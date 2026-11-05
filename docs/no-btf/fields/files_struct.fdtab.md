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

# `files_struct.fdtab`

The descriptor table (`struct fdtable`) embedded in every `files_struct`, used until the task
needs a bigger one. Pakunoda pins its offset as the place `init_files.fdt` points to.

## At a glance

| | |
|---|---|
| Kernel object | [`fdtab`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L47) in [`struct files_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L38) |
| Used when | no BTF; leg A anchors on `init_files`, named by kallsyms or derived by rule E′ |
| Architectures | x86_64, aarch64 and x86_32; the claim is an offset only and carries no width |
| Kernel versions | every kernel the leg runs on; the rule has no `since` or `until` |
| Tier | EXACT |
| Emitted to the ISF | run metadata only |
| Pakunoda function | `recovery.layout.anchors._resolve_files_interiors` |

The claim is **run metadata only**: it is recorded under `layout_types` in the run metadata, but
the emitter writes only `task_struct`, `cred` and name-only stubs, so the ISF `files_struct` carries
no `fdtab` member. See [what reaches the ISF](../index.md#what-reaches-the-isf).

## What it is in the kernel

[`fdtab`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L47) is declared
right after the pointer [`fdt`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L46).
In [`init_files`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L454) the initialiser
fills [`fdtab`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L457) with
[`max_fds`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L458) =
[`NR_OPEN_DEFAULT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L24)
and [`fd`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L459) =
`&init_files.fd_array[0]`, and points
[`fdt`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L456) at it.
([symbol page](../../no-kallsyms/symbols/init_files.md))

```mermaid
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

The rule is `AnchorRule("files_struct", "fdtab", "init_files", "interior", ("init_files",))` in
`rules.ANCHOR_RULES`: kind `interior`, no version window
([anchor rules](../reference/anchor-rules.md)). It is settled by the same pass as
[`files_struct.fdt`](files_struct.fdt.md); the
[leg A page](../leg-a-anchors.md#resolving-init_files) explains it in full.

1. `_scan_window` reads `init_files` up to the next kallsyms symbol, at most 16 KiB.
2. `_interior_targets` maps every word pointing strictly inside the window to its pointee offset,
   leaving out self-pointing `list_head` words.
3. The one interior word whose pointee is followed, one pointer on, by another interior word is
   `fdt`.
4. The pointee offset of that word is `files_struct.fdtab`, an `EXACT` claim with no width, and
   the same evidence as `fdt`: `init_files+0x… == &init_files+0x…`.

```mermaid
flowchart TD
    A{init_files placed?} -->|no| R1[refused: init_files not in kallsyms]
    A -->|yes| B[collect interior pointers in init_files]
    B --> C{exactly 1 whose pointee + 1 pointer is interior?}
    C -->|no| R2[refused: expected 1 interior pointer, found n]
    C -->|yes| D[fdtab = the offset that word points to, EXACT]
```

Leg B does not claim `files_struct.fdtab`: the bundled accessor model names no function that
reads it ([accessor members](../reference/accessor-members.md)).

## Why the answer is unique

`fdtab` is the pointee of the one surviving `fdt` word, so it is unique exactly when `fdt` is.
The resolver does not check that `fdtab` lies directly after `fdt`, nor that its first word is
`NR_OPEN_DEFAULT`; it reads the offset from the pointer.

On a text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`) `init_files` has no name. Rule E′,
`derived.derive_init_files`, places it from the same structure with stricter checks: a word
pointing at the very next word within the first 64 bytes, a 32-bit `max_fds` there equal to
`8 * pointer_size`, and an `fd` less than 2048 bytes past `fdt`. The resolver then runs on that
derived base.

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
