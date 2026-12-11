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

The rule is `AnchorRule("files_struct", "fdtab", "init_files", "interior", ("init_files",))` in
`rules.ANCHOR_RULES`: kind `interior`, no version window
([anchor rules](../reference/anchor-rules.md)). It is settled by the same pass as
[`files_struct.fdt`](files_struct.fdt.md); the
[leg A page](../leg-a-anchors.md#resolving-init_files) explains it in full.

1. `_scan_window` reads `init_files` up to the next symbol in the run's symbol table, at most 16 KiB.
2. `_interior_targets` maps every word pointing strictly inside the window to its pointee offset,
   leaving out self-pointing `list_head` words.
3. The one interior word whose pointee is followed, one pointer on, by another interior word is
   `fdt`.
4. The pointee offset of that word is `files_struct.fdtab`, an `EXACT` claim with no width, and
   the same evidence as `fdt`: `init_files+0x… == &init_files+0x…`.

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
    C -->|yes| D[fdtab = the target of fdt, EXACT]
```

Leg B does not claim `files_struct.fdtab`: the bundled accessor model names no function that
reads it ([accessor members](../reference/accessor-members.md)).

## Details

The window, the interior words and the candidate test are the steps that place
[`files_struct.fdt`](files_struct.fdt.md#details); the leg A page describes the resolver under
[`interior` rules](../leg-a-anchors.md#kind-interior). This section covers the last step, which is
the only one specific to `fdtab`.

### Placing `init_files` and its one `fdt` candidate

**What is read.** The `init_files` window, at most
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB), with its interior words
mapped to their target offsets
([`_interior_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L796)).
`init_files` is named by kallsyms or derived by
[rule E′](../../no-kallsyms/symbols/init_files.md#details).

**The check.** Exactly one interior word must have an interior word one pointer past its target
([`_resolve_files_interiors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L782)).
Otherwise *"files_struct.{fdt,fdtab}: expected 1 interior pointer whose pointee holds an interior
pointer, found N (…)"* drops `fdtab` with the other three members. The decoys and why they fail are
listed on the [`fdt` page](files_struct.fdt.md#the-one-word-whose-target-is-followed-by-an-interior-word).

**Pinned by.** [`test_files_refuses_without_an_interior_chain`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L759)
and [`test_files_refuses_two_interior_chains`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L767)
(shown on `fdt`).

### `fdtab` is the target of `fdt`

**What is read.** No new memory: the target offset of the surviving `fdt` word. The member is
[`fdtab`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L47), a whole
`struct fdtable` embedded in `files_struct`, declared right after `fdt` in v6.12 and already so in
v2.6.26 ([`fdtab`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/fdtable.h#L47)).
The initialiser of [`init_files`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L454)
points [`fdt`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L456) at it.

**The check.** `fdtab` is `target(fdt)`, an `EXACT` claim with no width and the same evidence as
`fdt`, `init_files+<fdt> == &init_files+<fdtab>`
([`_files_claims`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L814)).
The resolver reads the offset from the pointer. It does not check that `fdtab` follows `fdt`
directly, nor that its first word is `NR_OPEN_DEFAULT`; rule E′ tests both, but only when it
derives the base.

**Why this value.** No threshold applies. The offset is the value the kernel wrote, so the claim
is `EXACT`. It carries no width because the resolver measures only where the table starts, not
how large a `struct fdtable` is
([`rcu`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L32) closes it in
v6.12; v2.6.26 adds a [`next`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/fdtable.h#L35)
pointer after it).

![init_files' words: fdt at +0x20 points at fdtab at +0x28, whose second word is the fd pointer](../../assets/diagrams/anchor-init-files-interiors.svg)

**Worked example.** In the synthetic x86_64 kernel of the unit tests
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)),
`fdt` at +0x18 holds `&init_files+0x20`, so `files_struct.fdtab` is +0x20, `EXACT`, with the
evidence `init_files+0x18 == &init_files+0x20`. (The figure shows the v6.12 layout, illustrative:
`fdt` +0x20, `fdtab` +0x28.)

**Pinned by.** [`test_init_files_interior_chain`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L549)
(the offset only; no test asserts the tier or the evidence of `fdtab`).

## Why the answer is unique

`fdtab` is the pointee of the one surviving `fdt` word, so it is unique exactly when `fdt` is.
The resolver does not check that `fdtab` lies directly after `fdt`, nor that its first word is
`NR_OPEN_DEFAULT`; it reads the offset from the pointer.

On a text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`) `init_files` has no name. Rule E′,
`derived.derive_init_files`, places it from the same structure with stricter checks: a word at an
offset of at most 64 bytes that points at the very next word, a 32-bit `max_fds` there equal to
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
