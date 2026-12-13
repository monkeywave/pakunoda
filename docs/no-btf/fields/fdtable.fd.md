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

The pointer `fd` refers to an array of pointers to open files. In the descriptor table embedded
in `init_files`, Pakunoda locates `fd` one pointer width from the start of the table. Its target
is `fd_array`.

The contract for `linux.lsof.Lsof` in `core/vol3_contract.py` requires `fdtable.fd`.

## At a glance

| | |
|---|---|
| Kernel object | [`fd`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L28) in [`struct fdtable`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L26) |
| Used when | Without BTF, leg A uses `init_files` from kallsyms or rule E′. |
| Architectures | x86_64, aarch64 and x86_32. The offset and width are both 8 bytes on x86_64 and aarch64 and 4 bytes on x86_32. |
| Kernel versions | All releases supported by the layout leg. The rule specifies neither `since` nor `until`. |
| Tier | ORDINAL |
| Emitted to the ISF | No. The claim appears in the run metadata only. |
| Pakunoda function | `recovery.layout.anchors._resolve_files_interiors` |

Pakunoda records the claim under `layout_types`. The emitter writes fields for `task_struct` and
`list_head`. If the offset of `uid` is known, it also writes fields for `cred`. For other
structures, it can emit a name-only stub. The ISF therefore has no `fd` member in `fdtable` (see
[what reaches the ISF](../index.md#what-reaches-the-isf)).

## What it is in the kernel

The first member of
[`struct fdtable`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L26) is
[`max_fds`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L27), an
`unsigned int`. The next member,
[`fd`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L28), starts one
pointer width from the base because of its alignment. In the embedded table of
[`init_files`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L454), the initialiser
sets [`max_fds`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L458) to
[`NR_OPEN_DEFAULT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L24)
and [`fd`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L459) to
`&init_files.fd_array[0]` (see the [symbol page](../../no-kallsyms/symbols/init_files.md)).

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

In `rules.ANCHOR_RULES`, the entry for `fd` is
`AnchorRule("fdtable", "fd", "init_files", "interior", ("init_files",))`. This `interior` rule
has no release limits (see [anchor rules](../reference/anchor-rules.md)). The solver determines
the offset in the same pass as [`files_struct.fdt`](files_struct.fdt.md). For the complete
procedure, see the [leg A page](../leg-a-anchors.md#resolving-init_files).

1. Starting at `init_files`, `_scan_window` reads up to the next symbol in the table or a
   maximum of 16 KiB.
2. For each word that points strictly inside the window, `_interior_targets` records the target
   offset. It excludes both words of a `list_head` that points to itself.
3. Exactly one of these pointers must have a second interior pointer one pointer width after its
   target. The first pointer is `fdt`. Its target is `fdtab`.
4. The second pointer is `fdtable.fd`. Both its offset within `fdtable` and its width equal
   `pointer_size`. The claim has tier `ORDINAL` and carries the evidence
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

The bundled accessor model contains no member of `fdtable` (see
[accessor members](../reference/accessor-members.md)). Thus, leg B cannot supply this offset.

## Details

The section on [`interior` rules](../leg-a-anchors.md#kind-interior) explains how the solver
reads the window and tests the interior pointers to identify
[`files_struct.fdt`](files_struct.fdt.md#details). Once it locates the embedded table, the
solver can assign the offset of `fdtable.fd` directly.

### Placing `init_files` and its one `fdt` candidate

**What is read.** Kallsyms or [rule E′](../../no-kallsyms/symbols/init_files.md#details)
supplies the address of `init_files`. From this address, the solver reads a window of at most
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB). The function
[`_interior_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L796)
maps the offsets of the interior pointers to their target offsets.

**The check.** The function
[`_resolve_files_interiors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L782)
checks each interior pointer to see whether the word at `target + pointer_size` also points
inside the window. Exactly one pair must remain. Its second pointer is `fdtable.fd`.

With zero or several candidates, the solver withholds all four members and reports
*"files_struct.{fdt,fdtab}: expected 1 interior pointer whose pointee holds an interior pointer,
found N (…)"*. The
[`fdt` page](files_struct.fdt.md#the-one-word-whose-target-is-followed-by-an-interior-word)
explains why other pointers fail this check.

**Pinned by.** [`test_files_refuses_without_an_interior_chain`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L759).

### `fd` is the word one pointer into `fdtab`

**What is read.** No further read is necessary. The kernel declares
[`fd`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L28) immediately
after the `unsigned int`
[`max_fds`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L27). It is
the first pointer in
[`struct fdtable`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L26).
These two members already appeared in this order in v2.6.26 (see
[`max_fds`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/fdtable.h#L30) and
[`fd`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/fdtable.h#L31)). The later
`__rcu` annotation leaves the layout unchanged. In `init_files`, the initialiser sets
[`fd`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L459) to
`&init_files.fd_array[0]`.

**The check.** The function
[`_files_claims`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L815)
assigns `pointer_size` to both the offset and the width of `fdtable.fd`. It records the tier as
`ORDINAL` and the evidence as
`init_files+<fdtab + pointer_size> == &init_files+<fd_array> (first pointer of fdtab)`. The
offset is independent of the image. For this word, the candidate check requires only a pointer
into the window.

**Why this value.** The kernel declaration determines the offset. After the 4-byte `max_fds`,
the compiler aligns `fd` to the next pointer boundary. On x86_64 and aarch64, 4 bytes of padding
place `fd` at offset 8. On x86_32, it starts at offset 4.

The pointer values in memory cannot distinguish `fd` from a later pointer in `fdtab`. Only the
order of the declarations identifies the member. Thus, `fd` and `fd_array` form an
[ordinal set](../../reference/glossary.md#ordinal-set) (see
[the anchor rules](../leg-a-anchors.md#ordinal-sets)). If the
[order witness](../../reference/glossary.md#order-witness) finds that the `EXACT` offsets in
`task_struct` contradict the declaration order, the solver withholds all `ORDINAL` claims (see
[`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)).

![init_files' words: fdtab at +0x28 opens with max_fds = 64, and the word at +0x30, one pointer in, is fd pointing at fd_array](../../assets/diagrams/anchor-init-files-interiors.svg)

**Worked example.** In the synthetic x86_64 kernel
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)),
`fdtab` starts at `+0x20` and the word at `+0x28` contains `&init_files+0x50`. Relative to
`fdtab`, `fd` is at offset 8. The `ORDINAL` claim gives a width of 8 bytes and the evidence
`init_files+0x28 == &init_files+0x50 (first pointer of fdtab)`. For 4-byte pointers, the offset
is 4.

**Pinned by.** The test
[`test_init_files_interior_chain`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L549)
checks offset 8 and tier `ORDINAL`. For 4-byte pointers,
[`test_32_bit_pointers_scale_every_rule`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L584)
checks offset 4.

## Why the answer is unique

From the declaration order, we know that `fd` follows `max_fds` at an offset of one pointer
width. The check for `fdt` requires this word to point inside the window, but only its position
identifies the member. Hence, the claim has tier `ORDINAL`. The tests confirm offsets of 8 and 4
for pointer widths of 8 and 4 bytes, respectively.

A text-only kallsyms table (`CONFIG_KALLSYMS_ALL=n`) lacks `init_files`. To derive its address,
rule E′ (`derived.derive_init_files`) requires `fdt` to point to the next word. At this address,
the 32-bit `max_fds` must equal `8 * pointer_size`. The next pointer, `fd`, must refer to a
location strictly after `fdt` and less than 2,048 bytes beyond it. The anchor rule itself does
not interpret `max_fds`.

### When it declines

- *"files_struct.{fdt,fdtab}: expected 1 interior pointer whose pointee holds an interior
  pointer, found N (…)"* The solver found no unique candidate. It withholds all four members.
- *"init_files: not in kallsyms"* The solver cannot obtain the address from the table or derive
  it.
- *"init_files: not in kallsyms and expected 1 in-image pointer in init_task whose pointee holds
  the fdt -> fdtab signature (…)"* Rule E′ found no unique candidate.
- *"fdtable.{fd}: withheld -- declaration order contradicted"* The `EXACT` offsets in
  `task_struct` contradict the declaration order. The order witness therefore causes the solver
  to withhold every `ORDINAL` claim.

The run records each refusal under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`derived.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
- [`test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py)
