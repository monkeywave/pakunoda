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

Each `files_struct` contains a descriptor table (`struct fdtable`). A task uses this table until
it needs a larger one. To locate the embedded table in `init_files`, Pakunoda follows `fdt`.

## At a glance

| | |
|---|---|
| Kernel object | [`fdtab`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L47) in [`struct files_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L38) |
| Used when | Without BTF, leg A uses `init_files` from kallsyms or rule E′. |
| Architectures | x86_64, aarch64 and x86_32. The claim gives the offset only. |
| Kernel versions | All releases supported by the layout leg. The rule specifies neither `since` nor `until`. |
| Tier | EXACT |
| Emitted to the ISF | No. The claim appears in the run metadata only. |
| Pakunoda function | `recovery.layout.anchors._resolve_files_interiors` |

Pakunoda records the claim under `layout_types`. The emitter writes fields for `task_struct` and
`list_head`. If the offset of `uid` is known, it also writes fields for `cred`. For other
structures, it can emit a name-only stub. The ISF therefore has no `fdtab` member in
`files_struct` (see [what reaches the ISF](../index.md#what-reaches-the-isf)).

## What it is in the kernel

The kernel declares
[`fdtab`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L47) immediately
after [`fdt`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L46). In
[`init_files`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L454), the initialiser
sets the first two members of
[`fdtab`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L457). It assigns
[`NR_OPEN_DEFAULT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L24)
to [`max_fds`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L458) and
`&init_files.fd_array[0]` to
[`fd`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L459). The pointer
[`fdt`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L456) then refers to this table
(see the [symbol page](../../no-kallsyms/symbols/init_files.md)).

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

The entry `AnchorRule("files_struct", "fdtab", "init_files", "interior", ("init_files",))` in
`rules.ANCHOR_RULES` specifies an `interior` rule without release limits (see
[anchor rules](../reference/anchor-rules.md)). In the same pass, the solver determines the
offsets of `fdtab` and [`files_struct.fdt`](files_struct.fdt.md). The
[leg A page](../leg-a-anchors.md#resolving-init_files) describes the complete procedure.

1. Starting at `init_files`, `_scan_window` reads up to the next symbol in the table or a
   maximum of 16 KiB.
2. For each word that points strictly inside the window, `_interior_targets` records the target
   offset. It excludes both words of a `list_head` that points to itself.
3. Exactly one of these pointers must have a second interior pointer one pointer width after its
   target. The first pointer is `fdt`. Its target is `fdtab`.
4. The target offset gives `files_struct.fdtab`. This `EXACT` claim has no width and shares the
   evidence `init_files+0x… == &init_files+0x…` with `fdt`.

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

The bundled accessor model lists no function that reads `files_struct.fdtab` (see
[accessor members](../reference/accessor-members.md)). Thus, leg B cannot supply this offset.

## Details

The solver first identifies [`files_struct.fdt`](files_struct.fdt.md#details). For details of
the window, the interior pointers and the candidate check, see
[`interior` rules](../leg-a-anchors.md#kind-interior). Only the last step is specific to
`fdtab`.

### Placing `init_files` and its one `fdt` candidate

**What is read.** Kallsyms or [rule E′](../../no-kallsyms/symbols/init_files.md#details)
supplies the address of `init_files`. From this address, the solver reads a window of at most
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB). The function
[`_interior_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L796)
maps the offsets of the interior pointers to their target offsets.

**The check.** The function
[`_resolve_files_interiors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L782)
checks each interior pointer to see whether the word at `target + pointer_size` also points
inside the window. Exactly one candidate must remain.

With zero or several candidates, the solver withholds all four members and reports
*"files_struct.{fdt,fdtab}: expected 1 interior pointer whose pointee holds an interior pointer,
found N (…)"*. The
[`fdt` page](files_struct.fdt.md#the-one-word-whose-target-is-followed-by-an-interior-word)
explains why other pointers fail this check.

**Pinned by.** The tests
[`test_files_refuses_without_an_interior_chain`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L759)
and
[`test_files_refuses_two_interior_chains`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L767)
cover the two refusals described for `fdt`.

### `fdtab` is the target of `fdt`

**What is read.** No further read is necessary. The solver already knows the target offset of
`fdt`. In v6.12,
[`fdtab`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L47) is a
complete `struct fdtable` embedded in `files_struct` immediately after `fdt`. The kernel already
declared [`fdtab`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/fdtable.h#L47)
in this position in v2.6.26. The initialiser of
[`init_files`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L454) points
[`fdt`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L456) to this table.

**The check.** The function
[`_files_claims`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L814)
uses `target(fdt)` as the offset of `fdtab`. The claim has tier `EXACT`, no width and the same
evidence as `fdt`, namely `init_files+<fdt> == &init_files+<fdtab>`.

Only rule E′ checks whether `fdtab` immediately follows `fdt` and whether `max_fds` equals
`NR_OPEN_DEFAULT`. These checks apply when the rule derives the base address.

**Why this value.** The pointer value that the kernel wrote gives the exact start of the table.
No threshold applies. The solver cannot infer the size of `struct fdtable` from this address, so
the claim omits the width. In v6.12, the structure ends with
[`rcu`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L32). In v2.6.26,
the pointer
[`next`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/fdtable.h#L35) followed
it.

![init_files' words: fdt at +0x20 points at fdtab at +0x28, whose second word is the fd pointer](../../assets/diagrams/anchor-init-files-interiors.svg)

**Worked example.** In the synthetic x86_64 kernel
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)),
`fdt` at `+0x18` contains `&init_files+0x20`. The solver assigns `+0x20` to `files_struct.fdtab`
with tier `EXACT` and evidence `init_files+0x18 == &init_files+0x20`. The figure illustrates a
different layout. In this v6.12 example, `fdt` is at `+0x20` and `fdtab` at `+0x28`.

**Pinned by.** The test
[`test_init_files_interior_chain`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L549)
checks the offset. No test asserts the tier or the evidence for `fdtab`.

## Why the answer is unique

Once the solver identifies a unique `fdt`, its value determines the position of `fdtab`. The
anchor rule imposes no conditions on the distance between the two members or on the value of
`max_fds`.

A text-only kallsyms table (`CONFIG_KALLSYMS_ALL=n`) lacks `init_files`. To derive the base,
rule E′ (`derived.derive_init_files`) looks for `fdt` at pointer-aligned offsets from 0 to 64
bytes inclusive. It must point to the next word, where the 32-bit `max_fds` must equal
`8 * pointer_size`. The target of `fd` must lie strictly after `fdt` and less than 2,048 bytes
beyond it. The solver then uses this base for the anchor checks.

### When it declines

- *"files_struct.{fdt,fdtab}: expected 1 interior pointer whose pointee holds an interior
  pointer, found N (…)"* The solver found no unique candidate. It withholds all four members.
- *"init_files: not in kallsyms"* The solver cannot obtain the address from the table or derive
  it.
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
