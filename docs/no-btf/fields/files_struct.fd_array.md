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

Each `files_struct` contains an array of pointers to open files. The embedded table uses this
array until the task needs a larger one. Pakunoda follows `init_files.fdtab.fd` to find the
start of `fd_array`.

The contract for `linux.lsof.Lsof` in `core/vol3_contract.py` requires `files_struct.fd_array`.

## At a glance

| | |
|---|---|
| Kernel object | [`fd_array`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L56) in [`struct files_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L38) |
| Used when | Without BTF, leg A uses `init_files` from kallsyms or rule E′. |
| Architectures | x86_64, aarch64 and x86_32. The claim gives the offset only. |
| Kernel versions | All releases supported by the layout leg. The rule specifies neither `since` nor `until`. |
| Tier | ORDINAL |
| Emitted to the ISF | No. The claim appears in the run metadata only. |
| Pakunoda function | `recovery.layout.anchors._resolve_files_interiors` |

Pakunoda records the claim under `layout_types`. The emitter writes fields for `task_struct` and
`list_head`. If the offset of `uid` is known, it also writes fields for `cred`. For other
structures, it can emit a name-only stub. The ISF therefore has no `fd_array` member in
`files_struct` (see [what reaches the ISF](../index.md#what-reaches-the-isf)).

## What it is in the kernel

The last member of `files_struct` is
[`fd_array`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L56). The
array holds
[`NR_OPEN_DEFAULT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L24)
(`BITS_PER_LONG`) pointers to `struct file`. In
[`init_files`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L454), the initialiser
sets [`fdtab.fd`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L459) to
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
`AnchorRule("files_struct", "fd_array", "init_files", "interior", ("init_files",))`. No release
limits apply to this `interior` rule (see [anchor rules](../reference/anchor-rules.md)). When
the solver locates [`files_struct.fdt`](files_struct.fdt.md), it also determines the array
offset. The [leg A page](../leg-a-anchors.md#resolving-init_files) describes the complete
procedure.

1. Starting at `init_files`, `_scan_window` reads up to the next symbol in the table or a
   maximum of 16 KiB.
2. For each word that points strictly inside the window, `_interior_targets` records the target
   offset. It excludes both words of a `list_head` that points to itself.
3. Exactly one of these pointers must have a second interior pointer one pointer width after its
   target. The first pointer is `fdt`. Its target is `fdtab`.
4. The second pointer, `fdtab.fd`, refers to `files_struct.fd_array`. The solver assigns its
   target offset to the array. This `ORDINAL` claim has no width and carries the evidence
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

The bundled accessor model lists no function that reads `files_struct.fd_array` (see
[accessor members](../reference/accessor-members.md)). Thus, leg B cannot supply this offset.

## Details

After identifying [`files_struct.fdt`](files_struct.fdt.md#details), the solver follows the
pointer to the embedded table ([`files_struct.fdtab`](files_struct.fdtab.md#details)). The
section on [`interior` rules](../leg-a-anchors.md#kind-interior) describes these steps. Here we
examine how the first pointer in the table identifies the array.

### Placing `init_files`, `fdt` and `fdtab`

**What is read.** Kallsyms or [rule E′](../../no-kallsyms/symbols/init_files.md#details)
supplies the address of `init_files`. From this address, the solver reads a window of at most
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB). The function
[`_interior_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L796)
maps the offsets of the interior pointers to their target offsets.

**The check.** The function
[`_resolve_files_interiors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L782)
checks each interior pointer to see whether the word at `target + pointer_size` also points
inside the window. Exactly one candidate must remain. This is `fdt`, which points to `fdtab`.

With zero or several candidates, the solver withholds all four members and reports
*"files_struct.{fdt,fdtab}: expected 1 interior pointer whose pointee holds an interior pointer,
found N (…)"*. The
[`fdt` page](files_struct.fdt.md#the-one-word-whose-target-is-followed-by-an-interior-word)
explains why other pointers fail this check.

**Pinned by.** In
[`test_files_refuses_without_an_interior_chain`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L759),
the solver makes no claim for `files_struct` or `fdtable`. The test
[`test_files_refuses_two_interior_chains`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L767)
covers the ambiguous case described for `fdt`.

### `fd_array` is the target of `fdtab`'s first pointer

**What is read.** The solver already knows the target of the pointer at `fdtab + pointer_size`
(see [`fdtable.fd`](fdtable.fd.md#details)). The initialiser sets
[`fd`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L459) to
`&init_files.fd_array[0]`. As in v2.6.26
([`fd_array`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/fdtable.h#L55)),
[`fd_array`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L56) is the
last member of `files_struct` and holds `NR_OPEN_DEFAULT` (`BITS_PER_LONG`) pointers to
`struct file`.

Although the sequence of pointers has remained the same, the array offset has changed. In v4.2,
the kernel added `resize_in_progress` and
[`resize_wait`](https://elixir.bootlin.com/linux/v4.2/source/include/linux/fdtable.h#L51) before
`fdt`. Version 4.4 introduced
[`full_fds_bits_init`](https://elixir.bootlin.com/linux/v4.4/source/include/linux/fdtable.h#L63)
before `fd_array`. The illustrative x86_64 layouts place the array at `+0x58` in v3.10 and at
`+0xa0` from v4.4 onwards. Its exact offset depends on the kernel configuration.

**The check.** The function
[`_files_claims`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L816-L818)
assigns `interior[fdtab + pointer_size]` to `fd_array`. This `ORDINAL` claim has no width and
shares its evidence with `fdtable.fd`.

The candidate check already established that the pointer refers to a location inside the window.
The solver imposes no further limit on its distance from `fdtab`. Only rule E′ uses
[`FD_ARRAY_REACH`](../../reference/thresholds.md#derived-fd-array-reach) (2 KiB beyond `fdt`)
when it derives the base.

**Why this value.** No threshold applies. The declaration places `fd` after `max_fds`. This
order identifies the pointer, since its value alone cannot tell us which member we read. Thus,
`fd` and `fd_array` belong to the same [ordinal set](../../reference/glossary.md#ordinal-set)
(see [the anchor rules](../leg-a-anchors.md#ordinal-sets)). The solver does not read the array
length, `BITS_PER_LONG`, from memory and therefore omits the width.

![init_files' words: the fd word at +0x30 points at fd_array at +0xa0, after the cache-line-aligned lock and the three one-word bitmaps](../../assets/diagrams/anchor-init-files-interiors.svg)

**Worked example.** In the synthetic x86_64 kernel
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)),
`fdtab` starts at `+0x20`. The word at `+0x28` contains `&init_files+0x50`, which gives
`files_struct.fd_array` an offset of `+0x50` and tier `ORDINAL`. In the v6.12 layout in the
figure, the array starts at `+0xa0`.

**Pinned by.** The test
[`test_init_files_interior_chain`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L549)
checks the offset. No test asserts the `ORDINAL` tier for `fd_array`.

## Why the answer is unique

The first pointer in the uniquely identified `fdtab` supplies the array offset. To accept `fdt`,
the solver already required this pointer to refer to a location inside the window. Only the
declaration order (`max_fds` followed by `fd`) identifies the pointer as `fd`. Consequently, the
claim has tier `ORDINAL`.

With a text-only kallsyms table (`CONFIG_KALLSYMS_ALL=n`), rule E′ (`derived.derive_init_files`)
uses the same layout to derive the missing address of `init_files`. It also requires `fd` to
point strictly beyond `fdt` at a distance of less than `FD_ARRAY_REACH` (2,048 bytes). The
solver then uses the derived base.

### When it declines

- *"files_struct.{fdt,fdtab}: expected 1 interior pointer whose pointee holds an interior
  pointer, found N (…)"* The solver found no unique candidate. It withholds all four members.
- *"init_files: not in kallsyms"* The solver cannot obtain the address from the table or derive
  it.
- *"init_files: not in kallsyms and expected 1 in-image pointer in init_task whose pointee holds
  the fdt -> fdtab signature (…)"* Rule E′ found no unique candidate.
- *"files_struct.{fd_array}: withheld -- declaration order contradicted"* The `EXACT` offsets in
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
