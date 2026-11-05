---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/rules.py
  - src/pakunoda/recovery/layout/anchors.py
  - src/pakunoda/recovery/layout/sizes.py
tests:
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_rules.py
---

# `mm_struct.user_ns`

The user namespace an address space was created in. Pakunoda pins its offset from the one word of
`init_mm` that equals the address of `init_user_ns`, on kernels from 4.10.

## At a glance

| | |
|---|---|
| Kernel object | [`user_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L954) in [`struct mm_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L790) |
| Used when | no BTF; leg A anchors on `init_mm`, the kernel version is known, and kallsyms names `init_user_ns` |
| Architectures | x86_64, aarch64 and x86_32; one pointer, 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | from 4.10 (rule `since=(4, 10)`); older kernels have no such member |
| Tier | EXACT |
| Emitted to the ISF | run metadata only |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` (rule kind `symbol`) |

*Run metadata only* means the claim is recorded with the layout leg's results, but the emitter
writes no `mm_struct` member into the ISF (see [what reaches the ISF](../index.md#what-reaches-the-isf)).

## What it is in the kernel

The static initialiser of [`init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L32) sets
[`user_ns`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L45) to `&init_user_ns`, the root user namespace.
The member and its initialiser arrived together in 4.10:
[`user_ns`](https://elixir.bootlin.com/linux/v4.10/source/mm/init-mm.c#L25) is there at v4.10, while
[`init_mm`](https://elixir.bootlin.com/linux/v4.9/source/mm/init-mm.c#L16) at v4.9 has none. The
[`init_mm` symbol page](../../no-kallsyms/symbols/init_mm.md) covers the instance and the
[`init_user_ns` symbol page](../../no-kallsyms/symbols/init_user_ns.md) the namespace.

![init_task's words matched against named symbol addresses, each match pinning one member; init_mm is read the same way](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("mm_struct", "user_ns", "init_mm", "symbol", ("init_user_ns",), since=(4, 10))`:
kind `symbol`, expect 1, no inner words, from 4.10 ([anchor rules](../reference/anchor-rules.md)).
The [leg A page](../leg-a-anchors.md#versioned-rules) explains versioned rules and the solver.

1. `rules_for` applies the rule only when the parsed kernel release is 4.10 or later. Without a
   release, the rule is not guessed.
2. `_scan_window` reads `init_mm` from its base to the next kallsyms symbol, capped at
   `WINDOW_CAP` (16 KiB), and masks every pointer-sized word with `arch.mask_pointer`.
3. `_symbol_hits` collects every word equal to the address of `init_user_ns`.
4. Exactly one hit becomes an `EXACT` claim of pointer width, with the evidence
   `init_mm+0x… == &init_user_ns`.

```mermaid
flowchart TD
    V{kernel release known?} -->|no| R0[refused: kernel version unknown]
    V -->|yes| W{4.10 or later?}
    W -->|no| N[rule not applied]
    W -->|yes| A{init_mm has an address?}
    A -->|no| R1[refused: init_mm not in kallsyms]
    A -->|yes| D{kallsyms names init_user_ns?}
    D -->|no| R2[refused: target not in kallsyms]
    D -->|yes| E[count words equal to init_user_ns]
    E --> F{exactly 1?}
    F -->|no| R3[refused: expected 1, found n]
    F -->|yes| G[EXACT claim, then the merge]
```

[Leg B](../leg-b-code-offsets.md) can also claim `mm_struct.user_ns`: the accessor model names 1
x86_64 and 2 aarch64 functions that touch it ([accessor members](../reference/accessor-members.md)).
Leg B needs two independent functions, so on x86_64 it can only refuse. The
[merge](../index.md#the-merge-rule) joins agreeing claims (source `anchor+code`, tier stays
`EXACT`) and drops both when the offsets differ.

## Why the answer is unique

`init_mm` stores `&init_user_ns` in exactly one member, so exactly one word matches. The
version window keeps the rule off kernels where the member does not exist, where it would
otherwise refuse on zero hits. The rule demands one hit and has no tie-break.

### When it declines

- *"mm_struct.user_ns: kernel version unknown"*: no release to test the `since` bound against.
- *"init_mm: not in kallsyms"*: `init_mm` has no address, named or derived.
- *"mm_struct.user_ns: target(s) init_user_ns not in kallsyms"*: the table does not name
  `init_user_ns`. A text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`) names no data symbols.
- *"mm_struct.user_ns: expected 1 symbol hit(s) in init_mm, found N (…)"*: no word, or more than
  one, equals `&init_user_ns`.
- *"mm_struct.user_ns: offset disagreement, …; both dropped"*: the merge found leg B placing the
  member elsewhere.

Every refusal is recorded under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`sizes.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
