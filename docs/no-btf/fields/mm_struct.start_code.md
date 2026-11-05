---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/rules.py
  - src/pakunoda/recovery/layout/anchors.py
  - src/pakunoda/arch/base.py
  - src/pakunoda/arch/x86_64.py
  - src/pakunoda/arch/x86_32.py
tests:
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_rules.py
  - tests/unit/arch/test_init_mm_boundary_aliases.py
---

# `mm_struct.start_code`

The start of the kernel's text, as the address space of kernel threads records it. Pakunoda pins its offset from the one word of `init_mm` that equals one of the linker
labels the architecture lists for the `start_code` role.

## At a glance

| | |
|---|---|
| Kernel object | [`start_code`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L922) in [`struct mm_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L790) |
| Used when | no BTF; leg A anchors on `init_mm`, and kallsyms names one of the role's labels |
| Architectures | x86_64, aarch64 and x86_32, each with its own label set; one `unsigned long`, 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | every kernel the leg runs on; the rule has no `since` or `until` |
| Tier | EXACT |
| Emitted to the ISF | run metadata only |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` (rule kind `boundary`, labels from `ArchDefinition.init_mm_boundary_aliases`) |

*Run metadata only* means the claim is recorded with the layout leg's results, but the emitter
writes no `mm_struct` member into the ISF (see [what reaches the ISF](../index.md#what-reaches-the-isf)).

## What it is in the kernel

The static initialiser of [`init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L32) leaves `start_code` zero.
Early in boot each port's `setup_arch` fills it in. Since 5.14 it calls
[`setup_initial_init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L50), which stores
[`start_code`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L53). x86 passes [`_text`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup.c#L843) and arm64 passes [`_stext`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/setup.c#L280); x86_32 shares `arch/x86/kernel/setup.c`. Before 5.14 the ports assigned it
directly: [`start_code`](https://elixir.bootlin.com/linux/v5.13/source/arch/x86/kernel/setup.c#L873) on x86 and
[`start_code`](https://elixir.bootlin.com/linux/v5.13/source/arch/arm64/kernel/setup.c#L301) on arm64 at v5.13, the same on x86 at
[`start_code`](https://elixir.bootlin.com/linux/v3.10/source/arch/x86/kernel/setup.c#L937) in v3.10. The
[`init_mm` symbol page](../../no-kallsyms/symbols/init_mm.md) covers the instance, and the [`_text` symbol page](../../no-kallsyms/symbols/_text.md) covers the label.

![init_task's words matched against named symbol addresses, each match pinning one member; init_mm is read the same way](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("mm_struct", "start_code", "init_mm", "boundary", role="start_code")`: kind
`boundary`, expect 1, no targets of its own, no version window
([anchor rules](../reference/anchor-rules.md)). A `boundary` rule is a `symbol` match whose names
the architecture supplies, because each port stores a label of its own choosing. The
[leg A page](../leg-a-anchors.md#rule-kinds) explains the solver in full.

1. `_scan_window` reads `init_mm` from its base to the next kallsyms symbol, capped at
   `WINDOW_CAP` (16 KiB), and masks every pointer-sized word with `arch.mask_pointer`.
2. `rule_targets` takes the names `init_mm_boundary_aliases["start_code"]` lists for the port:

    | Port | Labels for `start_code` |
    |---|---|
    | aarch64 (the generic set) | `_text`, `_stext` |
    | x86_64 | `_text`, `_stext`, `startup_64` (a second kallsyms name at `_text`) |
    | x86_32 | `_text`, `_stext` |

    The labels are one set of spellings, so their order carries no meaning.
3. `_symbol_hits` collects every word equal to any address those names resolve to.
4. Exactly one hit becomes an `EXACT` claim of pointer width, with the evidence
   `init_mm+0x… == &…` naming every label at that address.

```mermaid
flowchart TD
    A{init_mm has an address?} -->|no| R1[refused: init_mm not in kallsyms]
    A -->|yes| B[read init_mm up to the next symbol, at most 16 KiB]
    B --> C[labels for role start_code from the architecture]
    C --> D{kallsyms names any of them?}
    D -->|no| R2[refused: target not in kallsyms]
    D -->|yes| E[count words equal to a label address]
    E --> F{exactly 1?}
    F -->|no| R3[refused: expected 1, found n]
    F -->|yes| G[EXACT claim, then the merge]
```

[Leg B](../leg-b-code-offsets.md) can also claim `mm_struct.start_code`: the accessor model names 1
x86_64 and 2 aarch64 functions that touch it ([accessor members](../reference/accessor-members.md)).
Leg B needs two independent functions, so on x86_64 it can only refuse. The
[merge](../index.md#the-merge-rule) joins agreeing claims (source `anchor+code`, tier stays
`EXACT`) and drops both when the offsets differ.

## Why the answer is unique

`setup_arch` writes the start of text into exactly one member of `init_mm`, so exactly one word
matches. On x86 `_text` and `_stext` are
[`_stext`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L123) one address. On arm64
`setup_arch` stores `_stext`, and `_text`, the image head before it, is a different address that
no other `init_mm` member stores, so it adds no hit. The rule demands one hit and has no tie-break: a second match refuses it.

### When it declines

- *"init_mm: not in kallsyms"*: `init_mm` has no address, named or derived, so no `init_mm`
  rule runs.
- *"mm_struct.start_code: target(s) _stext/_text/startup_64 not in kallsyms"* (the list follows the port): the table
  names none of the role's labels. A port that listed no labels for the role would read
  *"target(s) <none spelled for role 'start_code'> not in kallsyms"*.
- *"mm_struct.start_code: expected 1 boundary hit(s) in init_mm, found N (…)"*: no word, or more than
  one, equals a label. The candidate offsets are listed.
- *"mm_struct.start_code: offset disagreement, …; both dropped"*: the merge found leg B placing the
  member elsewhere.

Every refusal is recorded under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`arch/base.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py) (`GENERIC_INIT_MM_BOUNDARY_ALIASES`)
- [`arch/x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py) and [`arch/x86_32.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_32.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
- [`test_init_mm_boundary_aliases.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_init_mm_boundary_aliases.py)
