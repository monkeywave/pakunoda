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

# `mm_struct.brk`

The current end of the heap. For `init_mm` it is the end of the kernel image as early boot leaves it. Pakunoda pins its offset from the one word of `init_mm` that equals one of the linker
labels the architecture lists for the `brk` role.

The `linux.proc.Maps` and `linux.malware.malfind.Malfind` contracts in `core/vol3_contract.py`
list `mm_struct.brk`: it labels a process's `[heap]` mapping.

## At a glance

| | |
|---|---|
| Kernel object | [`brk`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L923) in [`struct mm_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L790) |
| Used when | no BTF; leg A anchors on `init_mm`, and kallsyms names one of the role's labels |
| Architectures | x86_64, aarch64 and x86_32, each with its own label set; one `unsigned long`, 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | every kernel the leg runs on; the rule has no `since` or `until` |
| Tier | EXACT |
| Emitted to the ISF | run metadata only |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` (rule kind `boundary`, labels from `ArchDefinition.init_mm_boundary_aliases`) |

*Run metadata only* means the claim is recorded with the layout leg's results, but the emitter
writes no `mm_struct` member into the ISF (see [what reaches the ISF](../index.md#what-reaches-the-isf)).

## What it is in the kernel

The static initialiser of [`init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L32) leaves `brk` zero.
Early in boot each port's `setup_arch` fills it in. Since 5.14 it calls
[`setup_initial_init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L50), which stores
[`brk`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L56). x86 passes [`_brk_end`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup.c#L843) and arm64 passes [`_end`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/setup.c#L280); x86_32 shares `arch/x86/kernel/setup.c`. `_brk_end` is a variable, so x86 stores its *value*: it starts at `__brk_base` and moves only when early boot reserves brk pages. Before 5.14 the ports assigned it
directly: [`brk`](https://elixir.bootlin.com/linux/v5.13/source/arch/x86/kernel/setup.c#L876) on x86 and
[`brk`](https://elixir.bootlin.com/linux/v5.13/source/arch/arm64/kernel/setup.c#L304) on arm64 at v5.13, the same on x86 at
[`brk`](https://elixir.bootlin.com/linux/v3.10/source/arch/x86/kernel/setup.c#L940) in v3.10. The
[`init_mm` symbol page](../../no-kallsyms/symbols/init_mm.md) covers the instance.

![init_task's words matched against named symbol addresses, each match pinning one member; init_mm is read the same way](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("mm_struct", "brk", "init_mm", "boundary", role="brk")`: kind
`boundary`, expect 1, no targets of its own, no version window
([anchor rules](../reference/anchor-rules.md)). A `boundary` rule is a `symbol` match whose names
the architecture supplies, because each port stores a label of its own choosing. The
[leg A page](../leg-a-anchors.md#rule-kinds) explains the solver in full.

1. `_scan_window` reads `init_mm` from its base to the next kallsyms symbol, capped at
   `WINDOW_CAP` (16 KiB), and masks every pointer-sized word with `arch.mask_pointer`.
2. `rule_targets` takes the names `init_mm_boundary_aliases["brk"]` lists for the port:

    | Port | Labels for `brk` |
    |---|---|
    | aarch64 (the generic set) | `_end` |
    | x86_64 | `_end`, `__brk_base` |
    | x86_32 | `_end`, `__brk_base` |

    The labels are one set of spellings, so their order carries no meaning.
3. `_symbol_hits` collects every word equal to any address those names resolve to.
4. Exactly one hit becomes an `EXACT` claim of pointer width, with the evidence
   `init_mm+0x… == &…` naming every label at that address.

```mermaid
flowchart TD
    A{init_mm has an address?} -->|no| R1[refused: init_mm not in kallsyms]
    A -->|yes| B[read init_mm up to the next symbol, at most 16 KiB]
    B --> C[labels for role brk from the architecture]
    C --> D{kallsyms names any of them?}
    D -->|no| R2[refused: target not in kallsyms]
    D -->|yes| E[count words equal to a label address]
    E --> F{exactly 1?}
    F -->|no| R3[refused: expected 1, found n]
    F -->|yes| G[EXACT claim, then the merge]
```

[Leg B](../leg-b-code-offsets.md) cannot claim `mm_struct.brk` on its own: the accessor model
names it in 1 aarch64 function and no x86_64 function
([accessor members](../reference/accessor-members.md)), and leg B needs two independent
functions. A lone vote is a refusal, never a claim.

## Why the answer is unique

`setup_arch` writes the end-of-image label into exactly one member of `init_mm`, so exactly one
word matches. On x86 the stored word is the value of the
variable [`_brk_end`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup.c#L76), which starts at
`__brk_base`; that is why the x86 label sets list `__brk_base`. When early boot did reserve brk
pages, the stored value lies past `__brk_base` and need not equal any listed label. It then
refuses on zero hits rather than guessing. The rule demands one hit and has no tie-break: a second match refuses it.

### When it declines

- *"init_mm: not in kallsyms"*: `init_mm` has no address, named or derived, so no `init_mm`
  rule runs.
- *"mm_struct.brk: target(s) __brk_base/_end not in kallsyms"* (the list follows the port): the table
  names none of the role's labels. A port that listed no labels for the role would read
  *"target(s) <none spelled for role 'brk'> not in kallsyms"*.
- *"mm_struct.brk: expected 1 boundary hit(s) in init_mm, found N (…)"*: no word, or more than
  one, equals a label. The candidate offsets are listed.
- *"mm_struct.brk: offset disagreement, …; both dropped"*: the merge found leg B placing the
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
