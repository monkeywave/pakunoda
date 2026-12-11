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
[`brk`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L56). x86 passes [`_brk_end`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup.c#L843) and arm64 passes [`_end`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/setup.c#L280); x86_32 shares `arch/x86/kernel/setup.c`. `_brk_end` is a variable, so x86 stores its *value*: it starts at `__brk_base` and moves only when early boot reserves brk pages.

On x86_32 early boot always reserves them. [`mk_early_pgtbl_32`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/head32.c#L128) builds the first page tables at `__brk_base` and moves [`_brk_end`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/head32.c#L144) past them. The 3.10 assembly did the same ([`_brk_end`](https://elixir.bootlin.com/linux/v3.10/source/arch/x86/kernel/head_32.S#L230)).

Before 5.14 the ports assigned it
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

1. `_scan_window` reads `init_mm` from its base to the next symbol in the run's symbol table,
   capped at `WINDOW_CAP` (16 KiB), and masks every pointer-sized word with `arch.mask_pointer`.
2. `rule_targets` takes the names `init_mm_boundary_aliases["brk"]` lists for the port:

    | Port | Labels for `brk` |
    |---|---|
    | aarch64 (the generic set) | `_end` |
    | x86_64 | `_end`, `__brk_base` |
    | x86_32 | `_end`, `__brk_base` |

    The labels form a set, so their order carries no meaning.

3. `_symbol_hits` collects every word equal to any address those names resolve to.
4. Exactly one hit becomes an `EXACT` claim of pointer width, with the evidence
   `init_mm+0x… == &…` naming every symbol at that address.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(read the init_mm window) --> B{role label named?}
    B -->|yes| C(count words equal to a label)
    C --> D{one hit?}
    D -->|yes| E[EXACT at that offset]
    E --> F(merge with leg B)
    B -->|no| X[refused]
    D -->|0 or 2+| X
```

[Leg B](../leg-b-code-offsets.md) cannot claim `mm_struct.brk` on its own: the accessor model
names it in 1 aarch64 function and no x86_64 function
([accessor members](../reference/accessor-members.md)), and leg B needs two independent
functions. A lone vote is a refusal, never a claim.

## Details

The three steps below follow the chart. The mechanism every `boundary` rule shares is on the leg A
page: [how far the window reads](../leg-a-anchors.md#anchor-window),
[`boundary` rules](../leg-a-anchors.md#kind-boundary) and [counting hits](../leg-a-anchors.md#counting).
This section covers what is specific to `brk`.

### Reading `init_mm` and naming the role's labels

**What is read.** The [instance window](../../reference/glossary.md#instance-window) of `init_mm`:
its pointer-aligned words from the base to the next symbol in the run's symbol table, at most
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB), each masked by
`canonical_pointer` ([`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)).
The member is [`brk`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L923),
an `unsigned long` declared on one line with `start_brk` and `start_stack`; the line is the same
in 3.10 ([`brk`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/mm_types.h#L366)).
Since 5.14 [`setup_initial_init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L50)
writes it ([`brk`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L56)) from what the
port passes: the *value* of the variable `_brk_end` on x86
([`setup_initial_init_mm`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup.c#L843)),
the label [`_end`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L330)
on arm64.

**The check.** The rule is
[`AnchorRule("mm_struct", "brk", "init_mm", "boundary", role=BRK_ROLE)`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L200),
with [`BRK_ROLE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L136) `= "brk"`:
no targets, `expect` 1, `inner_words` 0, no `since` or `until`.
[`rule_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L243-L244)
takes the role's names from `init_mm_boundary_aliases`: the generic `_end`
([`GENERIC_INIT_MM_BOUNDARY_ALIASES`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L42)),
which aarch64 keeps, and `__brk_base` added on x86_64
([`x86_64.py#L98-L103`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L98-L103))
and x86_32 ([`x86_32.py#L28-L33`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_32.py#L28-L33)),
which shares `arch/x86/kernel/setup.c`. When kallsyms holds none of them,
[`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
stops with *"mm_struct.brk: target(s) __brk_base/_end not in kallsyms"* (`_end` alone on aarch64).

**Why this value.** No threshold is tuned. x86 starts the variable at
[`_brk_end`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup.c#L76)
`= __brk_base`, so `__brk_base` is the label the stored word equals until early boot moves it;
`_end` is the label arm64 stores. The window cap is the leg's shared bound. On x86_32 early boot
always moves the value before `setup_arch` stores it (see
[What it is in the kernel](#what-it-is-in-the-kernel)). There `__brk_base` never matches, so a
table that names the labels gives zero hits and a refusal.

**Pinned by.** [`test_x86_32_keeps_brk_base_as_the_shared_setup_c_implies`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_init_mm_boundary_aliases.py#L35),
[`test_x86_64_appends_startup_64_and_brk_base`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_init_mm_boundary_aliases.py#L21)
and [`test_aarch64_resolves_only_the_generic_names`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L640)
(all three pin the label sets only). No test runs the x86_32 rule against a moved `_brk_end`.

### One word equals a label address

**What is read.** Every word of the window, compared with the set of addresses the role's labels
resolve to.

**The check.** [`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
keeps each word in that set, and [`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
needs exactly one: an `EXACT` claim, one pointer wide, with the evidence `init_mm+0x… == &…`.
[`_describe_target`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L350)
names every symbol the run's symbol table has at the matched address, so a name that is not
one of the role's labels, such as `__bss_stop`, can appear in the evidence. Zero hits or two and more give
*"mm_struct.brk: expected 1 boundary hit(s) in init_mm, found N (…)"*.

**Why this value.** `expect` is 1 because `setup_initial_init_mm` writes the heap end into one
member only. The discriminator is address equality, and its decoy is the moved brk pointer. On x86
[`extend_brk`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup.c#L195) hands
out pages from the brk area and advances
[`_brk_end`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup.c#L207). If early boot
called it before `setup_arch` stored the value, the word lies between
[`__brk_base`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L410)
and [`__brk_limit`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L413),
equals no listed label, and the rule refuses on zero hits rather than guessing. On x86_32 the
early page tables always move it.

The x86 `_end`
([`_end`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L417)) lies
after `__brk_limit`, so it is not a second match for an unmoved word. The decoys every window
shares are on the leg A [decoys](../leg-a-anchors.md#decoys) list.

**Illustration.** ![The end of an x86_64 image: __bss_stop and __brk_base share an address, the brk area runs to __brk_limit, _end follows; init_mm.brk equal to __brk_base pins brk, a moved _brk_end matches no label and refuses](../../assets/diagrams/anchor-brk-area.svg)

**Worked example** (from the unit tests' synthetic kernel,
[`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)).
On x86_64 `__brk_base` and `__bss_stop` share `0xffffffff82400000` (the image base plus
0x1400000), and `brk` is slot 35, +0x118. That word is the only match, so the claim is
`mm_struct.brk` at +0x118, 8 bytes, `EXACT`, with evidence ending `== &__brk_base/__bss_stop`.
Had `_brk_end` moved to, say, `0xffffffff82403000` (illustrative), no word would match.

**Pinned by.** [`test_alias_sets_match_by_address_and_name_every_alias`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L170)
(the evidence string) and [`test_every_laid_out_member_is_pinned_and_nothing_else`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L104)
(the offset).
No tracked test runs the moved-`_brk_end` case; the refusal is the generic count refusal of
[`test_wrong_hit_count_refuses_the_whole_set_naming_candidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L241)
(shown on `cred`).

### Merge with leg B

**What is read.** No memory: this claim and leg B's claim for the same member, if any.

**The check.** [Leg B](../leg-b-code-offsets.md#code-vote) names `brk` in 1 aarch64 function and
no x86_64 function ([accessor members](../reference/accessor-members.md)). It needs two functions
to agree, so it never claims `brk` and the anchor claim stands alone. If leg B ever did claim it,
the [merge](../leg-b-code-offsets.md#merge-with-leg-a) would join agreeing offsets as
`anchor+code` and drop both on *"mm_struct.brk: offset disagreement, …; both dropped"*
([`merge.py#L141`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L141)).
The [order witness](../../reference/glossary.md#order-witness) checks `task_struct` pins only. On
a contradiction the leg withholds the `ORDINAL` claims and skips population and leg B, but keeps
every `EXACT` pin, this one included ([`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)).

**Why this value.** Two independent sources must agree or neither stands.

**Illustration.** ![Leg A and leg B claims for one member: agreeing claims merge, disagreeing claims are both dropped](../../assets/diagrams/layout-merge-agree-disagree.svg)

**Worked example** (illustrative). On aarch64 one leg B function reads `brk` at +0x118: a lone
vote, refused, and leg A's +0x118 is kept as `anchor`.

**Pinned by.** [`test_single_function_is_refused_even_with_anchor_corroboration`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_accessors.py#L143)
(the lone vote, shown on `task_struct.pid`) and
[`test_disagreeing_with_an_anchor_drops_both_and_names_both_offsets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L153)
(shown on `comm`). For the witness: [`test_other_structs_are_ignored`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_order.py#L120)
(shown on `pgd` and `owner`),
[`test_a_violation_refuses_population_and_withholds_ordinal_claims`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L440)
and [`test_an_order_violation_skips_the_code_stage`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L692)
(both shown on `task_struct` pins).

## Why the answer is unique

`setup_arch` writes the heap end into exactly one member of `init_mm`, so at most one word
matches. On x86 the stored word is the value of the
variable [`_brk_end`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup.c#L76), which starts at
`__brk_base`; that is why the x86 label sets list `__brk_base`. When early boot did reserve brk
pages, the stored value lies past `__brk_base` and need not equal any listed label. It then
refuses on zero hits rather than guessing. On x86_32 early boot always reserves them, so there the
rule always refuses. The rule demands one hit and has no tie-break: a second match refuses it.

### When it declines

- *"init_mm: not in kallsyms"*: `init_mm` has no address, named or derived, so no `init_mm`
  rule runs.
- *"mm_struct.brk: target(s) __brk_base/_end not in kallsyms"* (the list follows the port): the table
  names none of the role's labels. A port that listed no labels for the role would read
  *"target(s) <none spelled for role 'brk'> not in kallsyms"*.
- *"mm_struct.brk: expected 1 boundary hit(s) in init_mm, found N (…)"*: no word, or more than
  one, equals a label. The candidate offsets are listed.
- *"mm_struct.brk: offset disagreement, …; both dropped"*: the merge found leg B placing the
  member elsewhere. With the bundled accessor model leg B never claims `brk`, so this refusal
  does not occur.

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
