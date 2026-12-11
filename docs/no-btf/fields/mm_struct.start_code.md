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

1. `_scan_window` reads `init_mm` from its base to the next symbol in the run's symbol table,
   capped at `WINDOW_CAP` (16 KiB), and masks every pointer-sized word with `arch.mask_pointer`.
2. `rule_targets` takes the names `init_mm_boundary_aliases["start_code"]` lists for the port:

    | Port | Labels for `start_code` |
    |---|---|
    | aarch64 (the generic set) | `_text`, `_stext` |
    | x86_64 | `_text`, `_stext`, `startup_64` (a third kallsyms name at `_text`) |
    | x86_32 | `_text`, `_stext` |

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

[Leg B](../leg-b-code-offsets.md) can also claim `mm_struct.start_code`: the accessor model names 1
x86_64 and 2 aarch64 functions that touch it ([accessor members](../reference/accessor-members.md)).
Leg B needs two independent functions, so on x86_64 it can only refuse. The
[merge](../index.md#the-merge-rule) joins agreeing claims (source `anchor+code`, tier stays
`EXACT`) and drops both when the offsets differ.

## Details

The three steps below follow the chart. The mechanism every `boundary` rule shares is on the leg A
page: [how far the window reads](../leg-a-anchors.md#anchor-window),
[`boundary` rules](../leg-a-anchors.md#kind-boundary) and [counting hits](../leg-a-anchors.md#counting).
This section covers what is specific to `start_code`.

### Reading `init_mm` and naming the role's labels

**What is read.** The [instance window](../../reference/glossary.md#instance-window) of `init_mm`:
its pointer-aligned words from the base to the next symbol in the run's symbol table, at most
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB), each masked by
`canonical_pointer` ([`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)).
The member is [`start_code`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L922),
an `unsigned long` declared on one line with `end_code`, `start_data` and `end_data`; the line is
the same in 3.10 ([`start_code`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/mm_types.h#L365)).
Since 5.14 it is written once, by [`setup_initial_init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L50),
from the label the port passes: [`_text`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L122)
on x86, [`_stext`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L174) on arm64.

**The check.** The rule is
[`AnchorRule("mm_struct", "start_code", "init_mm", "boundary", role=START_CODE_ROLE)`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L197),
with [`START_CODE_ROLE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L135) `= "start_code"`:
no targets, `expect` 1, `inner_words` 0, no `since` or `until`, so it runs even when the kernel
version is unknown. [`rule_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L243-L244)
takes the role's names from `init_mm_boundary_aliases`: the generic `_text`, `_stext`
([`GENERIC_INIT_MM_BOUNDARY_ALIASES`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L42)),
which aarch64 and x86_32 keep ([`x86_32.py#L28-L33`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_32.py#L28-L33)),
and x86_64 adds `startup_64` ([`x86_64.py#L98-L103`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L98-L103)).
When kallsyms holds none of them, [`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
stops with *"mm_struct.start_code: target(s) _stext/_text/startup_64 not in kallsyms"* (the names
sorted, per port) before any word is counted.

**Why this value.** No threshold is tuned. The labels are the ones the kernel's own `setup_arch`
passes, and `startup_64` is the first instruction of the x86_64 image, a third name at `_text`.
The window cap is the leg's shared bound.

**Pinned by.** [`test_boundary_rules_carry_a_role_and_no_targets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L135),
[`test_x86_64_appends_startup_64_and_brk_base`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_init_mm_boundary_aliases.py#L21)
and [`test_aarch64_resolves_only_the_generic_names`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L640).

### One word equals a label address

**What is read.** Every word of the window, compared with the set of addresses the role's labels
resolve to.

**The check.** [`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
keeps each word in that set, and [`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
needs exactly one. One hit is an `EXACT` claim at the hit's offset, one pointer wide, with the
evidence `init_mm+0x… == &…`; [`_describe_target`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L350)
names every symbol the run's symbol table has at the matched address, listed or not. Zero hits
or two and more give
*"mm_struct.start_code: expected 1 boundary hit(s) in init_mm, found N (…)"* with the candidate
offsets.

**Why this value.** `expect` is 1 because `setup_initial_init_mm` writes the start of text into
one member only. The discriminator is address equality against a set. On x86 the labels spell one
address, so matching the set adds names, not hits. The decoys are specific to the role:

- On x86 `_text` and `_stext` are one address ([`_stext`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L123)),
  and `startup_64` is a third name there: one word, one hit.
- On arm64 [`_text`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L170)
  is the image head, a different address before `_stext`. `setup_arch` stores `_stext`
  ([`setup_initial_init_mm`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/setup.c#L280)),
  and no other `init_mm` member stores `_text`, so the extra label adds no hit.
- `end_code` holds `_etext`, a different address, and has its own `symbol` rule.

The decoys every window shares are on the leg A [decoys](../leg-a-anchors.md#decoys) list.

**Illustration.** ![init_mm's words: pgd, two self-pointing list heads, start_code matched to _text through the boundary role, end_code, end_data, brk and user_ns](../../assets/diagrams/anchor-init-mm-words.svg)

**Worked example** (from the unit tests' synthetic kernel,
[`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)).
On x86_64 `_text`, `_stext` and `startup_64` all sit at the image base `0xffffffff81000000`, and
`start_code` is slot 31, +0xf8. That word is the only one equal to the base, so the claim is
`mm_struct.start_code` at +0xf8, 8 bytes, `EXACT`, with evidence ending `== &_stext/_text/startup_64`.

**Pinned by.** [`test_alias_sets_match_by_address_and_name_every_alias`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L170)
(the evidence string) and [`test_every_laid_out_member_is_pinned_and_nothing_else`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L104)
(the offset). No test asserts the tier of an `mm_struct` claim other than `owner`.

### Merge with leg B

**What is read.** No memory: this claim and leg B's code-derived claim for the same member, if
any.

**The check.** [Leg B](../leg-b-code-offsets.md#code-vote) names 2 aarch64 functions and 1 x86_64
function that touch `start_code` ([accessor members](../reference/accessor-members.md)). The
[merge](../leg-b-code-offsets.md#merge-with-leg-a) joins agreeing claims as `anchor+code`, tier
`EXACT`, and on different offsets drops both with *"mm_struct.start_code: offset disagreement, …;
both dropped"* ([`merge.py#L141`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L141)).
The [order witness](../../reference/glossary.md#order-witness) checks `task_struct` pins only. On
a contradiction the leg withholds the `ORDINAL` claims and skips population and leg B, but keeps
every `EXACT` pin, this one included ([`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)).

**Why this value.** Two independent sources must agree or neither stands.

**Illustration.** ![Leg A and leg B claims for one member: agreeing claims merge, disagreeing claims are both dropped](../../assets/diagrams/layout-merge-agree-disagree.svg)

**Worked example** (illustrative). Leg A pins +0xf8 and leg B's aarch64 vote also reads +0xf8:
one claim, source `anchor+code`. Had leg B read +0x100, both would be dropped.

**Pinned by.** [`test_agreeing_with_an_exact_anchor_joins_sources_and_stays_exact`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L124)
and [`test_disagreeing_with_an_anchor_drops_both_and_names_both_offsets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L153)
(both shown on `comm`). For the witness: [`test_other_structs_are_ignored`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_order.py#L120)
(shown on `pgd` and `owner`),
[`test_a_violation_refuses_population_and_withholds_ordinal_claims`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L440)
and [`test_an_order_violation_skips_the_code_stage`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L692)
(both shown on `task_struct` pins).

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
