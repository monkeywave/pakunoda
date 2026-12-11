---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/rules.py
  - src/pakunoda/recovery/layout/anchors.py
tests:
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_rules.py
---

# `cred.user`

`user` points at the `user_struct` that accounts the task's real user (for example locked memory and pipe buffers). Pakunoda pins its offset from the one word of `init_cred` that holds the address of `root_user`.

## At a glance

| | |
|---|---|
| Kernel object | [`cred.user`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L138) |
| Used when | no BTF; leg A anchors on `init_cred`, and kallsyms names `root_user` |
| Architectures | x86_64, aarch64 and x86_32; the claim is one pointer: 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | every kernel with `struct cred`; the rule has no `since` or `until` |
| Tier | EXACT |
| Emitted to the ISF | run metadata only: the claim is recorded under `layout_types` in the run metadata, but the emitter does not write it as a member of `cred` (see [what reaches the ISF](../index.md#what-reaches-the-isf)) |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

[`user`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L138) is declared after the eight ids and the capability sets of
[`struct cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L111). The static
[`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44) sets
[`user`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L59) to
[`INIT_USER`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched/user.h#L44), which expands to `&root_user`, the static
[`root_user`](https://elixir.bootlin.com/linux/v6.12/source/kernel/user.c#L112). The idle task never changes its credentials, so the word
still reads `&root_user` in a memory image. The member is already there in 2.6.29, where
`struct cred` first appears ([`user`](https://elixir.bootlin.com/linux/v2.6.29/source/include/linux/cred.h#L139)).

![init_task's words matched against named symbol addresses; init_cred is read the same way](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("cred", "user", "init_cred", "symbol", ("root_user",))` in
`rules.ANCHOR_RULES`: kind `symbol`, expect 1, no inner words, no version window
([anchor rules](../reference/anchor-rules.md)). The [leg A page](../leg-a-anchors.md) explains the
solver in full.

1. `_scan_window` reads `init_cred` from its base to the next symbol in the run's symbol table, capped at
   `WINDOW_CAP`, and takes every pointer-sized word, each masked by `arch.mask_pointer`.
   On a text-only table the `init_cred` address can come from the layout leg's derivation
   (see [`init_cred`](../../no-kallsyms/symbols/init_cred.md)).
2. `rule_targets` resolves `root_user` to its addresses in the run's symbol table.
3. `_symbol_hits` collects every word equal to one of those addresses.
4. `_resolve_counted` turns exactly one hit into an `EXACT` claim of pointer width at that offset,
   with the evidence `init_cred+0x… == &root_user`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(read the init_cred window) --> B{root_user named?}
    B -->|yes| C(count words equal to root_user)
    C --> D{one hit?}
    D -->|yes| E[EXACT at that offset]
    E --> F(merge with leg B)
    B -->|no| X[refused]
    D -->|0 or 2+| X
```

The pin has a second use. When it stands, the [population leg](../leg-a-population.md#pin-cred-ids) ends the window of the [id octet rule](cred.uid.md) at `cred.user`, because the eight ids are declared before it; a consistent-looking run deeper in the cred can then not survive.

[Leg B](../leg-b-code-offsets.md) can also claim `cred.user` on x86_64, where the accessor model names it in 3 functions ([accessor members](../reference/accessor-members.md)). On aarch64 the model names it in 1 function only, and a member only one function votes for is never claimed, so there the anchor stands alone. The [merge](../index.md#the-merge-rule) joins the two claims when they agree (tier stays `EXACT`, both sources listed) and drops both when the offsets differ.

## Details

The three steps below follow the chart. The mechanism every `symbol` rule shares is on the leg A
page: [where the instance address comes from](../leg-a-anchors.md#instance-addresses),
[`symbol` rules](../leg-a-anchors.md#kind-symbol), [counting hits](../leg-a-anchors.md#counting),
[`since` and `until`](../leg-a-anchors.md#version-bounds) and the shared
[decoys](../leg-a-anchors.md#decoys). This section covers what is specific to `cred.user`.

### Reading `init_cred` and naming `root_user`

**What is read.** The [instance window](../../reference/glossary.md#instance-window) of
`init_cred`: its pointer-aligned words from the base to the next named symbol, at most
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB), each masked by
`canonical_pointer` ([`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)).
The base is the table's `init_cred`, else the one rule C derives from `init_task`
([`leg.py#L375`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L375)).
Without either, every `init_cred` rule stops at *"init_cred: not in kallsyms"*
([`anchors.py#L207-L212`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L207-L212)).
The member is [`user`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L138), a
`struct user_struct *`, declared the same way when `struct cred` first appears in 2.6.29
([`user`](https://elixir.bootlin.com/linux/v2.6.29/source/include/linux/cred.h#L139)). The
initialiser writes [`user`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L59)
`= INIT_USER`, and [`INIT_USER`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched/user.h#L44)
is `&root_user`; in 2.6.29 the macro sat in `sched.h`
([`INIT_USER`](https://elixir.bootlin.com/linux/v2.6.29/source/include/linux/sched.h#L683)).

**The check.** The rule is
[`AnchorRule("cred", "user", "init_cred", "symbol", ("root_user",))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L234):
target `root_user`, `expect` 1, `inner_words` 0, no `since` or `until`, so it runs even when the
kernel version is unknown. [`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
resolves the target through [`rule_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L235);
no port lists an alias for `root_user`. When the run's symbol table has no address for it, the rule
stops with *"cred.user: target(s) root_user not in kallsyms"*
([`UNNAMED_TARGET_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L62))
before any word is counted. [`root_user`](https://elixir.bootlin.com/linux/v6.12/source/kernel/user.c#L112)
is a global but not exported, so the [`__ksymtab`](../../reference/glossary.md#ksymtab) carve never
names it, and the leg derives no `root_user`. On a
[text-only table](../../reference/glossary.md#kallsyms-all) the rule therefore ends in the unnamed
refusal whenever `init_cred` has an address.

**Why this value.** No threshold is tuned here. The target is the name the kernel's own
initialiser writes into the member, and the window cap is the leg's shared bound.

**Pinned by.** [`test_missing_instance_is_a_named_refusal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L333)
(no `init_cred`, no `cred` claim) and
[`test_missing_target_refuses_rather_than_pins`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L253)
(the unnamed refusal, shown on another member).

### One word equals `&root_user`

**What is read.** Every word of the window, compared with the address of `root_user`.

**The check.** [`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
keeps each word equal to the address, and
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
needs exactly one. One hit is an `EXACT` claim at the hit's offset, one pointer wide, with the
evidence `init_cred+0x… == &root_user`. Zero hits or two and more give
*"cred.user: expected 1 symbol hit(s) in init_cred, found N (…)"* with the candidate offsets.

**Why this value.** `expect` is 1 because the initialiser writes `&root_user` into one member and
no other: the remaining pointers of `init_cred` read `&init_user_ns`, `&init_groups` and, from 5.14,
`&init_ucounts` ([`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44)).
The discriminator is address equality, which does not depend on where the compiler put the member.
That matters here because `struct cred` is `__randomize_layout`: under
[RANDSTRUCT](../../reference/glossary.md#randstruct) the pin still measures the real offset, and the
[order witness](../../reference/glossary.md#order-witness) checks only `task_struct`, so it does not
test this claim. The decoys of every window (words of the next object, tagged pointers) are on the
shared [decoys](../leg-a-anchors.md#decoys) list; with a named `init_cred` the window ends at the
next symbol, so the neighbouring object is rarely read.

**Illustration.** The figure under *What it is in the kernel*: `init_cred` is read like `init_task`,
one word against one named address.

**Worked example.** In the synthetic kernel of the unit tests
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)),
on x86_64, `init_cred` maps 21 words and `user`, `user_ns` and `group_info` sit at word 16, 17
and 18. The word at +0x80 is the only one equal to `&root_user`, so the claim is `cred.user` at
+0x80, 8 bytes, `EXACT`. A second `&root_user` written at +0xf0 lies past the mapped words, outside
the window, and changes nothing.

**Pinned by.** [`test_every_laid_out_member_is_pinned_and_nothing_else`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L104),
[`test_a_word_past_an_unreadable_gap_is_outside_the_window`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L690)
and [`test_an_unreadable_instance_refuses_every_rule_quietly`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L699)
(the *"found 0 (none)"* refusal for `cred.user`).

### Merge and the octet bound

**What is read.** No memory: this run's claims.

**The check.** On x86_64 [leg B](../leg-b-code-offsets.md) can claim `user` too, and the
[merge](../leg-b-code-offsets.md#merge-with-leg-a) joins agreeing claims or drops both on
*"cred.user: offset disagreement, …; both dropped"*
([`merge.py#L141`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L141)).
On aarch64 one modelled function can vote at most once, and a lone vote is refused
([`accessors.py#L325`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessors.py#L325)).
Separately, [`_octet_window_end`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L849)
hands the pinned offset to the population leg, which then accepts only an id octet that ends at or
before `cred.user`.

**Why this value.** The ids [`uid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L113)
to `fsgid` precede `user` in the declaration on every kernel since 2.6.29. The bound uses that
order, so it rests on an unrandomised `struct cred`; the anchor pin itself does not.

**Illustration.** ![The head of struct cred: the eight 4-byte ids tested over several creds, the true slot consistent and the slot four bytes later failing](../../assets/diagrams/population-cred-octet.svg)

**Worked example** (from the test). With `cred.user` pinned at +0x28, the population leg keeps the
octet at +0x8 and records *"octet ends by cred.user+0x28"* in its evidence.

**Pinned by.** [`test_the_anchored_cred_user_bounds_the_octet_from_the_right`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L738),
[`test_single_function_is_refused_even_with_anchor_corroboration`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_accessors.py#L143)
(shown on `task_struct.pid`)
and [`test_disagreeing_with_an_anchor_drops_both_and_names_both_offsets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L153)
(shown on `task_struct.comm`).

## Why the answer is unique

The kernel writes `&root_user` into exactly one member of `init_cred`, so exactly one word of the window
equals that address. The rule demands one hit and takes no tie-break: two such words refuse it.
The [order witness](../index.md#the-randstruct-check) checks only `task_struct` pins, so this
`EXACT` claim is not subject to it.

### When it declines

- *"cred.user: target(s) root_user not in kallsyms"*: kallsyms has no address for `root_user`. A
  text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`) does not name `root_user`, and `root_user` is not
  exported, so this is the outcome there whenever `init_cred` has an address.
- *"cred.user: expected 1 symbol hit(s) in init_cred, found N (…)"*: no word, or more than
  one, equals the target. The candidate offsets are listed.
- *"init_cred: not in kallsyms"*: `init_cred` has no address, named or derived, so no `init_cred`
  rule runs. A kernel before 2.6.29 has no `init_cred`.
- *"cred.user: offset disagreement, …; both dropped"*: the merge found leg B placing the member elsewhere.

Every refusal is recorded under `layout_types.refusals`. See [regimes](../../how-it-works/regimes.md)
and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
