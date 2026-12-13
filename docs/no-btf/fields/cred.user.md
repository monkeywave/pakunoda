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

The pointer `user` identifies the `user_struct` that accounts for resources used by the task's
real user, e.g. locked memory and pipe buffers. In `init_cred`, a single word contains the
address of `root_user`. Its position gives the offset of `user`.

## At a glance

| | |
|---|---|
| Kernel object | [`cred.user`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L138) |
| Used when | Without BTF, leg A reads `init_cred` and looks up `root_user` in kallsyms. |
| Architectures | x86_64, aarch64 and x86_32. The pointer occupies 8 bytes on x86_64 and aarch64 and 4 bytes on x86_32. |
| Kernel versions | All kernels with `struct cred`. The rule specifies neither `since` nor `until`. |
| Tier | EXACT |
| Emitted to the ISF | No. Pakunoda records the claim under `layout_types` in the run metadata and omits the member from `cred` (see [what reaches the ISF](../index.md#what-reaches-the-isf)). |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

In [`struct cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L111),
[`user`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L138) follows the
eight IDs and the capability sets. The initialiser of
[`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44) sets
[`user`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L59) to
[`INIT_USER`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched/user.h#L44).
This macro expands to `&root_user`, the address of the static object
[`root_user`](https://elixir.bootlin.com/linux/v6.12/source/kernel/user.c#L112). As the idle
task retains its credentials, the pointer still has this value in a memory image. The first
version of `struct cred` in v2.6.29 already included
[`user`](https://elixir.bootlin.com/linux/v2.6.29/source/include/linux/cred.h#L139).

![The solver compares the words of init_task with known symbol addresses. It uses the same procedure for init_cred.](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

In `rules.ANCHOR_RULES`, the entry for `cred.user` is
`AnchorRule("cred", "user", "init_cred", "symbol", ("root_user",))`. This `symbol` rule expects
one match, uses no inner words and has no release limits (see
[anchor rules](../reference/anchor-rules.md)). The [leg A page](../leg-a-anchors.md) describes
the complete procedure.

1. Starting at `init_cred`, `_scan_window` reads pointer-sized words up to the next symbol or
   `WINDOW_CAP`. It applies `arch.mask_pointer` to each non-NULL pointer. With a text-only
   table, the layout leg can derive the base (see
   [`init_cred`](../../no-kallsyms/symbols/init_cred.md)).
2. The function `rule_targets` supplies the target name `root_user`. The solver looks up its
   addresses in the symbol table.
3. For each word that equals a target address, `_symbol_hits` records a match.
4. If exactly one word matches, `_resolve_counted` records an `EXACT` claim of pointer width at
   that offset. The evidence reads `init_cred+0x… == &root_user`.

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

The offset also limits the search for the eight IDs. Since they precede `user`, the
[population leg](../leg-a-population.md#pin-cred-ids) can end the window for the
[id octet rule](cred.uid.md) at `cred.user` if this member lies within the window. A similar
sequence further into the structure can then no longer qualify.

The model for [Leg B](../leg-b-code-offsets.md) includes three x86_64 functions that access
`cred.user` (see [accessor members](../reference/accessor-members.md)). On aarch64, only one
function can vote, which leaves the anchor as the sole source. If both legs give the same
offset, the [merge](../index.md#the-merge-rule) records both sources and retains `EXACT`. A
disagreement removes both claims.

## Details

For `cred.user`, the following three steps correspond to the chart above. The leg A guide
explains [where the instance address comes from](../leg-a-anchors.md#instance-addresses), how
[`symbol` rules](../leg-a-anchors.md#kind-symbol) work and the procedure for
[counting hits](../leg-a-anchors.md#counting). It also describes the release limits
[`since` and `until`](../leg-a-anchors.md#version-bounds) and the common
[decoys](../leg-a-anchors.md#decoys).

### Reading `init_cred` and naming `root_user`

**What is read.** Starting at `init_cred`,
[`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)
reads the aligned, pointer-sized words in the
[instance window](../../reference/glossary.md#instance-window). The next symbol or
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB) limits the window. An
unreadable word ends the sequence. Each value passes through `canonical_pointer`.

The symbol table supplies the base address. If it is missing, rule C can derive it from
`init_task`
([`leg.py#L375`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L375)).
Without either source, the solver reports *"init_cred: not in kallsyms"* for the instance and
skips its rules
([`anchors.py#L207-L212`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L207-L212)).

The member [`user`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L138) has
type `struct user_struct *`. Linux used the same declaration for
[`user`](https://elixir.bootlin.com/linux/v2.6.29/source/include/linux/cred.h#L139) when it
introduced `struct cred` in v2.6.29. The initialiser sets
[`user`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L59) to
[`INIT_USER`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched/user.h#L44),
which expands to `&root_user`. In v2.6.29, `sched.h` defined
[`INIT_USER`](https://elixir.bootlin.com/linux/v2.6.29/source/include/linux/sched.h#L683).

**The check.** The rule
[`AnchorRule("cred", "user", "init_cred", "symbol", ("root_user",))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L234)
specifies `root_user` as the target, with `expect` set to 1 and `inner_words` to 0. With no
`since` or `until` limit, the rule also applies when the release is unknown.

To identify the target,
[`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
calls
[`rule_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L235).
No port defines an alias for `root_user`. If the symbol table lacks the address, the solver
reports *"cred.user: target(s) root_user not in kallsyms"* before counting matches
([`UNNAMED_TARGET_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L62)).

Although [`root_user`](https://elixir.bootlin.com/linux/v6.12/source/kernel/user.c#L112) is a
global, the kernel does not export it. Thus, the
[`__ksymtab`](../../reference/glossary.md#ksymtab) search cannot supply the name. The layout leg
has no derivation for this target either. With a
[text-only table](../../reference/glossary.md#kallsyms-all) and a known address for `init_cred`,
the rule therefore reports the missing target.

**Why this value.** The kernel initialiser specifies the target. The window uses the same upper
bound as the other anchor rules.

**Pinned by.**
[`test_missing_instance_is_a_named_refusal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L333)
checks that a missing `init_cred` prevents the anchor claims for `cred`. The test
[`test_missing_target_refuses_rather_than_pins`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L253)
covers a missing target on another member.

### One word equals `&root_user`

**What is read.** The solver compares the pointer-sized words in the window with the address of
`root_user`.

**The check.** For each word that equals `&root_user`,
[`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
records the offset. If exactly one matches,
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
assigns `cred.user` to this offset. The claim spans one pointer and has tier `EXACT`. Its
evidence reads `init_cred+0x… == &root_user`.

A different count gives *"cred.user: expected 1 symbol hit(s) in init_cred, found N (…)"*. The
message includes the candidate offsets.

**Why this value.** The initialiser of
[`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44) stores
`&root_user` in a single member. Other pointers refer to `&init_user_ns`, `&init_groups` and,
from v5.14 onwards, `&init_ucounts`. Thus, `expect` is 1.

Equality with the target address identifies the offset independently of the position chosen by
the compiler. This matters because the kernel marks `struct cred` with `__randomize_layout`.
Even on a [RANDSTRUCT](../../reference/glossary.md#randstruct) build, the comparison itself can
locate the field. The [order witness](../../reference/glossary.md#order-witness) checks only
`task_struct`.

The section on [decoys](../leg-a-anchors.md#decoys) describes tagged pointers and words from
neighbouring objects. When the table names `init_cred`, the next symbol usually ends the window
before the reader reaches another object.

**Illustration.** The figure under *What it is in the kernel* shows the comparison for
`init_task`. In `init_cred`, the solver looks for the word equal to `&root_user`.

**Worked example.** The synthetic x86_64 kernel in
[`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)
places `user`, `user_ns` and `group_info` at word indices 16, 17 and 18 of `init_cred`. Only the
word at `+0x80` equals `&root_user`. The result is an 8-byte `EXACT` claim for `cred.user` at
`+0x80`.

The test maps the first 21 words. A second copy of `&root_user` at `+0xf0` lies beyond an
unreadable gap. The search stops at this gap, so the extra copy does not affect the count.

**Pinned by.**
[`test_every_laid_out_member_is_pinned_and_nothing_else`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L104)
and
[`test_a_word_past_an_unreadable_gap_is_outside_the_window`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L690)
cover the offset and the effect of an unreadable gap. The test
[`test_an_unreadable_instance_refuses_every_rule_quietly`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L699)
checks the *"found 0 (none)"* refusal for `cred.user`.

### Merge and the octet bound

**What is read.** This step uses the claims from the current run. It requires no further reads.

**The check.** On x86_64, [leg B](../leg-b-code-offsets.md) can also identify `user`. The
[merge](../leg-b-code-offsets.md#merge-with-leg-a) combines matching claims. If the offsets
differ, it reports *"cred.user: offset disagreement, …; both dropped"* (see
[`merge.py#L141`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L141)).
The single function in the aarch64 model can cast only one vote, which is insufficient
([`accessors.py#L325`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessors.py#L325)).

Independently of the merge,
[`_octet_window_end`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L849)
uses the anchored offset to limit the population search. The eight IDs must end at or before
`cred.user`.

**Why this value.** Since v2.6.29, the kernel has declared the IDs from
[`uid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L113) to `fsgid`
before `user`. Applying this bound assumes that `struct cred` retains its declaration order. The
address comparison that identifies `user` is independent of this assumption.

**Illustration.**
![The eight 4-byte IDs in several credentials show how a shift of four bytes can break the pattern.](../../assets/diagrams/population-cred-octet.svg)

**Worked example** (from the test). The figure places `securebits` at `+0x28`. In a separate
synthetic test, `cred.user` occupies this position and the population stage accepts only the
sequence at `+0x8`. The evidence includes *"octet ends by cred.user+0x28"*.

**Pinned by.**
[`test_the_anchored_cred_user_bounds_the_octet_from_the_right`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L738)
checks the upper bound. The tests
[`test_single_function_is_refused_even_with_anchor_corroboration`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_accessors.py#L143)
and
[`test_disagreeing_with_an_anchor_drops_both_and_names_both_offsets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L153)
illustrate the single-vote refusal on `task_struct.pid` and an offset disagreement on
`task_struct.comm`, respectively.

## Why the answer is unique

Only one member of `init_cred` contains `&root_user` in the kernel initialiser. If the same
address occurs twice in the search window, the solver cannot distinguish the two positions and
rejects both. The [order witness](../index.md#the-randstruct-check) examines `task_struct` alone
and therefore has no effect on this `EXACT` claim.

### When it declines

- *"cred.user: target(s) root_user not in kallsyms"* The solver has an address for `init_cred`
  but lacks `root_user`. A text-only kallsyms table (`CONFIG_KALLSYMS_ALL=n`) omits the target
  and the kernel does not export it.
- *"cred.user: expected 1 symbol hit(s) in init_cred, found N (…)"* Either no word matches or
  several do. The message lists the candidate offsets.
- *"init_cred: not in kallsyms"* Neither the symbol table nor a derivation supplied the address.
  The solver skips all `init_cred` rules. Kernels before v2.6.29 lack this object.
- *"cred.user: offset disagreement, …; both dropped"* Leg B gives a different offset for this
  member.

The run records each refusal under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
