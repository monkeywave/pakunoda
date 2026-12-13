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

# `cred.user_ns`

A task's capabilities and keyrings are relative to the user namespace that `user_ns` identifies.
Pakunoda locates this pointer in `init_cred` by looking for the only word that contains the
address of `init_user_ns`.

## At a glance

| | |
|---|---|
| Kernel object | [`cred.user_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L139) |
| Used when | Without BTF, leg A reads `init_cred` and uses the address of `init_user_ns` from kallsyms or the `__ksymtab` search. |
| Architectures | x86_64, aarch64 and x86_32. The pointer occupies 8 bytes on x86_64 and aarch64 and 4 bytes on x86_32. |
| Kernel versions | Kernels with `user_ns` in `struct cred`. The rule has no `since` or `until` limit. On older kernels, a count of zero can exclude the field. |
| Tier | EXACT |
| Emitted to the ISF | No. Pakunoda records the claim under `layout_types` in the run metadata and omits the member from `cred` (see [what reaches the ISF](../index.md#what-reaches-the-isf)). |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

In [`struct cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L111),
[`user_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L139) follows
[`user`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L138). The
initialiser of [`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44)
sets [`user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L60) to the address
of [`init_user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/user.c#L37), the
initial user namespace. When Linux introduced `struct cred` in v2.6.29, the structure lacked
this field. The kernel added
[`user_ns`](https://elixir.bootlin.com/linux/v2.6.39/source/include/linux/cred.h#L149) in
v2.6.39.

![The solver compares the words of init_task with known symbol addresses. It uses the same procedure for init_cred.](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

In `rules.ANCHOR_RULES`, the entry for `cred.user_ns` is
`AnchorRule("cred", "user_ns", "init_cred", "symbol", ("init_user_ns",))`. This `symbol` rule
expects one match, uses no inner words and has no release limits (see
[anchor rules](../reference/anchor-rules.md)). The [leg A page](../leg-a-anchors.md) describes
the complete procedure.

1. Starting at `init_cred`, `_scan_window` reads pointer-sized words up to the next symbol or
   `WINDOW_CAP`. It applies `arch.mask_pointer` to each non-NULL pointer. With a text-only
   table, the layout leg can derive the base (see
   [`init_cred`](../../no-kallsyms/symbols/init_cred.md)).
2. The function `rule_targets` supplies the target name `init_user_ns`. The solver looks up its
   addresses in the symbol table.
3. For each word that equals a target address, `_symbol_hits` records a match.
4. If exactly one word matches, `_resolve_counted` records an `EXACT` claim of pointer width at
   that offset. The evidence reads `init_cred+0x… == &init_user_ns`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(read the init_cred window) --> B{init_user_ns?}
    B -->|named| C(count words equal to init_user_ns)
    C --> D{one hit?}
    D -->|yes| E[EXACT at that offset]
    E --> F(merge with leg B)
    B -->|not named| X[refused]
    D -->|0 or 2+| X
```

A separate rule looks for the same target in `init_mm` to identify
[`mm_struct.user_ns`](mm_struct.user_ns.md). The rules examine different instances and cannot
affect each other's counts. See [`init_user_ns`](../../no-kallsyms/symbols/init_user_ns.md) for
the symbol itself.

The model for [Leg B](../leg-b-code-offsets.md) identifies `cred.user_ns` in four aarch64
functions and six x86_64 functions (see [accessor members](../reference/accessor-members.md)). A
matching offset in both legs gives a single `EXACT` claim with both sources. If the offsets
differ, the [merge](../index.md#the-merge-rule) discards both claims.

## Details

For `cred.user_ns`, the following three steps correspond to the chart above. The leg A guide
explains [where the instance address comes from](../leg-a-anchors.md#instance-addresses), how
[`symbol` rules](../leg-a-anchors.md#kind-symbol) work and the procedure for
[counting hits](../leg-a-anchors.md#counting). It also describes the release limits
[`since` and `until`](../leg-a-anchors.md#version-bounds) and the common
[decoys](../leg-a-anchors.md#decoys).

### Reading `init_cred` and naming `init_user_ns`

**What is read.** Starting at `init_cred`,
[`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)
reads the aligned, pointer-sized words in the
[instance window](../../reference/glossary.md#instance-window). The next symbol or
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB) limits the window. An
unreadable word ends the sequence. Each value passes through `canonical_pointer`.

The symbol table supplies the base address. If it is missing, rule C can derive it from
`init_task`
([`leg.py#L375`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L375)).

The member [`user_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L139)
has type `struct user_namespace *`. In v2.6.38, the kernel still used `cred->user->user_ns` to
reach the namespace. In v2.6.39, it added the cached pointer
[`user_ns`](https://elixir.bootlin.com/linux/v2.6.39/source/include/linux/cred.h#L149). As in
v3.0 (see [`user_ns`](https://elixir.bootlin.com/linux/v3.0/source/kernel/cred.c#L57)), the
initialiser sets [`user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L60) to
`&init_user_ns`.

**The check.** The rule
[`AnchorRule("cred", "user_ns", "init_cred", "symbol", ("init_user_ns",))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L235)
specifies `init_user_ns` as the target, `expect` = 1 and `inner_words` = 0. It has no `since` or
`until` limit. Thus, on v2.6.29 through v2.6.38, the solver can examine the instance even though
it lacks this member. With the target available, the count is normally zero.

If the target address is missing, the solver reports *"cred.user_ns: target(s) init_user_ns not
in kallsyms"*
([`UNNAMED_TARGET_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L62)).
The layout leg cannot derive the address of
[`init_user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/user.c#L37). However, the
kernel exports the symbol with
[`EXPORT_SYMBOL_GPL`](https://elixir.bootlin.com/linux/v6.12/source/kernel/user.c#L84). Even
with a [text-only table](../../reference/glossary.md#kallsyms-all), the
[`__ksymtab` carve](../../no-kallsyms/index.md#ksymtab-carve) can therefore supply the name. If
rule C also locates `init_cred`, the solver can identify `user_ns`. The other two `cred` anchor
rules lack an exported target.

**Why this value.** The kernel initialiser specifies the target. The window uses the same upper
bound as the other anchor rules.

**Pinned by.**
[`test_without_derived_the_missing_name_stays_a_refusal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L837)
checks the refusal for a missing `init_user_ns`. The test
[`test_missing_instance_is_a_named_refusal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L333)
covers the absence of `init_cred` and the resulting loss of all `cred` anchor claims.

### One word equals `&init_user_ns`

**What is read.** The solver compares the pointer-sized words in the window with the address of
`init_user_ns`.

**The check.** For each word that equals `&init_user_ns`,
[`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
records the offset. If exactly one matches,
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
assigns `cred.user_ns` to this offset. The claim spans one pointer and has tier `EXACT`. Its
evidence reads `init_cred+0x… == &init_user_ns`.

A different count gives *"cred.user_ns: expected 1 symbol hit(s) in init_cred, found N (…)"*.
The message includes the candidate offsets.

The function
[`_describe_target`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L350)
adds `(derived)` only to names that the layout leg derived. These can include `init_cred`,
`init_files`, `init_mm` and `swapper_pg_dir`. The leg does not derive `init_user_ns`, so this
target receives no such annotation in a normal run.

**Why this value.** The initialiser of
[`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44) assigns
`&init_user_ns` to one member, so `expect` is 1. The other pointers refer to `&root_user`,
`&init_groups` and, since v5.14, `&init_ucounts`. Even if `__randomize_layout` changes the
member order in `struct cred`, the comparison remains valid. The
[order witness](../../reference/glossary.md#order-witness) does not test this structure.

Other static objects can contain the same address. For example, `init_mm.user_ns` has referred
to `init_user_ns` since v4.10. With a text-only table and a derived `init_cred`, the next named
symbol can be far away. If the 16 KiB window includes a second occurrence, the rule rejects both
positions. The shared list of [decoys](../leg-a-anchors.md#decoys) describes other causes of
extra matches.

**Illustration.** The figure under *What it is in the kernel* shows the comparison for
`init_task`. In `init_cred`, the solver looks for the word equal to `&init_user_ns`.

**Worked example.** The synthetic x86_64 kernel in
[`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)
places `user`, `user_ns` and `group_info` at word indices 16, 17 and 18 of `init_cred`. Only the
word at `+0x88` equals `&init_user_ns`. The result is an 8-byte `EXACT` claim for `cred.user_ns`
at `+0x88`. Its evidence reads `init_cred+0x88 == &init_user_ns`.

**Pinned by.**
[`test_every_laid_out_member_is_pinned_and_nothing_else`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L104)
checks the member offsets. The tests
[`test_without_derived_names_the_evidence_is_unmarked`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L831)
and
[`test_a_derived_name_is_marked_in_the_evidence`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L822)
cover the evidence. The latter explicitly supplies `init_user_ns` as a derived name.

### Merge with leg B

**What is read.** The merge uses the existing claims and requires no further reads.

**The check.** For [Leg B](../leg-b-code-offsets.md), six x86_64 functions or four aarch64
functions can contribute votes for `user_ns`. When both legs agree, the
[merge](../leg-b-code-offsets.md#merge-with-leg-a) records `anchor+code` as the source. If the
two offsets differ, it reports *"cred.user_ns: offset disagreement, …; both dropped"* (see
[`merge.py#L141`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L141)).

**Why this value.** If the two measurements differ, at least one must refer to the wrong word.
The merge has no evidence with which to choose one of them.

**Illustration.**
![Three task_struct members illustrate the merge. Matching offsets give one claim. A discrepancy invalidates both claims. A single anchor claim remains unchanged.](../../assets/diagrams/layout-merge-agree-disagree.svg)

**Worked example** (illustrative). The anchor gives `+0x88` for `user_ns` and two x86_64
functions give the same offset. The result is one claim with source `anchor+code`. If both
functions gave `+0x90`, the refusal would list both offsets and the merge would discard the
claims.

**Pinned by.**
[`test_agreeing_with_an_exact_anchor_joins_sources_and_stays_exact`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L124)
and
[`test_disagreeing_with_an_anchor_drops_both_and_names_both_offsets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L153)
test both outcomes on `task_struct.comm`.

## Why the answer is unique

Only one member of `init_cred` contains `&init_user_ns` in the kernel initialiser. If the same
address occurs twice in the search window, the solver cannot distinguish the two positions and
rejects both. The [order witness](../index.md#the-randstruct-check) examines `task_struct` alone
and therefore has no effect on this `EXACT` claim.

### When it declines

- *"cred.user_ns: target(s) init_user_ns not in kallsyms"* The table lacks `init_user_ns`. A
  text-only kallsyms table (`CONFIG_KALLSYMS_ALL=n`) omits this name, but the `__ksymtab` search
  can still recover it from the exports.
- *"cred.user_ns: expected 1 symbol hit(s) in init_cred, found N (…)"* Either no word matches or
  several do. The message lists the candidate offsets. With both symbols available, the search
  normally finds no matches on v2.6.29 through v2.6.38 because `struct cred` lacks `user_ns`.
- *"init_cred: not in kallsyms"* Neither the symbol table nor a derivation supplied the address.
  The solver skips all `init_cred` rules. Kernels before v2.6.29 lack this object.
- *"cred.user_ns: offset disagreement, …; both dropped"* Leg B gives a different offset for this
  member.

The run records each refusal under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
