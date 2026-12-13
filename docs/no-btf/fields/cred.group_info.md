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

# `cred.group_info`

The pointer `group_info` identifies the supplementary groups of a task. To locate this field,
Pakunoda searches `init_cred` for the only word that contains the address of `init_groups`.

## At a glance

| | |
|---|---|
| Kernel object | [`cred.group_info`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L141) |
| Used when | Without BTF, leg A reads `init_cred` and looks up `init_groups` in kallsyms. |
| Architectures | x86_64, aarch64 and x86_32. The pointer occupies 8 bytes on x86_64 and aarch64 and 4 bytes on x86_32. |
| Kernel versions | All kernels with `struct cred`. The rule specifies neither `since` nor `until`. |
| Tier | EXACT |
| Emitted to the ISF | No. Pakunoda records the claim under `layout_types` in the run metadata and omits the member from `cred` (see [what reaches the ISF](../index.md#what-reaches-the-isf)). |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

Near the end of
[`struct cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L111), the
member [`group_info`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L141)
points to a
[`struct group_info`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L26).
The static object [`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44)
initialises [`group_info`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L61) with
the address of [`init_groups`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L39),
an empty group list. The kernel does not export `init_groups` and has declared it `static` since
v5.13. Only a kallsyms table with data symbols can therefore supply its name. The field
[`group_info`](https://elixir.bootlin.com/linux/v2.6.29/source/include/linux/cred.h#L140)
already existed in v2.6.29.

![The solver compares the words of init_task with known symbol addresses. It uses the same procedure for init_cred.](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

In `rules.ANCHOR_RULES`, the entry for `cred.group_info` is
`AnchorRule("cred", "group_info", "init_cred", "symbol", ("init_groups",))`. This `symbol` rule
expects one match, uses no inner words and has no release limits (see
[anchor rules](../reference/anchor-rules.md)). The [leg A page](../leg-a-anchors.md) describes
the complete procedure.

1. Starting at `init_cred`, `_scan_window` reads pointer-sized words up to the next symbol or
   `WINDOW_CAP`. It applies `arch.mask_pointer` to each non-NULL pointer. With a text-only
   table, the layout leg can derive the base (see
   [`init_cred`](../../no-kallsyms/symbols/init_cred.md)).
2. The function `rule_targets` supplies the target name `init_groups`. The solver looks up its
   addresses in the symbol table.
3. For each word that equals a target address, `_symbol_hits` records a match.
4. If exactly one word matches, `_resolve_counted` records an `EXACT` claim of pointer width at
   that offset. The evidence reads `init_cred+0x… == &init_groups`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart LR
    A(read the init_cred window) --> B{init_groups named?}
    B -->|yes| C(count words equal to init_groups)
    C --> D{one hit?}
    D -->|yes| E[EXACT at that offset]
    B -->|no| X[refused]
    D -->|0 or 2+| X
```

The bundled model contains no function that accesses `cred.group_info` (see
[accessor members](../reference/accessor-members.md)). Thus, [Leg B](../leg-b-code-offsets.md)
cannot identify this field.

## Details

For `cred.group_info`, the following two steps correspond to the chart above. The leg A guide
explains [where the instance address comes from](../leg-a-anchors.md#instance-addresses), how
[`symbol` rules](../leg-a-anchors.md#kind-symbol) work and the procedure for
[counting hits](../leg-a-anchors.md#counting). It also describes the release limits
[`since` and `until`](../leg-a-anchors.md#version-bounds) and the common
[decoys](../leg-a-anchors.md#decoys).

### Reading `init_cred` and naming `init_groups`

**What is read.** Starting at `init_cred`,
[`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)
reads the aligned, pointer-sized words in the
[instance window](../../reference/glossary.md#instance-window). The next symbol or
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB) limits the window. An
unreadable word ends the sequence. Each value passes through `canonical_pointer`.

The symbol table supplies the base address. If it is missing, rule C can derive it from
`init_task`
([`leg.py#L375`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L375)).

The member
[`group_info`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L141) has type
`struct group_info *`. Linux already included
[`group_info`](https://elixir.bootlin.com/linux/v2.6.29/source/include/linux/cred.h#L140) in the
first version of `struct cred` (v2.6.29). The initialiser sets
[`group_info`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L61) to
`&init_groups`. Only the usage count is set in this empty group list.

The kernel defined
[`init_groups`](https://elixir.bootlin.com/linux/v2.6.29/source/kernel/sys.c#L1127) as a global
in `kernel/sys.c` in v2.6.29 and v2.6.30. From v2.6.31 through v4.0,
[`init_groups`](https://elixir.bootlin.com/linux/v3.10/source/kernel/groups.c#L12) was in
`kernel/groups.c`. The definition of
[`init_groups`](https://elixir.bootlin.com/linux/v5.12/source/kernel/cred.c#L36) moved to
`kernel/cred.c` in v4.1. It remained global through v5.12. Since v5.13, the same file has
declared [`init_groups`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L39) as
`static`.

**The check.** For the target `init_groups`,
[`AnchorRule("cred", "group_info", "init_cred", "symbol", ("init_groups",))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L236)
specifies `expect` = 1 and `inner_words` = 0. There are no `since` or `until` limits. The check
therefore also applies to an unknown kernel version.

If the symbol table lacks the target address, the solver reports *"cred.group_info: target(s)
init_groups not in kallsyms"*
([`UNNAMED_TARGET_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L62)).
No kernel version exports `init_groups`, so the
[`__ksymtab`](../../reference/glossary.md#ksymtab) search cannot supply it. The layout leg has
no derivation for it either.

With [`KALLSYMS_ALL`](../../reference/glossary.md#kallsyms-all) enabled, kallsyms also lists
`static` data objects. This includes `init_groups`. A text-only table lacks this name, so the
rule reports the missing target whenever the address of `init_cred` is available.

**Why this value.** The kernel initialiser specifies the target. The window uses the same upper
bound as the other anchor rules.

**Pinned by.**
[`test_missing_target_refuses_rather_than_pins`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L253)
covers the missing target on another member. The test
[`test_missing_instance_is_a_named_refusal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L333)
checks that no `cred` anchor claim survives without `init_cred`.

### One word equals `&init_groups`

**What is read.** The solver compares the pointer-sized words in the window with the address of
`init_groups`.

**The check.** For each word that equals `&init_groups`,
[`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
records the offset. If exactly one matches,
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
assigns `cred.group_info` to this offset. The claim spans one pointer and has tier `EXACT`. Its
evidence reads `init_cred+0x… == &init_groups`.

A different count gives *"cred.group_info: expected 1 symbol hit(s) in init_cred, found N (…)"*.
The message includes the candidate offsets.

**Why this value.** Only one member of
[`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44) contains
`&init_groups`. Thus, `expect` is 1. Since v5.14, the kernel has declared
[`ucounts`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L140) between
`user_ns` and `group_info`. Its value, `&init_ucounts`, cannot match the target.

The comparison uses the address alone. As the kernel marks `struct cred` with
`__randomize_layout`, the solver makes no assumption about the position of `group_info` relative
to its neighbours. The [order witness](../../reference/glossary.md#order-witness) excludes
`cred` members. See the shared list of [decoys](../leg-a-anchors.md#decoys) for other possible
matches.

**Illustration.** The figure under *What it is in the kernel* shows the comparison for
`init_task`. In `init_cred`, the solver looks for the word equal to `&init_groups`.

**Worked example.** The synthetic x86_64 kernel in
[`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)
places `user`, `user_ns` and `group_info` at word indices 16, 17 and 18 of `init_cred`. Only the
word at `+0x90` equals `&init_groups`. The result is an 8-byte `EXACT` claim for
`cred.group_info` at `+0x90`. Leg B supplies no additional claim, so this result is final.

**Pinned by.**
[`test_every_laid_out_member_is_pinned_and_nothing_else`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L104)
verifies the recovered fields. The test
[`test_wrong_hit_count_refuses_the_whole_set_naming_candidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L241)
uses `task_struct.cred` to show how an additional matching word invalidates the count.

## Why the answer is unique

Only one member of `init_cred` contains `&init_groups` in the kernel initialiser. If the same
address occurs twice in the search window, the solver cannot distinguish the two positions and
rejects both. The [order witness](../index.md#the-randstruct-check) examines `task_struct` alone
and therefore has no effect on this `EXACT` claim.

### When it declines

- *"cred.group_info: target(s) init_groups not in kallsyms"* The solver has an address for
  `init_cred` but lacks `init_groups`. A text-only kallsyms table (`CONFIG_KALLSYMS_ALL=n`)
  omits the target and the kernel does not export it.
- *"cred.group_info: expected 1 symbol hit(s) in init_cred, found N (…)"* Either no word matches
  or several do. The message lists the candidate offsets.
- *"init_cred: not in kallsyms"* Neither the symbol table nor a derivation supplied the address.
  The solver skips all `init_cred` rules. Kernels before v2.6.29 lack this object.

The run records each refusal under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
