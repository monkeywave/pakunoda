---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/rules.py
  - src/pakunoda/recovery/layout/anchors.py
  - src/pakunoda/recovery/layout/order.py
  - src/pakunoda/recovery/layout/derived.py
tests:
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_rules.py
  - tests/unit/recovery/layout/test_derived.py
---

# `task_struct.files`

The pointer `files` refers to the task's open-file table (`struct files_struct`). To recover its
offset, Pakunoda searches `init_task` for the one word that points to `init_files`.

The contracts in `core/vol3_contract.py` list `task_struct.files` for `linux.pslist.PsList` and
all plugins that use its task row, including `linux.lsof.Lsof`. The `LinuxStacker` automagic
also requires this member.

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.files`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1144) |
| Used when | Without BTF, leg A uses `init_task` and the address of `init_files` from kallsyms or rule E′. |
| Architectures | x86_64, aarch64 and x86_32. The pointer occupies 8 bytes on x86_64 and aarch64 and 4 bytes on x86_32. |
| Kernel versions | All releases supported by the layout leg. The rule specifies neither `since` nor `until`. |
| Tier | EXACT |
| Emitted to the ISF | Yes. |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

The kernel defines [`init_files`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L454)
as a global `files_struct`. The idle task
[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) refers to it
through [`files`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L126) (see the
[symbol page](../../no-kallsyms/symbols/init_files.md)).

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The entry in `rules.ANCHOR_RULES` is
`AnchorRule("task_struct", "files", "init_task", "symbol", ("init_files",))`. This `symbol` rule
requires one match, uses the matching word itself (`inner_words = 0`) and has no release limits
(see [anchor rules](../reference/anchor-rules.md)). The [leg A page](../leg-a-anchors.md)
describes the complete procedure.

1. Starting at `init_task`, `_scan_window` reads pointer-sized words up to the next symbol in
   the table or `WINDOW_CAP` (16 KiB).
2. The function `canonical_pointer` preserves NULL as 0 and applies `arch.mask_pointer` to other
   values. On aarch64, the mask restores the kernel sign extension and removes the top-byte tags
   used by `KASAN_SW_TAGS` and MTE.
3. Use `rule_targets` to obtain the target name, `init_files`, and any aliases in
   `required_symbol_aliases` for this port. Look up their addresses in the symbol table.
4. Collect each word that matches one of these addresses with `_symbol_hits`.
5. If exactly one word matches, `_resolve_counted` assigns its offset to `files`. This `EXACT`
   claim spans one pointer and carries the evidence `init_task+0x… == &init_files`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(read the init_task window) --> B{named or derived?}
    B -->|yes| C(count words equal to init_files)
    C --> D{one hit?}
    D -->|yes| E[EXACT at that offset]
    E --> F(order witness and merge)
    B -->|no| X[refused]
    D -->|0 or 2+| X
```

For `task_struct.files`, the model for [Leg B](../leg-b-code-offsets.md) lists three x86_64
functions and three aarch64 functions (see
[accessor members](../reference/accessor-members.md)). The [merge](../index.md#the-merge-rule)
combines agreeing claims as `anchor+code` and retains tier `EXACT`. If the offsets differ, it
drops both claims.

## Details

The leg A page explains [how far the window reads](../leg-a-anchors.md#anchor-window), how
[`symbol` rules](../leg-a-anchors.md#kind-symbol) work and how the solver counts matches (see
[counting hits](../leg-a-anchors.md#counting)). Here we examine which words identify `files` and
how the solver checks the resulting offset.

### Reading `init_task` and naming `init_files`

**What is read.** Starting at `init_task`,
[`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)
reads the aligned, pointer-sized words in the
[instance window](../../reference/glossary.md#instance-window). The next symbol or
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB) limits the window. The
function stops at an unreadable word and applies `canonical_pointer` to each value it obtains.

The member [`files`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1144)
has type `struct files_struct *`. In v3.10, the declaration of
[`files`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/sched.h#L1211) was the
same. The initialiser sets
[`files`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L126) to `&init_files`.
In v2.6.26, the `INIT_TASK` macro already set
[`files`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L160) this
way.

The file `fs/file.c` defines
[`init_files`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L454) as a global.

**The check.** The rule
[`AnchorRule("task_struct", "files", "init_task", "symbol", ("init_files",))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L162)
specifies `init_files` as the target, with `expect` set to 1 and `inner_words` to 0. Without a
`since` or `until` limit, the rule applies even when the release is unknown.

The function
[`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
obtains the target name from
[`rule_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L235).
No port lists `init_files` in `required_symbol_aliases`.

If kallsyms lacks `init_files`, rule E′ can derive the address
([`derive_init_files`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L433)).
Of the five pointers after `comm` in the example, only `files` has this second source. The rule
examines pointers to [image-placed](../../reference/glossary.md#image-placed) objects outside
the `init_task` window. Exactly one word in the window must point to an object with the
following layout.

Within the object, `fdt` must lie at an aligned offset of at most
[`FDT_REACH`](../../reference/thresholds.md#derived-fdt-reach) (64 bytes) and point to the next
word. At this address, the 32-bit `max_fds` must equal `8 * pointer_size`. The next
pointer-sized word after the one that contains `max_fds` holds `fd`. Measure the distance from
the address of the `fdt` word to the target of `fd`. This distance must be positive and less
than [`FD_ARRAY_REACH`](../../reference/thresholds.md#derived-fd-array-reach) (2 KiB)
([`_fdtab_offset`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L411)).

The layout leg adds derived names to the symbol table and gives existing entries precedence
([`leg.py#L375`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L375)).
For a derived address, the evidence ends in `== &init_files (derived)`. The
[`init_files` symbol page](../../no-kallsyms/symbols/init_files.md#details) explains rule E′ in
full.

If neither source supplies the address, the solver reports *"task_struct.files: target(s)
init_files not in kallsyms"*
([`UNNAMED_TARGET_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L62))
before counting matches.

![The fdt -> fdtab signature of init_files: fdt points at the next word, max_fds equals BITS_PER_LONG, fd points a little further in](../../assets/diagrams/files-struct-fdt-signature.svg)

**Why this value.** The initialiser supplies the target, and all anchors share the same window
limit. The rule needs no additional threshold.

**Pinned by.** For a missing target, see
[`test_missing_target_refuses_rather_than_pins`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L253)
(`sched_class`). The test
[`test_a_symbol_rule_without_an_alias_keeps_its_own_targets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L657)
covers a rule without an alias (`fs`).

### One word equals `&init_files`

**What is read.** The solver compares each word in the window with the address of `init_files`.

**The check.** The function
[`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
collects the matching words, and
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
requires exactly one. Since `inner_words = 0`, the matching offset gives the position of
`files`. This `EXACT` claim spans one pointer. The evidence reads
`init_task+0x… == &init_files`, with `(derived)` appended if rule E′ supplied the address.

For any other count, the solver lists the candidate offsets and reports *"task_struct.files:
expected 1 symbol hit(s) in init_task, found N (…)"*. It makes no claim.

**Why this value.** The initialiser writes `&init_files` to a single member. Thus, the rule
specifies `expect = 1`. Only a pointer to the start of `init_files` matches. For example,
[`fdt`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L456) contains
`&init_files.fdtab` and `fd` contains `&init_files.fd_array[0]`. Both pointers reside in
`init_files` and refer to locations past its first byte.

When rule E′ derives the address, it checks each word in `init_task` separately. If two words
pointed to the same qualifying object, the derivation would already have failed. For other
possible matches, including words in the next object, tagged pointers and per-CPU offsets, see
the list of [decoys](../leg-a-anchors.md#decoys) on the leg A page.

**Illustration.** In the `files` row of the figure under *What it is in the kernel*, one word
matches the named address. This gives one `EXACT` claim.

**Worked example.** In the synthetic x86_64 kernel
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)),
`comm` starts at `+0x130`. Five consecutive pointers follow it. Their offsets are `+0x140` for
`fs`, `+0x148` for `files`, `+0x150` for `nsproxy`, `+0x158` for `signal` and `+0x160` for
`sighand`.

Only the word at `+0x148` contains `&init_files`. The solver assigns `task_struct.files` an
offset of `+0x148`, a width of 8 bytes and tier `EXACT`.

**Pinned by.** The test
[`test_tiers_follow_the_rule_kinds`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L111)
checks the `EXACT` tier for `files`. For `fs`,
[`test_every_claim_carries_replayable_evidence`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L137)
verifies the evidence `init_task+0x140 == &init_fs`. In
[`test_wrong_hit_count_refuses_the_whole_set_naming_candidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L241),
an extra word invalidates the count for `cred`.

The tests
[`test_init_files_is_the_fdt_signature`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L515)
and
[`test_init_files_decoy_with_wrong_max_fds_is_not_counted`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L541)
check the derivation of `init_files`. For the `(derived)` mark, see
[`test_a_derived_name_is_marked_in_the_evidence`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L822)
(`cred.user_ns`).

### Order witness and merge

**What is read.** The solver uses the `EXACT` offsets of the `task_struct` members in its
declaration list. It reads no further bytes.

**The check.** In
[`TASK_STRUCT_DECLARATION_ORDER`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L34),
`files` lies between `fs` and `nsproxy`. The function
[`check_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L88)
requires the `EXACT` offsets to increase strictly in declaration order. If they do not, the
solver reports *"task_struct declaration order contradicted by EXACT pins: … CONFIG_RANDSTRUCT
suspected"*. It withholds all `ORDINAL` claims and skips the population stage and leg B. The
solver retains every `EXACT` claim, including `files`
([`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)).

If the order check passes, [leg B](../leg-b-code-offsets.md) can also supply this offset. The
model lists three x86_64 functions and three aarch64 functions (see
[accessor members](../reference/accessor-members.md)). When both legs agree, the
[merge](../leg-b-code-offsets.md#merge-with-leg-a) records `anchor+code`. If the offsets differ,
it reports *"task_struct.files: offset disagreement, …; both dropped"*
([`merge.py#L141`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L141)).

**Why this value.** The solver identifies `files` by its value, independently of the declaration
order. The [order witness](../../reference/glossary.md#order-witness) can therefore use this
offset to check that order.

**Illustration.** ![Declaration order against the pinned offsets: in-order pins pass, an inversion names the first offending pair](../../assets/diagrams/layout-order-witness.svg)

**Worked example** (from the test). The declaration places `comm` before `fs`. With `comm@0x2c0`
and `fs@0x1a0`, the offsets decrease. The refusal identifies the pair as *"comm@0x2c0 precedes
fs@0x1a0"*.

**Pinned by.** [`test_an_inversion_names_the_two_offending_members`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_order.py#L64)
and [`test_disagreeing_with_an_anchor_drops_both_and_names_both_offsets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L153).

## Why the answer is unique

Only `files` in `task_struct` points to the open-file table. Pointers such as `fdt` reside in
`init_files` itself and refer to locations inside the object. They lie outside the normal
`init_task` window. If a second word contains `&init_files`, the solver rejects both candidates.

A unique `EXACT` offset contributes to the [order witness](../index.md#the-randstruct-check). If
the check fails, the solver withholds the `ORDINAL` claims and keeps the `EXACT` offset of
`files`.

A text-only kallsyms table (`CONFIG_KALLSYMS_ALL=n`) lacks `init_files`. In this case, rule E′
(`derived.derive_init_files`) looks for one pointer in `init_task` to an image-placed object
with the signature `fdt == &fdtab`. The offset of `fdt` must be at most 64 bytes (see
[Details](#details)). If the derivation succeeds, the solver uses that address and marks the
name with `(derived)`. Otherwise, it reports the missing target.

### When it declines

- *"task_struct.files: target(s) init_files not in kallsyms"* A text-only table
  (`CONFIG_KALLSYMS_ALL=n`) omits `init_files`. In this case, the solver reports the missing
  target only if `derive_init_files` also finds no unique candidate.
- *"task_struct.files: expected 1 symbol hit(s) in init_task, found N (…)"* Either no word or
  several words contain `&init_files`. The diagnostic lists the candidate offsets.
- *"init_task: not in kallsyms"* The solver has no address for `init_task` from the symbol table
  or placement. It skips all rules for this instance.
- *"task_struct.files: offset disagreement, …; both dropped"* The two legs reported different
  offsets.

The run records each refusal under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`order.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py)
- [`derived.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
- [`test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py)
