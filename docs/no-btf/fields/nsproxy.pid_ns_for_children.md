---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/rules.py
  - src/pakunoda/recovery/layout/anchors.py
  - src/pakunoda/recovery/layout/accessors.py
  - src/pakunoda/recovery/layout/merge.py
tests:
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_rules.py
  - tests/unit/recovery/layout/test_accessors.py
  - tests/unit/recovery/layout/test_merge.py
---

# `nsproxy.pid_ns_for_children`

The pointer `pid_ns_for_children` identifies the PID namespace in which the kernel creates a
task's children. From v3.11 onwards, Pakunoda searches `init_nsproxy` for the one word that
points to `init_pid_ns` and assigns its offset to this member. Earlier releases use the name
[`nsproxy.pid_ns`](nsproxy.pid_ns.md).

## At a glance

| | |
|---|---|
| Kernel object | [`nsproxy.pid_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L37) |
| Used when | Without BTF, leg A needs a known release and the addresses of `init_nsproxy` and `init_pid_ns` in the symbol table. |
| Architectures | x86_64, aarch64 and x86_32. The pointer occupies 8 bytes on x86_64 and aarch64 and 4 bytes on x86_32. |
| Kernel versions | From v3.11 (`since=(3, 11)`). |
| Tier | EXACT |
| Emitted to the ISF | No. Pakunoda records the claim under `layout_types.claims`. When the emitter writes `task_struct.nsproxy`, it includes a size-0 `nsproxy` stub with no members in the ISF (see [what reaches the ISF](../index.md#what-reaches-the-isf)). |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

In every configuration, the initialiser of
[`init_nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L32) points
[`pid_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L39) to
[`init_pid_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L79), the root PID
namespace. The kernel always builds `kernel/pid.c`. The function `copy_process` passes the
child's `nsproxy->pid_ns_for_children` to
[`alloc_pid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2390), which
allocates PID numbers for the child.

A call to `unshare(CLONE_NEWPID)` changes the pointer in a new `nsproxy` (see
[`pid_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L96) in
`create_new_namespaces`). The caller retains its own PID namespace. To reflect this distinction,
the kernel renamed
[`pid_ns`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/nsproxy.h#L30) to
[`pid_ns_for_children`](https://elixir.bootlin.com/linux/v3.11/source/include/linux/nsproxy.h#L34)
in v3.11. Under both names, the pointer lies between `mnt_ns` and `net_ns`.

![The words of a static instance matched against named symbol addresses, each match pinning one member](../../assets/diagrams/init-task-words.svg)

The diagram shows `init_task`. The solver compares the words of `init_nsproxy` with symbol
addresses in the same way.

## How Pakunoda finds it

The `symbol` rule
`AnchorRule("nsproxy", "pid_ns_for_children", "init_nsproxy", "symbol", ("init_pid_ns",), since=(3, 11))`
requires one match and applies from v3.11 onwards (see
[anchor rules](../reference/anchor-rules.md) and [leg A](../leg-a-anchors.md)).

1. **Check the version.** Select this rule for a parsed release of `(3, 11)` or later. For
   earlier releases, use the `pid_ns` rule.
2. **Read the window.** Read the pointer-sized words in `init_nsproxy` and apply the pointer
   mask to each non-NULL value. Stop at the next symbol in the table or after 16 KiB, whichever
   comes first.
3. **Count hits.** Exactly one word must contain `&init_pid_ns`. This gives an `EXACT` claim
   with the evidence `init_nsproxy+0x… == &init_pid_ns`.
4. **Merge.** Since leg B cannot supply an offset for this member, the merge returns the anchor
   claim unchanged.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A{3.11 or later?} -->|yes| C("count init_nsproxy words equal to &init_pid_ns")
    A -->|"before 3.11"| P[pid_ns rule instead]
    A -->|unknown| X[declined]
    C -->|not in kallsyms| X
    C --> E{one hit?}
    E -->|yes| M("EXACT claim, passes the merge unchanged")
    E -->|"0 or 2+"| X
```

The accessor model for [Leg B](../leg-b-code-offsets.md) lists only `copy_process` on both
x86_64 and aarch64 (see [accessor members](../reference/accessor-members.md)). Two independent
functions on the same architecture must agree. A single vote gives the refusal
*"nsproxy.pid_ns_for_children: one function (…) -- two independent functions are required (…)"*.
Thus, only the anchor can supply an offset.

## Details

The leg A page covers [instance addresses](../leg-a-anchors.md#instance-addresses),
[`symbol` rules](../leg-a-anchors.md#kind-symbol),
[counting hits](../leg-a-anchors.md#counting), the release limits
[`since` and `until`](../leg-a-anchors.md#version-bounds) and possible
[decoys](../leg-a-anchors.md#decoys). For details of the instance and its target, see
[`init_nsproxy`](../../no-kallsyms/symbols/init_nsproxy.md) and
[`init_pid_ns`](../../no-kallsyms/symbols/init_pid_ns.md). Here we examine how the kernel
release determines the member name and why a vote from leg B cannot establish the offset.

![The words of init_nsproxy on x86_64 before 3.11 and at v6.12: one word holds &init_pid_ns under two names, and two words hold &init_time_ns from 5.6](../../assets/diagrams/nsproxy-version-words.svg)

### The release picks the name {#pidns-children-release}

**What is read.** The function
[`_release_of`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L251)
parses the kernel version as a `(major, minor)` pair. It reads no image data.

**The check.** For
[`AnchorRule("nsproxy", "pid_ns_for_children", "init_nsproxy", "symbol", ("init_pid_ns",), since=(3, 11))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L211-L218),
the function
[`applies_to`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L90)
accepts releases from `(3, 11)` onwards. On earlier releases, the solver selects the
[`pid_ns`](nsproxy.pid_ns.md) rule. It skips the other rule without a refusal.

If the release is unknown, the solver refuses both rules. As for all rules with a release limit,
the diagnostic ends in *"… kernel version unknown"*
([`anchors.py#L213-L218`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L213-L218)).

**Why this value.** In v3.10, the member was named
[`pid_ns`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/nsproxy.h#L30). The
kernel renamed it to
[`pid_ns_for_children`](https://elixir.bootlin.com/linux/v3.11/source/include/linux/nsproxy.h#L34)
in v3.11 without changing its position. As of v6.12, the fifth member of
[`struct nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L32) is
still
[`pid_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L37).

**The discriminator, and its limit.** The bytes are identical under both names. The solver uses
only the release number and cannot check which name the build uses.

**Worked example.** The default release string in the synthetic tests is
`5.10.0-39-cloud-amd64`. Since `(5, 10)` is greater than `(3, 11)`, the solver selects
`pid_ns_for_children`. For `3.10.0-1062.el7.x86_64`, the same pointer gives a claim for
`pid_ns`.

**Pinned by.** [`test_nsproxy_pid_ns_rename_at_3_11`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L66)
and [`test_pre_4_19_pids_array_is_ordinal_from_its_first_hit`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L188).

### One word equals `&init_pid_ns` {#pidns-children-hit}

**What is read.** Starting at `init_nsproxy`,
[`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)
reads the aligned, pointer-sized words in the
[instance window](../../reference/glossary.md#instance-window). The next symbol or
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB) limits the window. The
function stops at an unreadable word and applies `canonical_pointer` to each value it obtains.

In every configuration, the initialiser sets
[`pid_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L39) to
`&init_pid_ns` (see
[`init_pid_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L79)).

**The check.** If the table lacks the target address,
[`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
stops before counting matches. Otherwise,
[`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
collects each word that contains `&init_pid_ns`. The function
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
requires exactly one match. It returns an `EXACT` claim with the width of one pointer and the
evidence `init_nsproxy+0x… == &init_pid_ns`.

For any other count, the solver reports *"nsproxy.pid_ns_for_children: expected 1 symbol hit(s)
in init_nsproxy, found N (…)"*.

**Why this value.** The initialiser writes `&init_pid_ns` to only one member. The pointer
[`mnt_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L38) starts as `NULL`,
and the remaining pointers refer to other namespaces or are NULL. At boot, the kernel sets
[`mnt_ns`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L5503) to point to an
object in slab memory. This address also differs from `&init_pid_ns`.

**Decoys.** The member `numbers[0].ns` of `init_struct_pid` also points to `init_pid_ns`. The
[`pid.numbers`](pid.numbers.md) rule reads that pointer in a separate window. If the window for
`init_nsproxy` extends into the next object and includes a second match, the solver rejects both
candidates (see [decoys](../leg-a-anchors.md#decoys)).

**Worked example.** In the synthetic kernel
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)),
`pid_ns_for_children` occupies word 4 of `init_nsproxy`. Its offset is `+0x20` on x86_64 and
`+0x10` on x86_32. The v6.12 x86_64 layout in the figure also places it at `+0x20`.

**Pinned by.** [`test_every_laid_out_member_is_pinned_and_nothing_else`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L104)
and [`test_32_bit_pointers_scale_every_rule`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L584).

### Merge with leg B {#pidns-children-merge}

**What is read.** The solver uses the anchor claim and, on x86_64 and aarch64, any vote that leg
B obtained from `copy_process`. It reads no further bytes.

**The check.** For [Leg B](../leg-b-code-offsets.md#code-vote), the accessor model lists only
`copy_process` on x86_64 and aarch64 (see [accessor members](../reference/accessor-members.md)).
Since two functions must agree,
[`_decide`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessors.py#L305)
reports *"nsproxy.pid_ns_for_children: one function (copy_process) -- two independent functions
are required (…)"* for a single vote
([`SINGLE_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessors.py#L69)).
On x86_32, the model has no functions and leg B casts no vote.

The [merge](../leg-b-code-offsets.md#merge-with-leg-a) returns the anchor claim unchanged
([`merge.py#L150-L151`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L150-L151)).
In general, if both legs supply an offset, the merge records `anchor+code` on agreement and
drops both claims on disagreement
([`merge.py#L141`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L141)).

The [order witness](../../reference/glossary.md#order-witness) withholds only `ORDINAL` claims,
so this `EXACT` claim remains valid. If the order check fails, the solver also skips the
population stage and leg B
([`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)).

**Why this value.** One function can give an offset that is one slot away from the correct
member. Thus, leg B requires agreement between two functions (see
[two functions must agree](../leg-b-code-offsets.md#code-vote)).

The model records a load through `current->nsproxy` in `copy_process`. In v6.12, this is the
`CLONE_THREAD` check of
[`pid_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2172). The
argument to [`alloc_pid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2390)
comes from the child's `nsproxy`. The model omits this second access.

**Illustration.** ![Four members meeting leg B in the merge: an agreeing code claim joins the sources without raising the tier, a code-only member stays CODE, and a disagreement drops both claims](../../assets/diagrams/accessor-merge-outcomes.svg)

The figure illustrates the general rule. For `pid_ns_for_children`, leg B supplies no claim, so
the merge retains the anchor claim unchanged.

**Worked example** (illustrative). Leg A finds `+0x20`. On x86_64, `copy_process` also accesses
`+0x20`, but no second function votes. Leg B therefore refuses the assignment. The merge retains
the `EXACT` claim at `+0x20` with source `anchor`.

**Pinned by.** The test
[`test_single_function_is_refused_even_with_anchor_corroboration`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_accessors.py#L143)
covers a single vote for `task_struct.pid`. For `comm`,
[`test_anchor_only_claim_is_returned_unchanged`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L248)
checks that an anchor claim stands on its own. The tests
[`test_agreeing_with_an_exact_anchor_joins_sources_and_stays_exact`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L124)
and
[`test_disagreeing_with_an_anchor_drops_both_and_names_both_offsets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L153)
cover agreement and disagreement for the same member.

## Why the answer is unique

Only one member of `init_nsproxy` points to `init_pid_ns`. Other namespace pointers refer to
different objects, including the slab object that `mnt_ns` points to after boot. The rule for
`pid.numbers` uses the same target in a separate window, at `init_struct_pid`.

For a known release, the solver selects exactly one name for the pointer. The rules for `pid_ns`
and `pid_ns_for_children` cannot both claim the same word.

### When it declines

- *"nsproxy.pid_ns_for_children: kernel version unknown"* The solver cannot parse the release.
  Although the comparison is identical under both names, the solver cannot choose a name.
- *"init_nsproxy: not in kallsyms"* The solver skips all `nsproxy` rules. This is the usual
  result with a text-only table (`CONFIG_KALLSYMS_ALL=n`), since the layout leg cannot derive
  `init_nsproxy`.
- *"nsproxy.pid_ns_for_children: target(s) init_pid_ns not in kallsyms"* The table lacks the
  address of `init_pid_ns`.
- *"nsproxy.pid_ns_for_children: expected 1 symbol hit(s) in init_nsproxy, found N (…)"* Either
  no word or several words contain `&init_pid_ns`.
- *"nsproxy.pid_ns_for_children: one function (copy_process) -- two independent functions are
  required (…)"* Leg B received a single vote on x86_64 or aarch64. The run records this refusal
  and retains any anchor claim.

The run records each refusal under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`accessors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessors.py)
- [`merge.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
- [`test_accessors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_accessors.py)
- [`test_merge.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py)
