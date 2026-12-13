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
  - tests/unit/recovery/layout/test_accessors.py
  - tests/unit/recovery/layout/test_merge.py
---

# `nsproxy.ipc_ns`

The IPC namespace identified by `ipc_ns` owns the System V message queues, semaphores and shared
memory segments, as well as the POSIX message queue mount. Pakunoda searches `init_nsproxy` for
the one word that points to `init_ipc_ns`.

## At a glance

| | |
|---|---|
| Kernel object | [`nsproxy.ipc_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L35) |
| Used when | Without BTF, leg A needs the addresses of `init_nsproxy` and `init_ipc_ns` in the symbol table. |
| Architectures | x86_64, aarch64 and x86_32. The pointer occupies 8 bytes on x86_64 and aarch64 and 4 bytes on x86_32. |
| Kernel versions | All releases supported by the layout leg. The rule specifies neither `since` nor `until`. In v6.12, the kernel sets this pointer only with System V IPC or POSIX message queues. |
| Tier | EXACT |
| Emitted to the ISF | No. Pakunoda records the claim under `layout_types.claims`. When the emitter writes `task_struct.nsproxy`, it includes a size-0 `nsproxy` stub with no members in the ISF (see [what reaches the ISF](../index.md#what-reaches-the-isf)). |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

The second pointer in `struct nsproxy` is
[`ipc_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L35). The
kernel always declares it. However, the initialiser of
[`init_nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L32) sets
[`ipc_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L36) to `&init_ipc_ns`
only if `CONFIG_POSIX_MQUEUE || CONFIG_SYSVIPC` holds.

The file `ipc/msgutil.c` defines
[`init_ipc_ns`](https://elixir.bootlin.com/linux/v6.12/source/ipc/msgutil.c#L28). The kernel
builds this file when either
[`CONFIG_SYSVIPC`](https://elixir.bootlin.com/linux/v6.12/source/ipc/Makefile#L7) or
[`CONFIG_POSIX_MQUEUE`](https://elixir.bootlin.com/linux/v6.12/source/ipc/Makefile#L9) is
enabled. With both options disabled, the pointer remains NULL and the target symbol is absent.

The option `CONFIG_IPC_NS` controls whether the kernel can create additional IPC namespaces. It
has no effect on `init_nsproxy`. When a task unshares its namespace, `create_new_namespaces`
sets [`ipc_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L90) to point to
the new IPC namespace.

![init_nsproxy's words matched against the initial namespaces: init_ipc_ns pins ipc_ns at the third word](../../assets/diagrams/anchor-init-nsproxy-words.svg)

## How Pakunoda finds it

The rule `AnchorRule("nsproxy", "ipc_ns", "init_nsproxy", "symbol", ("init_ipc_ns",))` requires
one match. This `symbol` rule has no release limits (see
[anchor rules](../reference/anchor-rules.md) and [leg A](../leg-a-anchors.md)).

1. Read the pointer-sized words in `init_nsproxy` and apply the pointer mask to each non-NULL
   value. Stop at the next symbol in the table or after 16 KiB, whichever comes first.
2. Look up `init_ipc_ns` in the symbol table. If the name is missing, report the missing target
   before counting matches.
3. Count the words that contain `&init_ipc_ns`. A single match gives an `EXACT` claim with the
   evidence `init_nsproxy+0x… == &init_ipc_ns`.
4. Pass the claim to the merge. Since leg B cannot supply an offset for this member, the merge
   returns the anchor claim unchanged.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(read the init_nsproxy window) --> B{init_ipc_ns named?}
    B -->|yes| C(count words equal to init_ipc_ns)
    C --> D{one hit?}
    D -->|yes| E[EXACT at that offset]
    E --> F(merge: passes unchanged)
    B -->|no| X[refused]
    D -->|0 or 2+| X
```

The model for [Leg B](../leg-b-code-offsets.md) lists one x86_64 function (`exit_shm`) and one
aarch64 function (`exit_sem`) that read `nsproxy.ipc_ns` (see
[accessor members](../reference/accessor-members.md)). Two functions on the same architecture
must agree. A single vote gives the refusal *"nsproxy.ipc_ns: one function (…) -- two
independent functions are required (…)"*. Thus, only the anchor can supply an offset.

## Details

The leg A page explains
[where instance addresses come from](../leg-a-anchors.md#instance-addresses), how
[`symbol` rules](../leg-a-anchors.md#kind-symbol) work and how the solver distinguishes matches
from other words (see [counting hits](../leg-a-anchors.md#counting) and
[decoys](../leg-a-anchors.md#decoys)). Here we examine how the kernel configuration affects both
the initialiser of `ipc_ns` and its target.

### Reading `init_nsproxy` and naming `init_ipc_ns`

**What is read.** Starting at `init_nsproxy`,
[`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)
reads the aligned, pointer-sized words in the
[instance window](../../reference/glossary.md#instance-window). The next symbol or
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB) limits the window. The
function stops at an unreadable word and applies `canonical_pointer` to each value it obtains.

The kernel declares
[`ipc_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L35)
immediately after `uts_ns` in all configurations. The declaration of
[`ipc_ns`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/nsproxy.h#L28) was the
same in v3.10. In v6.12, the initialiser sets
[`ipc_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L36) to `&init_ipc_ns`
under `CONFIG_POSIX_MQUEUE || CONFIG_SYSVIPC`. The same condition controls whether the kernel
builds `ipc/msgutil.c`, which defines
[`init_ipc_ns`](https://elixir.bootlin.com/linux/v6.12/source/ipc/msgutil.c#L28).

In v2.6.26, the macro
[`INIT_IPC_NS`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/ipc_namespace.h#L52)
set the member only with `CONFIG_SYSVIPC`. This option also controlled whether the kernel built
`ipc/util.c`, which defined
[`init_ipc_ns`](https://elixir.bootlin.com/linux/v2.6.26/source/ipc/util.c#L50). In both
releases, the condition for the assignment is the same as the build condition for the target.

**The check.** The rule
[`AnchorRule("nsproxy", "ipc_ns", "init_nsproxy", "symbol", ("init_ipc_ns",))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L209)
specifies `expect = 1` and `inner_words = 0`. It has no `since` or `until` limit. If the address
of `init_nsproxy` is missing,
[`recover_static_anchors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L184)
reports *"init_nsproxy: not in kallsyms"* and skips all `nsproxy` rules.

The function
[`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
obtains the target name from
[`rule_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L235).
No port defines an alias for `init_ipc_ns`. If the address is missing, the solver reports
*"nsproxy.ipc_ns: target(s) init_ipc_ns not in kallsyms"*
([`UNNAMED_TARGET_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L62))
before counting matches.

For example, without System V IPC and POSIX message queues, the pointer is NULL and the table
lacks `init_ipc_ns`. The diagnostic therefore identifies the missing target. The solver never
reaches the count check.

**Why this value.** The kernel initialiser specifies the target. The solver compares addresses
directly, so no threshold applies.

**Pinned by.** For a missing target, see
[`test_missing_target_refuses_rather_than_pins`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L253)
(`sched_class`). The test
[`test_missing_instance_is_a_named_refusal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L333)
covers a missing instance (`init_cred`). No test omits `init_ipc_ns` from the synthetic kernel.

### One word equals `&init_ipc_ns`

**What is read.** The solver compares each word in the window with the address of `init_ipc_ns`.

**The check.** The function
[`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
collects the matching words. If exactly one word matches,
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
assigns its offset to `ipc_ns`. This `EXACT` claim spans one pointer. The evidence reads
`init_nsproxy+0x… == &init_ipc_ns`.

For any other count, the solver lists the candidate offsets and reports *"nsproxy.ipc_ns:
expected 1 symbol hit(s) in init_nsproxy, found N (…)"*. It makes no claim.

**Why this value.** The initialiser writes `&init_ipc_ns` to one member, so `expect` is 1. Only
the address of the first byte matches. The preceding word points to `init_uts_ns`. The next
word, `mnt_ns`, points to an object in slab memory that the kernel installs at boot. Two words
after `ipc_ns`, the pointer refers to `init_pid_ns`.

None of these addresses matches `&init_ipc_ns`. Other pointers into `init_ipc_ns` lie outside
this window. For further examples, see the list of [decoys](../leg-a-anchors.md#decoys) on the
leg A page.

**Illustration.** See the `+0x10` row in the figure.

**Worked example.** In the synthetic kernel
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)),
`ipc_ns` occupies word 2 of `init_nsproxy`. On x86_64, only the word at `+0x10` contains
`&init_ipc_ns`. The solver assigns `nsproxy.ipc_ns` an offset of `+0x10`, a width of 8 bytes and
tier `EXACT`. The evidence reads `init_nsproxy+0x10 == &init_ipc_ns`. On x86_32, the offset is
`+0x8` and the width is 4 bytes.

**Pinned by.** The test
[`test_every_laid_out_member_is_pinned_and_nothing_else`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L104)
verifies the offsets of the `nsproxy` members without a refusal. For 4-byte pointers, see
[`test_32_bit_pointers_scale_every_rule`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L584).
In
[`test_wrong_hit_count_refuses_the_whole_set_naming_candidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L241),
an extra word invalidates the count for the `cred` pair.

### Merge with leg B

**What is read.** The solver uses the anchor claim and, if leg B ran, its result for the same
member. No further read is necessary.

**The check.** For [Leg B](../leg-b-code-offsets.md#code-vote), the accessor model lists
`exit_shm` on x86_64 and `exit_sem` on aarch64 (see
[accessor members](../reference/accessor-members.md)). Since each architecture has only one
function,
[`_decide`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessors.py#L305)
reports *"nsproxy.ipc_ns: one function (…) -- two independent functions are required (…)"* for a
single vote
([`SINGLE_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessors.py#L69)).
On x86_32, the model has no functions and leg B casts no vote.

The [merge](../leg-b-code-offsets.md#merge-with-leg-a) returns the anchor claim unchanged
([`merge.py#L150-L151`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L150-L151)).
In general, if both legs supply an offset, the merge records `anchor+code` on agreement and
drops both claims on disagreement
([`_describe_conflict`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L136)).

The [order witness](../../reference/glossary.md#order-witness) examines only `EXACT` offsets for
the `task_struct` members in its declaration list. If these offsets contradict the declaration
order, the solver withholds all `ORDINAL` claims and skips the population stage and leg B. It
keeps every `EXACT` claim, including `ipc_ns`
([`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)).

**Why this value.** When two independent sources supply offsets for the same member, the
[merge rule](../index.md#the-merge-rule) requires them to agree.

**Illustration.** ![Anchor and code claims: agreeing claims join as anchor+code, disagreeing claims are both dropped](../../assets/diagrams/layout-merge-agree-disagree.svg)

The figure illustrates the general rule. For `ipc_ns`, the applicable case is the `comm` row,
where only the anchor supplies an offset.

**Worked example** (illustrative). Leg A finds `ipc_ns` at `+0x10`. On x86_64, `exit_shm` also
accesses `+0x10`, but no second function votes. Leg B therefore refuses the assignment. The
merge retains the offset of `+0x10` with source `anchor`.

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

With IPC support, only `ipc_ns` in `init_nsproxy` points to `init_ipc_ns`. If two words contain
this address, the solver rejects both candidates. Without the corresponding IPC code, there is
no target address and the solver reports the missing symbol.

Since leg B cannot claim this member, a conflicting offset cannot arise during the merge.

### When it declines

- *"init_nsproxy: not in kallsyms"* The solver skips all `nsproxy` rules. This is the usual
  result with a text-only table (`CONFIG_KALLSYMS_ALL=n`), since the layout leg cannot derive
  `init_nsproxy`.
- *"nsproxy.ipc_ns: target(s) init_ipc_ns not in kallsyms"* The table lacks `init_ipc_ns`. With
  a full table on v6.12, this indicates a build without System V IPC and POSIX message queues.
- *"nsproxy.ipc_ns: expected 1 symbol hit(s) in init_nsproxy, found N (…)"* Either no word or
  several words contain `&init_ipc_ns`. The diagnostic lists the candidate offsets.
- *"nsproxy.ipc_ns: one function (…) -- two independent functions are required (…)"* Leg B
  received a single vote on x86_64 or aarch64. The run records the refusal and retains the
  anchor claim.

The run records each refusal under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`accessors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessors.py)
- [`merge.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_accessors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_accessors.py)
- [`test_merge.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py)
