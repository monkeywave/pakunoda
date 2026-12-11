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

A pointer to the IPC namespace, which owns the System V message queues, semaphores and shared
memory segments and the POSIX message queue mount. Pakunoda pins its offset from the one word of
`init_nsproxy` that holds the address of `init_ipc_ns`.

## At a glance

| | |
|---|---|
| Kernel object | [`nsproxy.ipc_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L35) |
| Used when | no BTF; leg A anchors on `init_nsproxy`, and kallsyms names both `init_nsproxy` and `init_ipc_ns` |
| Architectures | x86_64, aarch64 and x86_32; the claim is one pointer: 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | every kernel the leg runs on; the rule has no `since` or `until`. The kernel only fills the member when System V IPC or POSIX message queues are built in (see below) |
| Tier | EXACT |
| Emitted to the ISF | run metadata only: the claim is recorded under `layout_types.claims`. The ISF gets at most a name-only, size-0 `nsproxy` stub with no members, written when `task_struct.nsproxy` is emitted ([what reaches the ISF](../index.md#what-reaches-the-isf)) |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

[`ipc_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L35) is the second
pointer of `struct nsproxy`, and it is declared unconditionally. Its initialiser is not:
[`init_nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L32) sets
[`ipc_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L36) to `&init_ipc_ns`
only under `CONFIG_POSIX_MQUEUE || CONFIG_SYSVIPC`. The target,
[`init_ipc_ns`](https://elixir.bootlin.com/linux/v6.12/source/ipc/msgutil.c#L28), lives in
`ipc/msgutil.c`, which is built for exactly those two options
([`CONFIG_SYSVIPC`](https://elixir.bootlin.com/linux/v6.12/source/ipc/Makefile#L7),
[`CONFIG_POSIX_MQUEUE`](https://elixir.bootlin.com/linux/v6.12/source/ipc/Makefile#L9)). With both
off, the member still occupies its slot but reads NULL, and the target symbol does not exist.
`CONFIG_IPC_NS` only decides whether new IPC namespaces can be created; it does not change
`init_nsproxy`. A task that unshares gets its copy through
[`ipc_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L90) in
`create_new_namespaces`.

![init_nsproxy's words matched against the initial namespaces: init_ipc_ns pins ipc_ns at the third word](../../assets/diagrams/anchor-init-nsproxy-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("nsproxy", "ipc_ns", "init_nsproxy", "symbol", ("init_ipc_ns",))`: kind
`symbol`, expect 1, no version window ([anchor rules](../reference/anchor-rules.md),
[leg A](../leg-a-anchors.md)).

1. Read `init_nsproxy` up to the next symbol in the run's symbol table (at most 16 KiB) as masked pointer-sized
   words.
2. Resolve `init_ipc_ns` to its kallsyms address. If the table does not name it, refuse the rule
   as unnamed before counting anything.
3. Count the words equal to `&init_ipc_ns`; exactly one becomes an `EXACT` claim with the
   evidence `init_nsproxy+0x… == &init_ipc_ns`.
4. Pass the claim through the merge. Leg B never claims this member, so the merge returns the
   claim unchanged.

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

[Leg B](../leg-b-code-offsets.md) cannot claim `nsproxy.ipc_ns`. The accessor model names one
x86_64 function (`exit_shm`) and one aarch64 function (`exit_sem`) that read it
([accessor members](../reference/accessor-members.md)). Leg B claims a member only when two
functions agree. A lone vote is refused (*"nsproxy.ipc_ns: one function (…) -- two independent
functions are required (…)"*), so the anchor claim is the only source.

## Details

The three steps below follow the chart. The mechanism every `symbol` rule shares is on the leg A
page: [where instance addresses come from](../leg-a-anchors.md#instance-addresses),
[`symbol` rules](../leg-a-anchors.md#kind-symbol), [counting hits](../leg-a-anchors.md#counting)
and the shared [decoys](../leg-a-anchors.md#decoys). This section covers what is specific to
`ipc_ns`: a member whose initialiser and target both depend on the build.

### Reading `init_nsproxy` and naming `init_ipc_ns`

**What is read.** The [instance window](../../reference/glossary.md#instance-window) of
`init_nsproxy`: its pointer-aligned words from the base to the next named symbol, at most
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB), each masked by
`canonical_pointer` ([`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)).
The member is [`ipc_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L35),
declared unconditionally right after `uts_ns`, as in 3.10
([`ipc_ns`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/nsproxy.h#L28)). The
initialiser [`ipc_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L36)
`= &init_ipc_ns` is guarded by `CONFIG_POSIX_MQUEUE || CONFIG_SYSVIPC`, and the target
[`init_ipc_ns`](https://elixir.bootlin.com/linux/v6.12/source/ipc/msgutil.c#L28) sits in
`ipc/msgutil.c`, built for exactly those two options. 2.6.26 differs: the
[`INIT_IPC_NS`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/ipc_namespace.h#L52)
macro sets the member only under `CONFIG_SYSVIPC`, and
[`init_ipc_ns`](https://elixir.bootlin.com/linux/v2.6.26/source/ipc/util.c#L50) lives in
`ipc/util.c`, which only `CONFIG_SYSVIPC` builds. In both versions the guard on the member and the
build rule of the target name the same options.

**The check.** The rule is
[`AnchorRule("nsproxy", "ipc_ns", "init_nsproxy", "symbol", ("init_ipc_ns",))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L209):
`expect` 1, `inner_words` 0, no `since` or `until`. Without an `init_nsproxy` address the solver
records *"init_nsproxy: not in kallsyms"* and runs no `nsproxy` rule
([`recover_static_anchors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L184)).
[`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
resolves the target through
[`rule_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L235);
no port declares an alias for `init_ipc_ns`. An empty address set stops the rule with
*"nsproxy.ipc_ns: target(s) init_ipc_ns not in kallsyms"*
([`UNNAMED_TARGET_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L62))
before any word is counted. That ordering is what keeps a build without System V IPC and POSIX
message queues from turning into a count refusal: its member reads NULL and its table has no
`init_ipc_ns`, so the rule names the missing target instead.

**Why this value.** No threshold is tuned. The target is the name the kernel's initialiser writes
into the member.

**Pinned by.** [`test_missing_target_refuses_rather_than_pins`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L253)
(the unnamed refusal, shown on `sched_class`) and
[`test_missing_instance_is_a_named_refusal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L333)
(shown on `init_cred`). No test builds a world without `init_ipc_ns`.

### One word equals `&init_ipc_ns`

**What is read.** Every word of the window, compared with the address of `init_ipc_ns`.

**The check.** [`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
keeps each equal word, and
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
needs exactly one: an `EXACT` claim, one pointer wide, evidence `init_nsproxy+0x… == &init_ipc_ns`.
Any other count gives *"nsproxy.ipc_ns: expected 1 symbol hit(s) in init_nsproxy, found N (…)"*.

**Why this value.** `expect` is 1 because one member holds `&init_ipc_ns`. The discriminator is
equality with the start of `init_ipc_ns`. The neighbouring words point at other statics
(`init_uts_ns` before it, `init_pid_ns` two words after), the `mnt_ns` word right after it holds a
slab object installed at boot, and none of them can equal `&init_ipc_ns`. Pointers into
`init_ipc_ns` from elsewhere live outside this window. The shared decoys are on the leg A
[decoys](../leg-a-anchors.md#decoys) list.

**Illustration.** The `+0x10` row of the figure above.

**Worked example.** In the synthetic kernel of the unit tests
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py))
`ipc_ns` is word 2 of `init_nsproxy`: on x86_64 the one word equal to `&init_ipc_ns` is at +0x10,
so the claim is `nsproxy.ipc_ns` at +0x10, 8 bytes, `EXACT`, evidence
`init_nsproxy+0x10 == &init_ipc_ns`; on x86_32 it is +0x8, 4 bytes.

**Pinned by.** [`test_every_laid_out_member_is_pinned_and_nothing_else`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L104),
[`test_32_bit_pointers_scale_every_rule`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L584)
and [`test_wrong_hit_count_refuses_the_whole_set_naming_candidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L241)
(shown on the `cred` pair).

### Merge with leg B

**What is read.** No memory: the anchor claim, and leg B's outcome for the same member when leg B
ran.

**The check.** [Leg B](../leg-b-code-offsets.md#code-vote) names `ipc_ns` in one x86_64 function
(`exit_shm`) and one aarch64 function (`exit_sem`)
([accessor members](../reference/accessor-members.md)). It needs two functions to agree, so
[`_decide`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessors.py#L305)
refuses the lone vote with *"nsproxy.ipc_ns: one function (…) -- two independent functions are
required (…)"* ([`SINGLE_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessors.py#L69)).
On x86_32 the model has no functions, so leg B casts no vote. The
[merge](../leg-b-code-offsets.md#merge-with-leg-a) then returns the anchor-only claim unchanged
([`merge.py#L150-L151`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L150-L151)).
The merge rule itself is general: it joins an agreeing claim as `anchor+code` and drops both claims
when their offsets differ
([`_describe_conflict`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L136)).

The [order witness](../../reference/glossary.md#order-witness) checks `task_struct` pins only. On a
contradiction the leg withholds the `ORDINAL` claims and skips population and leg B, but keeps
every `EXACT` pin, this one included
([`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)).

**Why this value.** Two independent readings must agree or neither stands; see the
[merge rule](../index.md#the-merge-rule).

**Illustration.** ![Anchor and code claims: agreeing claims join as anchor+code, disagreeing claims are both dropped](../../assets/diagrams/layout-merge-agree-disagree.svg)

The figure shows the general rule. For `ipc_ns` only the anchor-only row, `comm`, applies.

**Worked example** (illustrative). Leg A pins `ipc_ns` at +0x10. On x86_64 leg B reads +0x10 from
`exit_shm`, but no second function votes, so leg B refuses the member. The merge keeps leg A's
claim at +0x10 with source `anchor`.

**Pinned by.** [`test_single_function_is_refused_even_with_anchor_corroboration`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_accessors.py#L143)
(the lone vote, shown on `task_struct.pid`) and
[`test_anchor_only_claim_is_returned_unchanged`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L248)
(shown on `comm`). The general rule:
[`test_agreeing_with_an_exact_anchor_joins_sources_and_stays_exact`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L124)
and [`test_disagreeing_with_an_anchor_drops_both_and_names_both_offsets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L153)
(both shown on `comm`).

## Why the answer is unique

When the IPC code is built, `init_nsproxy` stores `&init_ipc_ns` in this one member and nowhere
else, so the window holds exactly one equal word. When it is not built, there is no address to
match, and the rule refuses as unnamed instead of reporting a miss. The rule never picks between
candidates: two equal words refuse it. Leg B never claims the member, so no second claim can
contradict it.

### When it declines

- *"init_nsproxy: not in kallsyms"*: no `nsproxy` rule runs. This is the usual outcome on a
  text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`); the layout leg does not derive `init_nsproxy`.
- *"nsproxy.ipc_ns: target(s) init_ipc_ns not in kallsyms"*: the table does not name the target.
  On a full table this means a kernel built without System V IPC and POSIX message queues.
- *"nsproxy.ipc_ns: expected 1 symbol hit(s) in init_nsproxy, found N (…)"*: no word, or more than
  one, equals the target.
- *"nsproxy.ipc_ns: one function (…) -- two independent functions are required (…)"*: leg B's
  lone vote on x86_64 or aarch64. This refusal is recorded, but the anchor claim stands.

Every refusal is recorded under `layout_types.refusals`. See [regimes](../../how-it-works/regimes.md)
and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`accessors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessors.py)
- [`merge.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_accessors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_accessors.py)
- [`test_merge.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py)
