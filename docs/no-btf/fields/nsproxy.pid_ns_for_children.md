---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/rules.py
  - src/pakunoda/recovery/layout/anchors.py
  - src/pakunoda/recovery/layout/merge.py
tests:
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_rules.py
---

# `nsproxy.pid_ns_for_children`

A pointer to the PID namespace that new children of the task are created in. Pakunoda pins it
from 3.11 on, from the one word of `init_nsproxy` that holds the address of `init_pid_ns`. Older
kernels call the same slot [`nsproxy.pid_ns`](nsproxy.pid_ns.md).

## At a glance

| | |
|---|---|
| Kernel object | [`nsproxy.pid_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L37) |
| Used when | no BTF; leg A anchors on `init_nsproxy`, kallsyms names `init_nsproxy` and `init_pid_ns`, and the kernel release is known |
| Architectures | x86_64, aarch64 and x86_32; the claim is one pointer: 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | from 3.11 (rule `since=(3, 11)`) |
| Tier | EXACT |
| Emitted to the ISF | run metadata only: the claim is recorded under `layout_types.claims`, but no `nsproxy` type is written into the ISF |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

[`init_nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L32) sets
[`pid_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L39) to
[`init_pid_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L79), the root PID
namespace, without a configuration guard; `kernel/pid.c` is always built. `copy_process` passes
the member to [`alloc_pid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2390), so
it decides where a child's PID numbers live. `unshare(CLONE_NEWPID)` changes it in a new `nsproxy`
([`pid_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L96) in
`create_new_namespaces`) while the caller keeps its own PID namespace, which is why the member was
renamed from [`pid_ns`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/nsproxy.h#L30)
in 3.11 ([`pid_ns_for_children`](https://elixir.bootlin.com/linux/v3.11/source/include/linux/nsproxy.h#L34)).
The slot sits between `mnt_ns` and `net_ns` under both names.

![The words of a static instance matched against named symbol addresses, each match pinning one member](../../assets/diagrams/init-task-words.svg)

The diagram shows `init_task`; the same word-equality test runs over `init_nsproxy`.

## How Pakunoda finds it

The rule is `AnchorRule("nsproxy", "pid_ns_for_children", "init_nsproxy", "symbol",
("init_pid_ns",), since=(3, 11))`: kind `symbol`, expect 1, version window "from 3.11"
([anchor rules](../reference/anchor-rules.md), [leg A](../leg-a-anchors.md)).

1. **Check the version.** The rule applies when the parsed release is `(3, 11)` or later; below
   that, the `pid_ns` rule applies instead.
2. **Read the window.** `init_nsproxy` up to the next kallsyms symbol (at most 16 KiB), as masked
   pointer-sized words.
3. **Count hits.** Words equal to `&init_pid_ns`; exactly one becomes an `EXACT` claim with the
   evidence `init_nsproxy+0x… == &init_pid_ns`.
4. **Merge** with leg B's claim, when there is one.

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
    E -->|yes| M("EXACT claim, merged with leg B")
    E -->|"0 or 2+"| X
    M -->|other offset| X
```

[Leg B](../leg-b-code-offsets.md) can also claim this member: the accessor model names
`copy_process` on both x86_64 and aarch64 as reading it
([accessor members](../reference/accessor-members.md)), which matches the `alloc_pid` call above.
The [merge](../index.md#the-merge-rule) joins agreeing claims (source `anchor+code`) and drops both
when the offsets differ.

## Details

The three steps below follow the chart. What every `symbol` rule shares is on the leg A page:
[instance addresses](../leg-a-anchors.md#instance-addresses),
[`symbol` rules](../leg-a-anchors.md#kind-symbol), [counting hits](../leg-a-anchors.md#counting),
[`since` and `until`](../leg-a-anchors.md#version-bounds) and [decoys](../leg-a-anchors.md#decoys).
The instance and the target have their own pages:
[`init_nsproxy`](../../no-kallsyms/symbols/init_nsproxy.md) and
[`init_pid_ns`](../../no-kallsyms/symbols/init_pid_ns.md). This section covers what is specific to
`pid_ns_for_children`: its name depends on the release, and it is the one `nsproxy` member leg B
can also place.

![The words of init_nsproxy on x86_64 before 3.11 and at v6.12: one word holds &init_pid_ns under two names, and two words hold &init_time_ns from 5.6](../../assets/diagrams/nsproxy-version-words.svg)

### The release picks the name {#pidns-children-release}

**What is read.** No memory: the run's kernel version, parsed to `(major, minor)` by
[`_release_of`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L251).

**The check.** The rule is
[`AnchorRule("nsproxy", "pid_ns_for_children", "init_nsproxy", "symbol", ("init_pid_ns",), since=(3, 11))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L211-L218).
[`applies_to`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L90)
keeps it when the release is `(3, 11)` or later. Below that the [`pid_ns`](nsproxy.pid_ns.md)
rule runs instead, and neither leaves a refusal for the other. With no release both are refused as
*"… kernel version unknown"*
([`anchors.py#L213-L218`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L213-L218)).

**Why this value.** 3.11 renamed
[`pid_ns`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/nsproxy.h#L30) (v3.10) to
[`pid_ns_for_children`](https://elixir.bootlin.com/linux/v3.11/source/include/linux/nsproxy.h#L34)
(v3.11) without moving it; at v6.12 it is still the fifth member of
[`struct nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L32)
([`pid_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L37)).

**The discriminator, and its limit.** The release number is the only discriminator; the bytes are
the same under both names. The rule does not read the build for the spelling it uses.

**Worked example.** The default synthetic kernel of the unit tests uses `5.10.0-39-cloud-amd64`:
`(5, 10)` is at least `(3, 11)`, so this rule runs. The `3.10.0-1062.el7.x86_64` run of the same
world claims `pid_ns` instead.

**Pinned by.** [`test_nsproxy_pid_ns_rename_at_3_11`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L66)
and [`test_pre_4_19_pids_array_is_ordinal_from_its_first_hit`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L188).

### One word equals `&init_pid_ns` {#pidns-children-hit}

**What is read.** The [instance window](../../reference/glossary.md#instance-window) of
`init_nsproxy`, at most [`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB),
as masked pointer-sized words
([`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)).
The initialiser writes
[`pid_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L39)
`= &init_pid_ns` ([`init_pid_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L79))
with no configuration guard.

**The check.** [`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
refuses an unnamed target first. [`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
then collects every word equal to `&init_pid_ns` and
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
needs exactly one: an `EXACT` claim one pointer wide, evidence `init_nsproxy+0x… == &init_pid_ns`.
Any other count is *"nsproxy.pid_ns_for_children: expected 1 symbol hit(s) in init_nsproxy, found
N (…)"*.

**Why this value.** One, because no other member of `init_nsproxy` is initialised to
`&init_pid_ns`: [`mnt_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L38) is
`NULL` and the rest name other namespaces.

**Decoys.** The [`pid.numbers`](pid.numbers.md) rule matches the same target in the
`init_struct_pid` window, not this one. Words of a following object inside an over-long window
can add a hit; the count refuses ([decoys](../leg-a-anchors.md#decoys)).

**Worked example** (from the tests). In the synthetic kernel
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py))
`pid_ns_for_children` is word 4 of `init_nsproxy`: +0x20 on x86_64, +0x10 on x86_32. The real
v6.12 layout on x86_64 puts it at +0x20 too.

**Pinned by.** [`test_every_laid_out_member_is_pinned_and_nothing_else`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L104)
and [`test_32_bit_pointers_scale_every_rule`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L584).

### Merge with leg B {#pidns-children-merge}

**What is read.** Nothing new: the anchor claim and, on x86_64 and aarch64, the offset leg B reads
out of `copy_process`.

**The check.** The [merge](../leg-b-code-offsets.md#merge-with-leg-a) joins an agreeing leg B
claim as source `anchor+code` and keeps `EXACT`. A different offset drops both with
*"nsproxy.pid_ns_for_children: offset disagreement, …; both dropped"*
([`merge.py#L141`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L141)).
The [order witness](../../reference/glossary.md#order-witness) does not touch this claim: it
withholds only `ORDINAL` claims.

**Why this value.** No constant. Leg B reads the member where
[`alloc_pid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2390) is handed
`p->nsproxy->pid_ns_for_children`, an access the bundled model records for `copy_process` on both
ports.

**Illustration.** ![Four members meeting leg B in the merge: an agreeing code claim joins the sources without raising the tier, a code-only member stays CODE, and a disagreement drops both claims](../../assets/diagrams/accessor-merge-outcomes.svg)

**Worked example** (illustrative). The anchor finds +0x20 and leg B votes +0x20: one claim,
`EXACT`, source `anchor+code`. Had leg B voted +0x28, both claims would be dropped and the member
left unplaced.

**Pinned by.** [`test_agreeing_with_an_exact_anchor_joins_sources_and_stays_exact`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L124)
and [`test_disagreeing_with_an_anchor_drops_both_and_names_both_offsets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L153).

## Why the answer is unique

`init_pid_ns` appears once among `init_nsproxy`'s initialisers, so exactly one word of the window
equals its address; the other namespace members point at other statics, and `mnt_ns` is NULL. The
`pid.numbers` rule matches the same target, but in the `init_struct_pid` window, so the two do not
compete. The version gate makes the two names exclusive: a known release runs either this rule or
the `pid_ns` rule, never both.

### When it declines

- *"nsproxy.pid_ns_for_children: kernel version unknown"*: no release could be parsed. The rule
  is not guessed, even though the slot would be found the same way under either name.
- *"init_nsproxy: not in kallsyms"*: no `nsproxy` rule runs. This is the usual outcome on a
  text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`).
- *"nsproxy.pid_ns_for_children: target(s) init_pid_ns not in kallsyms"*: the table does not name
  the target.
- *"nsproxy.pid_ns_for_children: expected 1 symbol hit(s) in init_nsproxy, found N (…)"*: no word,
  or more than one, equals the target.
- *"nsproxy.pid_ns_for_children: offset disagreement, …; both dropped"*: leg B placed it elsewhere.

Every refusal is recorded under `layout_types.refusals`. See [regimes](../../how-it-works/regimes.md)
and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`merge.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
