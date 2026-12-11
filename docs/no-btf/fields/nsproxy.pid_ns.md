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

# `nsproxy.pid_ns`

The pre-3.11 name of the PID namespace pointer in `struct nsproxy`. Pakunoda pins it on kernels
older than 3.11 from the one word of `init_nsproxy` that holds the address of `init_pid_ns`. From
3.11 on the same slot is [`nsproxy.pid_ns_for_children`](nsproxy.pid_ns_for_children.md).

## At a glance

| | |
|---|---|
| Kernel object | `nsproxy.pid_ns`, absent at v6.12; last declared in [`pid_ns`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/nsproxy.h#L30) at v3.10 |
| Used when | no BTF; leg A anchors on `init_nsproxy`, kallsyms names `init_nsproxy` and `init_pid_ns`, and the kernel release is known |
| Architectures | x86_64, aarch64 and x86_32; the claim is one pointer: 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | before 3.11 (rule `until=(3, 11)`, exclusive) |
| Tier | EXACT |
| Emitted to the ISF | run metadata only: the claim is recorded under `layout_types.claims`. The ISF gets at most a name-only, size-0 `nsproxy` stub with no members, written when `task_struct.nsproxy` is emitted ([what reaches the ISF](../index.md#what-reaches-the-isf)) |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

At v3.10, [`struct nsproxy`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/nsproxy.h#L25)
declares [`pid_ns`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/nsproxy.h#L30)
between `mnt_ns` and `net_ns`, and [`init_nsproxy`](https://elixir.bootlin.com/linux/v3.10/source/kernel/nsproxy.c#L31)
sets [`pid_ns`](https://elixir.bootlin.com/linux/v3.10/source/kernel/nsproxy.c#L38) to
[`init_pid_ns`](https://elixir.bootlin.com/linux/v3.10/source/kernel/pid.c#L70) without a
configuration guard. The member was renamed in 3.11 to
[`pid_ns_for_children`](https://elixir.bootlin.com/linux/v3.11/source/include/linux/nsproxy.h#L34),
because it names the namespace new children are born into, not necessarily the caller's own. The
slot and its initial value did not move. At v6.12 only the new name exists
([`pid_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L37)).

![The words of a static instance matched against named symbol addresses, each match pinning one member](../../assets/diagrams/init-task-words.svg)

The diagram shows `init_task`; the same word-equality test runs over `init_nsproxy`.

## How Pakunoda finds it

The rule is `AnchorRule("nsproxy", "pid_ns", "init_nsproxy", "symbol", ("init_pid_ns",),
until=(3, 11))`: kind `symbol`, expect 1, version window "before 3.11"
([anchor rules](../reference/anchor-rules.md), [leg A](../leg-a-anchors.md)).

1. **Check the version.** `rules_for("init_nsproxy", release)` includes this rule only when the
   parsed `(major, minor)` release is below `(3, 11)`. On 3.11 and later the
   `pid_ns_for_children` rule takes its place.
2. **Read the window.** `init_nsproxy` up to the next symbol in the run's symbol table (at most 16 KiB), as masked
   pointer-sized words.
3. **Count hits.** Words equal to `&init_pid_ns`; exactly one is required.
4. **Claim.** That offset is `pid_ns`, one pointer wide, `EXACT`, with the evidence
   `init_nsproxy+0x… == &init_pid_ns`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A{before 3.11?} -->|yes| C("count init_nsproxy words equal to &init_pid_ns")
    A -->|"3.11 or later"| P[pid_ns_for_children rule instead]
    A -->|unknown| X[declined]
    C -->|not in kallsyms| X
    C --> E{one hit?}
    E -->|yes| R[pid_ns, EXACT at that offset]
    E -->|"0 or 2+"| X
```

`test_rules.py` checks the split (`test_nsproxy_pid_ns_rename_at_3_11`), and `test_anchors.py`
checks that a 3.10 release claims `pid_ns` and not `pid_ns_for_children`. The accessor model of
[leg B](../leg-b-code-offsets.md) names no function that reads `nsproxy.pid_ns`, so this anchor is
the only source.

## Details

The two steps below follow the chart. What every `symbol` rule shares is on the leg A page:
[instance addresses](../leg-a-anchors.md#instance-addresses),
[`symbol` rules](../leg-a-anchors.md#kind-symbol), [counting hits](../leg-a-anchors.md#counting),
[`since` and `until`](../leg-a-anchors.md#version-bounds) and [decoys](../leg-a-anchors.md#decoys).
The instance and the target have their own pages:
[`init_nsproxy`](../../no-kallsyms/symbols/init_nsproxy.md) and
[`init_pid_ns`](../../no-kallsyms/symbols/init_pid_ns.md). This section covers what is specific to
`pid_ns`: the same word has a second name from 3.11 on, and only the release decides which name
the claim carries.

![The words of init_nsproxy on x86_64 before 3.11 and at v6.12: one word holds &init_pid_ns under two names, and two words hold &init_time_ns from 5.6](../../assets/diagrams/nsproxy-version-words.svg)

### The release picks the name {#pid-ns-release}

**What is read.** No memory: the run's kernel version, parsed to `(major, minor)` by
[`_release_of`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L251).
A string with no parseable version gives no release.

**The check.** The rule is
[`AnchorRule("nsproxy", "pid_ns", "init_nsproxy", "symbol", ("init_pid_ns",), until=(3, 11))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L210).
[`applies_to`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L90)
keeps it when the release is below `(3, 11)`; `until` is exclusive, so 3.11 itself runs the
`pid_ns_for_children` rule instead. With no release, every version-bounded rule is refused
([`anchors.py#L213-L218`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L213-L218)),
these two among them: *"nsproxy.pid_ns: kernel version unknown"* and
*"nsproxy.pid_ns_for_children: kernel version unknown"*. The unbounded `nsproxy` rules still run.

**Why this value.** 3.11 is the kernel release that renamed the member. At v3.10
[`struct nsproxy`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/nsproxy.h#L25)
declares [`pid_ns`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/nsproxy.h#L30)
and the initialiser writes [`pid_ns`](https://elixir.bootlin.com/linux/v3.10/source/kernel/nsproxy.c#L38)
`= &init_pid_ns`. At v3.11 the same slot is
[`pid_ns_for_children`](https://elixir.bootlin.com/linux/v3.11/source/include/linux/nsproxy.h#L34),
and v6.12 keeps it ([`pid_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L37)).

**The discriminator, and its limit.** Nothing in memory separates the two spellings: the word,
its offset and its target are the same under both. The name comes from the release number alone.
A vendor kernel that reports a pre-3.11 release but carries the rename would get its claim under
the old name; the code has no check for that.

**Worked example** (from the tests). `test_pre_4_19_pids_array_is_ordinal_from_its_first_hit`
runs the synthetic kernel with the release string `3.10.0-1062.el7.x86_64`: `(3, 10)` is below
`(3, 11)`, so the `pid_ns` rule runs and `pid_ns_for_children` does not.

**Pinned by.** [`test_nsproxy_pid_ns_rename_at_3_11`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L66),
[`test_applies_to_window`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L92)
(the exclusive `until`) and
[`test_unknown_kernel_version_withholds_bounded_rules_only`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L324)
(shown on `thread_pid` and `pids`).

### One word equals `&init_pid_ns` {#pid-ns-hit}

**What is read.** The [instance window](../../reference/glossary.md#instance-window) of
`init_nsproxy`: its pointer-sized words from the base to the next named symbol, at most
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB), each masked
([`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)).
The target is [`init_pid_ns`](https://elixir.bootlin.com/linux/v3.10/source/kernel/pid.c#L70),
the root PID namespace, built on every kernel.

**The check.** [`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
refuses *"nsproxy.pid_ns: target(s) init_pid_ns not in kallsyms"* when the table has no address
for the target. Otherwise [`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
keeps every word equal to `&init_pid_ns`, and
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
needs exactly one. One hit is an `EXACT` claim one pointer wide, with the evidence
`init_nsproxy+0x… == &init_pid_ns`; any other count is refused with the candidate offsets.

**Why this value.** `expect` is 1 because the initialiser writes `&init_pid_ns` into one member
only. Each other namespace member holds a different static, or NULL when its option is off.
[`mnt_ns`](https://elixir.bootlin.com/linux/v3.10/source/kernel/nsproxy.c#L37) is the exception: it
starts as `NULL`, and `init_mount_tree` stores a slab object in
[`mnt_ns`](https://elixir.bootlin.com/linux/v3.10/source/fs/namespace.c#L2700) at boot. `count`
holds a reference count, not a kernel address.

**Decoys.** `init_struct_pid` also holds `&init_pid_ns` (in `numbers[0].ns`), but the
[`pid.numbers`](pid.numbers.md) rule reads that instance's own window, so the two rules never see
each other's word. A window that runs past `init_nsproxy` into the next object could add a second
hit; the count then refuses rather than picks ([decoys](../leg-a-anchors.md#decoys)).

**Worked example** (illustrative). With the v3.10 layout on x86_64, `count` (padded to 8 bytes),
`uts_ns`, `ipc_ns` and `mnt_ns` sit at +0x00, +0x08, +0x10 and +0x18, so the one hit is at +0x20 and the claim reads
`nsproxy.pid_ns` at +0x20, 8 bytes, `EXACT`, evidence `init_nsproxy+0x20 == &init_pid_ns`. On
x86_32 the same slot is at +0x10, 4 bytes.

**Pinned by.** [`test_pre_4_19_pids_array_is_ordinal_from_its_first_hit`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L188)
(the 3.10 claim), [`test_wrong_hit_count_refuses_the_whole_set_naming_candidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L241)
and [`test_missing_target_refuses_rather_than_pins`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L253)
(shown on the `cred` pair and on `sched_class`).

## Why the answer is unique

`init_nsproxy` stores `&init_pid_ns` in this member only, so the window holds one equal word.
`init_pid_ns` is also the target of `pid.numbers`, but that rule scans `init_struct_pid`, a
different window. The name, though, comes from the release number alone: the rule does not read
the build to see which spelling it uses. Exactly one of the two rules applies to any known release,
so the slot is never claimed under both names.

### When it declines

- *"nsproxy.pid_ns: kernel version unknown"*: no release could be parsed. Every bounded rule is
  refused this way, so `pid_ns_for_children` is refused next to it; the unbounded `nsproxy` rules
  still run.
- *"init_nsproxy: not in kallsyms"*: no `nsproxy` rule runs. This is the usual outcome on a
  text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`).
- *"nsproxy.pid_ns: target(s) init_pid_ns not in kallsyms"*: the table does not name the target.
- *"nsproxy.pid_ns: expected 1 symbol hit(s) in init_nsproxy, found N (…)"*: no word, or more than
  one, equals the target.

Every refusal is recorded under `layout_types.refusals`. See [regimes](../../how-it-works/regimes.md)
and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
