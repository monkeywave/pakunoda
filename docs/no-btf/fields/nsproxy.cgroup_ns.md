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

# `nsproxy.cgroup_ns`

A pointer to the cgroup namespace, which sets the root a task sees in `/proc/<pid>/cgroup`.
Pakunoda pins it from 4.6 on, from the one word of `init_nsproxy` that holds the address of
`init_cgroup_ns`.

## At a glance

| | |
|---|---|
| Kernel object | [`nsproxy.cgroup_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L41) |
| Used when | no BTF; leg A anchors on `init_nsproxy`, kallsyms names `init_nsproxy` and `init_cgroup_ns`, and the kernel release is known |
| Architectures | x86_64, aarch64 and x86_32; the claim is one pointer: 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | from 4.6 (rule `since=(4, 6)`); the kernel fills the member only with `CONFIG_CGROUPS` |
| Tier | EXACT |
| Emitted to the ISF | run metadata only: the claim is recorded under `layout_types.claims`, but no `nsproxy` type is written into the ISF |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

Cgroup namespaces arrived in 4.6, which added
[`cgroup_ns`](https://elixir.bootlin.com/linux/v4.6/source/include/linux/nsproxy.h#L37) as the last
member of `struct nsproxy` and set it in
[`cgroup_ns`](https://elixir.bootlin.com/linux/v4.6/source/kernel/nsproxy.c#L44); 4.5's
[`init_nsproxy`](https://elixir.bootlin.com/linux/v4.5/source/kernel/nsproxy.c#L31) has no such
member. At v6.12 it is still declared last,
[`cgroup_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L41), after the
time-namespace pair that 5.6 inserted ahead of it. The declaration is unconditional; the
initialiser [`cgroup_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L44)
`= &init_cgroup_ns` sits under [`CONFIG_CGROUPS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L43).
The target [`init_cgroup_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cgroup/cgroup.c#L213)
is defined in the cgroup core, not in `kernel/cgroup/namespace.c`. Unsharing installs a copy
through [`cgroup_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L103) in
`create_new_namespaces`.

![The words of a static instance matched against named symbol addresses, each match pinning one member](../../assets/diagrams/init-task-words.svg)

The diagram shows `init_task`; the same word-equality test runs over `init_nsproxy`.

## How Pakunoda finds it

The rule is `AnchorRule("nsproxy", "cgroup_ns", "init_nsproxy", "symbol", ("init_cgroup_ns",),
since=(4, 6))`: kind `symbol`, expect 1, version window "from 4.6"
([anchor rules](../reference/anchor-rules.md), [leg A](../leg-a-anchors.md)).

1. **Check the version.** The rule applies only at release 4.6 or later. On an older known release
   it is skipped silently: the member does not exist, so there is nothing to refuse.
2. **Read the window.** `init_nsproxy` up to the next kallsyms symbol (at most 16 KiB), as masked
   pointer-sized words.
3. **Count hits.** Words equal to `&init_cgroup_ns`; exactly one is required.
4. **Claim.** `EXACT`, one pointer wide, evidence `init_nsproxy+0x… == &init_cgroup_ns`.

```mermaid
flowchart TD
    A[kernel release] --> B{4.6 or later?}
    B -->|unknown| V[refused: kernel version unknown]
    B -->|no| S[rule not run, member absent]
    B -->|yes| C{init_nsproxy and init_cgroup_ns named?}
    C -->|no| U[refused: not in kallsyms]
    C -->|yes| D[count words equal to init_cgroup_ns]
    D --> E{exactly 1?}
    E -->|no| X[refused: expected 1, found n]
    E -->|yes| R[cgroup_ns at that offset, EXACT]
```

`test_anchors.py` checks that a 3.10 release produces no `cgroup_ns` claim and no refusal for it.
The accessor model of [leg B](../leg-b-code-offsets.md) names no function that reads
`nsproxy.cgroup_ns` ([accessor members](../reference/accessor-members.md)).

## Why the answer is unique

On 4.6 and later, `init_cgroup_ns` is referenced once in `init_nsproxy`, so one word equals its
address. Before 4.6 the rule does not run, which keeps it from searching a struct that has no such
slot. A kernel built without cgroups has the slot but no target symbol, so the rule refuses as
unnamed instead of claiming a NULL word.

### When it declines

- *"nsproxy.cgroup_ns: kernel version unknown"*: no release could be parsed, so the `since` bound
  cannot be tested. The rule is not guessed.
- *"init_nsproxy: not in kallsyms"*: no `nsproxy` rule runs. This is the usual outcome on a
  text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`).
- *"nsproxy.cgroup_ns: target(s) init_cgroup_ns not in kallsyms"*: the table does not name the
  target; on a full table, a kernel built without `CONFIG_CGROUPS`.
- *"nsproxy.cgroup_ns: expected 1 symbol hit(s) in init_nsproxy, found N (…)"*: no word, or more
  than one, equals the target.

Every refusal is recorded under `layout_types.refusals`. See [regimes](../../how-it-works/regimes.md)
and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
