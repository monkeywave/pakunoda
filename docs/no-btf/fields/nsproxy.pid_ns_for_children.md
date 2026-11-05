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
flowchart TD
    A[kernel release] --> B{3.11 or later?}
    B -->|unknown| V[refused: kernel version unknown]
    B -->|no| P[pid_ns rule instead]
    B -->|yes| C{init_nsproxy and init_pid_ns named?}
    C -->|no| U[refused: not in kallsyms]
    C -->|yes| D[count words equal to init_pid_ns]
    D --> E{exactly 1?}
    E -->|no| X[refused: expected 1, found n]
    E -->|yes| R[EXACT claim]
    R --> M{leg B agrees?}
    M -->|yes or no claim| K[kept]
    M -->|other offset| Y[both dropped]
```

[Leg B](../leg-b-code-offsets.md) can also claim this member: the accessor model names
`copy_process` on both x86_64 and aarch64 as reading it
([accessor members](../reference/accessor-members.md)), which matches the `alloc_pid` call above.
The [merge](../index.md#the-merge-rule) joins agreeing claims (source `anchor+code`) and drops both
when the offsets differ.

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
