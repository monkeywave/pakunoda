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
| Emitted to the ISF | run metadata only: the claim is recorded under `layout_types.claims`, but no `nsproxy` type is written into the ISF |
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

![The words of a static instance matched against named symbol addresses, each match pinning one member](../../assets/diagrams/init-task-words.svg)

The diagram shows `init_task`; the same word-equality test runs over `init_nsproxy`.

## How Pakunoda finds it

The rule is `AnchorRule("nsproxy", "ipc_ns", "init_nsproxy", "symbol", ("init_ipc_ns",))`: kind
`symbol`, expect 1, no version window ([anchor rules](../reference/anchor-rules.md),
[leg A](../leg-a-anchors.md)).

1. Read `init_nsproxy` up to the next kallsyms symbol (at most 16 KiB) as masked pointer-sized
   words.
2. Resolve `init_ipc_ns` to its kallsyms address. If the table does not name it, refuse the rule
   as unnamed before counting anything.
3. Count the words equal to `&init_ipc_ns`; exactly one becomes an `EXACT` claim with the
   evidence `init_nsproxy+0x… == &init_ipc_ns`.
4. Merge the claim with leg B's, when leg B made one.

```mermaid
flowchart TD
    A{init_nsproxy in kallsyms?} -->|no| R1[refused: init_nsproxy not in kallsyms]
    A -->|yes| B{kallsyms names init_ipc_ns?}
    B -->|no| R2[refused: target not in kallsyms]
    B -->|yes| C[count words of init_nsproxy equal to init_ipc_ns]
    C --> D{exactly 1?}
    D -->|no| R3[refused: expected 1, found n]
    D -->|yes| E[EXACT claim]
    E --> F{leg B claim?}
    F -->|none| G[anchor claim kept]
    F -->|same offset| H[source anchor+code]
    F -->|other offset| X[both dropped]
```

[Leg B](../leg-b-code-offsets.md) can also claim `nsproxy.ipc_ns`: the accessor model names one
x86_64 function (`exit_shm`) and one aarch64 function (`exit_sem`) that read it
([accessor members](../reference/accessor-members.md)). The [merge](../index.md#the-merge-rule)
joins agreeing claims into one with source `anchor+code` and drops both when the offsets differ.

## Why the answer is unique

When the IPC code is built, `init_nsproxy` stores `&init_ipc_ns` in this one member and nowhere
else, so the window holds exactly one equal word. When it is not built, there is no address to
match, and the rule refuses as unnamed instead of reporting a miss. The rule never picks between
candidates: two equal words refuse it, and a leg B claim at another offset drops it.

### When it declines

- *"init_nsproxy: not in kallsyms"*: no `nsproxy` rule runs. This is the usual outcome on a
  text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`); the layout leg does not derive `init_nsproxy`.
- *"nsproxy.ipc_ns: target(s) init_ipc_ns not in kallsyms"*: the table does not name the target.
  On a full table this means a kernel built without System V IPC and POSIX message queues.
- *"nsproxy.ipc_ns: expected 1 symbol hit(s) in init_nsproxy, found N (…)"*: no word, or more than
  one, equals the target.
- *"nsproxy.ipc_ns: offset disagreement, …; both dropped"*: leg B placed the member elsewhere.

Every refusal is recorded under `layout_types.refusals`. See [regimes](../../how-it-works/regimes.md)
and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`merge.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_merge.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py)
