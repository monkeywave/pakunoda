---
kernel_ref: v6.12
regimes: [KALLSYMS_ALL=n, KALLSYMS=n]
arch: [x86_64, aarch64, x86_32]
technique: [pointer chain]
source:
  - src/pakunoda/symbol_synthesis/pointer_chains.py
tests:
  - tests/unit/test_pipeline_pointer_following.py
  - tests/unit/test_symbol_synthesis_phases.py
---

# `init_net`

`init_net` is the initial network namespace, the `struct net` every host socket belongs to unless
a container made its own; Volatility 3's `linux.sockstat`, `linux.ip.Addr` and
`linux.netfilter` list it as an optional symbol (`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `struct net init_net` defined in [`init_net`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L48) |
| Used when | kallsyms has no data symbols (`KALLSYMS_ALL=n`) or no table (`KALLSYMS=n`), and the `__ksymtab` carve did not name it. `init_net` is `EXPORT_SYMBOL`ed, so the carve usually does. |
| Architectures | Any architecture with BTF; the route reads two BTF member offsets and nothing architecture-specific. |
| Kernel versions | No release range. |
| Pakunoda function | `pointer_chains.recover_init_net` |

## What it is in the kernel

[`init_net`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L48) is a
static [`struct net`](https://elixir.bootlin.com/linux/v6.12/source/include/net/net_namespace.h#L61),
exported by [`init_net`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L49).
[`net_ns_init`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L1163) runs
[`setup_net`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L1191) on it
at boot, which links it onto [`net_namespace_list`](net_namespace_list.md).

The swapper task reaches it in two hops.
[`init_task.nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L132) is
`&init_nsproxy`, and
[`init_nsproxy.net_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L41) is
`&init_net`. The members are
[`task_struct.nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1151)
and [`nsproxy.net_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L38).
The idle task never changes namespace, so the chain still holds at capture.

## How Pakunoda finds it

1. Look up `task_struct.nsproxy` in BTF and read the pointer at that offset in `init_task`.
2. Translate the `nsproxy` address to a physical address.
3. Look up `nsproxy.net_ns` in BTF and read the pointer there.
4. Publish that pointer, de-shifted into the link frame, as `init_net`.

The `nsproxy` pointer read in step 1 is kept. It is published separately as `init_nsproxy` (by
`adopt_one_hop_globals`) and reused as a source for `init_pid_ns`. The `init_net` address itself
seeds the [`net_namespace_list`](net_namespace_list.md) walk.

```mermaid
flowchart TD
    A[init_task] --> B{BTF has task_struct.nsproxy?}
    B -->|no| D[refused]
    B -->|yes| C{nsproxy reads as a kernel pointer?}
    C -->|no| D
    C -->|yes| E{nsproxy translates?}
    E -->|no| D
    E -->|yes| F{BTF has nsproxy.net_ns?}
    F -->|no| D
    F -->|yes| G{net_ns reads as a kernel pointer?}
    G -->|no| D
    G -->|yes| P[init_net published]
```

## Why the answer is unique

There is no candidate set to choose from. The answer is the value the kernel stored in a field of
a known object: `init_task` is already identified, and its `nsproxy` is the static `init_nsproxy`
whose `net_ns` is `&init_net` by initialiser. Every offset comes from BTF.

!!! note
    Unlike `init_nsproxy`, `init_fs` and `init_cred`, the `init_net` value is published without an
    image-residency check (`recover_init_net` does not call `adopt_static_global`). It is consumed
    downstream: `net_namespace_list` requires `init_net` to sit on a closed namespace ring.

### When it declines

Each step names itself in the refusal:

- "BTF does not describe 'task_struct.nsproxy', so the chain to init_net has no first step."
- "init_task.nsproxy (at +N) did not read as a kernel pointer, so init_net could not be reached."
- `_NSPROXY_UNTRANSLATED_REFUSAL`: the `nsproxy` address "could not be translated to a physical
  address".
- `_NET_NS_UNDESCRIBED_REFUSAL`: "BTF does not describe 'nsproxy.net_ns'".
- `_NET_NS_UNREAD_REFUSAL`: "nsproxy.net_ns (at +N) did not read as a kernel pointer".

See [regimes](../../how-it-works/regimes.md) and the [symbol index](index.md).

## Source and tests

- [`symbol_synthesis/pointer_chains.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py)
- Tests: [`test_pipeline_pointer_following.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py),
  [`test_symbol_synthesis_phases.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_symbol_synthesis_phases.py)
