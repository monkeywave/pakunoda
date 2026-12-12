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
a container made its own. Volatility 3's `linux.sockstat`, `linux.ip.Addr` and
`linux.netfilter` list it as an optional symbol (`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `struct net init_net` defined in [`init_net`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L48) |
| Used when | kallsyms holds only text symbols and, from v6.10, `__start_`/`__stop_` section markers (`KALLSYMS_ALL=n`) or there is no table (`KALLSYMS=n`), and the [`__ksymtab`](../../reference/glossary.md#ksymtab) carve did not name it. `init_net` is `EXPORT_SYMBOL`ed, so the carve usually does. |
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
4. Publish that pointer, [de-shifted](../../reference/glossary.md#de-shift) into the
   [link frame](../../reference/glossary.md#link-frame), as `init_net`. There is no
   [residency gate](../../reference/glossary.md#residency-gate) on either hop.

The `nsproxy` pointer read in step 1 is kept. It is published separately as
[`init_nsproxy`](init_nsproxy.md) (by `adopt_one_hop_globals`) and reused as a source for
`init_pid_ns`. The `init_net` address itself seeds the
[`net_namespace_list`](net_namespace_list.md) walk.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart LR
    A(read init_task.nsproxy) -->|kernel pointer| B(translate nsproxy)
    B -->|translates| C(read nsproxy.net_ns)
    C -->|kernel pointer| D[init_net, de-shifted]
    A -->|no member or no pointer| X[refused]
    B -->|no| X
    C -->|no member or no pointer| X
```

## Details

`init_net` is two hops from `init_task`. The first hop is the read
[`init_nsproxy`](init_nsproxy.md#one-read-shared-with-the-init_net-walk) shares, so it is only
summarised here. The second hop and what is left unchecked are specific to this page.

![Three pointer words of init_task point into the kernel-image window. init_fs and init_nsproxy pass the residency gate. Pakunoda publishes init_files and init_net, the second hop, without the gate. If the fs word points at a slab fs_struct in the direct map, the gate withholds init_fs](../../assets/diagrams/init-task-pointer-fanout.svg)

### Hop 1: `init_task.nsproxy`

**What is read.** The word at `init_task` plus the BTF offset of
[`task_struct.nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1151),
which the static initialiser sets to
[`nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L132) `= &init_nsproxy`.

**The check.** [`_follow_nsproxy_to_init_net`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L51)
needs the member in BTF and a kernel pointer in the word, NULL excluded. When the first hop fails,
both symbols on the chain fail, each with its own sentence. A missing member refuses `init_net`
with *"BTF does not describe 'task_struct.nsproxy', so the chain to init_net has no first step."*.
A bad word refuses it with *"init_task.nsproxy (at +N) did not read as a kernel pointer, so
init_net could not be reached."*. `init_nsproxy` is [withheld](../../reference/glossary.md#withheld)
with the shorter cause, and every step that starts from `init_net` (the namespace ring,
`/proc/net`, the module chain) carries this refusal on.

**What hop 1 does not check.** The residency gate that `init_nsproxy` applies runs later, in
`adopt_one_hop_globals`
([order](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/synthesis.py#L288)).
The walk to `init_net` does not wait for it. An `nsproxy` word outside the image window is still
followed.

**Pinned by.** [`test_returns_none_when_nsproxy_is_null`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py#L866)
and the missing-BTF case,
[`test_returns_none_when_btf_lacks_nsproxy_struct`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py#L908),
in [`TestFollowNsproxyToInitNet`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py#L782);
[`test_init_net_without_btf_is_refused`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_symbol_synthesis_phases.py#L152)
for the refusal reaching the reporter.

### Hop 2: `nsproxy.net_ns`

**What is read.** The `nsproxy` address is translated to a physical address by the image phase's
arithmetic translator (see [address frames](../../how-it-works/address-frames.md#details)). Then the
word at the BTF offset of [`nsproxy.net_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L38)
is read. The initialiser sets [`net_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L41)
to `&init_net`. From v2.6.24 to v2.6.33 the same assignment comes from the
[`INIT_NET_NS`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L58) line
of the `INIT_NSPROXY` macro, as in 2.6.26. The idle task never changes namespace, so the chain
still holds at capture.

**The check.** [`_init_net_from_nsproxy`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L102)
has three refusals, in order:

- [`_NSPROXY_UNTRANSLATED_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L128):
  *"init_task.nsproxy=… could not be translated to a physical address; …"*;
- [`_NET_NS_UNDESCRIBED_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L135):
  *"BTF does not describe 'nsproxy.net_ns', …"*;
- [`_NET_NS_UNREAD_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L142):
  *"nsproxy.net_ns (at +N) did not read as a kernel pointer, …"*.

A kernel pointer passes. [`recover_init_net`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L300)
de-shifts and publishes it, and on a failure it refuses `init_net`. A failed second hop leaves
`init_nsproxy` untouched.

**Why this value.** No threshold is involved; both offsets are BTF's.

**Worked example** (illustrative values, x86_64). `init_task.nsproxy` reads `0xffffffff82a1f9a0`,
which translates through the [image delta](../../reference/glossary.md#image-delta). BTF places `net_ns` at `+0x28`; that word reads
`0xffffffff82c41a00`. With a slide of `0x1000000`, `init_net` is published at
`0xffffffff81c41a00`.

**Pinned by.** [`test_follows_full_chain_x86_64`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py#L785)
and [`test_keeps_the_intermediate_nsproxy_pointer`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py#L830)
(an untranslatable `nsproxy` refuses `init_net` only).

### What is not checked, and what `CONFIG_NET=n` does

**No content check.** The published value is tested only as "a kernel pointer". It is not tested
against the [kernel-image window](../../reference/glossary.md#kernel-image-window), although
`init_net` is a link-time global. Nothing in the `struct net` is read before publication: not
[`net.list`](https://elixir.bootlin.com/linux/v6.12/source/include/net/net_namespace.h#L76), not
`ns.inum` ([`ns_common.inum`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ns_common.h#L12)).
The [`net_namespace_list`](net_namespace_list.md) step later walks `init_net.list` and needs a
closed ring with exactly one node inside the kernel-image window besides `init_net`'s own. If that
walk fails, it refuses `net_namespace_list` only; `init_net` stays published.

**`CONFIG_NET=n`.** `nsproxy.net_ns` is declared unconditionally, but the initialiser sets it only
[under `CONFIG_NET`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L40). Without
networking the word stays NULL, hop 2 reads no pointer, and `init_net` is refused with
`_NET_NS_UNREAD_REFUSAL`. Such a kernel has no `init_net` to find. `init_net` has no BTF
[config witness](../../reference/glossary.md#config-witness) in `families.py`, so the name is refused, not excused as
configured out.

## Why the answer is unique

There is no candidate set to choose from. The answer is the value the kernel stored in a field of
a known object. `init_task` is already identified, and its `nsproxy` is the static `init_nsproxy`,
whose `net_ns` is `&init_net` by initialiser. Every offset comes from BTF.

!!! warning
    Unlike `init_nsproxy`, `init_fs` and `init_cred`, Pakunoda publishes the `init_net` value
    without the residency gate: `recover_init_net` does not call `adopt_static_global`. The walk
    also follows the `nsproxy` word before the gate tests it. The later `net_namespace_list` walk
    does not take `init_net` back when it fails.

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
