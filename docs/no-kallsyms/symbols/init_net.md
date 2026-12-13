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

The initial network namespace, `init_net`, is the `struct net` to which host sockets belong
unless they use a separate namespace, for example in a container. Volatility 3 lists `init_net`
as optional for `linux.sockstat`, `linux.ip.Addr` and `linux.netfilter`
(`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `struct net init_net` defined in [`init_net`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L48) |
| Used when | Neither kallsyms nor the [`__ksymtab`](../../reference/glossary.md#ksymtab) carve supplies `init_net`. With `KALLSYMS_ALL=n`, the table contains only text symbols and, from v6.10, the section markers `__start_` and `__stop_`. With `KALLSYMS=n`, there is no table. Since the kernel exports `init_net` with `EXPORT_SYMBOL`, the carve usually supplies the name. |
| Architectures | All supported architectures with BTF. The two offsets come from the type table. |
| Kernel versions | No release limits. |
| Pakunoda function | `pointer_chains.recover_init_net` |

## What it is in the kernel

The kernel defines
[`init_net`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L48) as a
static
[`struct net`](https://elixir.bootlin.com/linux/v6.12/source/include/net/net_namespace.h#L61)
and exports
[`init_net`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L49). During
boot,
[`net_ns_init`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L1163)
calls
[`setup_net`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L1191) to
initialise the namespace and link it into [`net_namespace_list`](net_namespace_list.md).

Two pointers connect the idle task to the initial network namespace. The value of
[`init_task.nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L132) is
`&init_nsproxy`, and
[`init_nsproxy.net_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L41)
contains `&init_net`. BTF describes these members as
[`task_struct.nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1151)
and
[`nsproxy.net_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L38).
Since the idle task never changes namespace, we expect the chain to remain intact at capture.

## How Pakunoda finds it

1. Obtain the offset of `task_struct.nsproxy` from BTF. Read the pointer at that offset in
   `init_task`.
2. Translate the virtual address of `nsproxy` to a physical address.
3. Read the pointer at the BTF offset of `nsproxy.net_ns` in that object.
4. Publish the result as `init_net` after the address has been
   [de-shifted](../../reference/glossary.md#de-shift) into the
   [link frame](../../reference/glossary.md#link-frame). Neither pointer read uses the
   [residency gate](../../reference/glossary.md#residency-gate).

Pakunoda retains the intermediate pointer from step 1. The function `adopt_one_hop_globals`
checks it separately for publication as [`init_nsproxy`](init_nsproxy.md). It also serves as a
source for `init_pid_ns`. The address of `init_net` provides the starting point for the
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

The first read also supplies the candidate for
[`init_nsproxy`](init_nsproxy.md#one-read-shared-with-the-init_net-walk). Here we examine how
the first pointer leads to the second and what Pakunoda leaves unchecked before publishing
`init_net`.

![Three pointer words of init_task point into the kernel-image window. init_fs and init_nsproxy pass the residency gate. Pakunoda publishes init_files and init_net, the second hop, without the gate. If the fs word points at a slab fs_struct in the direct map, the gate withholds init_fs](../../assets/diagrams/init-task-pointer-fanout.svg)

### Hop 1: `init_task.nsproxy`

**What is read.** Pakunoda adds the BTF offset of
[`task_struct.nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1151)
to the address of `init_task` and reads one pointer-sized word. The static initialiser sets
[`nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L132) to
`&init_nsproxy`.

**The check.** The function
[`_follow_nsproxy_to_init_net`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L51)
requires the member offset in BTF and a non-NULL kernel pointer at that offset. A failure at
this step affects both symbols, with a different diagnostic for each.

If BTF lacks the member, the reason for refusing `init_net` is *"BTF does not describe
'task_struct.nsproxy', so the chain to init_net has no first step."* If the word contains no
kernel pointer, the reason is *"init_task.nsproxy (at +N) did not read as a kernel pointer, so
init_net could not be reached."*

Pakunoda reports the shorter reason when `init_nsproxy` is
[withheld](../../reference/glossary.md#withheld). The steps that depend on `init_net` retain the
reason for its absence. These include the namespace ring, `/proc/net` and the module chain.

**What hop 1 does not check.** The function `adopt_one_hop_globals` applies the residency gate
for `init_nsproxy` later (see the
[order](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/synthesis.py#L288)
of the steps). The search for `init_net` follows a valid kernel pointer even if it lies outside
the image window.

**Pinned by.** In
[`TestFollowNsproxyToInitNet`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py#L782),
the tests
[`test_returns_none_when_nsproxy_is_null`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py#L866)
and
[`test_returns_none_when_btf_lacks_nsproxy_struct`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py#L908)
cover a NULL pointer and missing BTF information. The test
[`test_init_net_without_btf_is_refused`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_symbol_synthesis_phases.py#L152)
checks that the reporter receives the refusal.

### Hop 2: `nsproxy.net_ns`

**What is read.** The arithmetic translator of the image phase converts the `nsproxy` address to
a physical address (see [address frames](../../how-it-works/address-frames.md#details)).
Pakunoda then reads the word at the BTF offset of
[`nsproxy.net_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L38).

The initialiser sets
[`net_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L41) to `&init_net`.
From v2.6.24 to v2.6.33, the
[`INIT_NET_NS`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L58)
entry in the `INIT_NSPROXY` macro made the same assignment (see v2.6.26). The idle task retains
its namespace.

**The check.** The function
[`_init_net_from_nsproxy`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L102)
examines three conditions in sequence. It stops at the first failure.

- If the address does not translate,
  [`_NSPROXY_UNTRANSLATED_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L128)
  reports *"init_task.nsproxy=… could not be translated to a physical address; …"*.
- If BTF lacks the member,
  [`_NET_NS_UNDESCRIBED_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L135)
  reports *"BTF does not describe 'nsproxy.net_ns', …"*.
- A failed pointer read gives
  [`_NET_NS_UNREAD_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L142)
  with *"nsproxy.net_ns (at +N) did not read as a kernel pointer, …"*.

For a valid kernel pointer,
[`recover_init_net`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L300)
subtracts the slide and publishes the result. Otherwise it reports the refusal for `init_net`. A
failure at this second step leaves the candidate for `init_nsproxy` intact.

**Why this value.** BTF supplies both offsets. The rule needs no threshold.

**Worked example** (illustrative values, x86_64). The word `init_task.nsproxy` contains
`0xffffffff82a1f9a0`. Pakunoda uses the [image delta](../../reference/glossary.md#image-delta)
to translate this address. At the BTF offset `+0x28`, `net_ns` contains `0xffffffff82c41a00`.
Subtracting the slide of `0x1000000` gives `0xffffffff81c41a00` for `init_net`.

**Pinned by.** The test
[`test_follows_full_chain_x86_64`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py#L785)
follows both pointers. In
[`test_keeps_the_intermediate_nsproxy_pointer`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py#L830),
the `nsproxy` address fails to translate. This prevents recovery of `init_net` alone.

### What is not checked, and what `CONFIG_NET=n` does

**No content check.** Although the kernel links `init_net` into the image, Pakunoda accepts a
kernel pointer without comparing it with the
[kernel-image window](../../reference/glossary.md#kernel-image-window). Before publication, it
reads neither
[`net.list`](https://elixir.bootlin.com/linux/v6.12/source/include/net/net_namespace.h#L76) nor
`ns.inum`
([`ns_common.inum`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ns_common.h#L12))
from the `struct net`.

The later walk for [`net_namespace_list`](net_namespace_list.md) follows `init_net.list`. The
ring must close and contain exactly one node inside the kernel-image window in addition to the
node of `init_net`. If this check fails, Pakunoda refuses `net_namespace_list` and retains
`init_net`.

**`CONFIG_NET=n`.** The kernel always declares `nsproxy.net_ns`. The initialiser sets the
pointer only
[under `CONFIG_NET`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L40).
Without networking, the word remains NULL and the second read gives `_NET_NS_UNREAD_REFUSAL`.

Such a kernel has no `init_net`. Since `families.py` specifies no BTF
[config witness](../../reference/glossary.md#config-witness) for this symbol, Pakunoda records a
refusal even in this configuration.

## Why the answer is unique

Once Pakunoda identifies `init_task`, each BTF offset specifies a single pointer to read. The
first leads to the static `init_nsproxy`. In this object, the initialiser sets `net_ns` to
`&init_net`. The method therefore yields at most one candidate.

!!! warning
    The function `recover_init_net` publishes `init_net` without calling `adopt_static_global`.
    The residency gate applies to `init_nsproxy`, `init_fs` and `init_cred`. Pakunoda follows
    the `nsproxy` pointer before this check and retains `init_net` even if the later walk for
    `net_namespace_list` fails.

### When it declines

Each diagnostic identifies the step that failed.

- "BTF does not describe 'task_struct.nsproxy', so the chain to init_net has no first step."
- "init_task.nsproxy (at +N) did not read as a kernel pointer, so init_net could not be reached."
- The message `_NSPROXY_UNTRANSLATED_REFUSAL` states that the `nsproxy` address "could not be
  translated to a physical address".
- The reason in `_NET_NS_UNDESCRIBED_REFUSAL` is "BTF does not describe 'nsproxy.net_ns'".
- The message `_NET_NS_UNREAD_REFUSAL` specifies the offset in "nsproxy.net_ns (at +N) did not
  read as a kernel pointer".

See [regimes](../../how-it-works/regimes.md) for the conditions under which this method runs.
The [symbol index](index.md) lists the other symbols.

## Source and tests

- [`symbol_synthesis/pointer_chains.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py)
- Tests: [`test_pipeline_pointer_following.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py),
  [`test_symbol_synthesis_phases.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_symbol_synthesis_phases.py)
