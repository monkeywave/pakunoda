---
kernel_ref: v6.12
regimes: [BTF, KALLSYMS_ALL=n, KALLSYMS=n]
arch: [x86_64, aarch64, x86_32]
technique: [pointer chain]
source:
  - src/pakunoda/symbol_synthesis/pointer_chains.py
  - src/pakunoda/symbol_synthesis/sources.py
tests:
  - tests/unit/test_pipeline_pointer_following.py
  - tests/unit/test_data_symbols_namespace_family.py
---

# `init_nsproxy`

The idle task uses `init_nsproxy` to refer to the initial UTS, IPC, mount, PID, network, cgroup
and time namespaces. Volatility 3 assigns it the type `struct nsproxy`
(`core/vol3_contract.py`). Pakunoda follows `init_task.nsproxy` to reach `init_net`. Reusing
this pointer also gives the least expensive way to locate `init_pid_ns`.

## At a glance

| | |
|---|---|
| Kernel object | `struct nsproxy init_nsproxy` defined in [`init_nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L32) |
| Used when | Kallsyms omits `init_nsproxy`. With `CONFIG_KALLSYMS_ALL=n`, the table contains only text symbols and, from v6.10, the section markers `__start_` and `__stop_`. With `CONFIG_KALLSYMS=n`, there is no table. |
| Architectures | All supported architectures. This method requires BTF and has no architecture-specific restriction. |
| Kernel versions | Any release for which BTF describes `task_struct.nsproxy`. |
| Pakunoda function | `symbol_synthesis.pointer_chains.recover_init_net` reads the pointer. `adopt_one_hop_globals` checks it for publication. |

## What it is in the kernel

The static object
[`init_nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L32) has type
[`nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L32). The
initialiser sets namespace pointers such as
[`uts_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L34) and
[`pid_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L39) to
the corresponding initial namespaces. With `CONFIG_NET`, it sets
[`net_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L41) to `&init_net`.

The mount namespace is an exception. Until
[`init_mount_tree`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L5485) sets
[`mnt_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L38) during boot, this
pointer remains NULL. To locate `init_net`, Pakunoda follows
[`nsproxy.net_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L38).

The initialiser of
[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) stores the
address of `init_nsproxy` in
[`nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L132). This member,
[`task_struct.nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1151),
dates back to v2.6.19, when the kernel added
[`nsproxy`](https://elixir.bootlin.com/linux/v2.6.19/source/include/linux/sched.h#L911). Through
v2.6.33, the `INIT_NSPROXY` macro initialised the object (see
[`init_nsproxy`](https://elixir.bootlin.com/linux/v2.6.26/source/kernel/nsproxy.c#L28) in
v2.6.26). The `INIT_TASK` macro set the pointer through its
[`nsproxy`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L163)
entry up to v4.15.

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

1. **Locate the idle task.** Symbol synthesis requires the location of `init_task` and a BTF
   type table.
2. **Follow the pointer.** At the BTF offset of `task_struct.nsproxy`, `recover_init_net` reads
   the pointer in `init_task`. It retains the result and any reason for failure in an
   `NsproxyChain`. If the read succeeds, it follows `nsproxy.net_ns` to
   [`init_net`](init_net.md).
3. **Reuse the result.** To locate `init_nsproxy`, `adopt_one_hop_globals` uses the saved
   pointer. It needs no second read.
4. **Check the address.** The function `adopt_static_global` applies the
   [residency gate](../../reference/glossary.md#residency-gate). The address must lie within the
   [kernel-image window](../../reference/glossary.md#kernel-image-window) that
   `ArchDefinition.runtime_kernel_image_va_range` returns for the current slide.
5. **Record the symbol.** An address within the window is
   [de-shifted](../../reference/glossary.md#de-shift) and
   [gap-filled](../../reference/glossary.md#gap-only). If kallsyms already supplies
   `init_nsproxy`, the merge keeps that value.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart LR
    A(read init_task.nsproxy) -->|kernel pointer| B(NsproxyChain keeps it)
    B -->|also| N(net_ns walk to init_net)
    B --> C{in image window?}
    C -->|yes| D[init_nsproxy, de-shifted]
    A -->|no member or no pointer| X[withheld]
    C -->|no, or no window| X
```

## Details

The pointer read and the address check also occur in the recovery of
[`init_cred`](init_cred.md). For `init_nsproxy`, however, Pakunoda already has the pointer from
the search for `init_net`. The order of these steps determines which checks apply to each
symbol.

![Three pointer words of init_task point into the kernel-image window. init_fs and init_nsproxy pass the residency gate. Pakunoda publishes init_files and init_net, the second hop, without the gate. If the fs word points at a slab fs_struct in the direct map, the gate withholds init_fs](../../assets/diagrams/init-task-pointer-fanout.svg)

### One read, shared with the `init_net` walk

**What is read.** BTF supplies the byte offset of
[`task_struct.nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1151)
(see [the example for `init_cred`](init_cred.md#btf-gives-the-offset-of-task_structcred)). Pakunoda adds
this offset to the physical address of `init_task` and reads one pointer-sized word. After
masking the tag bits, the value must be a non-NULL kernel virtual address.

**The check.** The function
[`_follow_nsproxy_to_init_net`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L51)
returns an instance of
[`NsproxyChain`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L23)
with an address and a possible refusal for each symbol. If the first read fails, neither address
is available. A failure of the second read alone leaves the first pointer intact. When BTF lacks
the member, the first step reports *"BTF does not describe 'task_struct.nsproxy'"*. An invalid
pointer gives *"the field at +N did not read as a kernel pointer"*.

The function
[`NsproxyChain.as_source`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L37)
represents the saved pointer as a source named `init_task.nsproxy`. The function
[`adopt_one_hop_globals`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L352)
checks this source first, before `init_fs` and `init_cred`. As its docstring explains, it
"reuses the pointer the init_net walk already read rather than reading it again". The same
pointer contributes to the [corroboration](../../reference/glossary.md#corroboration) of
[`init_pid_ns`](init_pid_ns.md) through `nsproxy.pid_ns_for_children`.

**The order matters.** During synthesis, Pakunoda calls
[`recover_init_net`, then `adopt_one_hop_globals`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/synthesis.py#L288).
It therefore follows the `nsproxy` pointer before checking its address for `init_nsproxy`. Even
if this check subsequently fails, Pakunoda may already have published the value of `net_ns` as
[`init_net`](init_net.md#what-is-not-checked-and-what-config_netn-does).

**Why this value.** BTF supplies the offset for the kernel under examination. The rule needs no
threshold.

**Pinned by.** In
[`TestFollowNsproxyToInitNet`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py#L782),
the test
[`test_keeps_the_intermediate_nsproxy_pointer`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py#L830)
shows that the intermediate pointer remains available as a source even when Pakunoda refuses
`init_net`.

### The residency gate

**What is read.** Pakunoda compares the saved address with the
[kernel-image window](init_cred.md#the-residency-gate).

**The check.** The function
[`_only_if_image_resident`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py#L110)
requires `low <= va <= high`. Both endpoints are valid. Outside this range, `init_nsproxy` is
[withheld](../../reference/glossary.md#withheld) and the refusal gives the limits of the window.
If the architecture provides no window for this address width, no candidate passes.

**Which decoys it meets.** Another CPU's idle task yields the same address. The function
[`fork_idle`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2694) sets `CLONE_VM`
and no `CLONE_NEW*` flag, so
[`copy_namespaces`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L151) shares
the parent's namespace set through
[`get_nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L162). Each idle
task therefore holds `&init_nsproxy`.

A task in a container can have a separate `nsproxy` in the slab. Its
[direct-map](../../reference/glossary.md#direct-map) address fails the check on x86_64 and
arm64. On x86_32, the window lies within the direct map, so a slab address inside the window
passes.

**What is not checked.** The decision for `init_nsproxy` depends only on the address. Pakunoda
checks neither `count` nor whether `uts_ns` points to `init_uts_ns`. The earlier walk reads
`net_ns`, but the result of that read affects only `init_net` on this chain.

**Worked example** (illustrative values, x86_64). At the BTF offset `+0x840`, `nsproxy` contains
`0xffffffff82a1f9a0`. This address lies within the 1 GiB window starting at
`0xffffffff80000000`. Subtracting the slide of `0x1000000` gives `0xffffffff81a1f9a0` for
`init_nsproxy`.

**Pinned by.** In
[`test_one_hop_globals_publish_in_order_and_hand_on_anchors`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_symbol_synthesis_phases.py#L160),
Pakunoda uses the saved pointer first and reads no second copy. For the address check, see
[`TestImageResidency`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L333).

## Why the answer is unique

BTF specifies one location for `task_struct.nsproxy`. The residency gate can reject its value if
the pointer refers to another namespace set in the slab outside the window.

The two symbols have separate results in `NsproxyChain`. If `nsproxy.net_ns` is unreadable,
Pakunoda can still publish `init_nsproxy` provided that its address passes the residency check.

### When it declines

Each refusal starts with *"'init_nsproxy' was withheld, not merely absent: init_task.nsproxy --
…"* and gives one of the following reasons.

- *"BTF does not describe 'task_struct.nsproxy'"*.
- *"the field at +N did not read as a kernel pointer"*.
- *"it read as …, which is outside the kernel-image window […]"*.
- *"it read as …, and the architecture declines to place the kernel image at this address width,
  so no residency test could be applied"*.

The same step handles [`init_fs`](init_fs.md) and [`init_cred`](init_cred.md). For the
conditions under which it runs, see [regimes](../../how-it-works/regimes.md). The
[symbol index](index.md) lists the other symbols.

## Source and tests

- [`symbol_synthesis/pointer_chains.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py)
- [`symbol_synthesis/sources.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py)
- [`test_pipeline_pointer_following.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py)
- [`test_data_symbols_namespace_family.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py)
