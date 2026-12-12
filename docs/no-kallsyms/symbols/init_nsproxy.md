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

The idle task's set of namespaces: pointers to the initial UTS, IPC, mount, PID,
network, cgroup and time namespaces. Volatility 3 types it as `struct nsproxy` (`core/vol3_contract.py`).
Inside Pakunoda it is the first hop to `init_net` and the cheapest route to `init_pid_ns`.

## At a glance

| | |
|---|---|
| Kernel object | `struct nsproxy init_nsproxy` defined in [`init_nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L32) |
| Used when | kallsyms does not name it: a `CONFIG_KALLSYMS_ALL=n` table holds only text symbols and, from v6.10, `__start_`/`__stop_` section markers, and a `CONFIG_KALLSYMS=n` kernel has no table |
| Architectures | All ports; the code has no architecture gate. The route needs BTF |
| Kernel versions | every BTF kernel that describes `task_struct.nsproxy` |
| Pakunoda function | `symbol_synthesis.pointer_chains.recover_init_net` (the read), `adopt_one_hop_globals` (the adoption) |

## What it is in the kernel

[`init_nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L32) is a static
[`nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L32). Its
initialiser points each namespace member at the matching initial namespace, for example
[`uts_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L34),
[`pid_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L39) and,
with `CONFIG_NET`, [`net_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L41)
at `init_net`. The exception is [`mnt_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L38),
which stays NULL until [`init_mount_tree`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L5485)
sets it at boot. The struct member Pakunoda dereferences next is
[`nsproxy.net_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L38).

[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) points at it
through [`nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L132), the
[`task_struct.nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1151)
member. The pairing dates from v2.6.19, which added
[`nsproxy`](https://elixir.bootlin.com/linux/v2.6.19/source/include/linux/sched.h#L911). Up to
v2.6.33 the `INIT_NSPROXY` macro builds the object, as in 2.6.26's
[`init_nsproxy`](https://elixir.bootlin.com/linux/v2.6.26/source/kernel/nsproxy.c#L28). Up to
v4.15 the `INIT_TASK` macro wires it in through its
[`nsproxy`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L163) line.

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

1. The symbol synthesis runs once `init_task` is placed and a BTF type table exists.
2. The `init_net` step (`recover_init_net`) reads `task_struct.nsproxy` at its BTF offset in
   `init_task`. It keeps that pointer in an `NsproxyChain`, together with its own refusal, and then
   follows `nsproxy.net_ns` to [`init_net`](init_net.md).
3. The one-hop step (`adopt_one_hop_globals`) adopts the kept pointer as `init_nsproxy`. It does
   not read the word a second time.
4. `adopt_static_global` applies the [residency gate](../../reference/glossary.md#residency-gate).
   The address must lie inside the [kernel-image window](../../reference/glossary.md#kernel-image-window)
   that `ArchDefinition.runtime_kernel_image_va_range` gives for the run's slide.
5. A resident address is [de-shifted](../../reference/glossary.md#de-shift) and
   [gap-filled](../../reference/glossary.md#gap-only). A name kallsyms already supplied is kept.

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

The read and the gate are the ones [`init_cred`](init_cred.md) uses. What is specific to
`init_nsproxy` is that the read belongs to another step, and that its answer is used twice.

![Three pointer words of init_task point into the kernel-image window. init_fs and init_nsproxy pass the residency gate. Pakunoda publishes init_files and init_net, the second hop, without the gate. If the fs word points at a slab fs_struct in the direct map, the gate withholds init_fs](../../assets/diagrams/init-task-pointer-fanout.svg)

### One read, shared with the `init_net` walk

**What is read.** The byte offset of
[`task_struct.nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1151)
from BTF ([as in the pilot](init_cred.md#btf-gives-the-offset-of-task_structcred)), then one
pointer-sized word at `init_task` plus that offset. Tag bits are masked, the value must be a kernel
virtual address, and NULL counts as no pointer.

**The check.** [`_follow_nsproxy_to_init_net`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L51)
does the read. It returns an [`NsproxyChain`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L23)
with two addresses and two refusals, because the two symbols fail independently. A missing member
gives *"BTF does not describe 'task_struct.nsproxy'"* and a bad word *"the field at +N did not read
as a kernel pointer"*. [`NsproxyChain.as_source`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L37)
turns the kept pointer into a source named `init_task.nsproxy`, and
[`adopt_one_hop_globals`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L352)
hands that source to the gate first, before `init_fs` and `init_cred`. The docstring says why: it
"reuses the pointer the init_net walk already read rather than reading it again". The same
source also feeds the [`init_pid_ns`](init_pid_ns.md) [corroboration](../../reference/glossary.md#corroboration), through
`nsproxy.pid_ns_for_children`.

**The order matters.** The synthesis runs [`recover_init_net`, then
`adopt_one_hop_globals`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/synthesis.py#L288).
So the `init_net` walk follows the `nsproxy` pointer before the residency gate has looked at it. A
pointer the gate later withholds as `init_nsproxy` has already been dereferenced, and its `net_ns`
published as `init_net` (see [`init_net`](init_net.md#what-is-not-checked-and-what-config_netn-does)).

**Why this value.** No threshold is involved; the offset is BTF's.

**Pinned by.** [`TestFollowNsproxyToInitNet`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py#L782),
in particular [`test_keeps_the_intermediate_nsproxy_pointer`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py#L830):
the `nsproxy` pointer is kept and offered as a source even when `init_net` is refused.

### The residency gate

**What is read.** Only the kept address, compared with the
[kernel-image window](init_cred.md#the-residency-gate).

**The check.** [`_only_if_image_resident`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py#L110):
`low <= va <= high`, both inclusive. Outside, `init_nsproxy` is
[withheld](../../reference/glossary.md#withheld) with the window in the refusal. With no window for
this architecture and width, every answer is withheld.

**Which decoys it meets.** Another CPU's idle task is not one.
[`copy_namespaces`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L151) shares the
parent's set through [`get_nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L162)
when the fork passes no `CLONE_NEW*` flag and passes `CLONE_VM`, as
[`fork_idle`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2694) does. So every
idle task holds `&init_nsproxy`, and the answer is the same. A task in a container is a decoy: its
`nsproxy` is a slab object at a [direct-map](../../reference/glossary.md#direct-map) address. On
x86_64 and arm64 the gate withholds it. The x86_32 window lies inside the direct map, so there a
slab address inside the window passes.

**What is not checked.** No member of the pointee is checked before publication: not `count`,
not `uts_ns` pointing at `init_uts_ns`. The `init_net` walk reads `net_ns` there, but that read
does not decide `init_nsproxy`. Only the address is tested.

**Worked example** (illustrative values, x86_64). BTF places `nsproxy` at `+0x840`; the word reads
`0xffffffff82a1f9a0`, inside the 1 GiB window from `0xffffffff80000000`. With a slide of
`0x1000000`, `init_nsproxy` is published at `0xffffffff81a1f9a0`.

**Pinned by.** [`test_one_hop_globals_publish_in_order_and_hand_on_anchors`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_symbol_synthesis_phases.py#L160)
(the kept pointer adopted first, without a second read) and
[`TestImageResidency`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L333)
for the gate.

## Why the answer is unique

There is one candidate: the word at the BTF-stated offset. The residency gate only rejects. A
`task_struct.nsproxy` that points into slab belongs to another namespace set, not the static one.
The two symbols on the chain fail independently, so `NsproxyChain` carries a refusal for each. A
walk that names `init_nsproxy` and then finds `nsproxy.net_ns` unreadable still publishes
`init_nsproxy`.

### When it declines

Every refusal reads *"'init_nsproxy' was withheld, not merely absent: init_task.nsproxy -- …"*,
followed by one cause:

- *"BTF does not describe 'task_struct.nsproxy'"*.
- *"the field at +N did not read as a kernel pointer"*.
- *"it read as …, which is outside the kernel-image window […]"*.
- *"it read as …, and the architecture declines to place the kernel image at this address width,
  so no residency test could be applied"*.

See [regimes](../../how-it-works/regimes.md), [`init_fs`](init_fs.md) and
[`init_cred`](init_cred.md) (adopted by the same step), and the [symbol index](index.md).

## Source and tests

- [`symbol_synthesis/pointer_chains.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py)
- [`symbol_synthesis/sources.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py)
- [`test_pipeline_pointer_following.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py)
- [`test_data_symbols_namespace_family.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py)
