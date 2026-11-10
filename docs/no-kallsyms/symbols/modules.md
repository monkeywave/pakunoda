---
kernel_ref: v6.12
regimes: [KALLSYMS_ALL=n, KALLSYMS=n, no-BTF]
arch: [x86_64, aarch64, x86_32]
technique: [data scan, list walk]
source:
  - src/pakunoda/symbol_synthesis/modules.py
  - src/pakunoda/symbol_synthesis/module_ring.py
  - src/pakunoda/recovery/code_anchored.py
  - src/pakunoda/recovery/proc_modules.py
  - src/pakunoda/recovery/module_list.py
tests:
  - tests/unit/test_data_symbols_module_ring.py
  - tests/unit/test_data_symbols_modules_routes.py
  - tests/unit/test_data_symbols_withheld_modules.py
  - tests/unit/test_r249_modules_soundness.py
  - tests/unit/recovery/test_code_anchored_modules.py
  - tests/unit/recovery/test_code_anchored_modules_chains.py
  - tests/unit/recovery/test_proc_modules.py
  - tests/unit/recovery/test_symbol_get_chain.py
  - tests/unit/recovery/test_module_list.py
---

# `modules`

`modules` is the list head that links every loaded kernel module. Volatility's
`linux.lsmod`, `linux.check_modules`, `linux.hidden_modules`, `linux.kthreads`,
`linux.kallsyms` and `linux.malware.modxview` all require it
(`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `struct list_head modules` defined in [`modules`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L76) |
| Used when | The symbol table does not name `modules`: `KALLSYMS_ALL=n` (text-only table), `KALLSYMS=n`, or no BTF at all |
| Architectures | The `.data` scan and the ring walk have no architecture-specific step. The code routes need an instruction decoder, which exists for x86_64 and aarch64. The no-BTF carve has `struct module` layouts for 8-byte and 4-byte pointers. |
| Kernel versions | All. The `state` check accepts values 0 to 3 of `enum module_state`; 3.8 added `MODULE_STATE_UNFORMED` (3), and older kernels use only 0 to 2. |
| Pakunoda function | `symbol_synthesis.modules._recover_modules` (BTF path), `recovery.module_list.recover_modules_symbol` (no-BTF path) |

## What it is in the kernel

[`modules`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L76)
is a static `LIST_HEAD` in `.data`. Before 5.19 it lived in `kernel/module.c` as
[`modules`](https://elixir.bootlin.com/linux/v5.10/source/kernel/module.c#L92).
The loader links each new module into it with
[`list_add_rcu`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L2730)
through the module's own
[`module.list`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L412)
member.

Pakunoda relies on three members of
[`struct module`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L408):

- [`module.state`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L409),
  an [`module_state`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L318)
  value (LIVE, COMING, GOING or UNFORMED);
- [`module.list`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L412),
  the link into the ring;
- [`module.name`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L415),
  a `char` array of
  [`MODULE_NAME_LEN`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L35)
  bytes. Pakunoda computes that length as `64 - sizeof(unsigned long)`: 56 on a
  64-bit kernel, 60 on a 32-bit one.

The head itself is image-resident. The `struct module` objects on its ring are
not: they live in module or vmalloc space, or in the linear map on old kernels
that allocated them with `kmalloc`. A page-table walk is the only way to read
the vmalloc case.

Several functions take `&modules` in their code. Pakunoda reads
[`print_modules`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L3386),
[`find_module_all`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L348),
[`find_symbol`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L304)
and the module kallsyms helpers by name. Two more paths reach such code by
address: the `/proc/modules` iterators
[`m_start`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/procfs.c#L49) and
[`m_next`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/procfs.c#L55)
(found through
[`modules_op`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/procfs.c#L112)),
and the callees of the exported
[`__symbol_get`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L1314) and
[`__symbol_put`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L778).

## How Pakunoda finds it

With BTF, `ModulesStep` reads `module.list`, `module.name`, `module.state` and
`list_head.prev` from BTF and runs two routes.

1. **The `.data` scan.** Pakunoda reads every pointer-aligned slot within
   ±4 MiB of `init_task`. A slot is a candidate when it and the next word are
   both kernel addresses, and its `next` is outside the kernel image and inside
   a mapped region. If no ring validates there, the scan widens to the image
   data window.
2. **The ring walk.** For each candidate, `next->prev` must point back at the
   slot. Then `_walk_module_ring` follows `next` around the whole ring. Every
   member must be outside the kernel image, seen only once, carry an
   identifier-like name (letters, digits, `_` and `-` only, NUL-terminated
   within `MODULE_NAME_LEN`) and hold a `state` no larger than UNFORMED. The
   ring must close on the candidate within 1024 entries.
3. **The code xref.** `recover_modules_by_xref` decodes the functions that
   take `&modules` and collects every address they materialise or load at
   pointer width. A nominated address must be an aligned, image-resident
   `list_head`. It is confirmed when the same ring walk accepts it, or, for an
   empty list (`next == prev == self`), when at least two named functions
   nominate it.
4. **Bodies reached by address.** When none of the named functions can be
   read (`KALLSYMS=n`), Pakunoda follows `init_net.proc_net` to `proc_root`,
   finds the one child named `modules`, reads its open callback, and takes the
   `seq_operations` address that `modules_open` passes to `seq_open`. The
   `.start` and `.next` bodies of that table, and the direct callees of
   `__symbol_get` and `__symbol_put`, then nominate as in step 3. An empty head
   reached this way needs a body from both chains.
5. **Reconciliation.** Both routes must agree when both answer. Either one
   alone is enough. When the scan found several rival rings, the xref settles
   the tie only if its one confirmed head is one of those rivals.

Without BTF, the pipeline runs `recover_modules_symbol` after the `__ksymtab`
carve has produced a kernel-image delta. It carves `struct module` head regions
(`state`, `list`, `name`) from a fixed layout table, takes the one ring
neighbour that lands in the kernel image as the head, and confirms the ring.
That branch has no page-table walker, so its usual outcome is a refusal.

```mermaid
flowchart TD
    A["init_task physical address<br/>+ BTF offsets"] --> B["Scan ±4 MiB, then the<br/>data window, for list_head slots"]
    B --> C{"whole ring reads<br/>as struct module?"}
    D["Code that takes &modules<br/>(by name, or via /proc/modules<br/>and __symbol_get)"] --> E{"nominated head<br/>confirmed?"}
    C -->|exactly one| F{"routes agree?"}
    C -->|several| G{"xref head among<br/>the rivals?"}
    C -->|none| F
    E --> F
    E --> G
    G -->|yes| H["modules named"]
    G -->|no| X["withheld: ambiguous"]
    F -->|agree, or one alone| H
    F -->|disagree| Y["withheld: routes disagree"]
    F -->|neither| Z["withheld or unreachable"]
```

## Why the answer is unique

Any static `list_head` in `.data` heads a consistent doubly-linked ring, so
the ring alone proves nothing. The walk adds the facts that only the module
list satisfies. `struct module` is never allocated in the kernel image, so an
image-resident member proves the ring is a chain of static structures. The
decoy that motivated this check is `ftrace_events`, whose `trace_event_call`
entries begin with their own `list`. A name must be a legal module name, which
rejects a `task_struct.comm` such as `kworker/0:1`. The `state` must be a small
enum value, which rejects rings such as the USB FunctionFS `ffs_devices` list,
whose slot at that offset holds a pointer.

Multiplicity is a finding, not a tie to break. The kernel has one `modules`
ring, so two validating rings mean the frame admits impostors and both are
refused. The code xref is independent evidence: it is used to choose among the
scan's rivals, never to add a head the scan did not validate.

### When it declines

Every refusal says the symbol was *withheld*, not merely absent, and names its
cause.

- `MODULES_NO_BTF_WARNING`: BTF does not describe `struct module.list` and
  `struct module.name`, so the scan is not attempted.
- `MODULES_AMBIGUOUS_WARNING`: more than one candidate heads a ring whose every
  entry reads as a module, and the xref does not settle it.
  `MODULES_XREF_OUTSIDE_RIVALS_NOTE` is appended when the xref confirms a head
  that is not one of the rivals.
- `MODULES_ROUTES_DISAGREE_WARNING`: the scan and the xref each prove a
  different head.
- `MODULES_WITHHELD_WARNING`: a page-table walk was available, and still no
  ring read as loaded modules.
- `MODULES_UNREACHABLE_WARNING`: no ring validated and no verified page-table
  walk existed (no `swapper_pg_dir`, or an AArch64 paging layout the tool
  declines to guess), so any `struct module` in vmalloc was unreadable.
- The xref adds notes: no candidate, `ambiguous`, none of the nominated
  addresses confirmed, `MODULES_CHAINS_MISSING_NOTE` for an empty head seen by
  one chain only, and the `/proc/modules` or `__symbol_get` chain shortfall.

On the no-BTF path, `recover_modules_symbol` refuses with
`MODULE_LIST_UNKNOWN_LAYOUT_WARNING` (no layout for this pointer width),
`MODULE_LIST_NO_CANDIDATES_WARNING`, `MODULE_LIST_NO_TRANSLATION_WARNING` (the
ring runs through vmalloc, which no available translation reaches),
`MODULE_LIST_RING_UNCONFIRMED_WARNING` or `MODULE_LIST_AMBIGUOUS_WARNING`.

See [Kernel regimes](../../how-it-works/regimes.md) for when each path runs,
and the [symbol index](index.md) for the other recovered symbols.

## Source and tests

- [`symbol_synthesis/modules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/modules.py)
- [`symbol_synthesis/module_ring.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/module_ring.py)
- [`recovery/code_anchored.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py)
- [`recovery/proc_modules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/proc_modules.py)
- [`recovery/module_list.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/module_list.py)
- Tests: [`test_data_symbols_module_ring.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_module_ring.py),
  [`test_data_symbols_modules_routes.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_modules_routes.py),
  [`test_data_symbols_withheld_modules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_withheld_modules.py),
  [`test_r249_modules_soundness.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r249_modules_soundness.py),
  [`recovery/test_code_anchored_modules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_code_anchored_modules.py),
  [`recovery/test_code_anchored_modules_chains.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_code_anchored_modules_chains.py),
  [`recovery/test_proc_modules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_proc_modules.py),
  [`recovery/test_symbol_get_chain.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_symbol_get_chain.py),
  [`recovery/test_module_list.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_module_list.py)
