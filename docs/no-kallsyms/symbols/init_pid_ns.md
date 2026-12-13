---
kernel_ref: v6.12
regimes: [KALLSYMS_ALL=n, KALLSYMS=n]
arch: [x86_64, aarch64, x86_32]
technique: [pointer chain]
source:
  - src/pakunoda/symbol_synthesis/namespaces.py
  - src/pakunoda/symbol_synthesis/sources.py
  - src/pakunoda/symbol_synthesis/pointer_chains.py
tests:
  - tests/unit/test_data_symbols_namespace_family.py
  - tests/unit/test_symbol_synthesis_binding.py
---

# `init_pid_ns`

The kernel assigns host process IDs in the root PID namespace, `init_pid_ns`. Volatility 3's
`linux.pidhashtable` requires this symbol (`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `struct pid_namespace init_pid_ns` defined in [`init_pid_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L79) |
| Used when | With [`KALLSYMS_ALL=n`](../../reference/glossary.md#kallsyms-all), [kallsyms](../../reference/glossary.md#kallsyms) contains only text symbols and, from v6.10, the section markers `__start_` and `__stop_`. With `KALLSYMS=n`, there is no table. Since the kernel exports `init_pid_ns` with `EXPORT_SYMBOL_GPL`, the [`__ksymtab`](../../reference/glossary.md#ksymtab) carve often supplies the name. During synthesis, Pakunoda uses the recovered address as one source. The merge retains the carved value. |
| Architectures | All supported architectures. Either [BTF](../../reference/glossary.md#btf) or the type table available under `--research` must supply the required offsets. |
| Kernel versions | Upstream kernels with BTF from v5.2 onwards and the v4.18 kernels with the RHEL 8 BTF backport. Upstream kernels have `thread_pid` from v4.19. Without this member, two sources remain. |
| Pakunoda function | `namespaces.PidUserNsStep` calls `namespaces._recover_init_pid_ns` through the namespace recovery step. |

## What it is in the kernel

The kernel defines
[`init_pid_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L79) as a static
[`struct pid_namespace`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid_namespace.h#L26)
and exports [`init_pid_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L94). The
initialiser sets [`level`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L83) to 0,
[`child_reaper`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L84) to `&init_task`
and [`user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L85) to
`&init_user_ns`. When `copy_process` creates PID 1, it makes this task the
[`child_reaper`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2559).

Two chains of pointers lead from `init_task` to the root PID namespace. Separate static
initialisers set the two namespace pointers.

- The first chain follows
  [`init_task.nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L132) to
  [`init_nsproxy.pid_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L39).
- The second follows
  [`init_task.thread_pid`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L143)
  to [`init_struct_pid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L49). Its
  first [`upid.ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L59) holds
  `&init_pid_ns`. The kernel embeds
  [`numbers`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L68), an array
  of [`struct upid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L50), in
  [`struct pid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L55). Entry 0
  refers to the outermost namespace.

Before v4.19, `task_struct` stored a task's PID links in
[`pids`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/sched.h#L778). It had no
`thread_pid` member.

## How Pakunoda finds it

1. **Collect the three readings.** Each `DerivationSource` contains either an address or the
   reason why the source supplied none.
    - Follow `init_task.nsproxy -> nsproxy.pid_ns_for_children`.
    - Follow `init_task.thread_pid -> pid.numbers[0].ns`. Read at
      `offsetof(pid, numbers) + offsetof(upid, ns)` within the PID object. The array `numbers`
      is embedded, so no additional pointer read is necessary.
    - Look up `init_pid_ns` in the symbol table. If kallsyms or the `__ksymtab` carve supplied
      the address, convert it back to the [live frame](../../reference/glossary.md#link-frame).
2. **Check the addresses.** A static global lies within the
   [kernel-image window](../../reference/glossary.md#kernel-image-window). The
   [residency gate](../../reference/glossary.md#residency-gate) (`_only_if_image_resident`)
   excludes any reading outside this range.
3. **Compare the readings.** At least two sources must supply an address. All available
   addresses must agree (see [corroboration](../../reference/glossary.md#corroboration) and
   `_corroborate`).
4. **Check the namespace.** Translate the agreed address. Where BTF supplies the offsets,
   require `level` to be 0 and `child_reaper` to be a kernel pointer that translates or lies
   within a kernel mapping.
5. [De-shift](../../reference/glossary.md#de-shift) the accepted address and publish the result
   in the link frame. Pakunoda retains the runtime address for the recovery of
   [`init_user_ns`](init_user_ns.md).

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A("nsproxy.pid_ns_for_children") --> R(residency gate)
    B("thread_pid: numbers[0].ns") --> R
    C(symbol table value) --> R
    R --> K{2+ and all agree?}
    K -->|yes| L{checks pass?}
    L -->|yes| P[init_pid_ns, de-shifted]
    K -->|"0, 1 or a disagreement"| X[declined or withheld]
    L -->|no| X
```

## Details

For each member,
[`btf_member_offset`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L458)
obtains the offset from the type table. This method uses no offsets from the layout leg or a
donor. Without a `BTFTypeTable`, symbol synthesis cannot run. Other sources for `init_pid_ns`
include kallsyms, the `__ksymtab` carve and a [donor](../../reference/glossary.md#donor).

The sections below follow the diagram. See [Thresholds](../../reference/thresholds.md) for the
shared constants. This method introduces no threshold of its own.

![Three words of init_task lead to init_struct_pid, init_cred and init_nsproxy. Routes 1 to 3 meet at init_pid_ns, and routes A, B and the symbol table meet at init_user_ns. At least two routes must answer, and all answers must agree](../../assets/diagrams/namespace-pid-user-routes.svg)

### Three readings, offsets from BTF

**What is read.** The function
[`_init_pid_ns_sources`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py#L526)
obtains three readings in a fixed order.

1. **Namespace assignment.** The walk for [`init_net`](init_net.md) already read
   [`task_struct.nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1151)
   in `init_task`. The function `NsproxyChain.as_source` provides the saved pointer. From this
   address,
   [`_dereference`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L184)
   reads
   [`nsproxy.pid_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L37),
   which the kernel initialiser sets to
   [`&init_pid_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L39).
2. **PID allocation.** The function
   [`_init_task_pointer`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L153)
   reads
   [`task_struct.thread_pid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1054).
   In `init_task`, this pointer holds
   [`&init_struct_pid`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L143).
   The function
   [`_upid_zero_namespace`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py#L137)
   reads one word at `pid + offsetof(pid, numbers) + offsetof(upid, ns)` (see
   [`_upid_zero_ns_offset`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py#L176)).
   The flexible array
   [`numbers`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L68) contains
   entries of type
   [`upid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L50). Each entry
   holds a namespace pointer,
   [`upid.ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L52).
3. **Symbol table.** If kallsyms or the `__ksymtab` carve supplied the name,
   [`_published_derivation`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py#L446)
   converts its address from the [link frame](../../reference/glossary.md#link-frame) of the
   [ISF](../../reference/glossary.md#isf) to the runtime address. All three readings are now in
   the same frame.

Only these three sources contribute to the result. Pakunoda neither calls `task_active_pid_ns`
nor follows reverse links from `cred` or `user_ns`. The procedure also leaves
`init_pid_ns.ns.inum` unread.

**The check.** Each source records the first failure on its route. If a preceding step supplied
no address, the next step retains that reason.

Missing member information gives *"BTF does not describe 'nsproxy.pid_ns_for_children'"* or *"…
both 'pid.numbers' and 'upid.ns'"*. A failed translation gives *"struct pid at … did not
translate to a physical address"*. If the field contains no kernel pointer, the reason is
*"pid.numbers[0].ns (at +N) did not read as a kernel pointer"*.

**Why entry 0, and why no stride.** The function `alloc_pid` starts at the task's own namespace
level ([`ns->level`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L194)) and works
down to 0. At each step, it stores the current namespace in
[`numbers[i].ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L252-L253) and
moves to the parent. Entry 0 therefore refers to the root. The static initialiser of
`init_struct_pid` sets this pointer to
[`&init_pid_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L59).

Since we need only the first entry, its position is independent of the size of `struct upid`. No
threshold applies.

**Kernel versions.** Three changes in the declarations are relevant to the interpretation of
these pointers. BTF describes the members present in the running build.

| Change | Before | From |
|---|---|---|
| The kernel renamed `nsproxy.pid_ns` to `pid_ns_for_children`. | [`pid_ns`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/nsproxy.h#L30) (v3.10) | [`pid_ns_for_children`](https://elixir.bootlin.com/linux/v3.11/source/include/linux/nsproxy.h#L34) (v3.11) |
| The kernel replaced `task_struct.pids[]` with `thread_pid` and `pid_links[]`. | [`pids`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/sched.h#L778) (v4.18) | [`thread_pid`](https://elixir.bootlin.com/linux/v4.19/source/include/linux/sched.h#L782) (v4.19) |
| The namespace inode number moved from `pid_namespace.proc_inum` to `struct ns_common`. | [`proc_inum`](https://elixir.bootlin.com/linux/v3.18/source/include/linux/pid_namespace.h#L46) (v3.18) | [`ns`](https://elixir.bootlin.com/linux/v3.19/source/include/linux/pid_namespace.h#L47) (v3.19) |

The recovery checks member availability directly. If BTF lacks `thread_pid`, the second route
supplies no address and the other two remain available. The move to `ns_common` has no effect
because this procedure never reads `ns.inum`.

Upstream, the `.BTF` section of `vmlinux` requires
[`DEBUG_INFO_BTF`](https://elixir.bootlin.com/linux/v6.12/source/lib/Kconfig.debug#L377),
introduced in v5.2 (see
[`DEBUG_INFO_BTF`](https://elixir.bootlin.com/linux/v5.2/source/lib/Kconfig.debug#L223)). By
then the kernel had both `pid_ns_for_children` and `thread_pid`. RHEL 8 backported BTF to v4.18,
so the BTF leg also accepts this release (see
[`_EARLIEST_BTF_CAPABLE_RELEASE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/btf.py#L63)).
The type table determines which members are available on these kernels.

**Worked example** (illustrative values, x86_64 offsets for v6.12 with a 4-byte `spinlock_t`).
The pointer `init_task.nsproxy` contains `0xffffffff82a1f9a0`. At the BTF offset `+0x20`,
`nsproxy.pid_ns_for_children` contains `0xffffffff82a0f8c0`.

The second route starts at `init_task.thread_pid`, which contains `0xffffffff82a0f7a0`. Adding
the offsets of `pid.numbers` (`+0x70`) and `upid.ns` (`+0x8`) gives `0x78`. At
`0xffffffff82a0f7a0 + 0x78`, we again read `0xffffffff82a0f8c0`.

The table has no entry for the symbol. The third source reports *"'init_pid_ns' is not among the
symbols this dump yielded"*.

**Pinned by.** In
[`TestDerivationSteps`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L366),
`test_upid_indexes_the_array_rather_than_dereferencing_it` checks the embedded array and
`test_published_derivation_reshifts_into_the_runtime_frame` checks the address conversion. For a
kernel without `thread_pid`, see
[`test_a_pre_4_19_kernel_falls_back_to_nsproxy_plus_kallsyms`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L506).

### The residency gate

**What is read.** Pakunoda compares the final address from each route with the runtime
kernel-image window. This check does not apply to the intermediate pointers `nsproxy` and
`thread_pid`.

**The check.** The function
[`_only_if_image_resident`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py#L110)
accepts addresses for which `low <= va <= high`. Both endpoints are valid. Outside this range,
`OFF_IMAGE_SILENCE` gives the reason *"it read as …, which is outside the kernel-image window
[…, …]"*.

Without a window, `NO_IMAGE_WINDOW_SILENCE` applies to every source that supplied an address.
The page on [`init_cred`](init_cred.md#the-residency-gate) explains how the architecture
determines the window and why it must contain a static global.

**Why.** The kernel allocates
[`init_pid_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L79) statically in
the image. A container's PID namespace comes from the slab and lies in the
[direct map](../../reference/glossary.md#direct-map). The gate can exclude an address, but it
cannot turn a single reading into a confirmed result.

**Pinned by.** [`test_an_off_image_reading_is_dropped_rather_than_published`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L556)
and [`TestImageResidency`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L333).

### Two agreeing readings

**What is read.** Each remaining reading consists of a `(route, address)` pair.

**The check.** The function
[`_corroborate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py#L153)
examines the readings in the following order.

1. If no source supplies an address, report `CORROBORATION_NO_SOURCE_WARNING` and list the
   reason for each missing reading.
2. If the readings contain different addresses, report `CORROBORATION_DISAGREEMENT_WARNING`.
   List the sources that supplied addresses and their values.
3. A single address from a single source gives `CORROBORATION_SINGLE_SOURCE_WARNING`.
4. Accept the address if two or three sources supply it and all available readings agree.

The comparison precedes the single-source check. Two different addresses therefore produce
`CORROBORATION_DISAGREEMENT_WARNING`.

**Why two.** With only one reading, a wrong BTF offset or a stale pointer in a crash dump could
identify the wrong object without any indication of an error. Two readings are the minimum
needed to detect a disagreement.

Namespace assignment sets `pid_ns_for_children` (see
[`pid_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L96) in
`create_new_namespaces`). PID allocation sets `numbers[0].ns`. Neither operation writes the
symbol table. For `init_task`, two separate source files contain the static initialisers.

If the addresses disagree, Pakunoda cannot resolve the conflict by taking the first result or
the address closest to another anchor.

**Pinned by.** [`TestCorroborate`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L258),
[`test_only_one_source_is_refused`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L529) and
[`test_two_sources_that_disagree_are_refused`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L547).

### `level` and `child_reaper`

**What is read.** BTF supplies the offsets of two members of the agreed
[`pid_namespace`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid_namespace.h#L26).
Pakunoda reads
[`level`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid_namespace.h#L32) as an
unsigned 32-bit value and
[`child_reaper`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid_namespace.h#L30)
as a pointer.

The translator must resolve the namespace address. It also attempts to translate the address of
the reaper, the `task_struct` of PID 1 in the slab (see
[page tables](../../how-it-works/page-tables.md)). Where available, the translator can use the
verified page-table walk. Otherwise, it relies on arithmetic translation.

**The check.** The function
[`_reject_implausible_pid_namespace`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py#L274)
stops at the first failed condition.

1. Translate the agreed address. A failed translation gives `PID_NAMESPACE_UNREADABLE_WARNING`.
2. Check `level` with
   [`_reject_on_level`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py#L185).
   An unreadable word gives `PID_NAMESPACE_UNREADABLE_WARNING`. A value other than 0 gives
   `PID_NAMESPACE_LEVEL_WARNING` with the observed value.
3. Check `child_reaper` with
   [`_reject_on_child_reaper`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py#L213).
   The field must contain a kernel pointer. If the address translates, the check passes.
   Otherwise
   [`_reject_untranslatable_reaper`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py#L247)
   queries the translator's [map regime](../../reference/glossary.md#map-regime). An address in
   a kernel mapping gives no evidence either way. For example, on an
   [LA57](../../reference/glossary.md#la57) image without a verified walk, the translator may
   lack the base of the direct map. A kernel pointer that fails to translate causes
   `PID_NAMESPACE_CHILD_REAPER_WARNING` only if it lies outside every kernel mapping. To
   distinguish this case, the translator needs the vmalloc limits from
   [vmcoreinfo](../../reference/glossary.md#vmcoreinfo). Without these limits it assigns every
   kernel address to a mapping.

If BTF lacks the offset of either member, Pakunoda skips the corresponding check.

**Why these values.** The initialiser sets
[`level`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L83) to 0. For a child
namespace, `create_pid_namespace` assigns
[`parent_pid_ns->level + 1`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid_namespace.c#L77).
Only the root can therefore have level 0. This distinguishes the initial PID namespace from a
container's namespace.

The reaper check is deliberately limited. Initially, the pointer refers to
[`&init_task`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L84). The kernel later
sets it to the address of PID 1, a task in the slab. Requiring a successful translation in every
case could exclude valid results from a partial capture.

The check uses no threshold. Pakunoda compares neither
[`user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L85) with `init_user_ns`
nor [`ns.inum`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L86) with
[`PROC_PID_INIT_INO`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/proc_ns.h#L46)
(`0xEFFFFFFC`).

**Worked example** (illustrative values, x86_64 offsets for v6.12 with a 4-byte `spinlock_t` and
no [RANDSTRUCT](../../reference/glossary.md#randstruct)). At `0xffffffff82a0f8c0`, BTF places
`level` at `+0x40` and `child_reaper` at `+0x30`. The first field contains `0`. The second
contains `0xffff888100a8c000`, which the translator resolves. Pakunoda subtracts the
[slide](../../reference/glossary.md#slide) and publishes `init_pid_ns`.

**Pinned by.** The tests
[`test_a_non_zero_level_is_rejected`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L564)
and
[`test_an_implausible_child_reaper_is_rejected`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L572)
cover a non-zero level and an implausible reaper. For a pointer in the direct map that does not
translate, see
[`test_an_untranslatable_linear_map_child_reaper_is_no_evidence`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L588).
The remaining cases cover absent BTF members
([`test_the_gates_are_skipped_when_btf_does_not_describe_them`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L600))
and five-level paging
([`TestLa57NamespaceFamily`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L890)).

## Why the answer is unique

The two pointers come from separate kernel operations. Namespace assignment sets
`pid_ns_for_children`, and PID allocation sets `numbers[0].ns`. The symbol table provides a
third source independent of both.

At least two sources must agree. If a third address passes the residency check but differs from
the other two, Pakunoda rejects the result. The residency and structure checks can only reject a
reading or the agreed address. For example, a container's PID namespace can pass the reaper
check, but its non-zero `level` identifies it as a child namespace.

### When it declines

- `CORROBORATION_NO_SOURCE_WARNING` lists why each of the three sources failed to supply an
  address.
- `CORROBORATION_SINGLE_SOURCE_WARNING` means only one source supplied an address, "and one
  reading is not a recovery".
- `CORROBORATION_DISAGREEMENT_WARNING` reports the different addresses and their sources.
  Pakunoda treats a disagreement as evidence of a possible error. Neither proximity to an anchor
  nor the order of the sources resolves it.
- The reasons `OFF_IMAGE_SILENCE` and `NO_IMAGE_WINDOW_SILENCE` indicate an address outside the
  kernel-image window and the absence of a window, respectively. They can appear in the
  explanation of a missing source.
- `PID_NAMESPACE_UNREADABLE_WARNING` means that the namespace address failed to translate or the
  solver could not read `level`.
- `PID_NAMESPACE_LEVEL_WARNING` gives the non-zero value of `level`.
- `PID_NAMESPACE_CHILD_REAPER_WARNING` indicates that `child_reaper` contains no kernel pointer
  or that the pointer neither translates nor lies in a kernel mapping. A pointer in a kernel
  mapping that fails to translate, for example on LA57 without a verified walk, is inconclusive.
  The checks on `level` and `child_reaper` each require the corresponding BTF member.

See [regimes](../../how-it-works/regimes.md) for the conditions under which this method runs.
The [symbol index](index.md) lists the other symbols.

## Source and tests

- [`symbol_synthesis/namespaces.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py)
- [`symbol_synthesis/sources.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py)
- [`symbol_synthesis/pointer_chains.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py)
- Tests: [`test_data_symbols_namespace_family.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py),
  [`test_symbol_synthesis_binding.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_symbol_synthesis_binding.py)
