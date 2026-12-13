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

# `init_user_ns`

The root user namespace, `init_user_ns`, owns the initial namespaces and is the user namespace
of the initial credentials. Volatility 3 assigns it the type `struct user_namespace`
(`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `struct user_namespace init_user_ns` defined in [`init_user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/user.c#L37) |
| Used when | With `KALLSYMS_ALL=n`, kallsyms contains only text symbols and, from v6.10, the section markers `__start_` and `__stop_`. With `KALLSYMS=n`, there is no table. Since the kernel exports `init_user_ns` with `EXPORT_SYMBOL_GPL`, the [`__ksymtab`](../../reference/glossary.md#ksymtab) carve can supply this name. Synthesis then uses the address as a source, and the merge retains the carved value. |
| Architectures | All supported architectures. The method requires a type table with the relevant offsets. |
| Kernel versions | No release limits. |
| Pakunoda function | `namespaces.PidUserNsStep` calls `namespaces._recover_init_user_ns` through the namespace recovery step. |

## What it is in the kernel

The kernel defines
[`init_user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/user.c#L37) as a static
[`struct user_namespace`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/user_namespace.h#L74)
and exports [`init_user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/user.c#L84).
Two subsystems store this address in separate static objects.

- The pointer
  [`init_pid_ns.user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L85)
  identifies the owner of the initial PID namespace (see
  [`user_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid_namespace.h#L37)).
- The pointer
  [`init_cred.user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L60)
  identifies the user namespace of the initial credentials (see
  [`user_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L139)). The
  address of [`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44) is
  the value of
  [`init_task.cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L122).

## How Pakunoda finds it

1. **Obtain the two anchors.** Use the result for [`init_pid_ns`](init_pid_ns.md) from the
   current step. The earlier call to `adopt_one_hop_globals` supplies
   [`init_cred`](init_cred.md) from `init_task.cred`. If either anchor is missing, its source
   retains the reason.
2. **Collect the three readings.** Use the two pointers and the symbol table.
    - Follow `init_pid_ns -> pid_namespace.user_ns`.
    - Follow `init_task.cred -> cred.user_ns`.
    - Convert the symbol table's address for `init_user_ns` back to the
      [live frame](../../reference/glossary.md#link-frame).
3. **Check the addresses.** The [residency gate](../../reference/glossary.md#residency-gate)
   excludes each reading outside the
   [kernel-image window](../../reference/glossary.md#kernel-image-window).
4. **Compare the readings.** At least two sources must supply an address. All available
   addresses must agree.
5. [De-shift](../../reference/glossary.md#de-shift) the agreed address and publish it.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(init_pid_ns.user_ns) --> R(residency gate)
    B(init_cred.user_ns) --> R
    C(symbol table value) --> R
    R --> K{2+ and all agree?}
    K -->|yes| U[init_user_ns, de-shifted]
    K -->|"0, 1 or a disagreement"| X[declined or withheld]
```

## Details

The diagram shows how Pakunoda obtains and compares three addresses. We then examine which of
these operations depend on `CONFIG_USER_NS`.

The function
[`btf_member_offset`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L458)
takes all member offsets from the type table. The procedure uses no layout-leg or donor offsets
and has no threshold of its own. Symbol synthesis requires BTF or the type table available under
`--research`. Without either table, an image can still yield `init_user_ns` through kallsyms,
the `__ksymtab` carve or a [donor](../../reference/glossary.md#donor).

![Routes A and B, init_pid_ns.user_ns and init_cred.user_ns, and the symbol table's value meet at init_user_ns. At least two must answer, all answers must agree, and no structural check follows](../../assets/diagrams/namespace-pid-user-routes.svg)

### Three readings from two anchors

**What is read.** The function
[`_recover_init_user_ns`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py#L564)
obtains the readings in the following order.

1. **Route A.** The result of
   [`_recover_init_pid_ns`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py#L478)
   becomes a source named `init_pid_ns`. If this source supplies an address,
   [`_dereference`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L184)
   reads
   [`pid_namespace.user_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid_namespace.h#L37)
   at its BTF offset. Otherwise, the source retains the refusal. The kernel initialises this
   pointer to [`&init_user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L85).
2. **Route B.** The function
   [`adopt_one_hop_globals`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L336)
   has already read
   [`task_struct.cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1114)
   and checked its address against the kernel-image window. From this source, `init_task.cred`,
   Pakunoda reads
   [`cred.user_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L139).
   The initialiser of `init_cred` sets it to
   [`&init_user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L60).
3. **Symbol table.** If kallsyms or the carve supplied `init_user_ns`,
   [`_published_derivation`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py#L446)
   converts its address to the runtime frame.

These are the only three sources. Pakunoda neither reads
[`mm_struct.user_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L954)
nor follows `user_namespace.parent`. The layout leg uses the relationship in the opposite
direction. Given `init_user_ns`, it can locate
[`mm_struct.user_ns`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L201)
and
[`cred.user_ns`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L235).

**The check.** When an anchor supplies no address, the next step retains its reason. For
example, a refusal for `init_user_ns` with zero or one reading can include the full reason why
the `level` check failed for `init_pid_ns`. A disagreement lists only the readings that supplied
addresses.

If the anchor is available, `_dereference` can still fail. It reports a missing BTF member, an
object address that does not translate or a field that contains no kernel pointer.

**Why these routes.** The PID namespace code initialises
[`init_pid_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L79) and the
credential code initialises
[`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44). On a booted
kernel, each stores `&init_user_ns`. Since the two subsystems set these pointers separately,
agreement provides independent evidence.

Route A also requires an accepted `init_pid_ns`. At least two sources must have agreed on its
address, the address must have translated and the checks on `level` and `child_reaper` must have
passed wherever BTF described those members.

**Worked example** (illustrative values, x86_64 offsets for v6.12 with
`CONFIG_BSD_PROCESS_ACCT`, `CONFIG_KEYS`, `CONFIG_SECURITY`, a 4-byte `spinlock_t` and no
[RANDSTRUCT](../../reference/glossary.md#randstruct)). The address of `init_pid_ns` is
`0xffffffff82a0f8c0`. At offset `+0x58`, `pid_namespace.user_ns` contains `0xffffffff82a5e0a0`.

The pointer `init_task.cred` contains `0xffffffff82a5d260`. BTF places `cred.user_ns` at
`+0x90`. This word also contains `0xffffffff82a5e0a0`. The two readings agree, and the symbol
table has no entry for `init_user_ns`.

**Pinned by.** [`test_pid_ns_and_cred_agree`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L670) and
[`test_a_refused_pid_ns_propagates_its_own_reason`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L680).

### The residency gate and two agreeing readings

**What is read.** The solver uses the addresses from the three sources.

**The check.** The function
[`_only_if_image_resident`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py#L110)
excludes a reading outside the image window (`OFF_IMAGE_SILENCE`). If the architecture supplies
no window, it excludes every address (`NO_IMAGE_WINDOW_SILENCE`).

The function
[`_corroborate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py#L153)
then applies the same rule as for `init_pid_ns`. With no address, it reports why each source
failed. Different addresses give a disagreement. A single reading lacks confirmation. Two or
three equal readings establish the result if none of the remaining readings contradict them.

See [two agreeing readings](init_pid_ns.md#two-agreeing-readings) for the order of these checks
and [`init_cred`](init_cred.md#the-residency-gate) for the windows on each architecture.

**Why.** The static global
[`init_user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/user.c#L37) lies in the
kernel image. A child user namespace comes from the slab. We need at least two readings to
detect a disagreement between sources.

Once the addresses agree, Pakunoda performs no further check on the object. It reads neither
[`user_namespace.level`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/user_namespace.h#L79)
nor `ns.inum`, which the initialiser sets to
[`PROC_USER_INIT_INO`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/proc_ns.h#L45).

**Pinned by.** The tests
[`test_a_lone_cred_route_is_refused`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L692),
[`test_the_symbol_table_can_supply_the_second_source`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L702)
and
[`test_disagreement_between_the_two_anchors_is_refused`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L713)
cover a single address from the credentials, confirmation by the symbol table and disagreement
between the anchors. For the shared residency check, see
[`TestImageResidency`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L333).
No test supplies an address outside the image specifically for `init_user_ns`.

### Kernels built with `CONFIG_USER_NS=n`

**What changes in the kernel.** The option
[`USER_NS`](https://elixir.bootlin.com/linux/v6.12/source/init/Kconfig#L1289) controls whether
the kernel builds
[`user_namespace.o`](https://elixir.bootlin.com/linux/v6.12/source/kernel/Makefile#L82), which
implements the creation of child user namespaces. The kernel always builds
[`user.o`](https://elixir.bootlin.com/linux/v6.12/source/kernel/Makefile#L8) and defines
[`init_user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/user.c#L37). In the
initialiser, only the
[`CONFIG_USER_NS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/user.c#L72) block that
sets `ns.ops` depends on this option.

The members `cred.user_ns` and `pid_namespace.user_ns` remain available. With the option
disabled,
[`current_user_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L388)
returns `&init_user_ns` directly.

**What Pakunoda does.** The recovery follows the same steps in either configuration. Both
pointers still contain `&init_user_ns`, and the kernel continues to export the symbol.

## Why the answer is unique

Two subsystems initialise the pointers to `init_user_ns`. The symbol table can supply a third
independent address. At least two sources must agree. Any conflicting address that passes the
residency gate invalidates the result.

Acceptance depends on [corroboration](../../reference/glossary.md#corroboration) and image
residency alone. The extra structure checks for `init_pid_ns` have no counterpart for
`user_namespace`.

### When it declines

- `CORROBORATION_NO_SOURCE_WARNING` lists why no source supplied an address. A refusal for
  `init_pid_ns` or `init_cred` retains its original reason.
- `CORROBORATION_SINGLE_SOURCE_WARNING` means that only one source supplied an address.
- `CORROBORATION_DISAGREEMENT_WARNING` lists the conflicting readings.
- The reasons `OFF_IMAGE_SILENCE` and `NO_IMAGE_WINDOW_SILENCE` indicate an address outside the
  kernel-image window and the absence of a window, respectively. They can appear in the
  explanation of a missing source.
- The function `_dereference` identifies the failed step. Possible causes include a missing BTF
  member, an object address that does not translate and a field that contains no kernel pointer.

See [regimes](../../how-it-works/regimes.md) for the conditions under which this method runs.
The [symbol index](index.md) lists the other symbols.

## Source and tests

- [`symbol_synthesis/namespaces.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py)
- [`symbol_synthesis/sources.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py)
- [`symbol_synthesis/pointer_chains.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py)
- Tests: [`test_data_symbols_namespace_family.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py),
  [`test_symbol_synthesis_binding.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_symbol_synthesis_binding.py)
