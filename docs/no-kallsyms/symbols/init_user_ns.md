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

`init_user_ns` is the root user namespace, the one that owns every initial namespace and the
initial credentials; Volatility 3 types it as `struct user_namespace` (`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `struct user_namespace init_user_ns` defined in [`init_user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/user.c#L37) |
| Used when | kallsyms holds only text symbols and, from v6.10, `__start_`/`__stop_` section markers (`KALLSYMS_ALL=n`) or there is no table (`KALLSYMS=n`). It is `EXPORT_SYMBOL_GPL`ed, so the [`__ksymtab`](../../reference/glossary.md#ksymtab) carve can name it when it runs. When the symbol synthesis runs, the recovery uses that value as one of its sources, and the table keeps the carve's value. |
| Architectures | Any architecture with BTF; nothing in the route is architecture-specific. |
| Kernel versions | No release range. |
| Pakunoda function | `namespaces._recover_init_user_ns`, run by `namespaces.PidUserNsStep` |

## What it is in the kernel

[`init_user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/user.c#L37) is a static
[`struct user_namespace`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/user_namespace.h#L74),
exported by [`init_user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/user.c#L84). Two
other static objects point at it, each set by its own subsystem:

- [`init_pid_ns.user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L85), the
  owner of the initial PID namespace (member
  [`user_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid_namespace.h#L37)).
- [`init_cred.user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L60), the user
  namespace of the initial credentials (member
  [`user_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L139)).
  [`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44) is what
  [`init_task.cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L122) points at.

## How Pakunoda finds it

1. Take two anchors: the [`init_pid_ns`](init_pid_ns.md) that the same step has just accepted,
   and the [`init_cred`](init_cred.md) that an earlier step, `adopt_one_hop_globals`, read from
   `init_task.cred`. Each is passed as a source with its own reason when it is missing.
2. Derive three readings:
    - `init_pid_ns -> pid_namespace.user_ns`;
    - `init_task.cred -> cred.user_ns`;
    - the symbol table's `init_user_ns`, shifted back into the [live frame](../../reference/glossary.md#link-frame).
3. Silence every reading outside the [kernel-image window](../../reference/glossary.md#kernel-image-window)
   (the [residency gate](../../reference/glossary.md#residency-gate)).
4. At least two readings must answer and all that answer must agree.
5. [De-shift](../../reference/glossary.md#de-shift) and publish the agreed address.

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
    R --> K{two agree?}
    K -->|yes| U[init_user_ns, de-shifted]
    K -->|"0, 1 or a disagreement"| X[declined or withheld]
```

## Details

The two subsections follow the chart; a third covers kernels built without user namespaces. Every
member offset comes from BTF, through
[`btf_member_offset`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L458). The recovery uses no layout-leg or donor offset.
Without BTF, or the research table under `--research`, the symbol synthesis does not run. A no-BTF
image gets `init_user_ns` from another
source, such as kallsyms, the `__ksymtab` carve or a [donor](../../reference/glossary.md#donor). The recovery has no constant of its own.

![Routes A and B, init_pid_ns.user_ns and init_cred.user_ns, and the symbol table's value meet at init_user_ns. At least two must answer, all answers must agree, and no structural check follows](../../assets/diagrams/namespace-pid-user-routes.svg)

### Three readings from two anchors

**What is read.** [`_recover_init_user_ns`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py#L564)
builds the readings in this order.

1. **Route A.** The `init_pid_ns` that [`_recover_init_pid_ns`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py#L478)
   just accepted, or its refusal, is wrapped as a source named `init_pid_ns`.
   [`_dereference`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L184) reads
   [`pid_namespace.user_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid_namespace.h#L37) from it. The
   kernel's initialiser sets it to [`&init_user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L85).
2. **Route B.** [`adopt_one_hop_globals`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L336)
   read [`task_struct.cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1114) and passed it through the
   residency gate. That source, named `init_task.cred`, is dereferenced at
   [`cred.user_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L139), which
   `init_cred` sets to [`&init_user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L60).
3. **The symbol table.** [`_published_derivation`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py#L446)
   re-shifts the name kallsyms or the carve gave, if any, into the live frame.

Only these three exist. The code does not read
[`mm_struct.user_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L954) or follow
`user_namespace.parent`. The layout leg uses the relation the other way round: with
`init_user_ns` already named, it locates `mm_struct.user_ns` and `cred.user_ns` from it
([`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L201),
[`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L235)).

**The check.** A silent anchor passes its own reason down. So a no-source or single-source
refusal of `init_user_ns` shows a refused `init_pid_ns` with its full reason, such as its `level`
check. A disagreement lists only the readings that answered. Otherwise the silences are those of
`_dereference`. They name a member BTF does not describe, an owner that does not translate, or a
field that is not a kernel pointer.

**Why these routes.** Routes A and B are written by different subsystems: the PID namespace code
([`init_pid_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L79)) and the credential code
([`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44)). Both hold `&init_user_ns` on a booted kernel,
so their agreement is evidence rather than repetition. Route A depends on `init_pid_ns` having
passed its own two-reading rule and its checks (a readable address, `level` and `child_reaper`)
first.

**Worked example** (illustrative values; x86_64 offsets of v6.12 with `CONFIG_BSD_PROCESS_ACCT`,
`CONFIG_KEYS`, `CONFIG_SECURITY`, a 4-byte `spinlock_t` and no
[RANDSTRUCT](../../reference/glossary.md#randstruct)). `init_pid_ns` is
`0xffffffff82a0f8c0`; BTF puts
`pid_namespace.user_ns` at `+0x58`, and the word there reads `0xffffffff82a5e0a0`. `init_task.cred`
is `0xffffffff82a5d260`; BTF puts `cred.user_ns` at `+0x90`, and the word there also reads
`0xffffffff82a5e0a0`. The symbol table has no `init_user_ns`. Two readings agree.

**Pinned by.** [`test_pid_ns_and_cred_agree`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L670) and
[`test_a_refused_pid_ns_propagates_its_own_reason`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L680).

### The residency gate and two agreeing readings

**What is read.** The three candidate addresses.

**The check.** [`_only_if_image_resident`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py#L110)
silences a reading outside the window (`OFF_IMAGE_SILENCE`), or every reading when the
architecture places no window (`NO_IMAGE_WINDOW_SILENCE`). Then
[`_corroborate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py#L153) applies the same rule as for
`init_pid_ns`. No answer refuses, and two distinct addresses refuse as a disagreement. One answer
refuses as a lone reading, and two or three equal answers pass. The rule and its order are
explained under [two agreeing readings](init_pid_ns.md#two-agreeing-readings); the gate and its
windows under [`init_cred`](init_cred.md#the-residency-gate).

**Why.** [`init_user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/user.c#L37) is a static global, so its address is
an image address by construction; a child user namespace comes from the slab. Two readings is the
smallest count at which one can contradict the other. No structural check follows the agreement:
the code reads neither [`user_namespace.level`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/user_namespace.h#L79)
nor the `ns.inum` that the initialiser sets to
[`PROC_USER_INIT_INO`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/proc_ns.h#L45).

**Pinned by.** [`test_a_lone_cred_route_is_refused`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L692),
[`test_the_symbol_table_can_supply_the_second_source`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L702),
[`test_disagreement_between_the_two_anchors_is_refused`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L713) and,
for the residency gate shared by the family,
[`TestImageResidency`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L333).
No test feeds `init_user_ns` an off-image reading.

### Kernels built with `CONFIG_USER_NS=n`

**What changes in the kernel.** Nothing this recovery reads.
[`USER_NS`](https://elixir.bootlin.com/linux/v6.12/source/init/Kconfig#L1289) decides whether
[`user_namespace.o`](https://elixir.bootlin.com/linux/v6.12/source/kernel/Makefile#L82) is built, the code that creates child
namespaces. [`user.o`](https://elixir.bootlin.com/linux/v6.12/source/kernel/Makefile#L8) is always built, and it defines
[`init_user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/user.c#L37) unconditionally. Only its
[`CONFIG_USER_NS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/user.c#L72) block, which sets the `ns.ops` pointer, depends on the option.
`cred.user_ns` and `pid_namespace.user_ns` are not conditional members, and
[`current_user_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L388) returns `&init_user_ns` directly.

**What Pakunoda does.** The same as with user namespaces enabled. The code has no branch on the
option: both routes still read `&init_user_ns`, and the kernel still exports it.

## Why the answer is unique

The two structural routes are written by different subsystems, the PID namespace code and the
credential code. On a booted kernel both hold `&init_user_ns`, so their agreement is evidence
rather than a tautology. The symbol table, when it has the name, is a third independent reading.
The rule has no tie-break: a disagreement refuses.

Unlike `init_pid_ns`, no structural check of the `user_namespace` itself follows the agreement.
The acceptance rests on [corroboration](../../reference/glossary.md#corroboration) and image residency alone.

### When it declines

- `CORROBORATION_NO_SOURCE_WARNING`: no reading produced an address. A refused `init_pid_ns` or
  `init_cred` appears here with its own reason, not as an unexplained silence.
- `CORROBORATION_SINGLE_SOURCE_WARNING`: only one reading answered.
- `CORROBORATION_DISAGREEMENT_WARNING`: the readings that answered disagree.
- `OFF_IMAGE_SILENCE` / `NO_IMAGE_WINDOW_SILENCE` (inside the above): a reading lay outside the
  kernel image, or the architecture places no image window.
- `_dereference` silences name the failing hop. The hop fails on a member BTF does not describe, an
  owner that does not translate, or a field that is not a kernel pointer.

See [regimes](../../how-it-works/regimes.md) and the [symbol index](index.md).

## Source and tests

- [`symbol_synthesis/namespaces.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py)
- [`symbol_synthesis/sources.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py)
- [`symbol_synthesis/pointer_chains.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py)
- Tests: [`test_data_symbols_namespace_family.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py),
  [`test_symbol_synthesis_binding.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_symbol_synthesis_binding.py)
