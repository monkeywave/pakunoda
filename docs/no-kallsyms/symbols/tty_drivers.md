---
kernel_ref: v6.12
regimes: [KALLSYMS_ALL=n, KALLSYMS=n]
arch: [x86_64, aarch64]
technique: [code-anchored]
source:
  - src/pakunoda/recovery/tty_drivers.py
  - src/pakunoda/symbol_synthesis/static_objects.py
  - src/pakunoda/recovery/code_anchored.py
  - src/pakunoda/arch/decode_x86_64.py
  - src/pakunoda/arch/decode_aarch64.py
  - src/pakunoda/symbol_synthesis/config_gate.py
  - src/pakunoda/symbol_synthesis/code_reads.py
tests:
  - tests/unit/recovery/test_tty_drivers.py
  - tests/unit/recovery/test_code_anchored_sweep_helpers.py
  - tests/unit/test_r242_wiring.py
---

# `tty_drivers`

`tty_drivers` is the list head that links every registered `struct tty_driver`;
`linux.tty_check` walks it (`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `struct list_head tty_drivers` defined by [`tty_drivers`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/tty_io.c#L142) |
| Used when | the symbol table does not name `tty_drivers`: `KALLSYMS_ALL=n`, or `KALLSYMS=n`, where the exported `tty_register_driver` still has a name. BTF, or the research table under `--research`, is required. |
| Architectures | x86_64 and aarch64. The route decodes code, and only these two architectures have a decoder. |
| Kernel versions | Any kernel whose BTF defines `struct tty_driver`. Without it the build has no tty layer and the name is not sought (`config_gate._CONFIG_WITNESSES`). |
| Pakunoda function | `recovery.tty_drivers.recover_tty_drivers`, run by `symbol_synthesis.static_objects.StaticObjectsStep` |

## What it is in the kernel

[`tty_drivers`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/tty_io.c#L142) is a
global `LIST_HEAD` in `drivers/tty/tty_io.c`. Each
[`struct tty_driver`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/tty_driver.h#L440)
joins it through its own
[`tty_drivers`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/tty_driver.h#L470)
member.

A driver is added by the exported
[`tty_register_driver`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/tty_io.c#L3440).
It takes
[`tty_mutex`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/tty_io.c#L145) and calls
[`list_add`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/tty_io.c#L3468) with
`&tty_drivers` as the head. `list_add` reads `head->next` and then writes a new value to it, so
the head's address is the target of both a load and a store.
[`tty_unregister_driver`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/tty_io.c#L3505)
removes a driver with
[`list_del`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/tty_io.c#L3510), which
never names the head.

## How Pakunoda finds it

!!! note "What decoding a function means here"
    Pakunoda reads a function's machine code out of the image and walks it one instruction at a
    time. It does not run the code. For each instruction it records the data address the
    instruction touches, the kind of access, and which register receives the value or the address.
    The kind is
    a load, a store, or an address that is only built (x86 `lea` or `mov r64, imm32`, arm64
    `adrp`+`add`). Here the whole body is decoded, past early returns. The decoders are
    [`arch/decode_x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_x86_64.py)
    and
    [`arch/decode_aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_aarch64.py).

1. Read and decode `tty_register_driver` by name.
2. Collect every address the body both loads and stores (`loaded_and_stored`).
3. Drop every address the body passes as argument 0. That is `tty_mutex`, the argument of
   `mutex_lock`; `tty_io.c` defines it three lines below `tty_drivers`.
4. Exactly one address must remain.
5. BTF gives the offset of `list_head.prev`. The survivor must head a closed ring. Its `next` and
   `prev` are readable and non-zero, and `next->prev` is the head. A walk by `next` returns to the
   head within 4096 nodes (`walk_ring_tolerant`). An empty list, which points at itself, passes.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(sweep tty_register_driver) --> B(loaded and stored)
    B --> C(drop argument-0 addresses)
    C --> D{exactly one?}
    D -->|yes| E{closed ring?}
    E -->|yes| P[tty_drivers named]
    A -->|unreadable, or no list_head.prev in BTF| X[withheld or not recovered]
    D -->|0 or 2+| X
    E -->|no| X
```

## Details

The three code-anchored pages ([`keyboard_notifier_list`](keyboard_notifier_list.md),
[`ftrace_mod_maps`](ftrace_mod_maps.md), [`ftrace_ops_list` and `ftrace_list_end`](ftrace_ops.md))
share the first two subsections below and link here. [`modules`](modules.md#details) uses the
same decoder with a different selector and explains how its
[nominations](../../reference/glossary.md#nomination) are counted.

### Before the step: the config witness {#config-witness}

**What is read.** Only the kernel's own BTF. Each object below names one type it cannot exist
without ([`families.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/families.py#L187-L221)):

| Object | BTF witness | Configuration that removes the object |
|---|---|---|
| `tty_drivers` | `struct tty_driver` | [`CONFIG_TTY`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/Makefile#L2) builds `tty_io.o` |
| `keyboard_notifier_list` | `struct keyboard_notifier_param` | [`CONFIG_VT`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/vt/Makefile#L7) builds [`keyboard.o`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/vt/Makefile#L8) |
| `ftrace_mod_maps` | `struct ftrace_mod_map` | the `ftrace.c` code under [`CONFIG_MODULES`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7185), inside the [`CONFIG_DYNAMIC_FTRACE`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L1034) part of the file |
| `ftrace_ops_list`, `ftrace_list_end` | `struct ftrace_ops` | [`FUNCTION_TRACER`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/Kconfig#L200) |

**The check.** [`config_inapplicable_symbols`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/config_gate.py#L33)
returns every name whose witness BTF does not define.
[`static_objects_missing`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/config_gate.py#L68)
then keeps the static objects that are applicable and that the symbol table still lacks. A
name whose witness is absent is *not applicable*: nothing is read and nothing is recorded, not
even a refusal. A name whose witness is present but whose route fails gets a named refusal. That
is the line between "configured out" and "not found".

With no BTF at all the gate excuses nothing, the safe direction for a [demand gate](../../reference/glossary.md#demand-gate). The
[post-merge tier](../../reference/glossary.md#post-merge-tier) then does not run either. It needs
a `BTFTypeTable`: the real `.BTF` one, or the research table under `--research`
([`STATIC_OBJECTS_TIER`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/post_merge_tiers.py#L245),
[`_btf_admits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/post_merge_tiers.py#L256)).
None of these names holds the demand gate open: each serves one optional plugin.

**Why this witness.** BTF describes the types of the code that was compiled. A build that has
the object also has the code that uses its type, so a missing type shows a missing object. The
reverse does not always hold:
[`console_device`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L3441)
in `kernel/printk/printk.c`, which every build compiles, uses `struct tty_driver`. A kernel
without `CONFIG_TTY` can therefore keep the witness, and the route then files a named refusal.

A witness is a type, not the object itself, so a kallsyms-complete dump that merely lacks the
option stays byte-identical. No threshold is involved.

**Pinned by.** [`test_r242_wiring.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r242_wiring.py#L180)
(a bare table excuses every witnessed name; each witness admits its names) and
[`test_symbol_families.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_symbol_families.py#L136)
(every sought static object has a witness, except the five base scheduling classes).

### Decoding the function that names the object {#code-anchored-step}

**What is read.** The machine code of a kernel function the dump still names. Under
`CONFIG_KALLSYMS_ALL=n` that is any text symbol. Under `CONFIG_KALLSYMS=n` it is only an
exported function, named through `__ksymtab`; `tty_register_driver` and the two keyboard
wrappers are exported, the ftrace walkers are not. The body is read *whole*
([`_KernelSweptBodies`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/code_reads.py#L143)):
from the function's start to the next text symbol above it, but never more than
[`MAX_SWEEP_BYTES`](../../reference/thresholds.md#data-ref-sweep-bytes), 4 KiB
([`body_limit`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/code_reads.py#L189)).

The sweep steps over every `ret` and early exit, so a reference behind an early return is still
seen. It ends at the end of that span, at padding before the next function's entry or, on x86_64,
at an instruction it cannot decode. The `tty_drivers`, keyboard, ftrace and `prog_idr` routes do not test
[`DecodedFunction.complete`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/data_refs.py#L115):
they use a sweep that stopped before the body's end as it is. A recovery never reads the
function by the name it is recovering: completion targets are refused by `by_name`.

**The check.** The decoder does not run the code. It walks one instruction at a time and records,
for each data address an instruction refers to, its *kind* and the register that receives it
([`DataRefKind`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/data_refs.py#L29)):

| Kind | x86_64 ([`decode_x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_x86_64.py#L1264)) | aarch64 ([`decode_aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_aarch64.py#L870)) |
|---|---|---|
| `LOAD`, `STORE` | a RIP-relative operand, target = next instruction + `disp32`; an absolute `[disp32]` in the `mcmodel=kernel` window; `[rX + d]` where `rX` holds a tracked address | `ldr`/`str`/`ldp`/`stp` on a base built by `adrp`+`add`; `ldr` (literal) |
| `ADDRESS_OF` | `lea r, [rip + disp32]` | `adrp` (4 KiB page) + `add #imm`, or `adr` |
| `IMMEDIATE_ADDRESS` | `mov r64, imm32` sign-extended, `movabs` | a `movz`/`movn`/`movk` chain ending in a kernel-half value |
| compare immediate | `cmp r/m, imm` | `cmp` immediates |

Each recovery then applies a *selector* from
[`code_anchored.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py):
[`loaded_and_stored`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L261)
(both a `LOAD` and a `STORE`),
[`argument_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L297),
[`loads_of_width`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L240)
or [`compared_addresses`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L266).
`argument_targets` returns the addresses built into argument register *n* (`rdi`/`x0` for
argument 0); it skips loads, and only the final register counts. The selectors pick by meaning,
never by opcode or register order, so one rule serves both architectures. What a selector returns is a [nomination](../../reference/glossary.md#nomination):
it is published only after the object's own structural check confirms it.

**Why these bounds.** The 4 KiB cap is one page, so a caller that does not know a body's length
can read one fixed span. A smaller cap hides a late reference in a long function. A larger one
lets a body whose end the decoder misses run further into its neighbours. When the table names
a next text symbol less than 4 KiB above the start, the body ends there instead.

![x86_64: the swept body of tty_register_driver, a mov of tty_mutex's address into rdi and a RIP-relative load and store of tty_drivers; aarch64: register_keyboard_notifier building a section anchor in x2 and keyboard_notifier_list in x0 before the bl](../../assets/diagrams/code-anchored-operand.svg)

**Architectures.** Only x86_64 and aarch64 have a decoder. On any other architecture,
x86_32 included, `ArchDefinition.sweep_data_references` answers an empty, incomplete decode
([`no_decoder`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/data_refs.py#L123))
and the argument-register list is empty
([`arg_registers`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L880)).
Every selector then returns nothing, and each route refuses with its "zero addresses" reason
rather than guessing. Without BTF, or the research table under `--research`, the step does not
run at all.

**Worked example** (illustrative addresses). The load at `0xffffffff81a2c41b` is 7 bytes long and
carries `disp32 = 0x17b2bde`. Its target is `0xffffffff81a2c422 + 0x17b2bde = 0xffffffff831df000`.
On aarch64, `adrp x2` gives page `0xffff800082a4f000`, `add x2, x2, #0x3c0` makes
`0xffff800082a4f3c0`, and `add x0, x2, #0x8` puts `0xffff800082a4f3c8` in `x0`.

**Pinned by.** [`test_code_anchored_sweep_helpers.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_code_anchored_sweep_helpers.py#L35)
(argument 0 is `x0`, not the anchor in `x2`; loads are not arguments; the sweep cap clamps the
limit), [`test_decode_x86_64_sweep.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_decode_x86_64_sweep.py)
and [`test_decode_aarch64_sweep.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_decode_aarch64_sweep.py#L90)
(a load after an early `ret` is found only by the sweep).

### Loaded and stored, minus argument 0

**What is read.** The decoded body of
[`tty_register_driver`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/tty_io.c#L3440).
It calls [`mutex_lock`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/tty_io.c#L3467)`(&tty_mutex)`,
[`list_add`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/tty_io.c#L3468)`(&driver->tty_drivers, &tty_drivers)`
and `mutex_unlock(&tty_mutex)` in sequence, in the middle of the function. `list_add` reads
`head->next` and writes `head->next = new`, so the head's address is both a `LOAD` and a `STORE`
target.

**The check** ([`recover_tty_drivers`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/tty_drivers.py#L78)).
The candidates are the targets of `loaded_and_stored`, in instruction order. The code removes
every address that the body builds into argument register 0 as a decoy
([line 91](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/tty_drivers.py#L91)).
Exactly one address must remain; zero or two or more refuse with
`TTY_DRIVERS_AMBIGUOUS_WARNING`, which lists them.

**Why argument 0.** The body passes the address of
[`tty_mutex`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/tty_io.c#L145) as the
first argument of `mutex_lock`, and a mutex word can be loaded and stored too.
It is also the one reference `tty_register_driver` shares with
[`tty_unregister_driver`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/tty_io.c#L3505),
whose [`list_del`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/tty_io.c#L3510) never
names the head. So a rule that picks the reference both functions share finds the mutex, not the
head, as the module docstring notes. No number is involved beyond "exactly one".

**Worked example** (illustrative). On the body in the figure above, `loaded_and_stored` returns
only `0xffffffff831df000`. At v6.12
[`mutex_lock`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mutex.h#L178) is an
out-of-line function, so the body builds `tty_mutex`, `0xffffffff831df020`, into `rdi` but does
not load or store it. If a build inlines the `mutex_lock` fast path, the body also loads and stores `0xffffffff831df020`.
The argument-0 filter then drops it, and `0xffffffff831df000` stays the one candidate.

**Pinned by.** [`test_tty_drivers.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_tty_drivers.py#L95):
`test_tty_mutex_read_and_written_is_dropped_as_a_decoy`, `test_two_load_and_store_targets_are_refused`,
`test_no_load_and_store_target_is_refused`.

### The ring check

**What is read.** The candidate's two words as a [`list_head`](../../reference/glossary.md#list-head),
with `offsetof(list_head, prev)` from BTF, and then each node's `next` and `prev`. Each
[`struct tty_driver`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/tty_driver.h#L440)
joins the ring through its own
[`tty_drivers`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/tty_driver.h#L470)
member, so the candidate is the ring's [sentinel](../../reference/glossary.md#sentinel).

**The check** ([`_heads_ring`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/tty_drivers.py#L108)).
`next` and `prev` read and are non-zero, and `next->prev` equals the candidate. Then
`walk_ring_tolerant` follows `next` until it returns to the candidate, at most
[`_MAX_TTY_DRIVERS`](../../reference/thresholds.md#tty-drivers-max-ring) = 4096 nodes, the head
included. It tolerates a [smear](../../reference/glossary.md#smear), the few back-pointer
mismatches a live capture can show, but never a chain that does not close. The mismatch limit is
[`_MAX_SMEARED_LINKS_FLOOR`](../../reference/thresholds.md#smeared-links-floor) = 2 or
[5 %](../../reference/thresholds.md#smeared-links-fraction) of the ring's nodes, whichever is
larger. Each stray `prev` must name a ring node or a self-linked `list_head`.

An empty head (`next == prev == head`) passes. The check reads no `tty_driver`
member: no name and no magic number. It only confirms the address the code singled out.

**Why 4096.** A heuristic bound, not calibrated: the module says a machine registers tens of
tty drivers. Smaller than the real ring, a genuine head would be refused; larger, a ring that
never closes costs more reads before it is refused.

**Worked example** (illustrative). `0xffffffff831df000` holds `next = 0xffff888100e3a0c8` and
`prev = 0xffff888101f2b4c8`. The first node's `prev` reads `0xffffffff831df000`, and after 27
nodes `next` returns to it: `tty_drivers` is published and recorded under the route
`recovery.tty_drivers`.

**Pinned by.** [`test_tty_drivers.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_tty_drivers.py#L87):
the ring and empty-ring cases, a broken back pointer, a ring that does not close, a NULL head.

## Why the answer is unique

The rule rests on `list_add`: it reads and then writes the head's `next`, so the body both loads
and stores the head. Another global the function touches, `tty_mutex`, is the one an obvious
rule would pick: it is the reference `tty_register_driver` shares with `tty_unregister_driver`. The module docstring notes
this, and the argument-0 filter removes the mutex before the uniqueness test. The ring
walk only confirms an address the code already singled out. It never chooses among nodes.

### When it declines

- `TTY_DRIVERS_NO_BODY_WARNING`: `tty_register_driver` could not be read, or no code bodies were
  available at all.
- `TTY_DRIVERS_NO_BTF_WARNING`: BTF does not describe `list_head.prev`, so the ring cannot be
  checked.
- `TTY_DRIVERS_AMBIGUOUS_WARNING`: after the mutex filter, the body loads and stores zero or
  several addresses. The addresses are listed.
- `TTY_DRIVERS_NOT_A_RING_WARNING`: the one candidate does not head a closed `list_head` ring.

See [Kernel regimes](../../how-it-works/regimes.md) and the [symbol index](index.md).

## Source and tests

- [`recovery/tty_drivers.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/tty_drivers.py)
- [`symbol_synthesis/static_objects.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/static_objects.py)
- [`recovery/code_anchored.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py)
- [`arch/decode_x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_x86_64.py),
  [`arch/decode_aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_aarch64.py)
- Tests: [`recovery/test_tty_drivers.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_tty_drivers.py),
  [`test_r242_wiring.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r242_wiring.py)
