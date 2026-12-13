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

The list `tty_drivers` links all registered `struct tty_driver` objects. Volatility's
`linux.tty_check` starts at this list head and follows the links (see `core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `struct list_head tty_drivers` defined by [`tty_drivers`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/tty_io.c#L142) |
| Used when | The symbol table omits `tty_drivers`, as with `KALLSYMS_ALL=n` or `KALLSYMS=n`. In the latter case, the kernel still exports `tty_register_driver`. The method requires BTF or the research table that `--research` provides. |
| Architectures | x86_64 and aarch64. Only these two architectures have the required instruction decoder. |
| Kernel versions | Any kernel for which BTF defines `struct tty_driver`. If this type is absent, Pakunoda treats the tty layer as unavailable and skips the symbol (see `config_gate._CONFIG_WITNESSES`). |
| Pakunoda function | `symbol_synthesis.static_objects.StaticObjectsStep` calls `recovery.tty_drivers.recover_tty_drivers`. |

## What it is in the kernel

In `drivers/tty/tty_io.c`, the kernel defines
[`tty_drivers`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/tty_io.c#L142) as a
global `LIST_HEAD`. Each
[`struct tty_driver`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/tty_driver.h#L440)
contains a
[`tty_drivers`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/tty_driver.h#L470)
member that links the driver to this list.

To register a driver, the exported function
[`tty_register_driver`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/tty_io.c#L3440)
acquires [`tty_mutex`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/tty_io.c#L145)
and calls [`list_add`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/tty_io.c#L3468)
with `&tty_drivers` as the head. The function `list_add` reads `head->next` and writes the new
value to the same location. Consequently, both a load and a store refer to the address of the
head.

To remove a driver,
[`tty_unregister_driver`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/tty_io.c#L3505)
calls [`list_del`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/tty_io.c#L3510).
This operation only needs the links of the node to remove, so it makes no direct reference to
the list head.

## How Pakunoda finds it

!!! note "What decoding a function means here"
    Pakunoda reads the machine code from the image and decodes each instruction without
    executing it. For each data reference, it records the address, the type of access and, where
    applicable, the destination register. An instruction can load a value, store one or
    construct an address, e.g. with `lea` or `mov r64, imm32` on x86_64 or with `adrp` and `add`
    on arm64. Here the decoder continues past early returns. See
    [`arch/decode_x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_x86_64.py)
    and
    [`arch/decode_aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_aarch64.py).

1. **Locate the function.** Look up `tty_register_driver` by name and decode its body.
2. **Find the references.** Collect the addresses that the function both reads and writes
   (`loaded_and_stored`).
3. **Exclude the mutex.** Remove each address that the function constructs in the first argument
   register (argument 0). This excludes `tty_mutex`, which `tty_register_driver` passes to
   `mutex_lock`. In `tty_io.c`, the definition of `tty_mutex` is three lines below that of
   `tty_drivers`.
4. **Count the remaining addresses.** Exactly one must remain.
5. **Check the ring.** Use the offset of `list_head.prev` from BTF. Both `next` and `prev` must
   be readable and non-zero. The first node's `prev` must point back to the head. The function
   `walk_ring_tolerant` follows `next` and must return to the head within 4096 nodes, including
   the head. An empty list passes if both links point to the head itself.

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

The next two sections also apply to [`keyboard_notifier_list`](keyboard_notifier_list.md),
[`ftrace_mod_maps`](ftrace_mod_maps.md) and
[`ftrace_ops_list` and `ftrace_list_end`](ftrace_ops.md). The method for
[`modules`](modules.md#details) uses the same decoder with a different selector. Its description
explains how Pakunoda counts the [nominations](../../reference/glossary.md#nomination).

### Before the step: the config witness {#config-witness}

**What is read.** To decide whether to look for an object, Pakunoda checks the type table for a
type that the object requires. We refer to this type as the BTF witness. The following
assignments come from
[`families.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/families.py#L187-L221).

| Object | BTF witness | Kernel configuration |
|---|---|---|
| `tty_drivers` | `struct tty_driver` | [`CONFIG_TTY`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/Makefile#L2) enables `tty_io.o`. |
| `keyboard_notifier_list` | `struct keyboard_notifier_param` | [`CONFIG_VT`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/vt/Makefile#L7) enables [`keyboard.o`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/vt/Makefile#L8). |
| `ftrace_mod_maps` | `struct ftrace_mod_map` | In `ftrace.c`, the code under [`CONFIG_MODULES`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7185) is part of the [`CONFIG_DYNAMIC_FTRACE`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L1034) section. |
| `ftrace_ops_list`, `ftrace_list_end` | `struct ftrace_ops` | [`FUNCTION_TRACER`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/Kconfig#L200) |

**The check.** The function
[`config_inapplicable_symbols`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/config_gate.py#L33)
lists the names for which the type table lacks the corresponding witness. The function
[`static_objects_missing`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/config_gate.py#L68)
then selects the applicable static objects that the symbol table still lacks.

If a witness is absent, Pakunoda marks the name as *not applicable*. It makes no further read
for that object and records no refusal. If the witness exists but the search fails, the refusal
identifies the missing symbol.

Without a type table, the [demand gate](../../reference/glossary.md#demand-gate) cannot exclude
any symbol on this basis. The [post-merge tier](../../reference/glossary.md#post-merge-tier)
also requires a `BTFTypeTable`, either from the kernel's `.BTF` section or from the research
table under `--research` (see
[`STATIC_OBJECTS_TIER`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/post_merge_tiers.py#L245)
and
[`_btf_admits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/post_merge_tiers.py#L256)).
Each of the symbols above serves an optional plugin. None of them alone can trigger synthesis.

**Why this witness.** BTF describes the types of the compiled code. An object needs its type,
but the presence of the type alone does not establish that the object exists. For example,
[`console_device`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L3441)
in `kernel/printk/printk.c` uses `struct tty_driver`. As the kernel compiles this file even
without `CONFIG_TTY`, the type can still be present. In this case, the search can run and report
why it could not locate `tty_drivers`.

The check needs no threshold. If kallsyms is complete and the type table lacks the witness for a
disabled option, skipping the name leaves the output byte for byte unchanged.

**Pinned by.** In
[`test_r242_wiring.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r242_wiring.py#L180),
an empty type table excludes all names that require a witness. Adding a witness makes the
corresponding names applicable. The tests in
[`test_symbol_families.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_symbol_families.py#L136)
check that every static object sought here has a witness, except for the five base scheduling
classes.

### Decoding the function that names the object {#code-anchored-step}

**What is read.** Pakunoda reads the machine code of a function whose name is still available.
With `CONFIG_KALLSYMS_ALL=n`, kallsyms retains text symbols. With `CONFIG_KALLSYMS=n`, the
`__ksymtab` carve supplies only exports. These include `tty_register_driver` and the two
keyboard wrappers. The kernel does not export the ftrace walkers.

The reader
[`_KernelSweptBodies`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/code_reads.py#L143)
starts at the function address. If the table gives the next text symbol at a higher address, the
read stops before this symbol. Even if no such symbol exists, the reader takes at most 4 KiB
([`MAX_SWEEP_BYTES`](../../reference/thresholds.md#data-ref-sweep-bytes), see
[`body_limit`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/code_reads.py#L189)).

The sweep continues past `ret` and other early exits. It stops at the end of the range or at
padding before the next function. On x86_64, an instruction that the decoder cannot interpret
also ends the sweep.

The methods for `tty_drivers`, the keyboard notifier list, ftrace and `prog_idr` use the
available references even if the sweep ends early. They do not test
[`DecodedFunction.complete`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/data_refs.py#L115).
To avoid looking up the answer itself, `by_name` rejects names that the synthesis is to recover.

**The check.** For each data reference it recognises, the decoder records the address, the kind
of reference
([`DataRefKind`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/data_refs.py#L29))
and the destination register, if any. It also records immediate operands of comparisons. The
following table shows the corresponding instructions on the two architectures.

| Kind | x86_64 ([`decode_x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_x86_64.py#L1264)) | aarch64 ([`decode_aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_aarch64.py#L870)) |
|---|---|---|
| `LOAD`, `STORE` | For a RIP-relative operand, the target is the address of the next instruction plus `disp32`. Other forms include an absolute `[disp32]` in the `mcmodel=kernel` window and `[rX + d]` if the decoder knows the address in `rX`. | `ldr`, `str`, `ldp` or `stp` with a base from `adrp` and `add`, or a literal `ldr` |
| `ADDRESS_OF` | `lea r, [rip + disp32]` | `adrp` (4 KiB page) + `add #imm`, or `adr` |
| `IMMEDIATE_ADDRESS` | `mov r64, imm32` sign-extended, `movabs` | a `movz`/`movn`/`movk` chain ending in a kernel-half value |
| compare immediate | `cmp r/m, imm` | `cmp` immediates |

Each method then applies a selector from
[`code_anchored.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py).
The function
[`loaded_and_stored`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L261)
requires both a `LOAD` and a `STORE`. Other selectors include
[`argument_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L297),
[`loads_of_width`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L240)
and
[`compared_addresses`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L266).
For argument *n*, `argument_targets` collects addresses that the function constructs in the
corresponding register. For argument 0, this is `rdi` on x86_64 and `x0` on aarch64. It ignores
loads and considers only the destination register of the address calculation.

The selectors use the meaning of each reference, so the same rule applies to both architectures
irrespective of the opcode or register order. Each selected address is a
[nomination](../../reference/glossary.md#nomination). The checks for the particular object must
still confirm it.

**Why these bounds.** When the function length is unknown, the reader uses a fixed limit of 4
KiB, irrespective of the kernel's page size. A smaller span could omit a reference near the end
of a long function. With a larger span, the decoder could read further into adjacent functions
if it missed the end. A known text symbol less than 4 KiB above the start always shortens the
read.

![On x86_64, tty_register_driver uses mov to put the address of tty_mutex in rdi. A RIP-relative load and store refer to tty_drivers. On aarch64, register_keyboard_notifier constructs a section anchor in x2 and the address of keyboard_notifier_list in x0 before the bl instruction.](../../assets/diagrams/code-anchored-operand.svg)

**Architectures.** Only x86_64 and aarch64 have an instruction decoder. On other architectures,
including x86_32, `ArchDefinition.sweep_data_references` returns an empty, incomplete result
([`no_decoder`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/data_refs.py#L123)).
The list of argument registers is also empty
([`arg_registers`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L880)).
The selectors therefore find no addresses and the methods report the corresponding reason.
Without BTF or a research table under `--research`, the step does not run.

**Worked example.** In the figure, the 7-byte load at `0xffffffff81a2c41b` has
`disp32 = 0x17b2bde`. The next instruction starts at `0xffffffff81a2c422`. The target is
therefore `0xffffffff81a2c422 + 0x17b2bde = 0xffffffff831df000`.

On aarch64, `adrp x2` supplies the page address `0xffff800082a4f000`. The instruction
`add x2, x2, #0x3c0` gives `0xffff800082a4f3c0`. Finally, `add x0, x2, #0x8` places
`0xffff800082a4f3c8` in `x0`. All addresses are illustrative.

**Pinned by.** The tests in
[`test_code_anchored_sweep_helpers.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_code_anchored_sweep_helpers.py#L35)
check the sweep limit and the selection of arguments. On arm64, `x0` supplies argument 0. The
anchor in `x2` and values from loads do not qualify. The cases in
[`test_decode_x86_64_sweep.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_decode_x86_64_sweep.py)
and
[`test_decode_aarch64_sweep.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_decode_aarch64_sweep.py#L90)
show how a sweep finds a load after an early `ret`.

### Loaded and stored, minus argument 0

**What is read.** In the middle of
[`tty_register_driver`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/tty_io.c#L3440),
we find the calls
[`mutex_lock`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/tty_io.c#L3467)`(&tty_mutex)`,
[`list_add`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/tty_io.c#L3468)`(&driver->tty_drivers, &tty_drivers)`
and `mutex_unlock(&tty_mutex)` in this order. The function `list_add` reads `head->next` and
then sets `head->next = new`. The decoder therefore records both a `LOAD` and a `STORE` for the
address of the head.

**The check.** The function
[`recover_tty_drivers`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/tty_drivers.py#L78)
takes the distinct targets from `loaded_and_stored` in the order in which the instructions refer
to them. It excludes each address that `tty_register_driver` constructs in the first argument
register (see
[line 91](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/tty_drivers.py#L91)).
Exactly one address must remain. Otherwise, `TTY_DRIVERS_AMBIGUOUS_WARNING` gives the count and
lists the remaining addresses.

**Why argument 0.** The first argument of `mutex_lock` is the address of
[`tty_mutex`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/tty_io.c#L145). The
function can also read and write a word of the mutex. As the module docstring explains, this
address occurs in both `tty_register_driver` and
[`tty_unregister_driver`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/tty_io.c#L3505).
The latter uses
[`list_del`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/tty_io.c#L3510), which
needs no reference to the head. Looking for a reference common to both functions would therefore
identify the mutex. The check needs no threshold beyond the requirement for a single address.

**Worked example.** In the figure, `loaded_and_stored` returns only `0xffffffff831df000`. In
v6.12, [`mutex_lock`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mutex.h#L178)
is an out-of-line function. The illustrated code places the address of `tty_mutex`,
`0xffffffff831df020`, in `rdi` without reading or writing the mutex.

If a build inlines the fast path of `mutex_lock`, a load and a store can also refer to
`0xffffffff831df020`. The check for argument 0 excludes this address if the function also places
it in the first argument register. Only `0xffffffff831df000` remains.

**Pinned by.** In
[`test_tty_drivers.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_tty_drivers.py#L95),
see `test_tty_mutex_read_and_written_is_dropped_as_a_decoy`,
`test_two_load_and_store_targets_are_refused` and `test_no_load_and_store_target_is_refused`.

### The ring check

**What is read.** Pakunoda interprets the two words at the candidate address as a
[`list_head`](../../reference/glossary.md#list-head). BTF supplies `offsetof(list_head, prev)`.
The walk then reads `next` and `prev` along the ring. As each
[`struct tty_driver`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/tty_driver.h#L440)
belongs to the ring through its
[`tty_drivers`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/tty_driver.h#L470)
member, the candidate should be the [sentinel](../../reference/glossary.md#sentinel).

**The check.** The function
[`_heads_ring`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/tty_drivers.py#L108)
requires readable, non-zero `next` and `prev` pointers. For the first link, `next->prev == head`
must hold, where `head` is the candidate address. Starting at this address, `walk_ring_tolerant`
follows `next`. The walk must return to the candidate within 4096 nodes
([`_MAX_TTY_DRIVERS`](../../reference/thresholds.md#tty-drivers-max-ring)), including the head.

A [smear](../../reference/glossary.md#smear) during acquisition can leave inconsistent
back-pointers. The walk accepts a maximum of two inconsistent links
([`_MAX_SMEARED_LINKS_FLOOR`](../../reference/thresholds.md#smeared-links-floor)) or
[5 %](../../reference/thresholds.md#smeared-links-fraction) of the nodes, whichever is greater.
Each inconsistent `prev` must point to a ring member or a `list_head` whose two links point to
itself. An open chain always fails.

An empty list passes when `next == prev == head`. The check confirms the address obtained from
the code. It needs neither a driver name nor a magic number and reads no driver fields outside
the list links.

**Why 4096.** The source comment estimates that a machine registers tens of tty drivers. The
limit of 4096 is a heuristic without empirical calibration. A limit below the actual ring size
would exclude a valid head. With a higher limit, an open chain could require more reads before
the check fails.

**Worked example.** Suppose `0xffffffff831df000` contains `next = 0xffff888100e3a0c8` and
`prev = 0xffff888101f2b4c8`. The first node's `prev` contains `0xffffffff831df000`. After 27
nodes the walk returns to this address. Pakunoda publishes `tty_drivers` and records
`recovery.tty_drivers` as the source.

**Pinned by.** The cases in
[`test_tty_drivers.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_tty_drivers.py#L87)
cover a closed ring, an empty list, an incorrect back-pointer, an open chain and a NULL link at
the head.

## Why the answer is unique

The function `list_add` reads and writes the head's `next` field. Thus, we can identify the head
from a load and a store in `tty_register_driver`. The mutex could meet the same condition. It is
also the address that `tty_register_driver` and `tty_unregister_driver` have in common.

Pakunoda excludes `tty_mutex` through the check on argument 0. The remaining address must
already be unique before the ring walk starts. The walk can confirm or reject this address.

### When it declines

- `TTY_DRIVERS_NO_BODY_WARNING` indicates that `tty_register_driver` was unreadable or no
  function bodies were available.
- `TTY_DRIVERS_NO_BTF_WARNING` means that BTF lacks `list_head.prev`. Pakunoda cannot check the
  ring.
- `TTY_DRIVERS_AMBIGUOUS_WARNING` lists the addresses left after the mutex check. Either none or
  more than one qualified.
- `TTY_DRIVERS_NOT_A_RING_WARNING` means that the sole candidate failed the checks for a closed
  `list_head` ring.

See [Kernel regimes](../../how-it-works/regimes.md) for the conditions under which the method
runs. The [symbol index](index.md) lists the other symbols.

## Source and tests

- [`recovery/tty_drivers.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/tty_drivers.py)
- [`symbol_synthesis/static_objects.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/static_objects.py)
- [`recovery/code_anchored.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py)
- [`arch/decode_x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_x86_64.py),
  [`arch/decode_aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_aarch64.py)
- Tests: [`recovery/test_tty_drivers.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_tty_drivers.py),
  [`test_r242_wiring.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r242_wiring.py)
