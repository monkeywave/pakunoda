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
tests:
  - tests/unit/recovery/test_tty_drivers.py
  - tests/unit/test_r242_wiring.py
---

# `tty_drivers`

`tty_drivers` is the list head that links every registered `struct tty_driver`;
`linux.tty_check` walks it (`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `struct list_head tty_drivers` defined by [`tty_drivers`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/tty_io.c#L142) |
| Used when | the symbol table does not name `tty_drivers`: `KALLSYMS_ALL=n`, or `KALLSYMS=n`, where the exported `tty_register_driver` still has a name. BTF is required. |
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
`&tty_drivers` as the head. `list_add` reads `head->next` and writes it back, so the function
both loads and stores the head's address.
[`tty_unregister_driver`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/tty_io.c#L3505)
removes a driver with
[`list_del`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/tty_io.c#L3510), which
never names the head.

## How Pakunoda finds it

!!! note "What decoding a function means here"
    Pakunoda reads a function's machine code out of the image and walks it one instruction at a
    time. It does not run the code. For each instruction it records the data address the
    instruction touches and how: a load, a store, or an address that is only built (x86 `lea`,
    arm64 `adrp`+`add`), and which register receives it. Here the whole body is decoded, past
    early returns. The decoders are
    [`arch/decode_x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_x86_64.py)
    and
    [`arch/decode_aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_aarch64.py).

1. Read and decode `tty_register_driver` by name.
2. Collect every address the body both loads and stores (`loaded_and_stored`).
3. Drop every address the body passes as argument 0. That is `tty_mutex`, passed to
   `mutex_lock`, which sits right next to `tty_drivers` in memory.
4. Exactly one address must remain.
5. BTF gives the offset of `list_head.prev`. The survivor must head a closed ring:
   `next` and `prev` are readable and non-zero, `next->prev` is the head, and a walk by `next`
   returns to the head within 4096 nodes (`walk_ring_tolerant`). An empty list, which points at
   itself, passes.

```mermaid
flowchart TD
    A[decode tty_register_driver] --> B{body readable?}
    B -->|no| X[not recovered]
    B -->|yes| C[addresses both loaded and stored]
    C --> D[drop argument-0 addresses: tty_mutex]
    D --> E{exactly one left?}
    E -->|no| W[withheld: ambiguous]
    E -->|yes| F{heads a closed list_head ring?}
    F -->|yes| P[tty_drivers named]
    F -->|no| W2[withheld: not a ring]
```

## Why the answer is unique

The rule rests on `list_add`: it reads the head and writes it back, so the head is the address the
body both loads and stores. The other global the function touches, `tty_mutex`, is the one an obvious rule would pick: it is the
reference `tty_register_driver` shares with `tty_unregister_driver`. The module docstring calls
that rule a trap, and the argument-0 filter removes the mutex before the uniqueness test. The ring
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
