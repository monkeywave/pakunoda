---
kernel_ref: v6.12
regimes: [KALLSYMS_ALL=n, KALLSYMS=n]
arch: [x86_64, aarch64]
technique: [code-anchored]
source:
  - src/pakunoda/recovery/notifier_heads.py
  - src/pakunoda/symbol_synthesis/static_objects.py
  - src/pakunoda/recovery/code_anchored.py
  - src/pakunoda/arch/decode_x86_64.py
  - src/pakunoda/arch/decode_aarch64.py
tests:
  - tests/unit/recovery/test_notifier_heads.py
  - tests/unit/test_r242_wiring.py
---

# `keyboard_notifier_list`

`keyboard_notifier_list` is the notifier chain the virtual-terminal keyboard driver calls on
every key event; `linux.keyboard_notifiers` walks it to find callbacks outside kernel text
(`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `static struct atomic_notifier_head keyboard_notifier_list` defined by [`keyboard_notifier_list`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/vt/keyboard.c#L161) |
| Used when | the symbol table does not name it: `KALLSYMS_ALL=n`, or `KALLSYMS=n`, where the two exported wrappers still have names. BTF is required. |
| Architectures | x86_64 and aarch64. The route decodes code, and only these two architectures have a decoder. |
| Kernel versions | Any kernel whose BTF defines `struct keyboard_notifier_param`. Without it the build has no VT keyboard and the name is not sought (`config_gate._CONFIG_WITNESSES`). |
| Pakunoda function | `recovery.notifier_heads.recover_keyboard_notifier_list`, run by `symbol_synthesis.static_objects.StaticObjectsStep` |

## What it is in the kernel

[`keyboard_notifier_list`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/vt/keyboard.c#L161)
is a file-static
[`ATOMIC_NOTIFIER_HEAD`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/notifier.h#L115).
Its type,
[`struct atomic_notifier_head`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/notifier.h#L60),
holds a [`lock`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/notifier.h#L61) and
the first [`head`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/notifier.h#L62)
of a chain of
[`struct notifier_block`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/notifier.h#L54),
each with a
[`notifier_call`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/notifier.h#L55)
callback. The keyboard driver calls every callback on the chain for each key event.

The module docstring notes that the object sits in `.bss` with a NULL `head` on every dump it was
measured on, so there is no structure to scan for. Two exported one-line wrappers name it:
[`register_keyboard_notifier`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/vt/keyboard.c#L163)
calls `atomic_notifier_chain_register(&keyboard_notifier_list, nb)`, and
[`unregister_keyboard_notifier`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/vt/keyboard.c#L169)
does the same with `atomic_notifier_chain_unregister`. In both, the head is argument 0 of the
one call.

## How Pakunoda finds it

!!! note "What decoding a function means here"
    Pakunoda reads a function's machine code out of the image and walks it one instruction at a
    time. It does not run the code. For each instruction it records the data address the
    instruction touches or builds, and which register receives it. That is how Pakunoda knows
    which address goes into the first argument register (`rdi` on x86_64, `x0` on arm64). The
    decoders are
    [`arch/decode_x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_x86_64.py)
    and
    [`arch/decode_aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_aarch64.py).

1. Read and decode each wrapper that the dump still names.
2. For each one, collect the addresses built into argument register 0
   (`code_anchored.argument_targets`). Loads do not count. Only the final register counts, so an
   arm64 section anchor shared with other symbols (`adrp x2`, then `add x0, x2, #8`) is never
   taken for the argument.
3. Each wrapper must pass exactly one address. When both are readable, they must pass the same
   one.
4. BTF gives the offsets of the lock word, `head` and `notifier_call`. The candidate must look
   like an idle head: its spinlock word reads 0, and `head` is NULL or points at a
   `notifier_block` whose `notifier_call` is non-zero and a kernel text address.

```mermaid
flowchart TD
    A[decode register_ / unregister_keyboard_notifier] --> B{any body readable?}
    B -->|no| X[not recovered]
    B -->|yes| C{each passes exactly one argument-0 address?}
    C -->|no| W[withheld: ambiguous]
    C -->|yes| D{both name the same address?}
    D -->|no| W2[withheld: disagree]
    D -->|yes| E{lock word zero?}
    E -->|no| W3[withheld: locked]
    E -->|yes| F{head NULL or a block with a text callback?}
    F -->|yes| P[keyboard_notifier_list named]
    F -->|no| W4[withheld: bad head]
```

## Why the answer is unique

Each wrapper is a single call whose first argument is the head, so the code names exactly one
address, and two independent bodies must agree on it. The value checks then confirm the type: an
unlocked spinlock and a chain that is empty or starts with a real callback. The lock word is read
at `lock.rlock.raw_lock` first, because `CONFIG_DEBUG_SPINLOCK` sets non-zero debug fields next to
an unlocked lock word.

### When it declines

- `KEYBOARD_NOTIFIER_LIST_NO_BODY_WARNING`: neither wrapper could be read.
- `KEYBOARD_NOTIFIER_LIST_AMBIGUOUS_WARNING`: a wrapper passes zero or several addresses as its
  first argument.
- `KEYBOARD_NOTIFIER_LIST_DISAGREE_WARNING`: the two wrappers name different addresses.
- `KEYBOARD_NOTIFIER_LIST_NO_BTF_WARNING`: BTF does not describe `atomic_notifier_head.lock`,
  `atomic_notifier_head.head` and `notifier_block.notifier_call`.
- `KEYBOARD_NOTIFIER_LIST_LOCKED_WARNING`: the spinlock word is unreadable or non-zero.
- `KEYBOARD_NOTIFIER_LIST_BAD_HEAD_WARNING`: `head` is unreadable, or names a block whose
  `notifier_call` is not a kernel text address.

See [Kernel regimes](../../how-it-works/regimes.md) and the [symbol index](index.md).

## Source and tests

- [`recovery/notifier_heads.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/notifier_heads.py)
- [`symbol_synthesis/static_objects.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/static_objects.py)
- [`recovery/code_anchored.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py)
- [`arch/decode_x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_x86_64.py),
  [`arch/decode_aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_aarch64.py)
- Tests: [`recovery/test_notifier_heads.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_notifier_heads.py),
  [`test_r242_wiring.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r242_wiring.py)
