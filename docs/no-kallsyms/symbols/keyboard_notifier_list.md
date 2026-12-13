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
  - src/pakunoda/symbol_synthesis/config_gate.py
tests:
  - tests/unit/recovery/test_notifier_heads.py
  - tests/unit/test_r242_wiring.py
---

# `keyboard_notifier_list`

For each key event, the keyboard driver of the virtual terminal calls the notifier chain at
`keyboard_notifier_list`. Volatility's `linux.keyboard_notifiers` walks this chain to identify
callbacks outside kernel text (see `core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `static struct atomic_notifier_head keyboard_notifier_list` defined by [`keyboard_notifier_list`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/vt/keyboard.c#L161) |
| Used when | The symbol table omits `keyboard_notifier_list`, as with `KALLSYMS_ALL=n` or `KALLSYMS=n`. In the latter case, the two exported wrappers can still be located by name. Pakunoda requires BTF or the research table that `--research` provides. |
| Architectures | x86_64 and aarch64. Both have an instruction decoder. |
| Kernel versions | Any kernel for which BTF defines `struct keyboard_notifier_param`. Without this type, Pakunoda treats the virtual-terminal keyboard as unavailable and skips the symbol (see `config_gate._CONFIG_WITNESSES`). |
| Pakunoda function | `symbol_synthesis.static_objects.StaticObjectsStep` calls `recovery.notifier_heads.recover_keyboard_notifier_list`. |

## What it is in the kernel

The driver declares
[`keyboard_notifier_list`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/vt/keyboard.c#L161)
as a file-local
[`ATOMIC_NOTIFIER_HEAD`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/notifier.h#L115).
The resulting
[`struct atomic_notifier_head`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/notifier.h#L60)
contains a [`lock`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/notifier.h#L61)
and a pointer,
[`head`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/notifier.h#L62), to the
first
[`struct notifier_block`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/notifier.h#L54).
Each block specifies a
[`notifier_call`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/notifier.h#L55)
callback. For a key event, the driver calls these functions in order until it reaches the end of
the chain or a callback sets
[`NOTIFY_STOP_MASK`](https://elixir.bootlin.com/linux/v6.12/source/kernel/notifier.c#L98) in its
return value.

As the module docstring explains, the object usually lies in `.bss` with a NULL `head`. An empty
chain gives us little to search for in memory. Two exported wrappers, however, refer to the
object directly.

The function
[`register_keyboard_notifier`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/vt/keyboard.c#L163)
calls `atomic_notifier_chain_register(&keyboard_notifier_list, nb)`. The function
[`unregister_keyboard_notifier`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/vt/keyboard.c#L169)
calls `atomic_notifier_chain_unregister` with the same arguments. In each case, the address of
the notifier chain is the first argument (argument 0).

## How Pakunoda finds it

!!! note "What decoding a function means here"
    Pakunoda reads the machine code from the image and decodes each instruction without
    executing it. For each data address that an instruction uses or constructs, the decoder
    records the destination register, if any. This identifies the addresses that the function
    constructs in its first argument register, i.e. `rdi` on x86_64 or `x0` on arm64. For the
    shared procedure, see
    [Decoding the function that names the object](tty_drivers.md#code-anchored-step) on the
    `tty_drivers` page.

1. **Locate the wrappers.** Read and decode the body of each wrapper available by name.
2. **Identify the first argument.** Use `code_anchored.argument_targets` to collect the
   addresses that each wrapper constructs in argument register 0. Ignore loads. For example, on
   arm64, `adrp x2` can supply an anchor that several objects share. In `add x0, x2, #8`, only
   the address in `x0` counts as the argument.
3. **Compare the addresses.** Each readable wrapper must supply exactly one address. If both are
   readable, they must agree.
4. **Check the object.** Obtain the offsets of the lock word, `head` and `notifier_call` from
   BTF. The spinlock word must be zero. The `head` pointer can be NULL. Otherwise, it must point
   to a `notifier_block` whose `notifier_call` is a non-NULL address in kernel text.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(sweep both wrappers) --> B(argument 0 of each readable wrapper)
    B --> C{one address?}
    C -->|one each, same address| D(BTF layout, lock word reads 0)
    D -->|yes| E{empty or valid?}
    E -->|NULL head or callback in text| P[keyboard_notifier_list named]
    A -->|none readable| X[withheld or not recovered]
    C -->|no| X
    D -->|no layout, or not 0| X
    E -->|no| X
```

## Details

Pakunoda first checks the [config witness](tty_drivers.md#config-witness). If BTF lacks
[`struct keyboard_notifier_param`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/keyboard.h#L11),
the symbol is inapplicable. The option
[`CONFIG_VT`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/vt/Makefile#L7) controls
whether the kernel builds `keyboard.c`. For the procedure that reads and decodes a function, see
[Decoding the function that names the object](tty_drivers.md#code-anchored-step).

### The argument 0 of each wrapper

**What is read.** Pakunoda examines the bodies of
[`register_keyboard_notifier`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/vt/keyboard.c#L163)
and
[`unregister_keyboard_notifier`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/vt/keyboard.c#L169).
Each contains one call. The former calls
[`atomic_notifier_chain_register`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/vt/keyboard.c#L165)`(&keyboard_notifier_list, nb)`,
the latter
[`atomic_notifier_chain_unregister`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/vt/keyboard.c#L171)`(&keyboard_notifier_list, nb)`.
As the kernel exports both wrappers, the `__ksymtab` carve can supply their names even with
`CONFIG_KALLSYMS=n`.

**The check.** For each readable wrapper,
[`_wrapper_argument`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/notifier_heads.py#L134)
uses
[`argument_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L297)
to collect distinct addresses of kind `ADDRESS_OF` or `IMMEDIATE_ADDRESS`. The address
calculation must end in `rdi` on x86_64 or in `x0` on aarch64. A load into this register does
not count.

If a readable wrapper supplies zero or several addresses, the result is
`KEYBOARD_NOTIFIER_LIST_AMBIGUOUS_WARNING`. One readable wrapper suffices. If both are
available, different addresses give `KEYBOARD_NOTIFIER_LIST_DISAGREE_WARNING`. If neither is
readable, Pakunoda reports `KEYBOARD_NOTIFIER_LIST_NO_BODY_WARNING`.

**Why exactly one.** Each wrapper makes a single call with the address of the notifier chain as
its first argument. On aarch64, the compiler can first construct a section anchor in `x2` with
`adrp x2` followed by `add x2, x2, #lo`. The instruction `add x0, x2, #8` then gives the address
of the head. As the anchor remains in `x2`, only the second address qualifies. When both
wrappers are readable, agreement between the two independent bodies provides the required
[corroboration](../../reference/glossary.md#corroboration).

![x86_64 tty_register_driver and aarch64 register_keyboard_notifier: the anchor in x2 is ignored and the address built into x0 is argument 0](../../assets/diagrams/code-anchored-operand.svg)

**Worked example.** Suppose `adrp x2` in `register_keyboard_notifier` gives the page address
`0xffff800082a4f000`. The instruction `add x2, x2, #0x3c0` produces the anchor
`0xffff800082a4f3c0`. Next, `add x0, x2, #0x8` places `0xffff800082a4f3c8` in `x0`. As
`unregister_keyboard_notifier` places the same value in `x0`, the candidate is
`0xffff800082a4f3c8`.

**Pinned by.** In
[`test_notifier_heads.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_notifier_heads.py#L148),
see `test_x86_immediate_argument_is_recovered`, `test_arm64_anchor_is_not_chosen_x0_is`,
`test_wrappers_that_disagree_are_refused`,
`test_missing_unregister_falls_back_to_register_alone` and
`test_two_argument_targets_are_refused`.

### The lock word reads 0

**What is read.** Pakunoda interprets the candidate as a
[`struct atomic_notifier_head`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/notifier.h#L60)
and examines its
[`lock`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/notifier.h#L61) member of
type `spinlock_t`. BTF supplies the offset and size of the architecture's lock word at
`lock.rlock.raw_lock`. If this path is missing or the type has size zero, Pakunoda uses the
entire `lock` member (see
[`_LOCK_WORD_PATHS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/notifier_heads.py#L55)
and
[`_head_layout`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/notifier_heads.py#L153)).

The check requires a lock word of non-zero size and the offsets of `atomic_notifier_head.head`
and `notifier_block.notifier_call`. If any of these are missing, the result is
`KEYBOARD_NOTIFIER_LIST_NO_BTF_WARNING`.

**The check.** The function
[`_shape_refusal`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/notifier_heads.py#L168)
must read every byte of the lock word. An incomplete read or any non-zero byte gives
`KEYBOARD_NOTIFIER_LIST_LOCKED_WARNING`.

**Why zero, and why the inner word first.** The kernel locks the head while it adds or removes a
notifier. On the layouts considered here, all bits of the unlocked spinlock word are zero. With
`CONFIG_DEBUG_SPINLOCK`, however,
[`SPIN_DEBUG_INIT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/spinlock_types_raw.h#L54)
sets the adjacent fields `magic`, `owner_cpu` and `owner` to non-zero values. A check of the
entire `lock` would therefore reject an idle head on such a kernel. The inner word needs no
threshold.

**Pinned by.** See `test_locked_lock_is_refused`, `test_unreadable_lock_is_refused` and
`test_missing_btf_is_refused` in
[`test_notifier_heads.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_notifier_heads.py#L182).
The BTF fixture places a debug `magic` field next to the zero lock word. Each successful test
thus also checks the choice of the inner word.

### The first notifier block {#head-is-null-or-names-a-callback-in-text}

**What is read.** Pakunoda reads
[`head`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/notifier.h#L62) at the
offset that BTF gives for `atomic_notifier_head.head`. If this pointer is non-NULL, it also
reads
[`notifier_call`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/notifier.h#L55)
from the first
[`struct notifier_block`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/notifier.h#L54).

**The check.** The `head` pointer must be readable. NULL indicates an empty chain and passes
immediately. Otherwise, `notifier_call` must be non-zero and pass the kernel-text check for this
run. A failed check gives `KEYBOARD_NOTIFIER_LIST_BAD_HEAD_WARNING`. Pakunoda examines only the
first block.

**Why this test.** As the module docstring notes, the usual state is an empty chain in `.bss`.
If a notifier is registered, its `notifier_block` must refer to a function. This check helps
distinguish the head from a nearby static variable that happens to hold a pointer. The
callback's name is immaterial.

**Worked example.** Assume that the lock word at `0xffff800082a4f3c8` is zero and `head` is
NULL. Pakunoda accepts `keyboard_notifier_list` and records `recovery.notifier_heads` as the
source. If `head` instead contains `0xffff0000c1d2e000`, the word at the `notifier_call` offset
in that block must point into kernel text, e.g. to `0xffff8000809a1b20`.

**Pinned by.** The cases in
[`test_notifier_heads.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_notifier_heads.py#L194)
include `test_chained_notifier_with_text_callback_is_accepted` and
`test_unreadable_head_member_is_refused`. They also cover a NULL callback and one outside kernel
text.

## Why the answer is unique

The first argument of the only call in each wrapper identifies the head. If both wrappers are
readable, they must supply the same address. Pakunoda then checks for an unlocked spinlock and
either an empty chain or a first block with a callback in kernel text.

With `CONFIG_DEBUG_SPINLOCK`, the fields next to the lock word can be non-zero even when the
lock is free. This is why the check starts with `lock.rlock.raw_lock`.

### When it declines

- `KEYBOARD_NOTIFIER_LIST_NO_BODY_WARNING` means that neither wrapper was readable.
- `KEYBOARD_NOTIFIER_LIST_AMBIGUOUS_WARNING` reports zero or several addresses for the first
  argument of a wrapper.
- `KEYBOARD_NOTIFIER_LIST_DISAGREE_WARNING` indicates that the wrappers supplied different
  addresses.
- `KEYBOARD_NOTIFIER_LIST_NO_BTF_WARNING` means that BTF lacks a lock word of non-zero size in
  `atomic_notifier_head.lock` or an offset for `atomic_notifier_head.head` or
  `notifier_block.notifier_call`.
- `KEYBOARD_NOTIFIER_LIST_LOCKED_WARNING` indicates an unreadable or non-zero spinlock word.
- `KEYBOARD_NOTIFIER_LIST_BAD_HEAD_WARNING` means that `head` was unreadable or that the first
  block failed the check on `notifier_call`.

See [Kernel regimes](../../how-it-works/regimes.md) for the conditions under which the method
runs. The [symbol index](index.md) lists the other symbols.

## Source and tests

- [`recovery/notifier_heads.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/notifier_heads.py)
- [`symbol_synthesis/static_objects.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/static_objects.py)
- [`recovery/code_anchored.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py)
- [`arch/decode_x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_x86_64.py),
  [`arch/decode_aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_aarch64.py)
- Tests: [`recovery/test_notifier_heads.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_notifier_heads.py),
  [`test_r242_wiring.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r242_wiring.py)
