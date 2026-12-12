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

`keyboard_notifier_list` is the notifier chain the virtual-terminal keyboard driver calls on
every key event; `linux.keyboard_notifiers` walks it to find callbacks outside kernel text
(`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `static struct atomic_notifier_head keyboard_notifier_list` defined by [`keyboard_notifier_list`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/vt/keyboard.c#L161) |
| Used when | the symbol table does not name it: `KALLSYMS_ALL=n`, or `KALLSYMS=n`, where the two exported wrappers still have names. BTF, or the research table under `--research`, is required. |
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
callback. For each key event, the keyboard driver calls the callbacks on the chain in order, until
one of them stops the chain
([`NOTIFY_STOP_MASK`](https://elixir.bootlin.com/linux/v6.12/source/kernel/notifier.c#L98)).

The module docstring notes that the object sits in `.bss` with a NULL `head` as a rule, so there
is no structure to scan for. Two exported one-line wrappers name it:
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
    shared step is explained once, on the `tty_drivers` page:
    [Decoding the function that names the object](tty_drivers.md#code-anchored-step).

1. Read and decode each wrapper that the dump still names.
2. For each one, collect the addresses built into argument register 0
   (`code_anchored.argument_targets`). Loads do not count. Only the final register counts, so an
   arm64 section anchor shared with other symbols (`adrp x2`, then `add x0, x2, #8`) is never
   taken for the argument.
3. Each wrapper must pass exactly one address. When both are readable, they must pass the same
   one.
4. BTF gives the offsets of the lock word, `head` and `notifier_call`. The candidate must look
   like an idle head: its spinlock word reads 0. Its `head` is NULL or points at a
   `notifier_block` whose `notifier_call` is non-zero and a kernel text address.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(sweep both wrappers) --> B(argument-0 address of each)
    B --> C{one, and agree?}
    C -->|yes| D(BTF layout, lock word reads 0)
    D -->|yes| E{head NULL or text?}
    E -->|yes| P[keyboard_notifier_list named]
    A -->|none readable| X[withheld or not recovered]
    C -->|no| X
    D -->|no layout, or not 0| X
    E -->|no| X
```

## Details

The [config witness](tty_drivers.md#config-witness) runs first. A kernel whose BTF has no
[`struct keyboard_notifier_param`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/keyboard.h#L11)
was built without [`CONFIG_VT`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/vt/Makefile#L7),
the option that compiles `keyboard.c`, so the name is not applicable. How a body is
read and decoded is explained once under
[Decoding the function that names the object](tty_drivers.md#code-anchored-step).

### The argument 0 of each wrapper

**What is read.** The swept bodies of
[`register_keyboard_notifier`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/vt/keyboard.c#L163)
and [`unregister_keyboard_notifier`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/vt/keyboard.c#L169).
Each is one call,
[`atomic_notifier_chain_register`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/vt/keyboard.c#L165)`(&keyboard_notifier_list, nb)`
and [`atomic_notifier_chain_unregister`](https://elixir.bootlin.com/linux/v6.12/source/drivers/tty/vt/keyboard.c#L171)`(&keyboard_notifier_list, nb)`.
Both are exported, so Pakunoda reads both by name under `CONFIG_KALLSYMS=n` too.

**The check** ([`_wrapper_argument`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/notifier_heads.py#L134)).
For each wrapper the dump names,
[`argument_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L297)
collects the distinct addresses built (`ADDRESS_OF` or `IMMEDIATE_ADDRESS`) into argument
register 0: `rdi` on x86_64, `x0` on aarch64. Loads into that register do not count, and only the
register that finally receives a value counts. A wrapper that passes zero or two or more
addresses refuses with `KEYBOARD_NOTIFIER_LIST_AMBIGUOUS_WARNING`. A missing wrapper is skipped,
so one readable wrapper is enough. When both are readable they must name the same address, or
`KEYBOARD_NOTIFIER_LIST_DISAGREE_WARNING` refuses. No wrapper at all gives
`KEYBOARD_NOTIFIER_LIST_NO_BODY_WARNING`.

**Why exactly one.** The C body is a single call whose first argument is the head, so a correct
decode builds one address into argument 0. On aarch64 the compiler can first build a section
anchor shared with other statics (`adrp x2; add x2, x2, #lo`) and only then the head
(`add x0, x2, #8`). The anchor sits in `x2`, never in `x0`, so it is never chosen. Two
independent bodies that agree are the [corroboration](../../reference/glossary.md#corroboration)
the code asks for when it has both.

![x86_64 tty_register_driver and aarch64 register_keyboard_notifier: the anchor in x2 is ignored and the address built into x0 is argument 0](../../assets/diagrams/code-anchored-operand.svg)

**Worked example** (illustrative). In `register_keyboard_notifier` on aarch64, `adrp x2` gives page
`0xffff800082a4f000`, `add x2, x2, #0x3c0` gives the anchor `0xffff800082a4f3c0`, and
`add x0, x2, #0x8` puts `0xffff800082a4f3c8` in `x0`. `unregister_keyboard_notifier` builds
the same `0xffff800082a4f3c8` into `x0`. The candidate is `0xffff800082a4f3c8`.

**Pinned by.** [`test_notifier_heads.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_notifier_heads.py#L148):
`test_x86_immediate_argument_is_recovered`, `test_arm64_anchor_is_not_chosen_x0_is`,
`test_wrappers_that_disagree_are_refused`, `test_missing_unregister_falls_back_to_register_alone`,
`test_two_argument_targets_are_refused`.

### The lock word reads 0

**What is read.** The candidate as a
[`struct atomic_notifier_head`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/notifier.h#L60):
its [`lock`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/notifier.h#L61), a
`spinlock_t`. BTF gives the offset and size of `lock.rlock.raw_lock`, the architecture's lock
word. When that path is absent or its type has size 0, the route uses the whole `lock` instead
([`_LOCK_WORD_PATHS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/notifier_heads.py#L55),
[`_head_layout`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/notifier_heads.py#L153)).
The route refuses with `KEYBOARD_NOTIFIER_LIST_NO_BTF_WARNING` when BTF lacks a lock word of
non-zero size, `atomic_notifier_head.head` or `notifier_block.notifier_call`.

**The check** ([`_shape_refusal`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/notifier_heads.py#L168)).
All bytes of the lock word must read and be zero. Otherwise
`KEYBOARD_NOTIFIER_LIST_LOCKED_WARNING` refuses.

**Why zero, and why the inner word first.** An unlocked spinlock is all zero bits, and the head is
locked only while a notifier is being added or removed. The route tries the inner word first.
`CONFIG_DEBUG_SPINLOCK` initialises `magic`, `owner_cpu` and `owner` beside the lock word to
non-zero values
([`SPIN_DEBUG_INIT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/spinlock_types_raw.h#L54)).
A whole-`lock` test would refuse an idle head on such a debug kernel. No threshold is involved.

**Pinned by.** [`test_notifier_heads.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_notifier_heads.py#L182):
`test_locked_lock_is_refused`, `test_unreadable_lock_is_refused`, `test_missing_btf_is_refused`.
The BTF fixture puts a debug `magic` beside the zero lock word, so every accepting test also pins
the inner-word choice.

### `head` is NULL or names a callback in text

**What is read.** The candidate's [`head`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/notifier.h#L62)
and, when it is not NULL, the first
[`struct notifier_block`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/notifier.h#L54)'s
[`notifier_call`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/notifier.h#L55).

**The check.** `head` must read. NULL passes at once: an empty chain. Otherwise `notifier_call`
must be non-zero and accepted by the run's kernel-text predicate. Anything else refuses with
`KEYBOARD_NOTIFIER_LIST_BAD_HEAD_WARNING`. Only the first block is read; the chain is not walked.

**Why this test.** The module docstring records that the object sits in `.bss` with a NULL
`head` as a rule. An empty chain is therefore the expected state, not a weak one. A registered
notifier is a `notifier_block` whose callback is code. The test separates the head from a neighbouring
static that happens to hold a pointer, without asking which callback it is.

**Worked example** (illustrative). `0xffff800082a4f3c8` holds a zero lock word and a NULL `head`:
`keyboard_notifier_list` is published under the route `recovery.notifier_heads`. If `head` reads
`0xffff0000c1d2e000` instead, the word at its `notifier_call` offset must be a text address, such
as `0xffff8000809a1b20`.

**Pinned by.** [`test_notifier_heads.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_notifier_heads.py#L194):
`test_chained_notifier_with_text_callback_is_accepted`, the NULL and non-text callback refusals,
and `test_unreadable_head_member_is_refused`.

## Why the answer is unique

Each wrapper is a single call whose first argument is the head, so the code names exactly one
address. When both bodies are readable, they must agree on it. The value checks then confirm the
type: an unlocked spinlock and a chain that is empty or starts with a real callback. The lock word is read
at `lock.rlock.raw_lock` first, because `CONFIG_DEBUG_SPINLOCK` sets non-zero debug fields next to
an unlocked lock word.

### When it declines

- `KEYBOARD_NOTIFIER_LIST_NO_BODY_WARNING`: neither wrapper could be read.
- `KEYBOARD_NOTIFIER_LIST_AMBIGUOUS_WARNING`: a wrapper passes zero or several addresses as its
  first argument.
- `KEYBOARD_NOTIFIER_LIST_DISAGREE_WARNING`: the two wrappers name different addresses.
- `KEYBOARD_NOTIFIER_LIST_NO_BTF_WARNING`: BTF lacks a lock word of non-zero size in
  `atomic_notifier_head.lock`, or `atomic_notifier_head.head`, or `notifier_block.notifier_call`.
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
