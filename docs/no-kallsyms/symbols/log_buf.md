---
kernel_ref: v6.12
regimes: [KALLSYMS_ALL=n]
arch: [x86_64, aarch64]
technique: [code-anchored]
source:
  - src/pakunoda/symbol_synthesis/log_buf.py
  - src/pakunoda/recovery/code_anchored.py
  - src/pakunoda/arch/decode_x86_64.py
  - src/pakunoda/arch/decode_aarch64.py
tests:
  - tests/unit/recovery/test_code_anchored.py
  - tests/unit/test_data_symbols_static_recoveries.py
---

# `log_buf` and `log_buf_len`

`log_buf` is the pointer to the kernel log's text buffer and `log_buf_len` is that buffer's size;
`linux.kmsg` names both in Pakunoda's Volatility contract (`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `static char *log_buf` and `static u32 log_buf_len`, defined in [`log_buf`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L528) and [`log_buf_len`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L529) |
| Used when | kallsyms names text only (`KALLSYMS_ALL=n`). Both are static and never exported, and neither are their getters, so under `KALLSYMS=n` there is nothing to decode. |
| Architectures | x86_64 and aarch64, the two architectures with an instruction decoder. Elsewhere the getters cannot be decoded and both names decline. |
| Kernel versions | No release range: both objects and both getters exist on every kernel Pakunoda reads. |
| Pakunoda function | `code_anchored.recover_log_buf`, run by `symbol_synthesis.log_buf.LogBufStep` |

## What it is in the kernel

The printk code keeps a static text buffer,
[`__log_buf`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L527), of
`1 << CONFIG_LOG_BUF_SHIFT` bytes.
[`log_buf`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L528) starts out
pointing at it and
[`log_buf_len`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L529) holds
its size. When the `log_buf_len=` boot parameter asks for more,
[`setup_log_buf`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L1159)
allocates a larger buffer and rewrites both globals. The requested size first goes through
[`log_buf_len_update`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L1065),
which rounds it up with
[`roundup_pow_of_two`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L1073)
and caps it at
[`LOG_BUF_LEN_MAX`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L526).

Since 5.10 the buffer is the text half of the lockless printk ringbuffer. The static ringbuffer
[`printk_rb_static`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L541)
is built over `&__log_buf[0]`, and the record descriptors live in the ringbuffer, which
[`prb`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L546) points at.
So at v6.12 `log_buf` holds only message text: it is the
[`data`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk_ringbuffer.h#L69) of
the ringbuffer's
[`text_data_ring`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk_ringbuffer.h#L92).
Before 5.10, [`log_buf`](https://elixir.bootlin.com/linux/v5.9/source/kernel/printk/printk.c#L460)
held whole records, each a
[`struct printk_log`](https://elixir.bootlin.com/linux/v5.9/source/kernel/printk/printk.c#L368)
header followed by its text. Pakunoda recovers only the two addresses, so the change in what the
buffer holds does not affect this recovery.

Two tiny functions return the globals:
[`log_buf_addr_get`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L586)
returns `log_buf` and
[`log_buf_len_get`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L592)
returns `log_buf_len`. Both are text symbols, so `KALLSYMS_ALL=n` keeps their names.

## How Pakunoda finds it

!!! note "What decoding a function means here"
    Pakunoda reads a function's machine code out of the image and walks it one instruction at a
    time. It does not run the code. For each instruction it records the data address the
    instruction touches and how: a load, a store, or an address that is only built (x86 `lea`,
    arm64 `adrp`+`add`). The decoders are
    [`arch/decode_x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_x86_64.py)
    and
    [`arch/decode_aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_aarch64.py).
    A decode that does not reach the function's end reports itself incomplete, and an incomplete
    decode nominates nothing.

1. `LogBufStep` needs a symbol table that names the getters. With no table at all, both names
   are refused at once.
2. Pakunoda reads `log_buf_addr_get` and decodes it whole. Every load of exactly pointer width
   is a candidate for `log_buf`.
3. It reads `log_buf_len_get` and decodes it whole. Every load of exactly 4 bytes is a
   candidate for `log_buf_len`.
4. Each name needs exactly one candidate address.
5. The value at that address must fit the object. `log_buf` must hold a kernel virtual address.
   `log_buf_len` must hold a power of two from 4 KiB to 2 GiB (`is_log_buf_len`).

```mermaid
flowchart TD
    A{symbol table names the getters?} -->|no| X[both refused]
    A -->|yes| B[decode log_buf_addr_get / log_buf_len_get]
    B --> C{decode complete?}
    C -->|no| N[no candidate]
    C -->|yes| D[loads of pointer width / of 4 bytes]
    D --> E{exactly one address?}
    E -->|none| N
    E -->|several| M[ambiguous]
    E -->|one| F{value fits?}
    F -->|kernel pointer / power-of-two length| P[named]
    F -->|no| R[refused]
```

## Why the answer is unique

Each getter is one load and a return, so the selector sees one target. The selector keys on what
the instruction does (a load of a given width), not on its opcode or register, so one rule covers
both architectures. The address alone does not decide. What the address holds must also look like
the object: a kernel pointer for `log_buf`, and for `log_buf_len` a power of two inside the range
`CONFIG_LOG_BUF_SHIFT` (12 to 25) and `LOG_BUF_LEN_MAX` allow.

### When it declines

- `LOG_BUF_NO_SYMBOLS_WARNING`: there is no symbol table, so the getters cannot be located.
- "no candidate": the getter is not present (inlined, removed or renamed), its decode was
  incomplete, or it has no load of the expected width. The note names the getter and the cause.
- "ambiguous": the getter loads more than one address of that width; the addresses are listed.
- "does not hold a kernel pointer" (`log_buf`) or "does not hold a power-of-two length in
  [4 KiB, 2 GiB]" (`log_buf_len`): the one candidate failed its value check.

See [Kernel regimes](../../how-it-works/regimes.md) and the [symbol index](index.md).

## Source and tests

- [`symbol_synthesis/log_buf.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/log_buf.py)
- [`recovery/code_anchored.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py)
- [`arch/decode_x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_x86_64.py),
  [`arch/decode_aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_aarch64.py)
- Tests: [`recovery/test_code_anchored.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_code_anchored.py),
  [`test_data_symbols_static_recoveries.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_static_recoveries.py)
