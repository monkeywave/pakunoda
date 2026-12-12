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
| Used when | kallsyms holds only text symbols and, from v6.10, the `__start_`/`__stop_` section markers (`KALLSYMS_ALL=n`). Both are static and never exported, and neither are their getters, so under `KALLSYMS=n` there is nothing to decode. The step runs in the symbol synthesis, so it needs BTF, or the research table under `--research`. |
| Architectures | x86_64 and aarch64, the two architectures with an instruction decoder. Elsewhere the getters cannot be decoded and both names decline. |
| Kernel versions | Both objects exist on every release. The getters exist from v3.17 ([`log_buf_addr_get`](https://elixir.bootlin.com/linux/v3.17/source/kernel/printk/printk.c#L276)), so before v3.17 the step has no code to decode. |
| Pakunoda function | `code_anchored.recover_log_buf`, run by `symbol_synthesis.log_buf.LogBufStep` |

## What it is in the kernel

The printk code keeps a static text buffer,
[`__log_buf`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L527), of
`1 << CONFIG_LOG_BUF_SHIFT` bytes.
[`log_buf`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L528) starts out
pointing at it and
[`log_buf_len`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L529) holds
its size. When the `log_buf_len=` boot parameter or a large number of possible CPUs
([`log_buf_add_cpu`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L1097))
asks for more,
[`setup_log_buf`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L1159)
allocates a larger buffer and rewrites both globals. The requested size first goes through
[`log_buf_len_update`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L1065),
which caps it at
[`LOG_BUF_LEN_MAX`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L526)
and rounds it up with
[`roundup_pow_of_two`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L1073).

Since 5.10 the buffer is the text half of the lockless printk ringbuffer. The static ringbuffer
[`printk_rb_static`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L541)
is built over `&__log_buf[0]`, and the record descriptors live in the ringbuffer, which
[`prb`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L546) points at.
So at v6.12 `log_buf` holds no record headers: it is the
[`data`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk_ringbuffer.h#L69) of
the ringbuffer's
[`text_data_ring`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk_ringbuffer.h#L92).
Each block in that ring is a descriptor id followed by the message text
([`prb_data_block`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk_ringbuffer.c#L350)).
From 3.5 to 5.9, [`log_buf`](https://elixir.bootlin.com/linux/v5.9/source/kernel/printk/printk.c#L460)
held whole records, each a
[`struct printk_log`](https://elixir.bootlin.com/linux/v5.9/source/kernel/printk/printk.c#L368)
header followed by its text and its dictionary. Before 3.11 the header was
[`struct log`](https://elixir.bootlin.com/linux/v3.10/source/kernel/printk.c#L203).
Pakunoda recovers only the two addresses, so the change in what the buffer holds does not affect
this recovery.

Two tiny functions return the globals:
[`log_buf_addr_get`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L586)
returns `log_buf` and
[`log_buf_len_get`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L592)
returns `log_buf_len`. Both are text symbols, so `KALLSYMS_ALL=n` keeps their names.

## How Pakunoda finds it

!!! note "What decoding a function means here"
    Pakunoda reads a function's machine code out of the image and walks it one instruction at a
    time. It does not run the code. For each instruction it records the data address that the
    instruction touches, and the kind of access. The kind is a load, a store, or an address that is
    only built (x86 `lea` or `mov r64, imm32`, arm64 `adrp`+`add`). The decoders are
    [`arch/decode_x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_x86_64.py)
    and
    [`arch/decode_aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_aarch64.py).
    A decode that does not reach the function's end reports itself incomplete, and an incomplete
    decode [nominates](../../reference/glossary.md#nomination) nothing.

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
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(read the getter by name) -->|read| B(decode it whole)
    B -->|complete| C(loads of one width)
    C --> D{one address?}
    D -->|yes| E{value fits?}
    E -->|yes| P[named, de-shifted]
    A -->|no table or no getter| X[refused]
    B -->|incomplete| X
    D -->|0 or 2+| X
    E -->|no| X
```

## Details

The four steps below follow the chart, and each runs once per name: `log_buf` from
`log_buf_addr_get`, `log_buf_len` from `log_buf_len_get`. The decode itself is the shared
[code-anchored](../../reference/glossary.md#code-anchored) step that [`modules`](modules.md#details) describes (a function body read by
name, decoded, and its data references offered as
[nominations](../../reference/glossary.md#nomination)). What follows is what is specific to
the two printk names. Constants link to their rows in [Thresholds](../../reference/thresholds.md).

### Reading the getter by name

**What is read.** The first
[`_FUNCTION_READ_LIMIT`](../../reference/thresholds.md#function-read-limit) bytes (512) at the
getter's runtime address, which is the symbol table's
[link-frame](../../reference/glossary.md#link-frame) address moved by the
[slide](../../reference/glossary.md#slide)
([`_function_reader`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/code_reads.py#L31)). The getters are
[`log_buf_addr_get`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L586)
and [`log_buf_len_get`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L592).
Each is one `return` of one global, so the compiled body holds one load before its return.

**The check.** [`_recover_log_buf_step`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/log_buf.py#L29) refuses both
names with `LOG_BUF_NO_SYMBOLS_WARNING` when the run has no symbol table at all. When a table
exists but lacks a getter, the read returns nothing and the name is refused with
*"no candidate: log_buf_addr_get: not present"*. The reader never looks up a name it is meant to
derive, so it cannot read `log_buf` itself out of the table.

**Why this value.** 512 bytes is the read length that every code-anchored decoder shares when it
reads a fixed span from a function's start. The code's comment states that it covers an inlined
`lookup_mountpoint` in `get_mountpoint`, and the getters are a few bytes long. Too small a read would cut a body before its return, and the decode would report
itself incomplete. Too large a read only costs bytes, because the decode stops at the return.

**Pinned by.** [`TestLogBufIsWired`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_static_recoveries.py#L303)
(`test_getters_are_decoded_through_the_symbol_table`,
`test_the_text_reader_never_consults_a_completion_target`,
`test_without_a_symbol_table_both_say_why`).

### Decoding it whole

**What is read.** The getter's bytes, through the architecture's decoder
(`ArchDefinition.decode_data_references`). Only x86_64 and aarch64 have one.

**The check.** [`_nominate_from`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L225) asks the decoder for the
body. It refuses a decode that did not reach the body's end as
*"incomplete decode (<stop reason>)"*. The next step counts loads, and a count over part of a
body is not reliable. On an architecture without a decoder every body is incomplete, so the step
refuses both names there.

**Why this value.** No threshold is involved. The rule is all or nothing.

**Pinned by.** [`test_code_anchored.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_code_anchored.py#L81)
(`test_x86_log_buf_and_len_from_real_getters`, `test_arm64_log_buf_from_real_getter`).

### One load of the right width

**What is read.** The decoded data references. The selector
[`loads_of_width`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L240) keeps every reference that is a LOAD of
exactly the given width and returns its distinct targets. The width is the pointer size for
`log_buf` (8 bytes on x86_64 and aarch64) and 4 bytes for `log_buf_len`
([`_log_buf_checks`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L367)).

**The check.** [`_decide_unique`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L397) needs exactly one target.
None gives *"no candidate: …"* with the getter's note; two or more give *"ambiguous: "* and the
addresses. The selector keys on what the instruction does, not on its encoding. An x86
RIP-relative `mov`, a `lea` followed by a load through the register, and an arm64 `adrp`+`ldr`
all reduce to the same LOAD reference.

**Why these widths.** They are the declared types:
[`log_buf`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L528) is a
`char *` and [`log_buf_len`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L529)
is a `u32`. Both declarations are the same before 5.10
([`log_buf`](https://elixir.bootlin.com/linux/v5.9/source/kernel/printk/printk.c#L460),
[`log_buf_len`](https://elixir.bootlin.com/linux/v5.9/source/kernel/printk/printk.c#L461)), back
to v3.17 ([`log_buf`](https://elixir.bootlin.com/linux/v3.17/source/kernel/printk/printk.c#L272),
[`log_buf_len`](https://elixir.bootlin.com/linux/v3.17/source/kernel/printk/printk.c#L273)).
The width filter also keeps the two recipes apart: the 4-byte load of `log_buf_len` can never be
taken for `log_buf`.

![The two x86_64 getters: an 8-byte RIP-relative load in log_buf_addr_get resolving to log_buf, and a 4-byte load in log_buf_len_get resolving to log_buf_len, eight bytes below it](../../assets/diagrams/log-buf-getters.svg)

**Worked example** (real bytes from a 6.1 x86_64 image, recorded in
[`test_code_anchored.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_code_anchored.py#L31)).
`log_buf_addr_get` at `0xffffffffb74cfe50` is `48 8b 05 91 77 c6 01 c3`:
`mov rax, [rip+0x1c67791]; ret`. The next instruction starts at `0xffffffffb74cfe57`, so the
load target is `0xffffffffb74cfe57 + 0x1c67791 = 0xffffffffb91375e8`. `log_buf_len_get` at
`0xffffffffb74cfe60` is `8b 05 7a 77 c6 01 c3`: a 4-byte load of
`0xffffffffb74cfe66 + 0x1c6777a = 0xffffffffb91375e0`. Each body has one load, so each name has
one candidate.

**Pinned by.** `test_two_loads_are_ambiguous`, `test_lea_then_register_load_is_the_same_semantics`
and `test_missing_functions_refuse_with_notes` in
[`test_code_anchored.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_code_anchored.py#L95).

### The value check

**What is read.** One word at the candidate address: a pointer for `log_buf`, a `u32` for
`log_buf_len`. The buffer the pointer leads to is not read. Pakunoda does not parse printk
records, so the change of buffer format in 5.10 (described above) does not enter the check.

**The check.** `log_buf` must hold a kernel virtual address
(`holds_kernel_pointer`, `ArchDefinition.is_kernel_va`). `log_buf_len` must pass
[`is_log_buf_len`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L333): a power of two with
[`_LOG_BUF_LEN_MIN`](../../reference/thresholds.md#log-buf-len-min) ≤ value ≤
[`_LOG_BUF_LEN_MAX`](../../reference/thresholds.md#log-buf-len-max), that is 4 KiB to 2 GiB.
A failure refuses the name with *"0x… does not hold a kernel pointer"* or *"0x… does not hold a
power-of-two length in [4 KiB, 2 GiB]"*. The step decides the two names independently: it can
publish one and refuse the other, and it never compares the pointer with the length.

**Why these values.** Both bounds are kernel facts. The static buffer is
[`__LOG_BUF_LEN`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L525),
`1 << CONFIG_LOG_BUF_SHIFT`, and
[`LOG_BUF_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/init/Kconfig#L737) has
[`range 12 25`](https://elixir.bootlin.com/linux/v6.12/source/init/Kconfig#L739), so the smallest
buffer is 4 KiB. `log_buf_len_update` caps each requested size, from the boot parameter or the
CPU count, at [`LOG_BUF_LEN_MAX`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L526),
`1 << 31`, and then rounds it up with
[`roundup_pow_of_two`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L1073).
Every legal value is therefore a power of two in that range.

**Worked example** (values from the same test). The word at `0xffffffffb91375e8` reads
`0xffff888000100000`, a [direct-map](../../reference/glossary.md#direct-map) address, so `log_buf` is published. The `u32` at
`0xffffffffb91375e0` reads `0x40000` = 2^18 = 256 KiB, so `log_buf_len` is published. A length
of `0x30000` is not a power of two and is refused. Both addresses are
[de-shifted](../../reference/glossary.md#de-shift) before publication.

**Where VMCOREINFO fits.** Before 5.10 the kernel's VMCOREINFO note states
[`SYMBOL(log_buf)`](https://elixir.bootlin.com/linux/v5.9/source/kernel/printk/printk.c#L1083) and
[`SYMBOL(log_buf_len)`](https://elixir.bootlin.com/linux/v5.9/source/kernel/printk/printk.c#L1084).
Pakunoda adopts the note's `SYMBOL()` names as a gap-filling name source
([VMCOREINFO](../../how-it-works/vmcoreinfo.md)). On such a kernel the names usually arrive
before this step runs, and the step only fills [gaps](../index.md#gap-fill-only). From 5.10 the
note names [`prb`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L1005)
instead and neither of these two, so it cannot fill them.

**Pinned by.** `test_log_buf_not_holding_a_kernel_pointer_is_refused`,
`test_log_buf_len_not_power_of_two_is_refused` and the parametrised `test_is_log_buf_len`
(4 KiB and 2 GiB accepted, 2 KiB, 4 GiB, 0 and `0x3000` refused) in
[`test_code_anchored.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_code_anchored.py#L115).

## Why the answer is unique

Each getter holds one load before its return, so the selector sees one target. The selector keys
on what the instruction does, a load of a given width, and not on its opcode or register. So one
rule covers both architectures. The address alone does not decide. What the address holds must
also look like the object. That is a kernel pointer for `log_buf`, and for `log_buf_len` a power
of two that `CONFIG_LOG_BUF_SHIFT` (12 to 25) and `LOG_BUF_LEN_MAX` allow.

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
