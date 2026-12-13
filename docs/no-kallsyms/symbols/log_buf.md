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

The pointer `log_buf` identifies the kernel log's text buffer. The kernel stores its size in
bytes in `log_buf_len`. Pakunoda's Volatility contract lists both symbols for `linux.kmsg`
(`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `static char *log_buf` and `static u32 log_buf_len`, defined in [`log_buf`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L528) and [`log_buf_len`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L529) |
| Used when | With `KALLSYMS_ALL=n`, kallsyms retains text symbols and, from v6.10, the `__start_` and `__stop_` section markers. The two variables are static. The kernel exports neither the variables nor their getters, so with `KALLSYMS=n` the step cannot locate the code to decode. Symbol synthesis requires BTF or the research table that `--research` provides. |
| Architectures | x86_64 and aarch64. Pakunoda has no instruction decoder for the other architectures and cannot recover either address there by this method. |
| Kernel versions | Both variables exist on all releases. The getters first appeared in v3.17 (see [`log_buf_addr_get`](https://elixir.bootlin.com/linux/v3.17/source/kernel/printk/printk.c#L276)). Earlier releases lack the code this step needs. |
| Pakunoda function | `symbol_synthesis.log_buf.LogBufStep` calls `code_anchored.recover_log_buf`. |

## What it is in the kernel

Initially,
[`log_buf`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L528) points to
the static buffer
[`__log_buf`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L527), and
[`log_buf_len`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L529) holds
the buffer size of `1 << CONFIG_LOG_BUF_SHIFT` bytes. The `log_buf_len=` boot parameter or a
large number of possible CPUs
([`log_buf_add_cpu`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L1097))
can increase this size.

First,
[`log_buf_len_update`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L1065)
limits the requested size to
[`LOG_BUF_LEN_MAX`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L526)
and rounds it up to a power of two with
[`roundup_pow_of_two`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L1073).
If the kernel needs more space,
[`setup_log_buf`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L1159)
allocates a larger buffer and updates both variables.

Since v5.10, the buffer has held the text of the lockless `printk` ring buffer. The static ring
buffer
[`printk_rb_static`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L541)
uses `&__log_buf[0]` for the text. The pointer
[`prb`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L546) identifies
the active ring buffer, which stores the record descriptors separately.

In v6.12, `log_buf` and the
[`data`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk_ringbuffer.h#L69)
field of
[`text_data_ring`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk_ringbuffer.h#L92)
point to the same buffer. Each block contains a descriptor ID followed by the message text
([`prb_data_block`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk_ringbuffer.c#L350)).
There is no record header in the text buffer.

From v3.5 to v5.9,
[`log_buf`](https://elixir.bootlin.com/linux/v5.9/source/kernel/printk/printk.c#L460) held
complete records. Each record consisted of a header, the message text and its dictionary. The
header type was
[`struct log`](https://elixir.bootlin.com/linux/v3.10/source/kernel/printk.c#L203) before v3.11
and
[`struct printk_log`](https://elixir.bootlin.com/linux/v5.9/source/kernel/printk/printk.c#L368)
thereafter. These changes have no effect on the recovery of the two symbol addresses.

The function
[`log_buf_addr_get`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L586)
returns `log_buf`, whereas
[`log_buf_len_get`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L592)
returns `log_buf_len`. Both functions are text symbols, so kallsyms retains their names with
`KALLSYMS_ALL=n`.

## How Pakunoda finds it

!!! note "What decoding a function means here"
    Pakunoda reads the machine code from the image and decodes one instruction at a time. It
    never executes the code. For each data reference, the decoder records the address and the
    type of access. An instruction can load a value, store one or compute an address, e.g. with
    `lea` or `mov r64, imm32` on x86 or an `adrp` and `add` pair on arm64. See
    [`arch/decode_x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_x86_64.py)
    and
    [`arch/decode_aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_aarch64.py).
    If the decoder stops before the end of the function, it reports an incomplete result and
    [nominates](../../reference/glossary.md#nomination) no address.

1. **Locate the getters.** The step `LogBufStep` looks up their names in the symbol table.
   Without a table, it stops for both symbols.
2. **Decode `log_buf_addr_get` in full.** Collect the target address of each load whose width
   equals the pointer size.
3. **Decode `log_buf_len_get` in full.** For this getter, collect only the targets of 4-byte
   loads.
4. **Count distinct addresses.** Each getter must yield exactly one.
5. **Check the value at each address.** The variable `log_buf` must contain a kernel virtual
   address. For `log_buf_len`, `is_log_buf_len` requires a power of two between 4 KiB and 2 GiB,
   inclusive.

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

The chart applies separately to each variable. We use `log_buf_addr_get` to recover `log_buf`
and `log_buf_len_get` to recover `log_buf_len`. The
[code-anchored](../../reference/glossary.md#code-anchored) method described for
[`modules`](modules.md#details) reads a function by name, decodes its instructions and uses the
resulting data references as [nominations](../../reference/glossary.md#nomination). Here we
examine the checks specific to `printk`. Each constant links to its entry in
[Thresholds](../../reference/thresholds.md).

### Reading the getter by name

**What is read.** To obtain the runtime address of a getter,
[`_function_reader`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/code_reads.py#L31)
adds the [slide](../../reference/glossary.md#slide) to its
[link-frame](../../reference/glossary.md#link-frame) address in the table. The reader requests
512 bytes ([`_FUNCTION_READ_LIMIT`](../../reference/thresholds.md#function-read-limit)) from
that address. In the kernel source,
[`log_buf_addr_get`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L586)
and
[`log_buf_len_get`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L592)
each contain a single `return` statement. A compiled getter typically loads one value before it
returns.

**The check.** Without a symbol table,
[`_recover_log_buf_step`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/log_buf.py#L29)
reports `LOG_BUF_NO_SYMBOLS_WARNING` for both variables. If the table lacks one getter, the
reader returns no code for it. For example, a missing `log_buf_addr_get` gives *"no candidate:
log_buf_addr_get: not present"*. The reader excludes the names it has to recover. Thus, it
cannot obtain `log_buf` itself from the table.

**Why this value.** The decoders share a limit of 512 bytes for a fixed read from the start of a
function. According to the source comment, this suffices even for `get_mountpoint` with an
inlined `lookup_mountpoint`. The getters occupy only a few bytes.

If a read ends before the return, the decoder can report an incomplete function. Reading past
the return costs additional bytes, but the decoder stops at the return.

**Pinned by.** See `test_getters_are_decoded_through_the_symbol_table`,
`test_the_text_reader_never_consults_a_completion_target` and
`test_without_a_symbol_table_both_say_why` in
[`TestLogBufIsWired`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_static_recoveries.py#L303).

### Decoding it whole

**What is read.** The architecture's `ArchDefinition.decode_data_references` decodes the bytes
of the getter. Only x86_64 and aarch64 provide a decoder.

**The check.** The function
[`_nominate_from`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L225)
requires a complete body. If the decoder stops early, Pakunoda reports *"incomplete decode
(`<stop reason>`)"*. A partial result could omit a load and thus affect the count in the next
step. On an architecture without a decoder, every result is incomplete and neither symbol
qualifies.

**Why this value.** There is no threshold. Pakunoda must decode the entire getter.

**Pinned by.** See `test_x86_log_buf_and_len_from_real_getters` and
`test_arm64_log_buf_from_real_getter` in
[`test_code_anchored.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_code_anchored.py#L81).

### One distinct target for loads of the required width {#one-load-of-the-right-width}

**What is read.** From the decoded references,
[`loads_of_width`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L240)
selects each `LOAD` of the specified width and returns the distinct targets. Several loads from
the same address count once. For `log_buf`, the width is the pointer size, i.e. 8 bytes on
x86_64 and aarch64. For `log_buf_len`, it is 4 bytes (see
[`_log_buf_checks`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L367)).

**The check.** The function
[`_decide_unique`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L397)
requires one distinct target. With no target, it reports *"no candidate: …"* and gives the
reason for the getter. With two or more, it lists the addresses after *"ambiguous: "*.

Several instruction sequences can produce the same `LOAD` reference. Examples include a
RIP-relative `mov` on x86, a `lea` followed by a load through the register and an `adrp` and
`ldr` pair on arm64.

**Why these widths.** The declarations give the widths. The type of
[`log_buf`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L528) is
`char *` and that of
[`log_buf_len`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L529) is
`u32`. These types also occur before v5.10
([`log_buf`](https://elixir.bootlin.com/linux/v5.9/source/kernel/printk/printk.c#L460) and
[`log_buf_len`](https://elixir.bootlin.com/linux/v5.9/source/kernel/printk/printk.c#L461)), as
far back as v3.17
([`log_buf`](https://elixir.bootlin.com/linux/v3.17/source/kernel/printk/printk.c#L272) and
[`log_buf_len`](https://elixir.bootlin.com/linux/v3.17/source/kernel/printk/printk.c#L273)).
Thus, a 4-byte load of `log_buf_len` cannot qualify as a load of `log_buf` on either supported
architecture.

![The two x86_64 getters: an 8-byte RIP-relative load in log_buf_addr_get resolving to log_buf, and a 4-byte load in log_buf_len_get resolving to log_buf_len, eight bytes below it](../../assets/diagrams/log-buf-getters.svg)

**Worked example.** Consider the bytes of the two getters from a v6.1 x86_64 image in
[`test_code_anchored.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_code_anchored.py#L31).
At `0xffffffffb74cfe50`, `log_buf_addr_get` contains `48 8b 05 91 77 c6 01 c3`. These bytes
decode to `mov rax, [rip+0x1c67791]` followed by `ret`. The next instruction starts at
`0xffffffffb74cfe57`. Adding the displacement gives the target
`0xffffffffb74cfe57 + 0x1c67791 = 0xffffffffb91375e8`.

At `0xffffffffb74cfe60`, `log_buf_len_get` contains `8b 05 7a 77 c6 01 c3`. The 4-byte load
reads from `0xffffffffb74cfe66 + 0x1c6777a = 0xffffffffb91375e0`. Each getter has one load and
yields one candidate.

**Pinned by.** `test_two_loads_are_ambiguous`, `test_lea_then_register_load_is_the_same_semantics`
and `test_missing_functions_refuse_with_notes` in
[`test_code_anchored.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_code_anchored.py#L95).

### The value check

**What is read.** Pakunoda reads one word at the candidate address, a pointer for `log_buf` or a
`u32` for `log_buf_len`. This check reads neither the buffer itself nor the `printk` records it
contains. Consequently, the change in the buffer format in v5.10 has no effect on this check.

**The check.** For `log_buf`, `holds_kernel_pointer` calls `ArchDefinition.is_kernel_va` to
check that the value is a kernel virtual address. For `log_buf_len`,
[`is_log_buf_len`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L333)
accepts a power of two in the inclusive range from
[`_LOG_BUF_LEN_MIN`](../../reference/thresholds.md#log-buf-len-min) (4 KiB) to
[`_LOG_BUF_LEN_MAX`](../../reference/thresholds.md#log-buf-len-max) (2 GiB).

For an invalid pointer, the message is *"0x… does not hold a kernel pointer"*. An invalid length
gives *"0x… does not hold a power-of-two length in [4 KiB, 2 GiB]"*. Pakunoda checks the two
values independently and never compares the pointer with the length. If one check fails, it can
still publish the other address.

**Why these values.** In v6.12, the static buffer has
[`__LOG_BUF_LEN`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L525)
bytes, i.e. `1 << CONFIG_LOG_BUF_SHIFT`. The setting
[`LOG_BUF_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/init/Kconfig#L737) has the
constraint [`range 12 25`](https://elixir.bootlin.com/linux/v6.12/source/init/Kconfig#L739), so
the minimum is 4 KiB. If the boot parameter or the number of possible CPUs increases the
requested size, `log_buf_len_update` limits the request to
[`LOG_BUF_LEN_MAX`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L526)
(`1 << 31`) and calls
[`roundup_pow_of_two`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L1073).
Thus, the size remains a power of two and cannot exceed 2 GiB.

**Worked example.** In the same test, the word at `0xffffffffb91375e8` contains
`0xffff888000100000`. This is a [direct-map](../../reference/glossary.md#direct-map) address, so
`log_buf` passes the check. The `u32` at `0xffffffffb91375e0` contains `0x40000`, i.e. 2^18
bytes or 256 KiB. This value qualifies for `log_buf_len`. A value of `0x30000` would fail
because it is not a power of two. Pakunoda publishes both symbol addresses after they have been
[de-shifted](../../reference/glossary.md#de-shift).

**Where VMCOREINFO fits.** Before v5.10, the kernel included
[`SYMBOL(log_buf)`](https://elixir.bootlin.com/linux/v5.9/source/kernel/printk/printk.c#L1083)
and
[`SYMBOL(log_buf_len)`](https://elixir.bootlin.com/linux/v5.9/source/kernel/printk/printk.c#L1084)
in the VMCOREINFO note. Pakunoda uses the `SYMBOL()` entries in this note to supply missing
names (see [VMCOREINFO](../../how-it-works/vmcoreinfo.md)). Thus, on these kernels both
addresses are usually available before the step runs. The step fills only the remaining
[gaps](../index.md#gap-fill-only). From v5.10 onwards, the note gives
[`prb`](https://elixir.bootlin.com/linux/v6.12/source/kernel/printk/printk.c#L1005) and omits
both `log_buf` and `log_buf_len`.

**Pinned by.** See `test_log_buf_not_holding_a_kernel_pointer_is_refused`,
`test_log_buf_len_not_power_of_two_is_refused` and the parametrised `test_is_log_buf_len` in
[`test_code_anchored.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_code_anchored.py#L115).
The last test accepts 4 KiB and 2 GiB and rejects 2 KiB, 4 GiB, 0 and `0x3000`.

## Why the answer is unique

Each getter normally loads one value before it returns. The selector uses the width of the load,
so the same rule applies on both architectures regardless of the opcode or register.

A unique target alone is insufficient. Its contents must also agree with the declaration. For
`log_buf`, this means a kernel pointer. For `log_buf_len`, the value must be a power of two
within the limits derived from `CONFIG_LOG_BUF_SHIFT` (12 to 25) and `LOG_BUF_LEN_MAX`.

### When it declines

- `LOG_BUF_NO_SYMBOLS_WARNING` indicates that Pakunoda has no symbol table with which to locate
  the getters.
- The message "no candidate" identifies the getter and the cause. The compiler may have inlined
  or removed the getter, or its name may have changed. This message also appears if decoding is
  incomplete or no load has the required width.
- With "ambiguous", Pakunoda lists the distinct addresses that the getter loads from at the
  required width.
- If the only candidate fails the value check, the message is "does not hold a kernel pointer"
  for `log_buf` or "does not hold a power-of-two length in [4 KiB, 2 GiB]" for `log_buf_len`.

See [Kernel regimes](../../how-it-works/regimes.md) and the [symbol index](index.md).

## Source and tests

- [`symbol_synthesis/log_buf.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/log_buf.py)
- [`recovery/code_anchored.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py)
- [`arch/decode_x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_x86_64.py),
  [`arch/decode_aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_aarch64.py)
- Tests: [`recovery/test_code_anchored.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_code_anchored.py),
  [`test_data_symbols_static_recoveries.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_static_recoveries.py)
