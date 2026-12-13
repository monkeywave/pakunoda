---
kernel_ref: v6.12
regimes: [KALLSYMS_ALL=n, KALLSYMS=n]
arch: [x86_64]
technique: [code-anchored]
source:
  - src/pakunoda/recovery/sys_call_table_end.py
  - src/pakunoda/symbol_synthesis/table_end.py
  - src/pakunoda/recovery/sys_call_table_name_free.py
tests:
  - tests/unit/recovery/test_sys_call_table_end.py
  - tests/unit/test_data_symbols_r249.py
  - tests/unit/test_r242_wiring.py
---

# `vdso_mapping`

On x86, `vdso_mapping` describes the special mapping for the `[vdso]` area. In the x86_64 builds
examined here, it is the first object after `sys_call_table`. Its address helps Volatility 3
determine how many entries to read.

If disassembly gives no size, `linux.check_syscall` uses the distance to the next symbol as one
estimate (`core/vol3_contract.py`). When Pakunoda synthesises `sys_call_table` and cannot
identify the next object as `vdso_mapping`, it can mark the end of the table with
`__pakunoda_sys_call_table_end`.

## At a glance

| | |
|---|---|
| Kernel object | `static const struct vm_special_mapping vdso_mapping` defined in [`vdso_mapping`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/vdso/vma.c#L211) |
| Used when | Pakunoda synthesised `sys_call_table` and no existing symbol marks its end. |
| Architectures | x86_64. The check is independent of the architecture, but only x86 defines `vdso_mapping` among the architectures that Pakunoda supports. In the aarch64 layout examined here, a string follows the table and Pakunoda publishes the marker. |
| Kernel versions | On x86_64, the [never-assigned](../../reference/glossary.md#never-assigned-slot) layouts allow Pakunoda to measure the length of `sys_call_table` from v5.4 onwards. |
| Pakunoda function | `sys_call_table_end.recover_sys_call_table_end`, driven by `table_end.TableEndStep` |

## What it is in the kernel

The kernel defines
[`vdso_mapping`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/vdso/vma.c#L211)
as a
[`vm_special_mapping`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L1306)
with the [`name`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/vdso/vma.c#L212)
field set to `"[vdso]"`. Its neighbour
[`vvar_mapping`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/vdso/vma.c#L216)
has the name `"[vvar]"`. Both objects are `static const` and reside in read-only data alongside
[`sys_call_table`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscall_64.c#L24).
Pakunoda reads only
[`vm_special_mapping.name`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L1307),
using the offset from BTF.

The linker determines the order of these objects. The kernel provides no guarantee that
`vdso_mapping` follows `sys_call_table`. In the test layouts, one zero word separates them in
v6.1 and two in v6.8. Pakunoda therefore checks the `name` string of the object that follows the
table. If the check fails, it uses the marker.

## How Pakunoda finds it

The last synthesis step, `TableEndStep`, can use the address of `sys_call_table` that the
earlier [`function_tables`](sys_call_table.md) step recovered.

1. **Check the source of the address.** Proceed only if this run of symbol synthesis supplied
   `sys_call_table`. A table already named by kallsyms requires no change to the profile.
2. **Measure the number of entries, NR.** From the base of the table, `measure_table_length`
   counts pointers into kernel text up to the first word outside that range. The table must also
   pass the checks for never-assigned slots in this release. The text range is
   `[_stext, _etext)` or `[_text, _etext)` if the symbol table supplies the bounds. Otherwise,
   Pakunoda uses the [text extent](../../reference/glossary.md#text-extent) from the page
   tables.
3. **Look for an existing symbol.** If a symbol lies above the table base and below
   `table + (NR + 4) × word`, the step adds nothing.
4. **[Cross-check](../../reference/glossary.md#cross-check) the length against the code.** If
   Pakunoda decodes `do_syscall_64` on x86_64 or a variant of `el0_svc_common` on aarch64, at
   least one decoded function must contain NR as an immediate. A pointer-wide comparison, a move
   or an isolated narrower comparison can supply this value (see
   [`NR_syscalls`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/common.c#L50)).
   Without a decoded function, the table contents suffice.
5. **Identify the next object.** Starting at `table + NR × word`, inspect up to four words. The
   candidate starts at the first non-zero word. If BTF describes `vm_special_mapping.name` and
   the pointer there refers to `"[vdso]\0"`, publish `vdso_mapping` at the start of the
   candidate object.
6. **Mark the end if the object cannot be identified.** Publish `__pakunoda_sys_call_table_end`
   at `table + NR × word`. Its provenance identifies it as a marker added by Pakunoda.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(synthesised sys_call_table) --> B(measure NR from content)
    B --> C{NR confirmed?}
    C -->|yes, end unmarked| E(first non-zero word within 4)
    E --> F{vdso name?}
    F -->|yes| V[vdso_mapping]
    F -->|no| M[__pakunoda_sys_call_table_end]
    C -->|no, or end already marked| X[no new end symbol]
```

Pakunoda does not generate `__syscall_meta__*` symbols to indicate the length. When Volatility
uses the smaller of two positive counts, the number of genuine metadata symbols can make it stop
before the end of the table.

## Details

To locate the candidate, Pakunoda adds NR words and any intervening padding to the table base.
The code check can confirm the number of entries. It supplies no address for `vdso_mapping`.
Each constant links to its entry in [Thresholds](../../reference/thresholds.md).

![In the x86_64 v6.8 layout, never-assigned slots in sys_call_table contain the same stub N. Starting at slot NR, two zero words precede vdso_mapping. Its name pointer refers to "[vdso]".](../../assets/diagrams/syscall-table-fingerprint.svg)

### When a synthesised table needs an end symbol {#the-gate-a-synthesized-table-nothing-marking-its-end}

**What is read.** Pakunoda examines the input symbol table and the symbols already recovered
during synthesis.

**The check.** The function
[`_recover_sys_call_table_end_step`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/table_end.py#L142)
returns immediately if there is no input table or if that table already contains
`sys_call_table`. It also stops if synthesis did not supply the address.

After measuring NR, Pakunoda checks for a [link-frame](../../reference/glossary.md#link-frame)
address `va` that satisfies `table < va < table + (NR + 4) × word`
([`_marks_table_end`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/table_end.py#L94)).
If one or more symbols qualify, it identifies the one at the lowest address and publishes
nothing further. For a missing `vdso_mapping`, the reason is *"not sought: … already marked by
'…'"*.

**Why.** This step is [gap-only](../../reference/glossary.md#gap-only). It leaves a profile with
a table and neighbours already named by kallsyms unchanged. The upper limit is exclusive. A
symbol at `table + (NR + 4) × word` lies just beyond the four words that the next step examines.

**Pinned by.** See `test_the_lowest_marking_symbol_is_named`,
`test_a_marked_end_names_its_marker` and `test_a_kallsyms_named_table_files_nothing` in
[`test_data_symbols_r249.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_r249.py#L203).

### Measuring NR from the table's content

**What is read.** For the native table, Pakunoda requests 1024 words starting at the base. A
text pointer must lie in `[_stext, _etext)` or, if `_stext` is unavailable, `[_text, _etext)`
([`_symbol_text_extent`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/table_end.py#L67)).
If the symbol table supplies no valid range, Pakunoda uses the text extent derived from the page
tables (see [`_etext`](_etext.md)).

**The check.** The index of the first word outside the text range gives the candidate length.
The function
[`measure_table_length`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sys_call_table_name_free.py#L526)
accepts it only if the table also matches a never-assigned layout for this release. For each
applicable row, Pakunoda reads the first slot of the longest consecutive block of pinned slots.
The function at this address must return -38.

Every pinned slot must point to this stub. No native-only slot may contain its address. The
length must exceed the highest pinned index. After excluding all occurrences of the stub, the
number of distinct handler addresses must be at least 90 % of the remaining slot count.

The name-free search applies these same checks in
[`_accepted_length`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sys_call_table_name_free.py#L490)
(see [`sys_call_table`](sys_call_table.md#the-name-free-route-holes-instead-of-names)). The
length remains unknown if the release is missing or below all applicable version limits, the
1024 words cannot be read as a linear range, or no word within that range ends the table.

If no row accepts the candidate or the accepted lengths differ, Pakunoda also declines to mark
the end. The reason includes *"… the table's length was not measured from its content …"*.

**Why.** Each entry is a pointer into kernel text. The first word that does not point into text
marks the end of the run. To confirm that the run belongs to the intended table, Pakunoda checks
the never-assigned slots for the release. The x86_64 and aarch64 rows begin at v5.4 and v5.15,
respectively.

**Pinned by.** `TestMeasureTableLength` in
[`test_sys_call_table_end.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sys_call_table_end.py#L65),
including `test_a_base_off_by_one_slot_is_not_measured`.

### Cross-checking NR against code

**What is read.** When the symbol table names a function that checks the system call bound,
Pakunoda examines the immediate operands in its decoded body. The attribute
`syscall_bound_functions` lists `do_syscall_64` on x86_64 and `el0_svc_common.constprop.0` and
`el0_svc_common` on aarch64 (see
[`x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L201)
and
[`aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/aarch64.py#L347)).

**The check.** The function
[`nr_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sys_call_table_end.py#L125)
collects the immediate values of pointer-wide comparisons and moves of any width. For a narrower
comparison with value `v`,
[`_isolated_narrow_compares`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sys_call_table_end.py#L141)
also requires that no other comparison in that body use `v - 1` or `v + 1`.

One decoded function with NR among its candidates suffices to confirm the length. If at least
one function decodes but none supplies NR, Pakunoda
[withholds](../../reference/glossary.md#withheld) the end symbol
([`_code_disagreement`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sys_call_table_end.py#L102)).
The reason includes *"… no decoded bound-check body (…) carries a bound compare or move of that
value …"*.

If no body is available, the length measured from the table stands. This can occur with
`CONFIG_KALLSYMS=n` when the function name is unavailable.

**Why these instructions.** On x86_64,
[`do_syscall_x64`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/common.c#L42)
checks the system call number against
[`NR_syscalls`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/common.c#L50). As
the kernel marks this function `__always_inline`, the comparison appears in
[`do_syscall_64`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/common.c#L76).

In the v6.1 and v6.8 builds recorded in the tests, a pointer-wide comparison with NR accompanies
a 4-byte comparison with NR − 1. This explains why the check excludes a narrow comparison when
another comparison uses an adjacent value. The v6.11 and v6.12 builds use a single 4-byte `cmp`
with NR.

On aarch64,
[`do_el0_svc`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/syscall.c#L149)
passes
[`__NR_syscalls`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/syscall.c#L151)
to
[`el0_svc_common`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/syscall.c#L73)
as an argument. The compiler can emit a `mov` with NR as its immediate. A function that receives
NR in a register can lack this immediate altogether. In either case, the code alone cannot
establish the length.

**Worked example** (v6.8 layout recorded in the test). The table contains 462 entries. In
`do_syscall_64`, an 8-byte `cmp` uses 462 (`0x1ce`) and a 4-byte `cmp` uses 461. Since the
values differ by one, Pakunoda discards the narrower comparison. The remaining value, 462,
confirms NR.

With the corresponding pair 451 and 450, only `0x1c3` (451) would remain in the candidate list.
Pakunoda would withhold the end symbol.

**Pinned by.** `TestLength`, `TestSyscallBoundFunctions` and `TestNrCandidates` in
[`test_sys_call_table_end.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sys_call_table_end.py#L218).

### The next object

**What is read.** The search starts at `table + NR × word` and covers at most four words.

**The check.** The function
[`_next_object`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sys_call_table_end.py#L158)
examines the four words at indices NR through NR + 3
([`MAX_PADDING_WORDS`](../../reference/thresholds.md#sys-call-table-padding-words)). It returns
the address of the first non-zero word. If a read fails before the search finds one or all four
words are zero, the function returns no address.

**Why four.** This limit is an uncalibrated heuristic. In the v6.1 test layout, one zero word
follows the table. In v6.8, there are two. A search of fewer than three words would miss the
object in the second layout, so Pakunoda would publish its own marker. A longer search risks
selecting an unrelated object further away.

**Pinned by.** `test_one_padding_word_as_on_61`, `test_padding_beyond_four_words_gets_the_marker`
and `test_an_unreadable_tail_gets_the_marker` in
[`test_sys_call_table_end.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sys_call_table_end.py#L169).

### Identifying `vdso_mapping` or placing the marker {#naming-it-vdso_mapping-or-placing-the-marker}

**What is read.** BTF supplies the offset of
[`vm_special_mapping.name`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L1307).
Pakunoda reads the pointer at this offset in the candidate object and follows it to read seven
bytes.

**The check.** The function
[`_vdso_mapping_at`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sys_call_table_end.py#L170)
requires the BTF offset, a non-zero pointer and an exact match for `"[vdso]\0"` (`VDSO_NAME`).
On success, Pakunoda publishes `vdso_mapping` at the address of the object.

Otherwise, it places `__pakunoda_sys_call_table_end` at `table + NR × word`. The provenance
record states that Pakunoda added the marker and that it has no counterpart in the kernel. In
either case, the address is [de-shifted](../../reference/glossary.md#de-shift) to the
[link frame](../../reference/glossary.md#link-frame) before publication.

**Why this test.** The kernel sets the
[`name`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/vdso/vma.c#L212) of the
descriptor to `"[vdso]"`. The neighbouring
[`vvar_mapping`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/vdso/vma.c#L216)
has the name `"[vvar]"`. Including the terminating NUL in the comparison excludes longer names
that start with the same six characters. Only x86 defines this object among the supported
architectures. The aarch64 example therefore uses the marker.

**What Volatility then reads.** If the initial disassembly yields no size, `linux.check_syscall`
divides the distance from the table to the next symbol by the pointer size
([`_get_table_size_next_symbol`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/plugins/linux/malware/check_syscall.py#L41)).
It takes the smaller positive value of this estimate and the number of `__syscall_meta__*`
symbols
([`_get_table_info_other`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/plugins/linux/malware/check_syscall.py#L77)).
Pakunoda generates no such metadata symbols for this purpose. If the profile has none, the next
symbol determines the count. See
[`sys_call_table`](sys_call_table.md#where-the-table-ends-and-how-volatility-sizes-it).

**Worked example** (v6.8 layout recorded in the test). The table starts at `0xffffffff824002c0`.
With NR = 462 and 8-byte pointers, the first address after the last entry is
`0xffffffff82401130`. The word at this address and the next word are zero.

At `0xffffffff82401140`, the `name` pointer leads to `"[vdso]\0"`. Pakunoda therefore assigns
this address to `vdso_mapping`. Since the descriptor lies at `table + 464 × 8`, Volatility's
next-symbol calculation gives 464 rows, including two zero words. The marker at the exact end
would give 462.

**Pinned by.** See `TestBoundary` in
[`test_sys_call_table_end.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sys_call_table_end.py#L169),
in particular `test_x86_68_names_vdso_mapping_after_two_zero_words`,
`test_vvar_mapping_is_not_vdso_and_gets_the_marker`,
`test_arm_unnamed_string_gets_the_marker_at_nr`, `test_without_btf_the_marker_is_published` and
`test_a_dangling_name_pointer_gets_the_marker`.

## Why the answer is unique

The length determines where the search starts. Pakunoda accepts NR only after the table passes
the never-assigned slot checks and, if a bound function decodes, at least one such function
confirms NR.

Only the first non-zero word in the four-word range can identify a candidate. The `name` of the
`vm_special_mapping` there must be `"[vdso]"`. This check also distinguishes it from
`vvar_mapping`, whose name is `"[vvar]"`.

### When it declines

- If the table contents give no length, Pakunoda reports *"The end of 'sys_call_table' was not
  recovered: the table's length was not measured from its content, and no code immediate is
  trusted alone."*
- If Pakunoda decodes at least one bound function but none confirms NR, the reason is *"The end
  of 'sys_call_table' was withheld: its content gives … entries, but no decoded bound-check body
  (…) carries a bound compare or move of that value …"*.
- An existing symbol can already mark the end. In that case, the message is *"'vdso_mapping' was
  not sought: the end of the synthesized sys_call_table is already marked by '…'"*.
- When Pakunoda publishes the marker, it reports
  `'vdso_mapping' withheld: the object after the synthesized sys_call_table is not a vm_special_mapping named "[vdso]"`.
  This can occur if BTF is missing or lacks `vm_special_mapping.name`, the first four words are
  zero or a read fails. A dangling pointer and a different name, such as `"[vvar]"`, have the
  same effect.

If either the input table or the synthesised symbols already contain `vdso_mapping`, Pakunoda
records no refusal for it. See [regimes](../../how-it-works/regimes.md) for the conditions under
which synthesis runs. The [symbol index](index.md) lists the other symbols.

## Source and tests

- [`recovery/sys_call_table_end.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sys_call_table_end.py)
- [`symbol_synthesis/table_end.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/table_end.py)
- [`recovery/sys_call_table_name_free.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sys_call_table_name_free.py)
- [`test_sys_call_table_end.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sys_call_table_end.py)
- [`test_data_symbols_r249.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_r249.py)
- [`test_r242_wiring.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r242_wiring.py)
