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

The x86 special-mapping descriptor for the `[vdso]` area. Pakunoda does not recover it for its
own sake. It names it because, in the measured x86_64 builds, it is the next object after
`sys_call_table`. Volatility 3's `linux.check_syscall` sizes that table by the distance to the
next symbol (`core/vol3_contract.py`). When the object after a synthesized table is not
`vdso_mapping`, Pakunoda publishes its own marker, `__pakunoda_sys_call_table_end`, at the
table's end instead.

## At a glance

| | |
|---|---|
| Kernel object | `static const struct vm_special_mapping vdso_mapping` defined in [`vdso_mapping`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/vdso/vma.c#L211) |
| Used when | `sys_call_table` was synthesized (kallsyms did not name it) and no symbol already marks its end |
| Architectures | x86_64. The step itself is architecture-neutral. Of Pakunoda's architectures, only x86 defines `vdso_mapping`. On aarch64 the measured neighbour is a string, so the step publishes the marker there |
| Kernel versions | where the table length can be measured: the `sys_call_table` [never-assigned](../../reference/glossary.md#never-assigned-slot) layouts, x86_64 from 5.4 |
| Pakunoda function | `sys_call_table_end.recover_sys_call_table_end`, driven by `table_end.TableEndStep` |

## What it is in the kernel

[`vdso_mapping`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/vdso/vma.c#L211) is
a [`vm_special_mapping`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L1306)
whose [`name`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/vdso/vma.c#L212) is
`"[vdso]"`. Its neighbour
[`vvar_mapping`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/vdso/vma.c#L216) is
named `"[vvar]"`. Both are `static const`, so they live in read-only data, like
[`sys_call_table`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscall_64.c#L24).
The only member Pakunoda reads is
[`vm_special_mapping.name`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L1307),
at the offset BTF gives.

The kernel does not promise that `vdso_mapping` follows `sys_call_table`. That is a linker
placement Pakunoda measured: the tests record it one zero word after the table on 6.1 and two
on 6.8. Pakunoda therefore never assumes the neighbour. It checks the object it
finds by its `name` string, and falls back to the marker when the check fails.

## How Pakunoda finds it

`TableEndStep` runs last among the synthesis steps, so it sees the `sys_call_table` the earlier
[`function_tables`](sys_call_table.md) step published.

1. **Gate.** Run only when `sys_call_table` came from this synthesis. A kallsyms-named table
   belongs to a complete dump, and its profile must not change.
2. **Measure the length, NR.** `measure_table_length` reads text pointers from the base up to the
   first word that is not one. It accepts the length only when the table also passes the
   never-assigned slot tests for this release. The text range is `[_stext, _etext)` (or
   `[_text, _etext)`) when the symbol table names both ends. Otherwise it is the page-table
   [text extent](../../reference/glossary.md#text-extent).
3. **Stand down if already marked.** If any known symbol lies above the table's base and below
   `table + (NR + 4) × word`, the step adds nothing.
4. **[Cross-check](../../reference/glossary.md#cross-check) against code.** The decoded body of
   `do_syscall_64` (x86_64) or `el0_svc_common` (aarch64) must carry NR as an immediate. That
   immediate is a compare as wide as a pointer, a move, or an isolated narrower compare. This
   mirrors the bound
   [`NR_syscalls`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/common.c#L50).
   With no decoded body, NR stands on content alone.
5. **Look at the next object.** The first non-zero word within four words of `table + NR × word`
   is the next object. If BTF describes `vm_special_mapping` and that object's `name` points at
   `"[vdso]\0"`, it is published as `vdso_mapping`.
6. **Otherwise mark the end.** `__pakunoda_sys_call_table_end` is published at
   `table + NR × word`. It is not a kernel symbol, and its provenance record says so.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(synthesized sys_call_table) --> B(measure NR from content)
    B --> C{NR confirmed?}
    C -->|yes, end unmarked| E(first non-zero word within 4)
    E --> F{vdso name?}
    F -->|yes| V[vdso_mapping]
    F -->|no| M[__pakunoda_sys_call_table_end]
    C -->|no, or end already marked| X[refused]
```

`__syscall_meta__*` symbols are never emitted for this purpose. Volatility takes the smaller of
the two counts, and the genuine metadata truncate the table.

## Details

`vdso_mapping` is not found by decoding an instruction that names it. No code operand gives its
address. Its address is arithmetic: the table's base plus NR words plus padding. The decoded code
only confirms NR. The five steps below follow the chart and the numbered list. The constants link
to their rows in [Thresholds](../../reference/thresholds.md).

![The x86_64 sys_call_table as slots, numbered as at v6.8: never-assigned slots hold one stub N, and the table ends at NR. Two zero words follow, then vdso_mapping, whose name points at "[vdso]"](../../assets/diagrams/syscall-table-fingerprint.svg)

### The gate: a synthesized table, nothing marking its end

**What is read.** The symbol table and what the synthesis has published so far.

**The check.** [`_recover_sys_call_table_end_step`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/table_end.py#L142)
returns at once when there is no symbol table, or when the symbol table names `sys_call_table`. It
also returns when the synthesis did not publish the table. After NR is measured,
[`_marks_table_end`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/table_end.py#L94)
looks for any [link-frame](../../reference/glossary.md#link-frame) symbol `va` with
`table < va < table + (NR + 4) × word`. If there is one, the step adds nothing and refuses
`vdso_mapping` as *"not sought: … already marked by '…'"*.

**Why.** The step is [gap-only](../../reference/glossary.md#gap-only). A kallsyms-named table comes
with its neighbours named too, and that profile must not change. The upper bound is the same window
the next steps search, so a symbol just past it does not count.

**Pinned by.** [`test_data_symbols_r249.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_r249.py#L203):
`test_the_lowest_marking_symbol_is_named`, `test_a_marked_end_names_its_marker` and
`test_a_kallsyms_named_table_files_nothing`.

### Measuring NR from the table's content

**What is read.** The table's words from its base, up to 1024 of them. A word counts as a text
pointer when it lies in the text range: `[_stext, _etext)` (or `_text`) from the symbol table
([`_symbol_text_extent`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/table_end.py#L67)).
Without those symbols the range is the page-table text extent described on the
[`_etext`](_etext.md) page.

**The check.** [`measure_table_length`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sys_call_table_name_free.py#L526)
returns the index of the first word that is not a text pointer. It does so only when the table also
passes the never-assigned tests of a `sys_call_table` row for this release. Pakunoda takes the word
at the first slot of the row's longest pinned block as the stub, and the stub must return -38.
Every pinned slot must hold the stub, and the native-only slots must not. The length must lie above
the highest pinned slot, and at least 90 % of the other slots must be distinct.

These
are the tests the name-free route accepts a table by
([`_accepted_length`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sys_call_table_name_free.py#L490));
see [`sys_call_table`](sys_call_table.md#the-name-free-route-holes-instead-of-names). There is no
NR when the release is unknown or below the floor, or when the table cannot be read linearly. There
is none either when no row accepts the table, or when accepting rows disagree on the length.
Pakunoda then refuses the end with *"… the table's length was not measured from its content …"*.

**Why.** A syscall slot holds a text address, so the first word outside text ends the table. The
never-assigned tests make sure the run being measured is this table and not a neighbour. They also
explain why the step covers only x86_64 from 5.4 and aarch64 from 5.15: those are the rows' floors.

**Pinned by.** `TestMeasureTableLength` in
[`test_sys_call_table_end.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sys_call_table_end.py#L65),
including `test_a_base_off_by_one_slot_is_not_measured`.

### Cross-checking NR against code

**What is read.** The decoded body of the architecture's bound function, when the symbol table
names it. That is `do_syscall_64` on x86_64, and `el0_svc_common.constprop.0` or `el0_svc_common` on
aarch64 (`syscall_bound_functions` in
[`x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L201) and
[`aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/aarch64.py#L347)).
From each body only the plain immediates are used.

**The check.** [`nr_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sys_call_table_end.py#L125)
collects every compare immediate as wide as a pointer and every move immediate. It also collects
every narrower compare whose value has no other compare at value ± 1
([`_isolated_narrow_compares`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sys_call_table_end.py#L141)).

NR is confirmed when any decoded body holds it. When bodies decoded and none holds it, Pakunoda
[withholds](../../reference/glossary.md#withheld) the end
([`_code_disagreement`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sys_call_table_end.py#L102)).
The reason reads *"… no decoded bound-check body (…) carries a bound compare or move of that value …"*.
With no body (under `CONFIG_KALLSYMS=n` the function is not named), NR stands on content alone.

**Why these instructions.** On x86_64 the bound is
[`NR_syscalls`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/common.c#L50) in
[`do_syscall_x64`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/common.c#L42), which
is `__always_inline` into
[`do_syscall_64`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/common.c#L76), so the
compare sits in that body. The code and its tests record the measured shapes. The 6.1 and 6.8
builds pair a pointer-wide compare against NR with a 4-byte one against NR - 1. That is why the
check drops a narrow compare beside another one. The measured 6.11 and 6.12 builds use one 4-byte
`cmp` against NR.

On aarch64,
[`do_el0_svc`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/syscall.c#L149)
passes [`__NR_syscalls`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/syscall.c#L151)
to [`el0_svc_common`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/syscall.c#L73)
as an argument, so it appears as a `mov`. A code immediate is never trusted alone: a body that
receives NR in a register holds none.

**Worked example** (from the test's measured 6.8 layout). Content gives NR = 462. `do_syscall_64`
holds an 8-byte `cmp` with 462 (`0x1ce`) and a 4-byte one with 461. The 461 compare is adjoined by
the 462 one, so it is dropped; 462 is a candidate and NR is confirmed. Had the body held 451 and
450, the end would be withheld with candidate list `0x1c3`.

**Pinned by.** `TestLength`, `TestSyscallBoundFunctions` and `TestNrCandidates` in
[`test_sys_call_table_end.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sys_call_table_end.py#L218).

### The next object

**What is read.** Up to four words from `table + NR × word`.

**The check.** [`_next_object`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sys_call_table_end.py#L158)
returns the address of the first non-zero word among the
[`MAX_PADDING_WORDS`](../../reference/thresholds.md#sys-call-table-padding-words) = 4 words. An
unreadable word, or four zero words, gives no object.

**Why four.** A heuristic bound, not calibrated. The tests carry the measured layouts: one zero
word after the table on 6.1 and two on 6.8. The 6.8 object starts at the third word, so fewer than
three would miss it and publish the marker instead. More would let a later object stand in for the end.

**Pinned by.** `test_one_padding_word_as_on_61`, `test_padding_beyond_four_words_gets_the_marker`
and `test_an_unreadable_tail_gets_the_marker` in
[`test_sys_call_table_end.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sys_call_table_end.py#L169).

### Naming it `vdso_mapping`, or placing the marker

**What is read.** The BTF offset of
[`vm_special_mapping.name`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L1307),
the pointer at that offset in the next object, and seven bytes where it points.

**The check.** [`_vdso_mapping_at`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sys_call_table_end.py#L170)
accepts the object when BTF describes the member, the pointer is non-zero, and the bytes read
exactly `"[vdso]\0"` (`VDSO_NAME`). Then `vdso_mapping` is published at the object's address.
Otherwise `__pakunoda_sys_call_table_end` is published at `table + NR × word`, and its provenance
record says it is a Pakunoda marker, not a kernel symbol. Both addresses are
[de-shifted](../../reference/glossary.md#de-shift) to the
[link frame](../../reference/glossary.md#link-frame) first.

**Why this test.** The kernel initialises the object's
[`name`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/vdso/vma.c#L212) to
`"[vdso]"`, while its neighbour
[`vvar_mapping`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/vdso/vma.c#L216) is
`"[vvar]"`. The NUL is part of the compare, so a longer name cannot match. Of Pakunoda's
architectures, only x86 defines this object, so aarch64 gets the marker.

**What Volatility then reads.** `linux.check_syscall` sizes the table by the next symbol above it
([`_get_table_size_next_symbol`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/plugins/linux/malware/check_syscall.py#L41)).
It takes the smaller positive value of that size and the `__syscall_meta__*` count
([`_get_table_info_other`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/plugins/linux/malware/check_syscall.py#L77)).
Pakunoda emits no `__syscall_meta__*`, so the next symbol decides. See
[`sys_call_table`](sys_call_table.md#where-the-table-ends-and-how-volatility-sizes-it).

**Worked example** (from the measured 6.8 layout in the test). The table is at
`0xffffffff824002c0` and NR is 462, so the end is `0xffffffff82401130`. That word and the next are
zero. The word at `0xffffffff82401140` is non-zero; it is the `name` pointer, which reads
`"[vdso]\0"`. So `vdso_mapping` is `0xffffffff82401140`, which is `table + 464 × 8`, and Volatility
reads 464 rows, two of them zero. With the marker instead it would read exactly 462.

**Pinned by.** `TestBoundary` in
[`test_sys_call_table_end.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sys_call_table_end.py#L169):
`test_x86_68_names_vdso_mapping_after_two_zero_words`, `test_vvar_mapping_is_not_vdso_and_gets_the_marker`,
`test_arm_unnamed_string_gets_the_marker_at_nr`, `test_without_btf_the_marker_is_published` and
`test_a_dangling_name_pointer_gets_the_marker`.

## Why the answer is unique

There is one candidate address, so uniqueness comes from the length. NR is the table's
content-measured length, accepted by the never-assigned tests the name-free route uses. When a
syscall entry body decodes, its bound immediate must agree. The object at the end is then
identified by its own contents: a `vm_special_mapping` whose `name` is the string `"[vdso]"`.
`vvar_mapping` fails that test because its name is `"[vvar]"`.

### When it declines

- The content walk measured no length: *"The end of 'sys_call_table' was not recovered: the
  table's length was not measured from its content, and no code immediate is trusted alone."*
- A bound body decoded and none carries NR: *"The end of 'sys_call_table' was withheld: its
  content gives … entries, but no decoded bound-check body (…) carries a bound compare or move of
  that value …"*.
- Another symbol already marks the end: *"'vdso_mapping' was not sought: the end of the
  synthesized sys_call_table is already marked by '…'"*.
- The marker was published instead: *"'vdso_mapping' withheld: the object after the synthesized
  sys_call_table is not a vm_special_mapping named "[vdso]""*. This happens without BTF, or when
  BTF lacks `vm_special_mapping`. It also happens when the next object lies more than four words
  on, or when the tail is unreadable. A dangling name pointer has the same result, and so does a
  name that reads another string, such as `"[vvar]"`.

Nothing is filed for `vdso_mapping` when either table already holds the name. See
[regimes](../../how-it-works/regimes.md) for when the synthesis runs, and the
[symbol index](index.md) for the other recovered names.

## Source and tests

- [`recovery/sys_call_table_end.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sys_call_table_end.py)
- [`symbol_synthesis/table_end.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/table_end.py)
- [`recovery/sys_call_table_name_free.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sys_call_table_name_free.py)
- [`test_sys_call_table_end.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sys_call_table_end.py)
- [`test_data_symbols_r249.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_r249.py)
- [`test_r242_wiring.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r242_wiring.py)
