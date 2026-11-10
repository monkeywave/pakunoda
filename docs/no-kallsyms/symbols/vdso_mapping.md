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
own sake. It names it because it is the object that follows a synthesized `sys_call_table`, and
Volatility 3's `linux.check_syscall` sizes that table by the distance to the next symbol
(`core/vol3_contract.py`). When the object after the table is not `vdso_mapping`, Pakunoda
publishes its own marker, `__pakunoda_sys_call_table_end`, at the same place instead.

## At a glance

| | |
|---|---|
| Kernel object | `static const struct vm_special_mapping vdso_mapping` defined in [`vdso_mapping`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/vdso/vma.c#L211) |
| Used when | `sys_call_table` was synthesized (kallsyms did not name it) and no symbol already marks its end |
| Architectures | x86_64. aarch64 always gets the marker, because the next object there is an unnamed string |
| Kernel versions | where the table length can be measured: the `sys_call_table` never-assigned layouts, x86_64 from 5.4 |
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
placement Pakunoda measured: the module docstring records it one or two zero words after the
table on 6.1 and 6.8. Pakunoda therefore never assumes the neighbour. It checks the object it
finds by its `name` string, and falls back to the marker when the check fails.

## How Pakunoda finds it

`TableEndStep` runs last among the synthesis steps, so it sees the `sys_call_table` the earlier
[`function_tables`](sys_call_table.md) step published.

1. **Gate.** Run only when `sys_call_table` came from this synthesis. A kallsyms-named table
   belongs to a complete dump, and its profile must not change.
2. **Measure the length, NR.** `measure_table_length` reads text pointers from the base up to the
   first word that is not one, and accepts the length only when the table also passes the
   never-assigned slot tests for this release. The text extent is `[_stext, _etext)` when the
   table names both, or the page-table text extent otherwise.
3. **Stand down if already marked.** If any published symbol lies inside the table's end window,
   up to four words past `table + NR × word`, nothing is added.
4. **Cross-check against code.** For x86_64 the decoded body of `do_syscall_64`, for aarch64
   `el0_svc_common`, must carry NR as an immediate: a compare as wide as a pointer, a move, or an
   isolated narrower compare. This mirrors the bound
   [`NR_syscalls`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/common.c#L50).
   With no decoded body, NR stands on content alone.
5. **Look at the next object.** The first non-zero word within four words of `table + NR × word`
   is the next object. If BTF describes `vm_special_mapping` and that object's `name` points at
   `"[vdso]\0"`, it is published as `vdso_mapping`.
6. **Otherwise mark the end.** `__pakunoda_sys_call_table_end` is published at
   `table + NR × word`. It is not a kernel symbol, and its provenance record says so.

```mermaid
flowchart TD
    A{sys_call_table synthesized here?} -->|no| X[nothing to do]
    A -->|yes| B{length NR measured from content?}
    B -->|no| Y[refused]
    B -->|yes| C{a symbol already ends the table?}
    C -->|yes| Z[vdso_mapping not sought]
    C -->|no| D{decoded bound body disagrees with NR?}
    D -->|yes| Y
    D -->|no| E[first non-zero word after table + NR words]
    E --> F{BTF name pointer reads the vdso name?}
    F -->|yes| V[vdso_mapping]
    F -->|no| M[__pakunoda_sys_call_table_end]
```

`__syscall_meta__*` symbols are never emitted for this purpose. Volatility takes the smaller of
the two counts, and the genuine metadata truncate the table.

## Why the answer is unique

There is one candidate address, so uniqueness comes from the length. NR is the table's
content-measured length, accepted by the same never-assigned tests that found the table. When a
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
  sys_call_table is not a vm_special_mapping named "[vdso]""*. This happens without BTF, when BTF
  lacks `vm_special_mapping`, when the next object lies more than four words on, when the tail is
  unreadable, or when the name pointer dangles.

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
