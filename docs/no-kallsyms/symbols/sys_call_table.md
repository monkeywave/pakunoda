---
kernel_ref: v6.12
regimes: [KALLSYMS_ALL=n, KALLSYMS=n]
arch: [x86_64, aarch64]
technique: [fingerprint]
source:
  - src/pakunoda/recovery/fingerprints.py
  - src/pakunoda/recovery/sys_call_table_name_free.py
  - src/pakunoda/symbol_synthesis/function_tables.py
tests:
  - tests/unit/recovery/test_fingerprints.py
  - tests/unit/recovery/test_sys_call_table_name_free.py
  - tests/unit/recovery/test_sys_call_table_name_free_rows.py
  - tests/unit/recovery/test_sys_call_table_compat_rows.py
---

# `sys_call_table`, `ia32_sys_call_table`, `x32_sys_call_table`

The arrays of system-call handlers, indexed by system-call number. Volatility 3's
`linux.check_syscall` requires `sys_call_table` and reads `ia32_sys_call_table` when it exists
(`core/vol3_contract.py`). No Volatility plugin reads `x32_sys_call_table`; Pakunoda recovers it
for the profile's sake.

## At a glance

| | |
|---|---|
| Kernel object | `const sys_call_ptr_t sys_call_table[]` defined in [`sys_call_table`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscall_64.c#L24) (x86_64) and `const syscall_fn_t sys_call_table[__NR_syscalls]` in [`sys_call_table`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/sys.c#L60) (aarch64) |
| Used when | kallsyms does not name the table: it is data, so a `CONFIG_KALLSYMS_ALL=n` table drops it, and a `CONFIG_KALLSYMS=n` kernel has no table at all |
| Architectures | x86_64 and aarch64. The two compat tables are x86_64 only. x86_32 has no signature row |
| Kernel versions | the named route spans the 4.17 handler rename (`sys_read` and `__x64_sys_read` are both accepted). The name-free route has measured floors: x86_64 5.4, aarch64 5.15 |
| Pakunoda function | `fingerprints.recover_array_symbols`, `sys_call_table_name_free.with_name_free_tables` |

## What it is in the kernel

Each slot of the array holds the handler for one system-call number. The numbers are the
userspace ABI, so `read` is slot 0 on x86_64 and slot 63 on aarch64 for good. Numbers that were
never assigned, or were retired, point at the not-implemented stub. On x86_64 the table generator
fills every gap with
[`sys_ni_syscall`](https://elixir.bootlin.com/linux/v6.12/source/scripts/syscalltbl.sh#L65).
On aarch64 the initialiser first sets every slot to
[`__arm64_sys_ni_syscall`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/sys.c#L61)
and then overwrites the assigned ones. The stub ends in
[`sys_ni_syscall`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sys_ni.c#L20), which
returns `-ENOSYS`.

On x86_64 the array is no longer the dispatch path. Since mainline 6.9 the 64-bit entry path calls the switch
function [`x64_sys_call`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscall_64.c#L30),
and the kernel keeps `sys_call_table` only for the syscall tracer (the comment above its
definition says so). The same change replaced the compat *arrays* with functions. At v6.12 there
is no `ia32_sys_call_table` and no `x32_sys_call_table`, only
[`ia32_sys_call`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscall_32.c#L38)
and [`x32_sys_call`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscall_x32.c#L19).
The `sys_call_table` that `syscall_32.c` still defines at v6.12 is the native 32-bit x86 table, built
only under `CONFIG_X86_32`. The last release with the compat arrays is v6.8:
[`ia32_sys_call_table`](https://elixir.bootlin.com/linux/v6.8/source/arch/x86/entry/syscall_32.c#L23)
and [`x32_sys_call_table`](https://elixir.bootlin.com/linux/v6.8/source/arch/x86/entry/syscall_x32.c#L16).
The change (commit `1e3ad78334a6`) was also backported to the stable trees from 5.15.154, 6.1.85,
6.6.26 and 6.8.5; 5.10.y and 5.4.y lack it (checked at 5.10.240 and 5.4.294). So the release number alone does not tell
whether a kernel has the arrays.

On aarch64 the array is still the dispatch path:
[`el0_svc_common`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/syscall.c#L73)
receives it together with
[`__NR_syscalls`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/syscall.c#L151).

## How Pakunoda finds it

Two routes run inside the `function_tables` synthesis step. The step needs a symbol table; without
one it refuses every fingerprinted name.

**Named route (`recover_array_symbols`).** It needs the handler names, which a
`CONFIG_KALLSYMS_ALL=n` table keeps because they are text.

1. **Open the window.** The search covers the 32 MiB after `_etext` (`TABLE_SEARCH_SPAN`), cut at
   `_end` when that is known. Both ends must translate and lie exactly that far apart physically,
   so the window is one linear image.
2. **Resolve the rows.** Each row (`SYS_CALL_TABLE_X86_64`, `SYS_CALL_TABLE_AARCH64`) names twelve
   handlers at their ABI numbers, for example x86_64 `read`, `write`, `open`, `close` at 0 to 3.
   An entry whose handler this kernel does not export drops out. A row stays searchable with at
   least eight entries and one anchor.
3. **Find anchors.** The address of an anchor handler is searched for verbatim. More than 64 hits
   means the value is not rare, and that anchor is skipped.
4. **Score candidates.** A base is accepted when at least eight entries hold their handler's
   address at `index × pointer size`.
5. **Break an x32 tie.** On a `CONFIG_X86_X32` kernel the x32 table matches all twelve entries
   too. When several bases pass, the one whose native-only slots (13, 15, 16, 19, 20, 59, 101)
   all hold something other than `__x64_sys_ni_syscall` wins (`X86_64_NATIVE_ONLY_SLOTS`).

**Name-free route (`with_name_free_tables`).** It opens only when a required row's symbol is
still missing and a page-table text extent exists, which happens when `_etext` is unknown.

1. **Choose the slot layout.** The kernel release selects the measured never-assigned slots
   (`NEVER_ASSIGNED_SIGNATURES`). For x86_64 `sys_call_table` that is 103 slots on 5.4, plus 156
   from 5.10 and 212 from 6.8.
2. **Prefilter.** In the 32 MiB after the text extent, look for runs of at least 64 identical
   words that point into text (shorter for `ia32_sys_call_table`, whose longest hole is six slots).
3. **Score.** For every base that puts the row's longest pinned block inside a run: every pinned
   slot holds the same value N, N's code returns `-ENOSYS` (directly or through one wrapper call),
   no native-only slot holds N, the table is longer than its highest pinned slot, and at least
   90 % of the other slots are distinct.
4. **Publish.** A find replaces the named route's refusal.

```mermaid
flowchart TD
    A[symbol table present?] -->|no| X[refused: no symbol table]
    A -->|yes| B[named route: anchor hits in 32 MiB after _etext]
    B --> D{8 of 12 handlers at ABI slots, one base?}
    D -->|one| R[table VA]
    D -->|several| E{exactly one with real handlers in native-only slots?}
    E -->|yes| R
    E -->|no| F{text extent known and release measured?}
    D -->|none| F
    F -->|no| Y[refused]
    F -->|yes| G[name-free route: stub runs after text]
    G --> H{pinned slots hold one -ENOSYS stub, one base?}
    H -->|yes| R
    H -->|no| Y
```

Both routes return a runtime address. The step de-shifts it into the link frame before it is
published.

## Why the answer is unique

A system-call number is fixed by the ABI, so eight known handler addresses at eight exact
offsets do not repeat by accident. A single matching slot is common, though: the syscall
metadata the kernel keeps beside the table also holds handler addresses. That is why only
agreement at the ABI's offsets counts, and why a second agreeing base is a refusal rather than
a tie to break by address.

Without names, the holes are the signature. Every never-assigned slot of a table holds one value,
and that value is code that returns `-ENOSYS`. The native table and its x32 twin share most holes,
so each row also lists slots that must *not* hold the stub. The x32 row is capped at 548 slots,
because on 5.4 the linker places `sys_call_table` directly after it, and without the cap the two
would read as one table. Rows for one symbol compete, and the group must agree on a single base.

### When it declines

- No symbol table was supplied: *"was not attempted: identifying a function-pointer table needs
  kallsyms' symbol table …"*.
- `_etext` is absent, or the window after it is not linear (`FINGERPRINT_NO_WINDOW_WARNING`).
- No row resolves enough handler names (`FINGERPRINT_NO_ABI_WARNING`): *"The kernel's symbol
  table names too few system calls to identify the array by its contents."*
- The search ran and no base carried eight entries (`FINGERPRINT_ARRAY_NO_MATCH_WARNING`), or
  several did and the native-only slots did not single one out
  (`FINGERPRINT_ARRAY_AMBIGUOUS_WARNING`).
- The name-free route abstains when the release is unknown (`NAME_FREE_NO_RELEASE_WARNING`), below
  every measured floor (`NAME_FREE_BELOW_FLOOR_WARNING`), or when the window after the text extent
  is not linear (`NAME_FREE_NO_WINDOW_WARNING`). It refuses when nothing passes
  (`NAME_FREE_NO_MATCH_WARNING`) or several bases do (`NAME_FREE_AMBIGUOUS_WARNING`). Its reason is
  appended to the named route's.
- `ia32_sys_call_table` and `x32_sys_call_table` are *optional*: a kernel built without them, or
  with the switch dispatch, has none. A miss for them is logged, never filed, and they never open
  the name-free route on their own.

The end of the table is recovered separately; see [`vdso_mapping`](vdso_mapping.md). See
[regimes](../../how-it-works/regimes.md) for when each route runs, and the
[symbol index](index.md) for the other recovered names.

## Source and tests

- [`recovery/fingerprints.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py)
- [`recovery/sys_call_table_name_free.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sys_call_table_name_free.py)
- [`symbol_synthesis/function_tables.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/function_tables.py)
- [`test_fingerprints.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_fingerprints.py)
- [`test_sys_call_table_name_free.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sys_call_table_name_free.py)
- [`test_sys_call_table_name_free_rows.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sys_call_table_name_free_rows.py)
- [`test_sys_call_table_compat_rows.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sys_call_table_compat_rows.py)
