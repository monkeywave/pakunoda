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
| Kernel versions | the named route spans the `pt_regs` handler rename (4.17 on x86_64, 4.19 on aarch64) and accepts both `sys_read` and `__x64_sys_read`. The name-free route has measured floors: x86_64 5.4, aarch64 5.15 |
| Pakunoda function | `fingerprints.recover_array_symbols`, `sys_call_table_name_free.with_name_free_tables` |

## What it is in the kernel

Each slot of the array holds the handler for one system-call number. The numbers are the
userspace ABI, so `read` is slot 0 on x86_64 and slot 63 on aarch64 for good.

Numbers that were [never assigned](../../reference/glossary.md#never-assigned-slot), or were
retired, point at the not-implemented stub. On x86_64 the table generator fills every gap with
[`sys_ni_syscall`](https://elixir.bootlin.com/linux/v6.12/source/scripts/syscalltbl.sh#L65).
On aarch64 the initialiser first sets every slot to
[`__arm64_sys_ni_syscall`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/sys.c#L61)
and then overwrites the assigned ones. Every stub returns `-ENOSYS`. The aarch64 stub calls
[`sys_ni_syscall`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sys_ni.c#L20) for it. On
x86_64 the slot holds `__x64_sys_ni_syscall`, which
[`SYSCALL_DEFINE0(ni_syscall)`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/common.c#L453)
defines to return `-ENOSYS` itself.

On x86_64 the array is no longer the dispatch path. Up to v6.8 the 64-bit entry path called
through [`sys_call_table`](https://elixir.bootlin.com/linux/v6.8/source/arch/x86/entry/common.c#L52).
Since mainline 6.9 it calls the switch function
[`x64_sys_call`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscall_64.c#L30).
The kernel keeps `sys_call_table` only for the syscall tracer, as the comment above its
definition says.

The same change replaced the compat *arrays* with functions. At v6.12 there
is no `ia32_sys_call_table` and no `x32_sys_call_table`, only
[`ia32_sys_call`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscall_32.c#L38)
and [`x32_sys_call`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscall_x32.c#L19).
The `sys_call_table` that `syscall_32.c` still defines at v6.12 is the native 32-bit x86 table, built
only under `CONFIG_X86_32`. The last release with the compat arrays is v6.8:
[`ia32_sys_call_table`](https://elixir.bootlin.com/linux/v6.8/source/arch/x86/entry/syscall_32.c#L23)
and [`x32_sys_call_table`](https://elixir.bootlin.com/linux/v6.8/source/arch/x86/entry/syscall_x32.c#L16).

The stable trees received the change (commit `1e3ad78334a6`) from 5.15.154, 6.1.85, 6.6.26 and
6.8.5. The 5.10.y and 5.4.y trees lack it (checked at 5.10.276 and 5.4.302). So the release
number alone does not tell whether a kernel has the arrays.

On aarch64 the array is still the dispatch path:
[`el0_svc_common`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/syscall.c#L73)
receives it together with
[`__NR_syscalls`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/syscall.c#L151).

## How Pakunoda finds it

Two routes run inside the `function_tables` synthesis step. The step needs a symbol table; without
one it refuses every [fingerprinted](../../reference/glossary.md#fingerprint) name.

**Named route (`recover_array_symbols`).** It needs the handler names, which a
`CONFIG_KALLSYMS_ALL=n` table keeps because they are text.

1. **Open the window.** The search covers the 32 MiB after `_etext` (`TABLE_SEARCH_SPAN`), cut at
   `_end` when that is known. Both ends must translate, and their physical distance must equal the
   virtual one: the window must be a [linear window](../../reference/glossary.md#linear-window).
2. **Resolve the rows.** Each row (`SYS_CALL_TABLE_X86_64`, `SYS_CALL_TABLE_AARCH64`) names twelve
   handlers at their ABI numbers, for example x86_64 `read`, `write`, `open`, `close` at 0 to 3.
   An entry whose handler the symbol table does not name drops out. A row stays searchable with at
   least eight entries and one anchor, an entry whose address the search looks for verbatim.
3. **Find anchors.** The search looks for each anchor handler's address in the window. An address
   with 64 or more hits is not rare, so the search skips that anchor.
4. **Score candidates.** A base is accepted when at least eight entries hold their handler's
   address at `index × pointer size`.
5. **Break an x32 tie.** On a `CONFIG_X86_X32` kernel the x32 table matches all twelve entries
   too. When several bases pass, the one whose native-only slots (13, 15, 16, 19, 20, 59, 101)
   all hold something other than `__x64_sys_ni_syscall` wins (`X86_64_NATIVE_ONLY_SLOTS`).

**Name-free route (`with_name_free_tables`).** It opens only when a required row's symbol is
still missing and a page-table [text extent](../../reference/glossary.md#text-extent) exists.
Pakunoda measures that extent only when `_etext` is unknown.

1. **Choose the slot layout.** The kernel release selects the measured never-assigned slots
   (`NEVER_ASSIGNED_SIGNATURES`). For x86_64 `sys_call_table` that is 103 slots on 5.4, plus 156
   from 5.10 and 212 from 6.8.
2. **Prefilter.** In the 32 MiB after the text extent, look for runs of at least 64 identical
   words that point into text. The `ia32_sys_call_table` row accepts shorter runs, because its
   longest pinned block is six slots.
3. **Score.** Score every base that puts the row's longest pinned block inside a run. Every pinned
   slot must hold the same value N, and N's code must return `-ENOSYS`, directly or through one
   wrapper call. The native-only slots must not hold N. The table must be longer than its highest
   pinned slot, and at least 90 % of the other slots must be distinct.
4. **Publish.** A find replaces the named route's refusal.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    S(anchor hits past _etext) --> T(8 of 12 at ABI slots)
    T --> A{one base passes?}
    A -->|yes| R[table VA, de-shifted]
    A -->|several| N(native-only tie-break)
    N -->|one| R
    A -->|none| F{text extent?}
    F -->|yes| G(stub runs at never-assigned slots)
    G -->|one base| R
    N -->|still several| X[refused]
    F -->|no| X
    G -->|0 or 2+| X
```

Both routes return a runtime address. The step [de-shifts](../../reference/glossary.md#de-shift)
it into the [link frame](../../reference/glossary.md#link-frame) before it is published.

## Details

The seven steps below follow the chart and the two numbered lists above. Each says what is read,
the exact check, where every number comes from, and which test pins it. The constants link to
their rows in [Thresholds](../../reference/thresholds.md).

![The search window from _etext, and the x86_64 table as slots: the four anchors, the eight other fingerprinted handlers and two native-only slots. Below, the same table numbered as at v6.8: never-assigned slots holding one stub N, the end at NR, two zero words and vdso_mapping](../../assets/diagrams/syscall-table-fingerprint.svg)

### The search window after `_etext`

**What is read.** The symbol table's `_etext` and, when present, `_end`, both link-frame
addresses. Pakunoda moves `_etext` into the live frame with the measured [slide](../../reference/glossary.md#slide)
(`arch.reshift_va`). `_end` only bounds the span, as the difference `_end - _etext`, which is the
same in both frames. Nothing is read from the dump yet except two translations.

**The check.** [`_search_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L1086)
builds `[_etext, _etext + span)`. The span is the smaller of
[`TABLE_SEARCH_SPAN`](../../reference/thresholds.md#table-search-span), 32 MiB, and `_end - _etext`.
The second value applies only when `_end` is known and lies above `_etext`
([`_image_data_span`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L1112)).

The first and the last byte of the window must both translate, and their physical distance must be
exactly `span - 1`. That licenses one subtraction for every hit: a physical hit `p` is the virtual
address `_etext + (p - phys(_etext))`. If `_etext` is absent or the check fails, Pakunoda refuses
every array and table name with `FINGERPRINT_NO_WINDOW_WARNING`. The check tests only the two ends,
not every page between them.

**Why this value.** `sys_call_table` is `const`, so the linker puts it in `.rodata`, which follows
`.text`. Across 32 kernels (23 x86_64, 6 arm64 and 3 x86_32), the measured distance
`sys_call_table - _etext` is at most 2,098,639 bytes. That maximum, 2.0 MiB, comes from an x86_64
5.4 build (`etext_to_sys_call_table` in `docs/_tools/measurements.json`). On arm64 it never exceeds
8,448 bytes. The same window serves `socket_file_ops`, whose largest distance is 3.3 MiB
(`etext_to_socket_file_ops`). So the shared span has about 9.7 times headroom over the worst case
of either.

A smaller span would miss a table on a build with a large `.rodata` head, and the
fingerprint would report "no candidate". A larger span
reaches past the image when `_end` is unknown. Module pages or unmapped addresses there can fail
the linearity test, and then the whole step refuses. Every extra megabyte also holds more copies of
an anchor value, which pushes the anchor toward its hit cap.

**Worked example** (illustrative). `_etext` is `0xffffffff82000000` in the live frame and
translates to physical `0x3e00000`. With `_end` at `0xffffffff83400000` the span is cut to
20 MiB, and `0xffffffff833fffff` must translate to `0x51fffff`. An anchor hit at physical
`0x3e002c0` is the virtual address `0xffffffff820002c0`.

**Pinned by.** [`test_fingerprints_window_clamp.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_fingerprints_window_clamp.py)
(`TestImageDataSpan`, `TestSearchWindow`) and, in
[`test_fingerprints.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_fingerprints.py),
`test_non_linear_window_is_refused` and `test_array_below_etext_is_out_of_bounds`.

### The fingerprint rows

**What is read.** Nothing from the dump. A row is data: one
[`ArraySignature`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L207)
per ABI numbering, listing twelve entries as (system-call number, handler names). Each name has two
spellings, the `pt_regs` wrapper first and the bare `sys_` name second
([`_syscall`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L331)).
The x86_64 wrappers came in 4.17: v4.16 lists
[`sys_read`](https://elixir.bootlin.com/linux/v4.16/source/arch/x86/entry/syscalls/syscall_64.tbl#L9)
where v4.17 lists
[`__x64_sys_read`](https://elixir.bootlin.com/linux/v4.17/source/arch/x86/entry/syscalls/syscall_64.tbl#L11).
The aarch64 wrappers came in 4.19
([`__arm64_sys_`](https://elixir.bootlin.com/linux/v4.19/source/arch/arm64/include/asm/syscall_wrapper.h#L67)),
and v4.18 still fills the table with bare names such as
[`sys_ni_syscall`](https://elixir.bootlin.com/linux/v4.18/source/arch/arm64/kernel/sys.c#L63).
The symbol table supplies each handler's address, re-shifted into the live frame.

| Row | Anchors (slot: call) | Other entries (slot: call) |
|---|---|---|
| [`SYS_CALL_TABLE_X86_64`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L371), prefix `__x64_sys_` | 0 `read`, 1 `write`, 2 `open`, 3 `close` | 4 `newstat`, 9 `mmap`, 10 `mprotect`, 11 `munmap`, 39 `getpid`, 57 `fork`, 60 `exit`, 62 `kill` |
| [`SYS_CALL_TABLE_AARCH64`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L394), prefix `__arm64_sys_` | 56 `openat`, 57 `close`, 63 `read`, 64 `write` | 62 `lseek`, 93 `exit`, 129 `kill`, 172 `getpid`, 215 `munmap`, 220 `clone`, 222 `mmap`, 226 `mprotect` |

There is no row for `ia32_sys_call_table` or `x32_sys_call_table` on the named route
(`ARRAY_SIGNATURES` holds the two rows above), and none for x86_32. Both rows name the same symbol,
so they compete: [`_match_array_group`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L717)
searches every row and requires the group to agree on one base.

**The check.** An entry whose handler the symbol table does not name drops out
([`_resolve_entries`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L929)).
A row stays searchable when at least
[eight entries](../../reference/thresholds.md#sys-call-table-min-agreeing) and at least one anchor
resolve ([`_searchable_rows`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L759)).
When no row is searchable the name is refused with `FINGERPRINT_NO_ABI_WARNING`. The slot's offset is
`number × pointer size`, so no BTF is needed.

**Why these entries.** The numbers are the userspace ABI. On x86_64 they come from
[`read`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscalls/syscall_64.tbl#L12),
[`write`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscalls/syscall_64.tbl#L13)
and the rest of `syscall_64.tbl`. On aarch64 they come from the generic table, where
[`read`](https://elixir.bootlin.com/linux/v6.12/source/scripts/syscall.tbl#L82) is 63. Before
v6.11, arm64 took the same numbers from `include/uapi/asm-generic/unistd.h`
([`__NR_read`](https://elixir.bootlin.com/linux/v6.10/source/include/uapi/asm-generic/unistd.h#L172)).
The generic table has no `fork`, so `clone` and `openat` stand in.

A number never moves once assigned,
so the offsets cannot drift between releases. On x86_64 the anchors are the four lowest-numbered
calls, which every kernel builds. On aarch64 they are `openat`, `close`, `read` and `write`. The
twelve are a choice, not a derivation.

**Pinned by.** `TestArrayRecovery`, `TestArrayAbiSelection` (`test_wrong_abi_row_alone_finds_nothing`)
and `TestArrayDropOut` in [`test_fingerprints.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_fingerprints.py#L485).

### Scoring a candidate base

**What is read.** For one anchor, every pointer-aligned occurrence of its packed address in the
window. For each occurrence, the word at `base + number × 8` of every resolved entry.

**The check.** [`_anchor_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L1140)
asks the dump for at most [`_MAX_ANCHOR_HITS`](../../reference/thresholds.md#table-anchor-hits) = 64
hits. At 64 the anchor is called "not a rare value" and yields no candidate. Each hit gives a base,
the hit's virtual address minus the anchor's offset.
[`_count_agreeing`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L1165)
counts the resolved entries whose word equals the expected address exactly; an unreadable word
counts as disagreement. A base passes at 8 or more
([`ArraySignature.min_agreeing`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L220)).

Within one row, the first anchor that yields any passing base ends that row's search
([`_passing_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L1015)).
[`_candidates_across_rows`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L815)
then pools the bases of all searchable rows.
One base is published. Several go to the tie-break below, and if it cannot settle them the name is
refused with `FINGERPRINT_ARRAY_AMBIGUOUS_WARNING`. None is `FINGERPRINT_ARRAY_NO_MATCH_WARNING`
([`_array_verdict`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L784)).

**Why these values.** Both are heuristic bounds, not calibrated. Eight of twelve tolerates a kernel
built without up to four of the handlers, which then are not named. Set higher, such a kernel is
refused; set lower, another table of handler pointers can pass. The syscall metadata beside the
table also holds handler addresses, which is why agreement only counts at the ABI offsets. The hit
cap of 64 bounds the work per anchor. Set lower, a common anchor value is abandoned before the real
table is scored; set higher, more bases are scored for the same answer.

**Worked example** (illustrative). `__x64_sys_read` is `0xffffffff8133a2c0` in the live frame. It
occurs three times in the window. At the hit `0xffffffff824002c0` the base is the same address
(slot 0). Its words at `+0x8`, `+0x10`, …, `+0x1f0` (slot 62) match eleven of the twelve
handlers, so it passes. The other two hits match one entry each.

**Pinned by.** `test_four_missing_handlers_still_match`, `test_too_few_handlers_exported`,
`test_two_matching_arrays_are_ambiguous` and `test_bare_anchor_without_its_array_is_rejected` in
[`test_fingerprints.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_fingerprints.py).
The arrays share `_anchor_hits` with the table fingerprints, whose
`test_saturating_the_hit_cap_is_inconclusive` pins the hit cap.

### Breaking the x32 tie

**What is read.** For each tied base, the words at the native-only slots.

**The check.** [`_without_sibling_arrays`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L851)
keeps the bases whose slots 13, 15, 16, 19, 20, 59 and 101
([`X86_64_NATIVE_ONLY_SLOTS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L366))
all hold something other than `__x64_sys_ni_syscall` or `sys_ni_syscall`. An unreadable slot fails
([`_holds_native_handlers`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L909)).
When the symbol table names neither stub spelling, there is nothing to compare with, and the tie
stands. The narrowing is used only when exactly one base survives it; otherwise the tie stands and is
refused. The aarch64 row has no discriminator.

**Why these slots.** They are kernel facts. Slots such as
[`rt_sigaction`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscalls/syscall_64.tbl#L25) (13) and
[`execve`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscalls/syscall_64.tbl#L71) (59)
carry the ABI `64`, not `common`, because x32 calls them at
[`rt_sigaction`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscalls/syscall_64.tbl#L396)
512 and up. Up to v6.8 the build generates the x32 table from the `common` and
[`x32`](https://elixir.bootlin.com/linux/v6.8/source/arch/x86/entry/syscalls/Makefile#L56) lines
only. The generator fills every number it skips with
[`sys_ni_syscall`](https://elixir.bootlin.com/linux/v6.12/source/scripts/syscalltbl.sh#L65). So the
x32 twin matches all twelve fingerprint entries, which are `common`, and holds the stub in these
seven slots. `ia32_sys_call_table` cannot tie: its slot 0 is `restart_syscall`, so the `read`
anchor never lands on its base.

**Pinned by.** `TestArraySiblingTieBreak` in
[`test_fingerprints.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_fingerprints.py#L724),
among them `test_native_table_chosen_over_x32_sibling` and `test_missing_stub_name_keeps_refusing`.

### The name-free route: holes instead of names

**What is read.** Without `_etext` the named route refuses, and with `CONFIG_KALLSYMS=n` no handler
is named at all. [`with_name_free_tables`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sys_call_table_name_free.py#L170)
then opens if a required row's symbol is still missing and a page-table text extent exists.
Pakunoda measures the extent only when the symbol table lacks `_etext`. It walks up from the
VMCOREINFO `_stext` with a page-table walker that passed its
[self-test](../../reference/glossary.md#self-test)
([`_measure_text_extent`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/translation.py#L27);
see [`_etext`](_etext.md) and [Page tables](../../how-it-works/page-tables.md)). The route reads
the 32 MiB after the extent's end once, as pointer-width words, and shares that read between all
symbols. The kernel release selects the slots each row pins.

**The check.** Three stages, all in the live frame.

1. **Prefilter** ([`_stub_runs`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sys_call_table_name_free.py#L436)).
   Find every run of identical words that point into the text extent. A run must be at least
   [`MIN_STUB_RUN`](../../reference/thresholds.md#sys-call-table-min-stub-run) = 64 words long, or
   as long as the group's longest pinned block when that is shorter
   ([`_min_run`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sys_call_table_name_free.py#L405)).
   The prefilter samples every `min_run // 2`-th word, so a long enough run always holds two equal
   samples.
2. **The stub returns `-ENOSYS`** ([`returns_constant`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sys_call_table_name_free.py#L112)).
   Pakunoda decodes [`STUB_READ_BYTES`](../../reference/thresholds.md#sys-call-table-stub-read) = 64
   bytes of code at the run's value N. Either they return a constant, or they decode completely with
   exactly one callee that returns it. That callee is the target of the one call, or of a tail jump
   when there is no call. The constant must be the row's `stub_return`, -38.
3. **Score every base that puts the row's longest pinned block inside the run**
   ([`_bases_for_run`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sys_call_table_name_free.py#L475),
   [`_accepted_length`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sys_call_table_name_free.py#L490)).
   Every pinned slot holds N, and no native-only slot holds N. The length is the index of the first
   word that is not a text pointer. Pakunoda looks for that word within
   [`MAX_TABLE_SLOTS`](../../reference/thresholds.md#sys-call-table-max-slots) = 1024 words (or the
   row's own `max_slots`), and the length must lie above the highest pinned slot. Among the slots
   below the length that do not hold N, at least
   [`MIN_DISTINCT_FRACTION`](../../reference/thresholds.md#sys-call-table-distinct-fraction) = 90 %
   must be distinct values.

Exactly one base across every row of the symbol is published
([`recover_never_assigned`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sys_call_table_name_free.py#L316)).
A find replaces the named route's refusal; a miss is appended to it.

**Why these values.** The stub is a kernel fact. Every unassigned number becomes
[`sys_ni_syscall`](https://elixir.bootlin.com/linux/v6.12/source/scripts/syscalltbl.sh#L65), and so
does a number whose line names no entry point, such as
[`uselib`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscalls/syscall_64.tbl#L146)
(134) or [`lookup_dcookie`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscalls/syscall_64.tbl#L224)
(212) ([`sys_ni_syscall`](https://elixir.bootlin.com/linux/v6.12/source/scripts/syscalltbl.sh#L88)).
On aarch64 the generic table maps retired numbers such as
[`nfsservctl`](https://elixir.bootlin.com/linux/v6.12/source/scripts/syscall.tbl#L56)
(42) to the stub directly. The function
[`sys_ni_syscall`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sys_ni.c#L20) returns
`-ENOSYS`, and [`ENOSYS`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/asm-generic/errno.h#L18)
is 38.

The arm64 slot holds
[`__arm64_sys_ni_syscall`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/sys.c#L41),
a wrapper that calls it, which is why one level of call is followed. The x86_64 stub
`__x64_sys_ni_syscall` returns `-ENOSYS` itself from v5.7
([`ni_syscall`](https://elixir.bootlin.com/linux/v5.7/source/arch/x86/entry/common.c#L430)). In
v5.5 and v5.6 it was a wrapper that called `sys_ni_syscall`
([`ni_syscall`](https://elixir.bootlin.com/linux/v5.5/source/arch/x86/entry/syscall_64.c#L13)).
The 5.4 table holds
[`sys_ni_syscall`](https://elixir.bootlin.com/linux/v5.4/source/arch/x86/entry/syscall_64.c#L26)
itself.

The longest pinned x86_64
block runs from slot 336 up to
[`pidfd_send_signal`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscalls/syscall_64.tbl#L350)
at 424: 88 slots, so a run of 64 cannot miss it. The distinct-fraction and table-size bounds are
heuristics: the largest table measured spans at most 549 slots (`sys_call_table_slots`, 32
kernels), and 90 % is not calibrated. Set lower, a repetitive pointer array passes; set higher, a
table with aliased handlers is refused.

**The floors.** The pinned slots exist per release, as cumulative generations in the rows
([`NI_SYS_CALL_TABLE_X86_64`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L525),
[`NI_SYS_CALL_TABLE_AARCH64`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L539)):

| Row | From | Slots added |
|---|---|---|
| x86_64 `sys_call_table` | 5.4 | 103: 134, 174, 177–178, 180–185, 205, 211, 214–215, 236, 336–423 |
| | 5.10 | 156 ([`_sysctl`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscalls/syscall_64.tbl#L168)) |
| | 6.8 | 212 (`lookup_dcookie`) |
| aarch64 `sys_call_table` | 5.15 | 42, 244–259, 295–423 |
| | 6.8 | 18 ([`lookup_dcookie`](https://elixir.bootlin.com/linux/v6.12/source/scripts/syscall.tbl#L30)) |

The floor is the first generation's release. It is where the slot lists were measured from: the
comment on the x86_64 row records kernels 5.4 to 6.11. Below it there is no data to test against,
and the route abstains with `NAME_FREE_BELOW_FLOOR_WARNING`; with no release it abstains with
`NAME_FREE_NO_RELEASE_WARNING`. Slot 335 is never pinned:
[`uretprobe`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscalls/syscall_64.tbl#L347)
took it in 6.11.

The two later generations start one release after the kernel change. The kernel retired `_sysctl`
in v5.9, where v5.8 still lists
[`sys_sysctl`](https://elixir.bootlin.com/linux/v5.8/source/arch/x86/entry/syscalls/syscall_64.tbl#L167),
and `lookup_dcookie` in v6.7, where v6.6 still lists
[`sys_lookup_dcookie`](https://elixir.bootlin.com/linux/v6.6/source/arch/x86/entry/syscalls/syscall_64.tbl#L223).
The aarch64 slot 18 also became the stub in v6.7
([`__NR_lookup_dcookie`](https://elixir.bootlin.com/linux/v6.7/source/include/uapi/asm-generic/unistd.h#L74)).
So a 5.9 or a 6.7 kernel has one hole that the route does not test.

**Worked example** (illustrative). On a 6.8 x86_64 kernel, slot 335 is still unassigned. So the
prefilter finds one 89-word run of `0xffffffff81091c40` (slots 335–423) at word index 1,401 of the
window. Its code is `mov rax, -38; ret`. Two bases put slots 336–423 inside the run: index 1,065
and index 1,066.

Base 1,065 fails, because its slot 134 is the real slot 133, which holds a
handler. At base 1,066 all 105 pinned slots hold the stub, and the seven native-only slots do not.
The first non-text word is slot 462, and the slots without the stub are all distinct. That base
is published.

**Pinned by.** [`test_sys_call_table_name_free.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sys_call_table_name_free.py)
(`TestRows`, `TestReturnsConstant`, `TestX86Tables`, `TestArmTables`, among them
`test_below_the_measured_floor_it_abstains` and `test_duplicated_handlers_fail_the_distinctness_test`)
and [`test_sys_call_table_name_free_rows.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sys_call_table_name_free_rows.py).

### The compat tables and the 6.9 change

**What is read.** The same window and runs, scored against
[`NI_IA32_SYS_CALL_TABLE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L555)
and [`NI_X32_SYS_CALL_TABLE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L587).
Both are 64-bit only (`word_bytes=8`) and both have the floor 5.4.

**The check.** These rows are *optional*. They never open the name-free route on their own.
Pakunoda scores them only once a required row has opened the route. A miss is logged and never
filed as a refusal, and a find is published only when unique.

The ia32 row's longest pinned block is slots 387–392,
six slots, so its prefilter accepts runs of six. Its native-only list is every slot that ia32
assigns while the native or the x32 table leaves it to the stub. The x32 row is capped at
`max_slots` = 548, because x32-only calls fill 512–547. On a measured 5.4 build the linker places
`sys_call_table` right after the x32 table, so without the cap the two would read as one table.

The route needs a page-table text extent, and Pakunoda measures one only when `_etext` is unknown.
So a kernel whose symbol table names `_etext` never gets a compat table from Pakunoda.

**Why it behaves this way.** At v6.12 the arrays do not exist. The 64-bit entry path calls
[`x64_sys_call`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscall_64.c#L30),
a switch, and the kernel keeps
[`sys_call_table`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscall_64.c#L24)
only because the syscall tracer reads it
([`sys_call_table`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/trace_syscalls.c#L506)).
The compat entries became the functions `ia32_sys_call` and `x32_sys_call`, and the arrays
`ia32_sys_call_table` and `x32_sys_call_table` last exist in v6.8. The change reached the stable
trees 5.15.154, 6.1.85, 6.6.26 and 6.8.5, so the release cannot tell whether a kernel has them.

The rows are optional for that reason. A kernel without the arrays yields nothing, and a kernel
with them yields them only on a unique match. Volatility 3 reads `ia32_sys_call_table` when
the profile names it and skips it otherwise.

**Pinned by.** [`test_sys_call_table_compat_rows.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sys_call_table_compat_rows.py):
`test_a_kernel_without_compat_tables_invents_none`, `test_optional_rows_alone_never_open_it`,
`test_x32_abutting_native_is_bounded_by_its_abi_size` and
`test_the_stub_run_length_follows_the_shortest_block`.

### Where the table ends, and how Volatility sizes it

**What is read.** Nothing more on this step. Pakunoda recovers only the base. The end is placed
later by the [`vdso_mapping`](vdso_mapping.md) step, which measures the length NR from the content.

**Volatility's rule.** `linux.check_syscall` never reads a count from the profile. At the v2.28.0
tag it requires an Intel kernel layer
([`architectures`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/plugins/linux/malware/check_syscall.py#L37)),
so it does not run on arm64 at all. It first disassembles six bytes of `system_call_fastpath`
(64-bit) or `sysenter_do_call` (32-bit) for a `CMP` immediate
([`_get_table_info_disassembly`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/plugins/linux/malware/check_syscall.py#L87)).
The pointer size selects the function, so Volatility tries only one of the two.

If that gives no
size, for example because the profile does not name the function, Volatility falls back to two
counts. It takes the smaller positive value of the two
([`_get_table_info_other`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/plugins/linux/malware/check_syscall.py#L77)).
The first is the number of `__syscall_meta__*` symbols
([`_get_table_size_meta`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/plugins/linux/malware/check_syscall.py#L64)).
The second is the distance to the next symbol above the table, divided by the pointer size
([`_get_table_size_next_symbol`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/plugins/linux/malware/check_syscall.py#L41)).
`ia32_sys_call_table` is sized the same way
([the ia32 branch](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/plugins/linux/malware/check_syscall.py#L160-L167)).
A synthesized table with nothing after it would therefore read up to whatever symbol happens to
come next, which is why the end symbol matters.

**Pinned by.** The end step's tests, on the [`vdso_mapping`](vdso_mapping.md#details) page.

## Why the answer is unique

A system-call number is fixed by the ABI, so eight known handler addresses at eight exact
offsets do not repeat by accident. A single matching slot is common, though: the syscall
metadata the kernel keeps beside the table also holds handler addresses. That is why only
agreement at the ABI's offsets counts. It is also why a second agreeing base leads to the
tie-break or a refusal, never to a choice by address.

Without names, the holes are the signature. Every never-assigned slot of a table holds one value,
and that value is code that returns `-ENOSYS`. The native table and its x32 twin share most holes,
so each row also lists slots that must *not* hold the stub. The x32 row is capped at 548 slots.
On a measured 5.4 build the linker places `sys_call_table` directly after the x32 table, and
without the cap the two would read as one table. Rows for one symbol compete, and the group must agree on a single base.

### When it declines

- No symbol table was supplied: *"was not attempted: identifying a function-pointer table needs
  kallsyms' symbol table …"*.
- `_etext` is absent, or the window after it is not linear (`FINGERPRINT_NO_WINDOW_WARNING`).
- No row resolves enough handler names (`FINGERPRINT_NO_ABI_WARNING`): *"The kernel's symbol
  table names too few system calls to identify the array by its contents."*
- The search ran and no base carried eight entries (`FINGERPRINT_ARRAY_NO_MATCH_WARNING`), or
  several did and the native-only slots did not single one out
  (`FINGERPRINT_ARRAY_AMBIGUOUS_WARNING`).
- The name-free route abstains when the release is unknown (`NAME_FREE_NO_RELEASE_WARNING`) or
  below every measured floor (`NAME_FREE_BELOW_FLOOR_WARNING`). It also abstains when the window
  after the text extent is not linear (`NAME_FREE_NO_WINDOW_WARNING`). It refuses when nothing passes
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
