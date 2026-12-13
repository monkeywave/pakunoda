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

Each system-call number indexes an array of handler addresses. Volatility 3's
`linux.check_syscall` requires `sys_call_table` and also reads `ia32_sys_call_table` if the
profile contains it (see `core/vol3_contract.py`). Pakunoda recovers `x32_sys_call_table` for
completeness. No Volatility plugin uses this third array.

## At a glance

| | |
|---|---|
| Kernel object | `const sys_call_ptr_t sys_call_table[]` defined in [`sys_call_table`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscall_64.c#L24) (x86_64) and `const syscall_fn_t sys_call_table[__NR_syscalls]` in [`sys_call_table`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/sys.c#L60) (aarch64) |
| Used when | The symbol table omits the array. With `CONFIG_KALLSYMS_ALL=n`, kallsyms omits these data symbols. With `CONFIG_KALLSYMS=n`, the kernel has no kallsyms table. |
| Architectures | x86_64 and aarch64. The two compatibility tables belong to x86_64. There is no signature for x86_32. |
| Kernel versions | The named route accepts both the original handler names and the `pt_regs` wrappers introduced in v4.17 on x86_64 and v4.19 on aarch64. The measured layouts for the name-free route start at v5.4 for x86_64 and v5.15 for aarch64. |
| Pakunoda function | `fingerprints.recover_array_symbols`, `sys_call_table_name_free.with_name_free_tables` |

## What it is in the kernel

The userspace ABI fixes the slot for each system call. For instance, the kernel stores the
address of the `read` handler in slot 0 on x86_64 and in slot 63 on aarch64.

Slots for numbers that were [never assigned](../../reference/glossary.md#never-assigned-slot) or
have since been retired point to a stub. On x86_64, the generator fills the gaps with
[`sys_ni_syscall`](https://elixir.bootlin.com/linux/v6.12/source/scripts/syscalltbl.sh#L65). On
aarch64, the initialiser first sets all slots to
[`__arm64_sys_ni_syscall`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/sys.c#L61)
and then replaces the entries for assigned numbers.

In both cases the stub returns `-ENOSYS`. The aarch64 wrapper calls
[`sys_ni_syscall`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sys_ni.c#L20) to obtain
this value. On x86_64 in v6.12,
[`SYSCALL_DEFINE0(ni_syscall)`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/common.c#L453)
defines `__x64_sys_ni_syscall`, which returns it directly.

Up to and including mainline v6.8, the 64-bit entry code on x86 called the handler through
[`sys_call_table`](https://elixir.bootlin.com/linux/v6.8/source/arch/x86/entry/common.c#L52).
From v6.9 onwards, it calls
[`x64_sys_call`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscall_64.c#L30),
which selects the handler in a `switch` statement. As the comment above the array explains, the
kernel retains `sys_call_table` for the system-call tracer.

The same change removed the two compatibility arrays. In v6.12,
[`ia32_sys_call`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscall_32.c#L38)
and
[`x32_sys_call`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscall_x32.c#L19)
are functions. The `sys_call_table` definition in `syscall_32.c` belongs to native 32-bit x86
and requires `CONFIG_X86_32`. The last mainline release with
[`ia32_sys_call_table`](https://elixir.bootlin.com/linux/v6.8/source/arch/x86/entry/syscall_32.c#L23)
and
[`x32_sys_call_table`](https://elixir.bootlin.com/linux/v6.8/source/arch/x86/entry/syscall_x32.c#L16)
was v6.8.

The stable branches received this change (`1e3ad78334a6`) in v5.15.154, v6.1.85, v6.6.26 and
v6.8.5. We found no such change in the 5.10.y and 5.4.y branches at v5.10.276 and v5.4.302,
respectively. The major and minor release numbers alone therefore cannot establish whether the
two arrays exist.

On aarch64, the kernel still uses the array to dispatch system calls. It passes the table and
the number of entries,
[`__NR_syscalls`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/syscall.c#L151),
to
[`el0_svc_common`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/syscall.c#L73).

## How Pakunoda finds it

The `function_tables` step of symbol synthesis can identify an array by its handler names or by
the pattern of unused slots. Both methods require the caller to supply a symbol table. If the
caller passes `None`, the step refuses all
[fingerprinted](../../reference/glossary.md#fingerprint) names. A table without handler names
can still serve as input to the second method.

**Named route (`recover_array_symbols`).** With `CONFIG_KALLSYMS_ALL=n`, kallsyms retains the
handler names because they refer to code.

1. **Set the search range.** Start at `_etext` and search up to 32 MiB (`TABLE_SEARCH_SPAN`).
   Stop at `_end` if it lies within this range. Translate the first and last bytes. Their
   physical and virtual distances must agree (see
   [linear window](../../reference/glossary.md#linear-window)).
2. **Resolve the handlers.** Each row (`SYS_CALL_TABLE_X86_64` or `SYS_CALL_TABLE_AARCH64`)
   specifies twelve handlers and their ABI numbers. On x86_64, for instance, slots 0 to 3
   contain `read`, `write`, `open` and `close`. Discard unresolved names. At least eight entries
   must remain, including one anchor whose address Pakunoda can search for directly.
3. **Find the anchors.** Search the window for each anchor address in turn. Skip an anchor if
   its address occurs at least 64 times.
4. **Check each candidate.** Subtract the anchor's offset from the address of the match. At
   least eight words at `base + index × pointer size` must contain the expected handler address.
5. **Distinguish the native array from x32.** On a kernel that builds `x32_sys_call_table`
   (`CONFIG_X86_X32_ABI`), both arrays can match all twelve entries. For a tie, check slots 13,
   15, 16, 19, 20, 59 and 101 (`X86_64_NATIVE_ONLY_SLOTS`). Accept the result only if exactly
   one candidate has readable values other than the known stub addresses in all seven slots.

**Name-free route (`with_name_free_tables`).** This search requires a missing symbol from a
required row and a [text extent](../../reference/glossary.md#text-extent) measured from the page
tables. Pakunoda measures the extent only if `_etext` is unknown.

1. **Select the layout.** Use the release and pointer size to select the applicable rows of
   `NEVER_ASSIGNED_SIGNATURES`. Each row specifies the slots that must point to the stub. For
   the native x86_64 table, the search checks 103 slots from v5.4 onwards. It adds slot 156 in
   v5.10 and slot 212 in v6.8.
2. **Find consecutive copies of a pointer.** Search the 32 MiB after the text extent for runs of
   identical words that point into kernel text. The usual minimum is 64 words. For
   `ia32_sys_call_table`, the longest block of required stub entries contains only six slots, so
   six words suffice.
3. **Check the candidate bases.** Try each position at which the longest block of required slots
   fits inside the run. Every pinned slot must contain the same pointer N, and the function at N
   must return `-ENOSYS` directly or through one wrapper. None of the row's `native_only` slots
   may contain N. The table must extend beyond the highest pinned index. After removing all
   occurrences of N, the number of distinct addresses must be at least 90 % of the remaining
   entry count.
4. **Publish a unique match.** If the search identifies exactly one base for a symbol, it
   replaces any earlier refusal for that symbol.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    S(look for anchors from _etext) --> T(at least 8 of 12 ABI slots)
    T --> A{one base passes?}
    A -->|yes| R[table VA, de-shifted]
    A -->|several| N(native-only tie-break)
    N -->|one| R
    A -->|none or no _etext| F{text extent?}
    F -->|yes| G(check stub runs and pinned slots)
    G -->|one base| R
    N -->|unresolved| X[refused]
    F -->|no| X
    G -->|0 or 2+| X
```

Both methods return a runtime address. Before publication, the synthesis step
[de-shifts](../../reference/glossary.md#de-shift) this address into the
[link frame](../../reference/glossary.md#link-frame).

## Details

The examples below show how to calculate a candidate address and check the entries at the
offsets that the ABI specifies. Each constant links to its entry in
[Thresholds](../../reference/thresholds.md).

![The search starts at _etext. The x86_64 fingerprint uses four anchors and eight other handlers. Two native-only slots illustrate the check for x32. In the v6.8 example, the unused slots point to one stub N. Two zero words separate the end at NR from vdso_mapping.](../../assets/diagrams/syscall-table-fingerprint.svg)

### The search window after `_etext`

**What is read.** The symbol table supplies `_etext` and, if available, `_end` in the link
frame. Pakunoda applies the measured [slide](../../reference/glossary.md#slide) to `_etext` with
`arch.reshift_va`. The difference `_end - _etext` is the same in both frames, so `_end` needs no
separate conversion. At this stage, only two address translations are necessary.

**The check.** The function
[`_search_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L1086)
constructs the half-open interval `[_etext, _etext + span)`. By default,
[`TABLE_SEARCH_SPAN`](../../reference/thresholds.md#table-search-span) gives a span of 32 MiB.
If `_end` is known and lies above `_etext`,
[`_image_data_span`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L1112)
takes the smaller of 32 MiB and `_end - _etext`.

Both ends must translate. The distance between the first and last physical byte must equal
`span - 1`. With this check, a match at physical address `p` gives the virtual address
`_etext + (p - phys(_etext))`. Pakunoda checks only the endpoints. It does not translate each
intervening page.

If `_etext` is missing or the endpoints fail the check, the named route reports
`FINGERPRINT_NO_WINDOW_WARNING` for each array and table.

**Why this value.** The linker places the constant `sys_call_table` in `.rodata` after `.text`.
Across 32 kernels (23 x86_64, 6 arm64 and 3 x86_32), the largest distance
`sys_call_table - _etext` was 2,098,639 bytes, or about 2.0 MiB. We measured this distance on an
x86_64 v5.4 build. On arm64, the maximum was 8,448 bytes.

The same search window covers `socket_file_ops`, for which the largest distance was 3.3 MiB.
Thus, 32 MiB is approximately 9.7 times the larger of the two maxima (see
`etext_to_sys_call_table` and `etext_to_socket_file_ops` in `docs/_tools/measurements.json`).

A shorter window can miss a table if other objects occupy much of the start of `.rodata`. The
fingerprint then yields no candidate. If `_end` is unknown, a longer window can extend into
module pages or unmapped memory and fail the endpoint check. A wider search can also yield
enough copies of an anchor address to reach the hit limit.

**Worked example** (illustrative). Suppose the runtime address of `_etext` is
`0xffffffff82000000` and the corresponding physical address is `0x3e00000`. With `_end` at
`0xffffffff83400000`, the window spans 20 MiB. Its last byte, `0xffffffff833fffff`, must
translate to `0x51fffff`. A match at physical address `0x3e002c0` thus gives the virtual address
`0xffffffff820002c0`.

**Pinned by.** [`test_fingerprints_window_clamp.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_fingerprints_window_clamp.py)
(`TestImageDataSpan`, `TestSearchWindow`) and, in
[`test_fingerprints.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_fingerprints.py),
`test_non_linear_window_is_refused` and `test_array_below_etext_is_out_of_bounds`.

### The fingerprint rows

**What is read.** This step uses only the symbol table and the signature rows. The native x86_64
and aarch64 ABIs each have one
[`ArraySignature`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L207)
with twelve entries. For each system-call number,
[`_syscall`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L331)
lists two possible names for the handler. Pakunoda first looks for the `pt_regs` wrapper and
then for the original `sys_` name. It converts the address it finds to the runtime frame.

On x86_64, v4.16 lists
[`sys_read`](https://elixir.bootlin.com/linux/v4.16/source/arch/x86/entry/syscalls/syscall_64.tbl#L9)
where v4.17 lists
[`__x64_sys_read`](https://elixir.bootlin.com/linux/v4.17/source/arch/x86/entry/syscalls/syscall_64.tbl#L11).
The aarch64 kernel introduced the
[`__arm64_sys_`](https://elixir.bootlin.com/linux/v4.19/source/arch/arm64/include/asm/syscall_wrapper.h#L67)
wrappers in v4.19. In v4.18, its table still contains names such as
[`sys_ni_syscall`](https://elixir.bootlin.com/linux/v4.18/source/arch/arm64/kernel/sys.c#L63).

| Row | Anchor slots and calls | Other slots and calls |
|---|---|---|
| [`SYS_CALL_TABLE_X86_64`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L371), prefix `__x64_sys_` | 0 `read`, 1 `write`, 2 `open`, 3 `close` | 4 `newstat`, 9 `mmap`, 10 `mprotect`, 11 `munmap`, 39 `getpid`, 57 `fork`, 60 `exit`, 62 `kill` |
| [`SYS_CALL_TABLE_AARCH64`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L394), prefix `__arm64_sys_` | 56 `openat`, 57 `close`, 63 `read`, 64 `write` | 62 `lseek`, 93 `exit`, 129 `kill`, 172 `getpid`, 215 `munmap`, 220 `clone`, 222 `mmap`, 226 `mprotect` |

Both rows in `ARRAY_SIGNATURES` describe `sys_call_table`. The function
[`_match_array_group`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L717)
searches all rows with enough resolved handlers and at least one resolved anchor. Across the
group, exactly one base must qualify. The named route has no signature for
`ia32_sys_call_table`, `x32_sys_call_table` or the native x86_32 table.

**The check.** The function
[`_resolve_entries`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L929)
skips an entry if neither handler name resolves. At least
[eight entries](../../reference/thresholds.md#sys-call-table-min-agreeing) must remain in a row,
including at least one anchor (see
[`_searchable_rows`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L759)).
If no row qualifies, Pakunoda reports `FINGERPRINT_NO_ABI_WARNING`. Calculating the offset as
`number × pointer size` requires no BTF information.

**Why these entries.** On x86_64, `syscall_64.tbl` assigns the numbers for
[`read`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscalls/syscall_64.tbl#L12),
[`write`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscalls/syscall_64.tbl#L13)
and the other system calls. On aarch64, the generic table places
[`read`](https://elixir.bootlin.com/linux/v6.12/source/scripts/syscall.tbl#L82) at 63. Before
v6.11, arm64 obtained the same numbers from `include/uapi/asm-generic/unistd.h` (see
[`__NR_read`](https://elixir.bootlin.com/linux/v6.10/source/include/uapi/asm-generic/unistd.h#L172)).
The generic table has no `fork` entry. The aarch64 row includes `clone` and `openat`.

Once the ABI assigns a number, the offset stays the same for a given pointer size. The four
lowest-numbered calls serve as anchors on x86_64 because every kernel for this ABI provides
them. On aarch64, the anchors are `openat`, `close`, `read` and `write`. The choice of twelve
entries is a heuristic.

**Pinned by.** `TestArrayRecovery`, `TestArrayAbiSelection` (`test_wrong_abi_row_alone_finds_nothing`)
and `TestArrayDropOut` in [`test_fingerprints.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_fingerprints.py#L485).

### Scoring a candidate base

**What is read.** For each anchor, Pakunoda searches the window for its address at
pointer-aligned locations. Each occurrence can indicate a table base. For every resolved entry,
the check reads the word at `base + number × 8` on these 64-bit architectures.

**The check.** The function
[`_anchor_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L1140)
requests up to [`_MAX_ANCHOR_HITS`](../../reference/thresholds.md#table-anchor-hits) (64)
matches. As soon as the count reaches 64, the address is too common to serve as an anchor.
Otherwise, subtracting the anchor's offset from the virtual address of each match gives a
candidate base.

For each base,
[`_count_agreeing`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L1165)
counts the slots that contain exactly the expected handler address. An unreadable word counts as
a mismatch. A candidate needs at least eight matches (see
[`ArraySignature.min_agreeing`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L220)).

Within a row, the search stops at the first anchor that yields one or more acceptable bases
([`_passing_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L1015)).
The function
[`_candidates_across_rows`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L815)
combines the results from all searchable rows and counts each address once.

A single base identifies the table. If several remain, Pakunoda applies the x32 check below. An
unresolved tie gives `FINGERPRINT_ARRAY_AMBIGUOUS_WARNING`. If no base qualifies,
[`_array_verdict`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L784)
returns `FINGERPRINT_ARRAY_NO_MATCH_WARNING`.

**Why these values.** Both limits are heuristics. Eight matches out of twelve allow for up to
four handlers that the build omits, provided that an anchor remains. A higher threshold could
exclude such a kernel. A lower one could admit another array of function pointers. The adjacent
system-call metadata also contains handler addresses, which is why the offsets matter.

The limit of 64 matches bounds the work per anchor. A lower limit can cause the search to skip
an anchor before it examines the table. Raising the limit can increase the number of bases to
check without changing the result.

**Worked example** (illustrative). Suppose `__x64_sys_read` has the runtime address
`0xffffffff8133a2c0`. We find this value at three locations in the window. One is
`0xffffffff824002c0`. Since `read` occupies slot 0, this address is also the candidate base.

We check the other offsets, from `+0x8` and `+0x10` through `+0x1f0` (slot 62). Including the
anchor, eleven of the twelve entries match. Each of the two remaining candidates matches one
slot, so only `0xffffffff824002c0` passes.

**Pinned by.** In
[`test_fingerprints.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_fingerprints.py),
the tests `test_four_missing_handlers_still_match`, `test_too_few_handlers_exported`,
`test_two_matching_arrays_are_ambiguous` and `test_bare_anchor_without_its_array_is_rejected`
cover these cases. Both the array and table fingerprints use `_anchor_hits`. The test
`test_saturating_the_hit_cap_is_inconclusive` checks the limit for this function.

### Breaking the x32 tie

**What is read.** At each candidate base, Pakunoda reads the seven slots specific to the native
x86_64 ABI.

**The check.** The function
[`_without_sibling_arrays`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L851)
examines slots 13, 15, 16, 19, 20, 59 and 101 (see
[`X86_64_NATIVE_ONLY_SLOTS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L366)).
All seven words must be readable. None may contain an address that the symbol table gives for
`__x64_sys_ni_syscall` or `sys_ni_syscall` (see
[`_holds_native_handlers`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L909)).

The check resolves the tie only if exactly one candidate passes. If neither stub name resolves,
or if the check leaves zero or several candidates, Pakunoda refuses the symbol as ambiguous. The
aarch64 row has no equivalent check.

**Why these slots.** In `syscall_64.tbl`,
[`rt_sigaction`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscalls/syscall_64.tbl#L25)
(13) and
[`execve`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscalls/syscall_64.tbl#L71)
(59) have the ABI designation `64`. The x32 ABI uses separate numbers for these calls, starting
with
[`rt_sigaction`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscalls/syscall_64.tbl#L396)
at 512. Up to v6.8, the build selects only the `common` and
[`x32`](https://elixir.bootlin.com/linux/v6.8/source/arch/x86/entry/syscalls/Makefile#L56)
entries for the x32 table. The generator inserts
[`sys_ni_syscall`](https://elixir.bootlin.com/linux/v6.12/source/scripts/syscalltbl.sh#L65) in
the gaps.

All twelve fingerprint entries are `common`. Hence, the x32 table can match every one of them
while still containing the stub in the seven native-only slots. The ia32 table differs from the
outset. Slot 0 contains `restart_syscall`, so the `read` anchor cannot identify its base.

**Pinned by.** The class `TestArraySiblingTieBreak` in
[`test_fingerprints.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_fingerprints.py#L724)
includes `test_native_table_chosen_over_x32_sibling` and
`test_missing_stub_name_keeps_refusing`.

### Identifying the table by its unused slots {#the-name-free-route-holes-instead-of-names}

**What is read.** Without `_etext`, the named route cannot set the search window. If
`CONFIG_KALLSYMS=n`, the handler names are also missing from kallsyms. If the page tables give
the text extent,
[`with_name_free_tables`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sys_call_table_name_free.py#L170)
can still search for the missing table.

Pakunoda measures this extent only when `_etext` is absent. Starting at the runtime address of
`_stext` from VMCOREINFO, it walks the page tables in order of increasing address. The walker
must first pass its [self-test](../../reference/glossary.md#self-test) (see
[`_measure_text_extent`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/translation.py#L27),
[`_etext`](_etext.md) and [Page tables](../../how-it-works/page-tables.md)).

All searches share one read of the 32 MiB after the text extent. Pakunoda interprets this region
as an array of pointer-sized words. The kernel release determines which slots each applicable
row requires to contain the stub. We refer to these as pinned slots.

**The check.** All three steps use runtime addresses.

1. **Find runs of identical pointers**
   ([`_stub_runs`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sys_call_table_name_free.py#L436)).
   Each pointer must refer to an address in the text extent. For each applicable row of a
   symbol, take the length of its longest block of consecutive pinned slots. The minimum run is
   the smaller of [`MIN_STUB_RUN`](../../reference/thresholds.md#sys-call-table-min-stub-run)
   (64 words) and the shortest of these lengths
   ([`_min_run`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sys_call_table_name_free.py#L405)).
   With a sampling interval of `max(1, min_run // 2)` words, every qualifying run in the current
   layouts contains at least two consecutive equal samples.
2. **Check the return value**
   ([`returns_constant`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sys_call_table_name_free.py#L112)).
   Read [`STUB_READ_BYTES`](../../reference/thresholds.md#sys-call-table-stub-read) (64 bytes)
   at the repeated address N. The function must return the row's `stub_return` value, `-38`
   (`-ENOSYS`). If the code does not return a constant directly, the wrapper must decode
   completely. Pakunoda follows one direct call or, in the absence of a call, a tail jump. It
   checks the target for the constant without following another wrapper.
3. **Test each possible base**
   ([`_bases_for_run`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sys_call_table_name_free.py#L475),
   [`_accepted_length`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sys_call_table_name_free.py#L490)).
   The row's longest pinned block must fit inside the run. All pinned slots must contain N, and
   none of the row's `native_only` slots may contain N. The length is the index of the first
   word that does not point into the text extent. For a row without an explicit ABI limit,
   Pakunoda must find this word within
   [`MAX_TABLE_SLOTS`](../../reference/thresholds.md#sys-call-table-max-slots) (1,024 words). A
   row with `max_slots` can also end at that limit if all preceding words point into text. The
   length must exceed the highest pinned index. Exclude all occurrences of N. The number of
   distinct addresses must be at least
   [`MIN_DISTINCT_FRACTION`](../../reference/thresholds.md#sys-call-table-distinct-fraction) (90
   %) of the remaining entry count.

For each symbol,
[`recover_never_assigned`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sys_call_table_name_free.py#L316)
requires exactly one distinct base across all applicable rows. A match replaces the earlier
refusal. If the search fails for a required symbol, Pakunoda appends the reason to the previous
one, or records it separately if there was no earlier refusal.

**Why these values.** On x86_64, the generator inserts
[`sys_ni_syscall`](https://elixir.bootlin.com/linux/v6.12/source/scripts/syscalltbl.sh#L65) for
each unassigned number. If an entry gives no handler, as for
[`uselib`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscalls/syscall_64.tbl#L146)
(134) and
[`lookup_dcookie`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscalls/syscall_64.tbl#L224)
(212), it also inserts
[`sys_ni_syscall`](https://elixir.bootlin.com/linux/v6.12/source/scripts/syscalltbl.sh#L88). On
aarch64, the generic table explicitly assigns the stub to retired calls such as
[`nfsservctl`](https://elixir.bootlin.com/linux/v6.12/source/scripts/syscall.tbl#L56) (42). The
function [`sys_ni_syscall`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sys_ni.c#L20)
returns `-ENOSYS`. The value of
[`ENOSYS`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/asm-generic/errno.h#L18)
is 38.

The arm64 table contains the wrapper
[`__arm64_sys_ni_syscall`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/sys.c#L41),
which calls `sys_ni_syscall`. This explains why the check follows one call. On x86_64,
`__x64_sys_ni_syscall` has returned `-ENOSYS` directly since v5.7 (see
[`ni_syscall`](https://elixir.bootlin.com/linux/v5.7/source/arch/x86/entry/common.c#L430)). In
v5.5 and v5.6, this wrapper called `sys_ni_syscall` (see
[`ni_syscall`](https://elixir.bootlin.com/linux/v5.5/source/arch/x86/entry/syscall_64.c#L13)).
The v5.4 table contains
[`sys_ni_syscall`](https://elixir.bootlin.com/linux/v5.4/source/arch/x86/entry/syscall_64.c#L26)
itself.

On x86_64, the longest block of pinned slots extends from 336 to 423, just before
[`pidfd_send_signal`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscalls/syscall_64.tbl#L350)
at 424. Its 88 entries exceed the minimum run of 64.

The limit of 1,024 words and the 90 % threshold are heuristics. For the 32 kernels in
`docs/_tools/measurements.json`, the largest distance to the next symbol was 549 slots
(`sys_call_table_slots`). This is an upper bound because the distance can include padding.
Requiring fewer distinct addresses could admit a repetitive pointer array. A higher threshold
could exclude a table in which several handlers share an address.

**Which releases qualify.** Each new set of slots extends the previous one. The rows
[`NI_SYS_CALL_TABLE_X86_64`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L525)
and
[`NI_SYS_CALL_TABLE_AARCH64`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L539)
specify the following additions.

| Row | From | Slots added |
|---|---|---|
| x86_64 `sys_call_table` | 5.4 | 103 slots in total, comprising 134, 174, 177–178, 180–185, 205, 211, 214–215, 236 and 336–423 |
| | 5.10 | 156 ([`_sysctl`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscalls/syscall_64.tbl#L168)) |
| | 6.8 | 212 (`lookup_dcookie`) |
| aarch64 `sys_call_table` | 5.15 | 42, 244–259, 295–423 |
| | 6.8 | 18 ([`lookup_dcookie`](https://elixir.bootlin.com/linux/v6.12/source/scripts/syscall.tbl#L30)) |

For each ABI, the first release listed is the earliest one for which we have a measured layout.
For x86_64, the source comment records measurements from v5.4 to v6.11. If the release is older
than all applicable layouts, the search stops with `NAME_FREE_BELOW_FLOOR_WARNING`. An unknown
release gives `NAME_FREE_NO_RELEASE_WARNING`.

The x86_64 row excludes slot 335 throughout. From v6.11 onwards,
[`uretprobe`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscalls/syscall_64.tbl#L347)
uses this slot.

The last two x86_64 additions each follow the corresponding kernel change by one release. Kernel
v5.8 still lists
[`sys_sysctl`](https://elixir.bootlin.com/linux/v5.8/source/arch/x86/entry/syscalls/syscall_64.tbl#L167).
In v5.9, the stub replaced `_sysctl`, but the row first checks slot 156 in v5.10. Similarly,
v6.6 still lists
[`sys_lookup_dcookie`](https://elixir.bootlin.com/linux/v6.6/source/arch/x86/entry/syscalls/syscall_64.tbl#L223).
The kernel retired `lookup_dcookie` in v6.7, including slot 18 on aarch64 (see
[`__NR_lookup_dcookie`](https://elixir.bootlin.com/linux/v6.7/source/include/uapi/asm-generic/unistd.h#L74)).
Pakunoda starts checking the affected slots in v6.8. Consequently, the search leaves one
additional unused slot unchecked on v5.9 and v6.7 for the respective layouts.

**Worked example** (illustrative). On x86_64 v6.8, slot 335 is still unused. Suppose a run of 89
identical pointers starts at word index 1,401 in the search window. The pointers occupy slots
335 to 423 and contain `0xffffffff81091c40`. At this address, `mov rax, -38` followed by `ret`
returns `-ENOSYS`.

The row requires the stub in slots 336 to 423 of this block. It leaves slot 335 open. Two bases
can therefore account for the run, at word indices 1,065 and 1,066.

With base 1,065, slot 134 coincides with the actual slot 133, which contains a handler. This
candidate fails. At 1,066, all 105 pinned slots point to the stub and the seven native-only
slots point elsewhere. Slot 462 is the first word that does not point into kernel text. After
excluding the stub, we find no duplicate handler addresses. Pakunoda publishes the address at
word index 1,066.

**Pinned by.** [`test_sys_call_table_name_free.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sys_call_table_name_free.py)
(`TestRows`, `TestReturnsConstant`, `TestX86Tables`, `TestArmTables`, among them
`test_below_the_measured_floor_it_abstains` and `test_duplicated_handlers_fail_the_distinctness_test`)
and [`test_sys_call_table_name_free_rows.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sys_call_table_name_free_rows.py).

### The compatibility tables and the change in v6.9 {#the-compat-tables-and-the-69-change}

**What is read.** Pakunoda uses the same search window for
[`NI_IA32_SYS_CALL_TABLE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L555)
and
[`NI_X32_SYS_CALL_TABLE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py#L587).
Both rows require eight-byte pointers (`word_bytes=8`) and a release of v5.4 or later.

**The check.** Both rows are optional. A missing compatibility symbol alone cannot start the
name-free search. Once a required symbol triggers it, Pakunoda also checks the applicable rows
for missing compatibility tables. A unique match supplies the address. If the search finds no
match or more than one, Pakunoda logs the outcome without recording a refusal.

For ia32, the longest block of pinned slots spans 387 to 392. Hence, the search considers runs
of six words or more. The row also lists slots where ia32 supplies a handler while the native or
x32 table contains the stub.

The x32 ABI reserves slots 512 to 547 for x32-specific calls. Its row therefore has an explicit
limit of 548 entries (`max_slots`). On a v5.4 build that we examined, `sys_call_table` follows
the x32 array immediately. Without this limit, the search would read both arrays as a single
table.

A known `_etext` prevents Pakunoda from measuring the text extent from the page tables. In that
case, the name-free route supplies neither compatibility table.

**Why these rows are optional.** By v6.12, x86_64 dispatches system calls through the `switch`
in
[`x64_sys_call`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscall_64.c#L30).
The kernel retains
[`sys_call_table`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/entry/syscall_64.c#L24)
for the system-call tracer (see the comment above
[`sys_call_table`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/trace_syscalls.c#L506)).
For the compatibility ABIs, `ia32_sys_call` and `x32_sys_call` replaced the arrays entirely.

Mainline v6.8 was the last release with `ia32_sys_call_table` and `x32_sys_call_table`.
Backports to v5.15.154, v6.1.85, v6.6.26 and v6.8.5 mean that the major and minor release
numbers alone cannot tell us whether the arrays exist.

An absent compatibility table is thus a normal result. Volatility 3 reads `ia32_sys_call_table`
if the profile supplies its address and skips it otherwise.

**Pinned by.** The relevant cases in
[`test_sys_call_table_compat_rows.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sys_call_table_compat_rows.py)
are `test_a_kernel_without_compat_tables_invents_none`,
`test_optional_rows_alone_never_open_it`, `test_x32_abutting_native_is_bounded_by_its_abi_size`
and `test_the_stub_run_length_follows_the_shortest_block`.

### How Volatility determines the table length {#where-the-table-ends-and-how-volatility-sizes-it}

**What is read.** The `function_tables` step publishes only the base address. A later step
measures the number of entries, NR, from the contents of `sys_call_table` and can mark the end
(see [`vdso_mapping`](vdso_mapping.md)).

**Volatility's rule.** The plugin `linux.check_syscall` derives the table length independently.
It reads no explicit entry count from the profile. In Volatility 3 v2.28.0, the plugin requires
an Intel kernel layer
([`architectures`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/plugins/linux/malware/check_syscall.py#L37)),
which excludes arm64.

With a disassembler available, the plugin looks for the immediate operand of a `CMP` instruction
in the first six bytes of one function (see
[`_get_table_info_disassembly`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/plugins/linux/malware/check_syscall.py#L87)).
The pointer size selects `system_call_fastpath` for a 64-bit kernel or `sysenter_do_call` for a
32-bit kernel.

If this yields no length, for example because the function name is missing,
[`_get_table_info_other`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/plugins/linux/malware/check_syscall.py#L77)
takes the smallest positive estimate available. One estimate counts the `__syscall_meta__*`
symbols
([`_get_table_size_meta`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/plugins/linux/malware/check_syscall.py#L64)).
The other divides the distance from the table base to the next symbol at a higher address by the
pointer size
([`_get_table_size_next_symbol`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/plugins/linux/malware/check_syscall.py#L41)).

Volatility uses the same procedure for `ia32_sys_call_table` (see
[the ia32 branch](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/plugins/linux/malware/check_syscall.py#L160-L167)).
If the next symbol lies far beyond a synthesised table, the second estimate can include
unrelated data. A symbol at or near the end limits this overestimate.

**Pinned by.** The [`vdso_mapping`](vdso_mapping.md#details) page lists the tests for the end of
the table.

## Why the answer is unique

A single handler address can also occur in the system-call metadata next to the table. The named
route therefore checks whether at least eight addresses occur at their respective ABI offsets.
If several bases pass, the native-only slots must identify exactly one of them. Otherwise,
Pakunoda reports the ambiguity.

Without handler names, the unused slots identify the table. All pinned slots must point to a
single function that returns `-ENOSYS`. The native x86_64 and x32 tables share many of these
slots, so their signatures also specify where the stub must be absent. The limit of 548 entries
keeps an adjacent native table separate from x32. Across the rows for one symbol, exactly one
base must pass.

### When it declines

- If the caller supplies no symbol table, the warning includes *"was not attempted: identifying
  a function-pointer table needs kallsyms' symbol table …"*.
- The named route requires `_etext` and a linear search window. Failure to establish either
  gives `FINGERPRINT_NO_WINDOW_WARNING`.
- If no row resolves at least eight handlers including an anchor, the warning is
  `FINGERPRINT_NO_ABI_WARNING`. It ends with *"The kernel's symbol table names too few system
  calls to identify the array by its contents."*
- If no candidate matches eight entries, Pakunoda reports `FINGERPRINT_ARRAY_NO_MATCH_WARNING`.
  Several matching bases give `FINGERPRINT_ARRAY_AMBIGUOUS_WARNING` if the native-only slots
  fail to resolve the tie.
- The name-free search requires a known release (`NAME_FREE_NO_RELEASE_WARNING`), at least one
  measured layout for that release (`NAME_FREE_BELOW_FLOOR_WARNING`) and a readable, linear
  window after the text extent (`NAME_FREE_NO_WINDOW_WARNING`). A search that finds no match
  gives `NAME_FREE_NO_MATCH_WARNING`. Several matches give `NAME_FREE_AMBIGUOUS_WARNING`. For a
  required symbol, Pakunoda appends the reason to any earlier refusal.
- The optional tables `ia32_sys_call_table` and `x32_sys_call_table` can be absent because of
  the build configuration or the change in dispatch. Their absence alone never triggers a
  search. Pakunoda logs a failed attempt without recording a refusal.

For the separate check of the table end, see [`vdso_mapping`](vdso_mapping.md). The
[regimes](../../how-it-works/regimes.md) page describes when each method runs. The
[symbol index](index.md) lists the other symbols.

## Source and tests

- [`recovery/fingerprints.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/fingerprints.py)
- [`recovery/sys_call_table_name_free.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sys_call_table_name_free.py)
- [`symbol_synthesis/function_tables.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/function_tables.py)
- [`test_fingerprints.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_fingerprints.py)
- [`test_sys_call_table_name_free.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sys_call_table_name_free.py)
- [`test_sys_call_table_name_free_rows.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sys_call_table_name_free_rows.py)
- [`test_sys_call_table_compat_rows.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sys_call_table_compat_rows.py)
