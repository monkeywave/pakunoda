---
kernel_ref: v6.12
regimes: [KALLSYMS_ALL=n, KALLSYMS=n, no-BTF]
arch: [x86_64, aarch64, x86_32]
technique: [pointer chain, data scan]
source:
  - src/pakunoda/symbol_synthesis/pointer_chains.py
  - src/pakunoda/symbol_synthesis/init_mm.py
  - src/pakunoda/symbol_synthesis/init_mm_scan.py
  - src/pakunoda/recovery/layout/derived.py
tests:
  - tests/unit/test_data_symbols_init_mm.py
  - tests/unit/test_init_mm_walker_confirmation.py
  - tests/unit/test_pipeline_pointer_following.py
  - tests/unit/recovery/layout/test_derived.py
---

# `init_mm`

The kernel's own `mm_struct`, `init_mm`, describes the kernel address space used by kernel
threads. Volatility 3's `LinuxStacker` reads its address before any plugin runs (see
`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `struct mm_struct init_mm` defined in [`init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L32) |
| Used when | Kallsyms omits `init_mm`. With `KALLSYMS_ALL=n`, the table contains only text symbols and, from v6.10, the section markers `__start_` and `__stop_`. With `KALLSYMS=n`, there is no table. The `__ksymtab` carve can supply `init_mm` only if the kernel exports it, as in some 2.6.26 builds. On x86, the export existed through 2.6.28. From 2.6.25, it required `CONFIG_UNUSED_SYMBOLS` (see [`EXPORT_UNUSED_SYMBOL`](https://elixir.bootlin.com/linux/v2.6.26/source/arch/x86/kernel/init_task.c#L17)). |
| Architectures | x86_64, aarch64 and x86_32. The BTF method has no architecture-specific restriction. Without BTF, rule F uses a code decoder on x86_64 and aarch64. On x86_32, it counts pointer-sized immediate values. |
| Kernel versions | All supported releases contain `init_mm`. |
| Pakunoda function | With BTF, `init_mm.SwapperPgDirStep` checks the result of `pointer_chains.recover_borrowed_init_mm`. Without BTF, the layout leg calls `derived.derive_init_mm`. |

## What it is in the kernel

The kernel defines [`init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L32)
as a static
[`struct mm_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L790)
in `.data`. Four members of the initialiser are of interest here.

- The pointer [`init_mm.pgd`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L34)
  identifies the kernel page-table root, [`swapper_pg_dir`](swapper_pg_dir.md). On arm64 from
  v4.20 through v6.8,
  [`INIT_MM_CONTEXT`](https://elixir.bootlin.com/linux/v6.8/source/arch/arm64/include/asm/mmu.h#L76)
  first sets the pointer to the boot table `init_pg_dir`. During boot, `paging_init` changes
  [`init_mm.pgd`](https://elixir.bootlin.com/linux/v6.8/source/arch/arm64/mm/mmu.c#L803) to
  `swapper_pg_dir`.
- The initial value of
  [`mm_users`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L35) is 2 and that of
  [`mm_count`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L36) is 1.
- The list head
  [`init_mm.mmlist`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L41) initially
  points to itself. When the kernel swaps out a process's pages, it adds the corresponding
  `mm_struct` to this list (see
  [`list_add`](https://elixir.bootlin.com/linux/v6.12/source/mm/rmap.c#L1910)). The list can
  therefore contain entries at capture time.

Since v5.14, `setup_arch` calls
[`setup_initial_init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L50) during
boot to set
[`end_code`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L922). Both
32-bit and 64-bit x86 kernels pass
[`_etext`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup.c#L843), as does
arm64 (see
[`_etext`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/setup.c#L280)).
Earlier versions assign `_etext` directly in `setup_arch`. See the v5.13 assignments to
[`end_code`](https://elixir.bootlin.com/linux/v5.13/source/arch/x86/kernel/setup.c#L874) on x86
and [`end_code`](https://elixir.bootlin.com/linux/v5.13/source/arch/arm64/kernel/setup.c#L302)
on arm64.

Initially,
[`init_task.active_mm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L84)
points to `init_mm` and
[`init_task.mm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L83) is NULL.
However, the idle task can borrow the address space of the last process. At capture time,
`active_mm` therefore often points to a user process's `mm_struct` in slab memory. When the CPU
switches from the idle task to another task,
[`context_switch`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L5272)
clears the idle task's
[`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L5301).

On x86, `CONFIG_INTEL_TXT` adds another static `mm_struct` (see
[`tboot.o`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/Makefile#L82)). This
object, [`tboot_mm`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/tboot.c#L97),
has the same `pgd` as `init_mm`. Its initialiser sets `mmlist` to
`LIST_HEAD_INIT(init_mm.mmlist)`. Thus, the pointer refers to the list head in `init_mm`.

## How Pakunoda finds it

**With BTF**, symbol synthesis proceeds as follows in regimes 2 and 3. The first chart shows the
case in which `active_mm` supplies the pointer and BTF describes both `pgd` and `mmlist`.

1. **Read the address space.** At the offset supplied by BTF, `recover_borrowed_init_mm` reads
   `init_task.active_mm`. If this gives no pointer, it tries `init_task.mm`. The first valid
   pointer gives a provisional address for `init_mm`.
2. **Check `pgd`.** The step `SwapperPgDirStep` reads `pgd` in the referenced `mm_struct`. If
   the pointer lies within the
   [kernel-image window](../../reference/glossary.md#kernel-image-window), Pakunoda retains the
   provisional value. On x86_64 and arm64, a user process's `pgd` lies outside this window. On
   x86_32, the window lies within the [direct map](../../reference/glossary.md#direct-map), so
   the same check can accept a user `pgd`.
3. **Search near `init_task`.** Otherwise, `_scan_for_init_mm` examines 8 MiB on either side of
   `init_task` at pointer-sized intervals. If the read raises an exception, it retries with 4
   MiB on each side. The `pgd` must be a 4 KiB-aligned image address. Where BTF gives the
   offsets, `mm_count` must lie between 1 and 10 and `mm_users` between 1 and 1000.
4. **Compare with vmcoreinfo.** For `SYMBOL(swapper_pg_dir)`, convert the link address in the
   accepted `VMCoreinfoFacts` back to the [live frame](../../reference/glossary.md#link-frame).
   Exactly one candidate must have this `pgd` and pass the `mmlist` check. When the offset is
   available, the candidate must head its own list (`next == node` or
   `node->next->prev == node`).
5. **Test the page-table roots.** Without that symbol in vmcoreinfo,
   `_confirm_init_mm_by_walker` tests the distinct `pgd` values. Exactly one root must reproduce
   the known mapping of `init_task`. More than 16 distinct values or a second working root ends
   the search. As in step 4, exactly one candidate on the confirmed root must remain after the
   `mmlist` check. Without the offset, only one candidate may have this root in the first place.
6. **Update the result.** A confirmed address replaces the borrowed value. If the scan cannot
   confirm a candidate, Pakunoda withdraws the provisional address. One exception applies to
   this procedure. Without a BTF offset for `mm_struct.pgd`, steps 2 to 6 do not run. Any
   provisional value then remains unchecked.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(read active_mm.pgd) --> B{pgd in image?}
    B -->|yes| P[init_mm published]
    B -->|no| S(scan .data near init_task)
    S --> C(confirm pgd: vmcoreinfo or walker)
    C --> M{one heads mmlist?}
    M -->|yes| P
    M -->|no| X[declined]
```

**Without BTF**, rule F of the layout leg (`recovery/layout/derived.py`) needs the page-table
root first. A named root takes precedence. The table can contain `swapper_pg_dir` from kallsyms
or vmcoreinfo, or the x86_64 names `init_top_pgt` and `init_level4_pgt`.

If the root is missing but the table contains `init_mm`, e.g. from `__ksymtab` on 2.6.26, the
walker looks for the root in `init_mm`. If this name is also missing or the object yields no
candidate, the walker examines the data following kernel text.

It looks for a page-aligned address in the image up to 63 words before a word containing
`_etext`. Exactly one distinct root must reproduce the mapping of `init_task`. See method 5 on
the [`swapper_pg_dir`](swapper_pg_dir.md) page. If the table still lacks `init_mm`, rule F uses
the resulting root.

1. **Read the data.** Start at `_etext` and read up to 64 MiB.
2. **Locate `init_mm.pgd`.** Find each pointer-aligned word equal to the root address. Starting
   at the match, inspect 64 words for `_etext`, the value of `end_code`. Exactly one match must
   satisfy both conditions.
3. **Enumerate possible bases.** Examine up to 48 words before the match. Stop at the first
   kernel virtual address, unreadable word or address outside the image window. In the static
   object, the members before `pgd` normally contain no kernel virtual address. From v6.1
   onwards, `CONFIG_DEBUG_SPINLOCK` and `CONFIG_LOCKDEP` can invalidate this assumption.
4. **Count references.** Examine the kernel text from `_stext` to `_etext`. If a decoder is
   available, count the references to each base in the decoded instructions. Otherwise, count
   pointer-sized immediate values.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart LR
    R(root: named or derived) --> H(pgd words with _etext near)
    H --> E{exactly one hit?}
    E -->|yes| C(bases below the hit)
    C --> T{clear vote winner?}
    T -->|yes| P[init_mm published]
    E -->|no| X[declined]
    T -->|no| X
    R -->|no root or text bounds| X
    C -->|no base| X
```

## Details

The first three sections describe the BTF method. The last two cover rule F. Where a constant
has an entry in [Thresholds](../../reference/thresholds.md), the text links to it.

### The borrowed value

**What is read.** Pakunoda reads `init_task.active_mm` or, if necessary, `init_task.mm` at the
offset specified by BTF. It uses arithmetic address translation to read `pgd` in the referenced
`mm_struct`. No page-table walk is necessary at this point.

**The check.** The function
[`recover_borrowed_init_mm`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L268)
publishes the [de-shifted](../../reference/glossary.md#de-shift) pointer provisionally. If BTF
supplies the `pgd` offset,
[`_pgd_from_borrowed_mm`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm.py#L388)
checks both bounds of the
[kernel-image window](../../reference/glossary.md#kernel-image-window). An address inside the
window confirms the borrowed value and gives the page-table root (see
[`SwapperPgDirStep`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm.py#L332)).

If neither task pointer yields an address, the translation fails, `pgd` is unreadable or outside
the window, or the window is unavailable, the step proceeds to the scan. Without the `pgd`
offset, it skips both the check and the scan.

**Why.** The initialiser sets
[`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L84) to `&init_mm`.
Once the idle task borrows the previous process's address space, this pointer can refer to an
object in slab memory. It can also be NULL while another task runs on the CPU.

On x86_64 and arm64, the `pgd` of a user process is a
[direct-map](../../reference/glossary.md#direct-map) address outside the image. In contrast,
`init_mm.pgd` points to `swapper_pg_dir` inside the image. This distinction requires no
additional threshold. On x86_32, a user `pgd` can lie inside the image window because the window
itself lies within the direct map.

![init_task's active_mm names init_mm at boot and a borrowed slab mm_struct at capture. On x86_64 and arm64 only init_mm's pgd lies in the image window](../../assets/diagrams/init-task-chain.svg)

**Pinned by.** See
[`TestSynthesizeDataSymbols`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py#L237),
[`TestSwapperPgDirStep`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_symbol_synthesis_phases.py#L290)
and
[`TestWithdrawalWording`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_init_mm.py#L188).

### Scanning near init_task

**What is read.** The first read covers `.data` within a
[scan radius](../../reference/thresholds.md#init-mm-scan-radius) of 8 MiB around `init_task`. If
the read raises an exception, Pakunoda reduces the radius to
[4 MiB](../../reference/thresholds.md#init-mm-scan-fallback-radius) and retries (see
[`_INIT_MM_SCAN_RADII`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm_scan.py#L148)).
A read that returns fewer bytes than the fields require leads to a truncation warning without a
retry.

**The check.** The function
[`_plausible_mm_slots`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm_scan.py#L369)
advances by one pointer width at a time. At each position, it reads `pgd` at the BTF offset. The
stored value must be non-zero. After masking the tag bits, the address must lie within the
kernel-image window and have 4 KiB alignment (`& 0xFFF == 0`). If the corresponding offsets are
available, the function also requires `1 <= mm_count <= 10` and `1 <= mm_users <= 1000`.

**Why these values.** The kernel initialises
[`mm_users`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L35) to 2 and
[`mm_count`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L36) to 1. Borrowing an
address space for lazy TLB handling can increase `mm_count`. The upper limits of
[10](../../reference/thresholds.md#init-mm-scan-mm-count-max) and
[1000](../../reference/thresholds.md#init-mm-scan-mm-users-max) are heuristic bounds, not
calibrated. The common lower limit of 1 has no entry in the threshold table.

Tighter limits could exclude the actual `init_mm` on a busy system. Wider limits would admit
more unrelated data. These tests give us candidates, which the following step must confirm. A
separate test checks that the radius covers all measured distances in the corpus.

![Three schematic address lines with the kernel-image window on x86_64, arm64 and x86_32. On x86_32 the window lies inside the direct map](../../assets/diagrams/kernel-image-window.svg)

**Pinned by.** See
[`TestInitMmScanFilters`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py#L950),
[`TestScanRadiusCoversTheCorpus`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_init_mm.py#L381)
and
[`TestNarrowingWhenTheWidestWindowCannotBeRead`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_init_mm.py#L393).

### Confirming a candidate

**What is read.** Pakunoda looks for `SYMBOL(swapper_pg_dir)` in vmcoreinfo. If the note lacks
this entry, the page-table walker tests the `pgd` values from the scan.

**The check.** The raw note contains a runtime address. Pakunoda stores the corresponding link
address in `VMCoreinfoFacts`. For comparison with the value in memory,
[`_expected_pgd_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm.py#L278)
adds the slide back to this address. A candidate must contain this address in `pgd`. If BTF
gives the offset of `mmlist`, the candidate must also head its own list. An empty list satisfies
`next == node`. For a non-empty list, `next->prev == node` must hold (see
[`_heads_its_own_list`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm_scan.py#L151)).
The function
[`_pgd_confirmed_verdict`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm_scan.py#L497)
requires exactly one candidate after these checks.

Without the symbol, the scan returns the nearest candidate as unconfirmed (see
[`_nearest_unconfirmed_verdict`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm_scan.py#L545)).
The function
[`_confirm_init_mm_by_walker`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm.py#L97)
then considers every distinct `pgd` from the scan. With no candidates or more than
[16 distinct candidate `pgd` values](../../reference/thresholds.md#init-mm-walker-pgds), the
check stops. Otherwise,
[`_sole_working_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm.py#L125)
tests the roots until it finds a second one that passes the
[self-test](../../reference/glossary.md#self-test) or exhausts the set.

Exactly one root must work. Of the candidates with this root, exactly one must pass the list
check, which Pakunoda skips if the offset is missing. A confirmed `init_mm` replaces the
borrowed value, and
[`_publish_swapper_pg_dir`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm.py#L319)
publishes `swapper_pg_dir`. If confirmation fails,
[`_file_init_mm_refusals`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm.py#L295)
withdraws the borrowed value or records why no address was available.

**Why.** Proximity to `init_task` cannot identify a static object. Even an independent root does
not always suffice. The object
[`tboot_mm`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/tboot.c#L97) contains
the same [`pgd`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/tboot.c#L99) as
`init_mm`, but its
[`mmlist`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/tboot.c#L105) points to
the list head in `init_mm`. This is why the [list-head](../../reference/glossary.md#list-head)
check excludes it.

The limit of 16 distinct `pgd` values is a heuristic bound. A smaller limit could exclude a
window with many candidates. A larger one would require Pakunoda to construct and test more
walkers.

**Worked example** (illustrative values). Three positions pass the initial checks. Two contain
`0xffffffff8340a000` in `pgd` and one contains `0xffffffff83411000`. The link address of
`swapper_pg_dir` in the accepted `VMCoreinfoFacts` is `0xffffffff82e0a000`. Adding the
[slide](../../reference/glossary.md#slide) of `0x600000` gives `0xffffffff8340a000`, leaving two
candidates.

In the first, `mmlist.next` points to the list head itself. In the second, it points to the
first object's list head. The first object is therefore `init_mm`. The second has the layout of
`tboot_mm`.

**Pinned by.** See
[`TestProvableSelection`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_init_mm.py#L112),
[`TestHeadsItsOwnList`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_init_mm.py#L261),
[`TestStaticTwinIsRejected`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_init_mm.py#L290),
[`TestUnconfirmedFallback`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_init_mm.py#L155)
and
[`TestConfirmByWalker`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_init_mm_walker_confirmation.py#L34).

### Rule F: the pgd word

**What is read.** The function
[`_data_span`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L495)
reads from `_etext` to the end of the image window or for
[64 MiB](../../reference/thresholds.md#derived-data-scan-cap), whichever comes first.

**The check.** The function
[`_pgd_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L523)
looks for pointer-aligned words that contain the address of the root. Starting at each match,
[`_end_code_slot`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L514)
examines [64 words](../../reference/thresholds.md#derived-end-code-words) for `_etext`. The
count includes the word containing the root, so `end_code` can be at most 63 words later.
Exactly one match must remain.

The function
[`_base_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L558)
considers each of the 1 to [48](../../reference/thresholds.md#derived-max-pgd-words) words
before the match as a possible base. The first kernel virtual address, unreadable word or
address outside the image window ends the search.

**Why these values.** During boot,
[`setup_initial_init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L50) writes
`_etext` to [`end_code`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L54), which
follows `pgd` in `struct mm_struct`. Before v5.14, `setup_arch` assigned this value directly.
The kernel makes no corresponding assignment to `tboot_mm.end_code`.

In the usual static layout, no member before `pgd` holds a kernel virtual address. In v6.12,
this part of the structure contains
[`mm_count`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L804), the
maple tree
[`mm_mt`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L807), the mmap
bases and
[`task_size`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L816).
Through v6.9, the callback
[`get_unmapped_area`](https://elixir.bootlin.com/linux/v6.9/source/include/linux/mm_types.h#L781)
also occurs here and remains NULL in `init_mm`. Before v6.1, the VMA list
[`mmap`](https://elixir.bootlin.com/linux/v6.0/source/include/linux/mm_types.h#L488) and the
tree root [`mm_rb`](https://elixir.bootlin.com/linux/v6.0/source/include/linux/mm_types.h#L489)
occupied the place of `mm_mt`. The initialiser left both empty.

Under these conditions, the search reaches the base of `init_mm` before it encounters a kernel
virtual address.

Two debugging options can invalidate this assumption from v6.1 onwards. With
`CONFIG_DEBUG_SPINLOCK`, the `owner` of the lock in
[`mm_mt`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L33) starts at
[`SPINLOCK_OWNER_INIT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/spinlock_types_raw.h#L27)
(`-1`). The function
[`is_kernel_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L411)
accepts this value on all three architectures. With `CONFIG_LOCKDEP`,
[`MTREE_INIT_EXT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/maple_tree.h#L259)
stores the address of the lock map of `init_mm` in the same part of the structure. In both
cases, `_base_candidates` stops inside the object and misses its base.

Since `LOCKDEP` selects
[`KALLSYMS_ALL`](https://elixir.bootlin.com/linux/v6.12/source/lib/Kconfig.debug#L1519),
kallsyms normally supplies `init_mm` on these builds. The function
[`derive_instances`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L773)
runs rule F only if the name is missing. A build with `DEBUG_SPINLOCK` alone lacks this
protection. If rule F runs on such a layout, the correct base is absent from the candidate set.

The limits of 64 words, 48 words and 64 MiB are heuristic bounds, not calibrated. The
corresponding entries in the threshold table explain the consequences of changing each limit.

![Rule F: init_mm's pgd word, _etext among the 64 words from it, the candidate bases before it with their votes, and tboot_mm's pgd without _etext](../../assets/diagrams/init-mm-data-side.svg)

**Pinned by.** See
[`test_pgd_hits_drop_the_tboot_decoy`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L655),
[`test_base_candidates_stop_at_the_first_kernel_va`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L680)
and
[`test_init_mm_refused_without_an_end_code_hit`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L757).

### Rule F: the base vote

**What is read.** Rule F reads kernel text in `[_stext, _etext)` once. If `_stext` is missing,
it uses `_text` as the start.

**The check.** The function
[`_vote`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L602)
counts references to each proposed base. On x86_64 and aarch64,
[`_decoder_votes`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L577)
decodes up to 64 KiB of each function body (see
[`CHUNK_BYTES`](../../reference/thresholds.md#derived-chunk-bytes)). Without a decoder,
[`_immediate_votes`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L596)
counts occurrences of the base as a pointer-sized immediate value.

The function
[`_mm_verdict`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L627)
requires at least [8 votes](../../reference/thresholds.md#derived-min-votes) for the leading
base. The second-highest vote count must not exceed half the highest count. After subtracting
the slide, the layout leg applies the [gap-only](../../reference/glossary.md#gap-only) rule
through
[`_adopt_layout_derivations`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L459).
The result appears under [synthesized symbols](../../reference/glossary.md#synthesized-symbols).

**Why.** Kernel code frequently refers to `&init_mm` directly. It also refers to members such as
[`init_mm.pgd`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/mm/fault.c#L186). The
candidates all precede `pgd`, so references to this member or a later one do not count towards
any base.

The minimum of 8 votes and the factor of two are heuristic margins, not calibrated. The
[`MIN_VOTES` row](../../reference/thresholds.md#derived-min-votes) gives no derivation. Weaker
requirements could let an unrelated pointer constant determine the result. Stricter ones could
exclude a small kernel.

**Worked example** (illustrative values). The word at `0xffffffff8340b2c8` contains the root
address `0xffffffff8340a000`. Reading backwards, we find NULL, NULL and `3`, then a kernel
virtual address. The possible bases are therefore `…b2c0`, `…b2b8` and `…b2b0`. The decoder
counts 1, 0 and 214 references, respectively. Only `0xffffffff8340b2b0` meets both requirements.

**Pinned by.** See
[`test_init_mm_by_decoder_vote`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L702),
[`test_init_mm_by_immediates_without_a_decoder`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L736)
and
[`test_init_mm_vote_without_a_clear_winner_is_refused`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L728)
for the vote. The tests in
[`TestAdoptLayoutDerivations`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_ksymtab_carve_delta.py#L326)
check that adoption fills gaps only.

## Why the answer is unique

The static object `init_mm` lies within the kernel-image window. On x86_64 and arm64, a borrowed
`active_mm` whose `pgd` lies in the direct map refers to a user address space. The step discards
this provisional address unless the scan confirms it independently.

A scan sets `InitMmCandidate.confirmed` only for a match with the expected `swapper_pg_dir` or
for a candidate on the single working root. Distance alone cannot establish identity. Since
`init_mm` and `tboot_mm` share a `pgd`, we also need the links in `mmlist` to distinguish them.
Following `tboot_mm.mmlist.next` and reading `prev` does not lead back to `tboot_mm.mmlist`.

Kernels with `CONFIG_EFI` have a third static object,
[`efi_mm`](https://elixir.bootlin.com/linux/v6.12/source/drivers/firmware/efi/efi.c#L67).
Generic code has defined
[`efi_mm`](https://elixir.bootlin.com/linux/v4.17/source/drivers/firmware/efi/efi.c#L78) since
v4.17. This object heads its own
[`mmlist`](https://elixir.bootlin.com/linux/v6.12/source/drivers/firmware/efi/efi.c#L74) and
therefore passes the list check. Its `pgd` fails the earlier filter in
[`_plausible_mm_slots`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm_scan.py#L369).

The initialiser leaves `pgd` unset. On x86_64,
[`efi_alloc_page_tables`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/platform/efi/efi_64.c#L68)
obtains the pages from
[`__get_free_pages`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/platform/efi/efi_64.c#L76)
in the direct map. The arm64 function
[`efi_virtmap_init`](https://elixir.bootlin.com/linux/v6.12/source/drivers/firmware/efi/arm-runtime.c#L52)
calls
[`pgd_alloc`](https://elixir.bootlin.com/linux/v6.12/source/drivers/firmware/efi/arm-runtime.c#L56),
which also gives a direct-map address. On x86_32,
[`efi_alloc_page_tables`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/platform/efi/efi_32.c#L68)
allocates no pages and `pgd` remains NULL.

Rule F relies on two values. After boot, `init_mm.pgd` contains the root and `init_mm.end_code`
contains `_etext`. This second value distinguishes `init_mm` from `tboot_mm`. To identify the
base, Pakunoda counts the references in the code. The kernel refers to `&init_mm` much more
often than to the other candidates. To qualify, the leading base needs at least 8 references
(`MIN_VOTES`) and at least twice as many as the next candidate.

### When it declines

- `INIT_MM_WITHDRAWN_WARNING` indicates that the check could not place the borrowed `pgd` in the
  image window and neither the scan nor the walker confirmed an address. Pakunoda removes the
  provisional result. The warning attributes the object to the last process even if only the
  read of `pgd` failed.
- `INIT_MM_NOT_IDENTIFIED_WARNING` means that no borrowed address was available. The message
  includes the reason why the scan failed.
    - The window was unreadable (`INIT_MM_SCAN_UNREADABLE_WARNING`) or too short
      (`INIT_MM_SCAN_TRUNCATED_WARNING`).
    - The architecture supplied no image window, or no position passed the filters when the
      expected `pgd` was unknown (`INIT_MM_SCAN_NO_CANDIDATE_WARNING`).
    - With a usable window and a known `pgd`, no candidate matched this value or at least two
      matches passed the list check (`INIT_MM_SCAN_NOT_CONFIRMED_WARNING`). This includes a scan
      in which no position passed the initial filters.
    - Every matching candidate failed the `mmlist` check (`INIT_MM_SCAN_UNLINKED_TWIN_WARNING`).
    - The nearest candidate remained unconfirmed (`INIT_MM_UNCONFIRMED_WARNING`, "distance does
      not identify a static symbol").
- **Rule F.** If the table lacks a named root and the walker cannot derive one,
  `INIT_MM_NO_DTB_REFUSAL` refers to the walker report for the cause. On buildroot 4.19.91 i386
  [PAE](../../reference/glossary.md#pae) without a vmcoreinfo note, the report includes "0 pass
  the init_task self-test". The 2-level walker cannot read a PAE root (roadmap OD-2). Rule F
  also requires a start marker (`_stext` or `_text`) and the end marker `_etext`
  (`INIT_MM_NO_TEXT_REFUSAL`). Exactly one root word must have `_etext` nearby
  (`INIT_MM_HIT_REFUSAL`). If no possible base precedes the match, the rule reports
  `INIT_MM_BASE_REFUSAL`. An inconclusive vote gives `INIT_MM_VOTE_REFUSAL`.

See [regimes](../../how-it-works/regimes.md) for the conditions under which each method runs and
the [symbol index](index.md) for the remaining symbols.

## Source and tests

- [`symbol_synthesis/pointer_chains.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py)
- [`symbol_synthesis/init_mm.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm.py)
- [`symbol_synthesis/init_mm_scan.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm_scan.py)
- [`recovery/layout/derived.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py)
- [`pipeline_stages/layout_leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py)
- Tests: [`test_data_symbols_init_mm.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_init_mm.py),
  [`test_init_mm_walker_confirmation.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_init_mm_walker_confirmation.py),
  [`test_pipeline_pointer_following.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py),
  [`recovery/layout/test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py)
