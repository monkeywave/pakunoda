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

`init_mm` is the kernel's own `mm_struct`, the address space of kernel threads; Volatility 3's
`LinuxStacker` reads its address before any plugin runs (`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `struct mm_struct init_mm` defined in [`init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L32) |
| Used when | kallsyms does not name it: a `KALLSYMS_ALL=n` table holds only text symbols and `__start_`/`__stop_` section markers, and a `KALLSYMS=n` kernel has no table. The `__ksymtab` carve names `init_mm` only on a kernel that exports it, such as 2.6.26. |
| Architectures | x86_64, aarch64 and x86_32. The BTF route is architecture-neutral. The no-BTF route (rule F) votes with a code decoder on x86_64 and aarch64 and counts pointer immediates on x86_32. |
| Kernel versions | No release range: the object exists on every kernel Pakunoda reads. |
| Pakunoda function | `pointer_chains.recover_borrowed_init_mm`, settled by `init_mm.SwapperPgDirStep`; without BTF `derived.derive_init_mm` |

## What it is in the kernel

[`init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L32) is a static
[`struct mm_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L790)
in `.data`. Its initialiser sets four members that Pakunoda relies on:

- [`init_mm.pgd`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L34) is
  `swapper_pg_dir`, the kernel page-table root ([`swapper_pg_dir`](swapper_pg_dir.md)).
- [`mm_users`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L35) is 2 and
  [`mm_count`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L36) is 1.
- [`init_mm.mmlist`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L41) is an
  empty list head that points at itself.

At boot, `setup_arch` calls
[`setup_initial_init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L50), which
writes [`end_code`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L922).
x86_64 passes [`_etext`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup.c#L843)
and arm64 passes [`_etext`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/setup.c#L280).

The swapper task names `init_mm` too:
[`init_task.active_mm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L84) is
`&init_mm` and [`init_task.mm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L83)
is NULL. That holds only at boot. The idle task borrows the last process's address space, so at
capture `active_mm` usually points at a user `mm_struct` in the slab.

x86_64 has a twin. [`tboot_mm`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/tboot.c#L97)
is another static `mm_struct` with the same `pgd`, and its `mmlist` is initialised to
`LIST_HEAD_INIT(init_mm.mmlist)`, so it points at `init_mm`'s list head rather than its own.

## How Pakunoda finds it

With BTF (the synthesis, regimes 2 and 3):

1. `recover_borrowed_init_mm` reads `init_task.active_mm`, else `init_task.mm`, at the BTF
   offset, and publishes it as a provisional `init_mm`.
2. `SwapperPgDirStep` reads that `mm_struct`'s `pgd`. If the `pgd` lies inside the
   [kernel-image window](../../reference/glossary.md#kernel-image-window), the borrowed value stands as `init_mm`. On
   x86_64 and arm64 a user `pgd` lies outside that window. On x86_32 the window lies inside the
   [direct map](../../reference/glossary.md#direct-map), so a user `pgd` can pass.
3. Otherwise `_scan_for_init_mm` scans 8 MiB either side of `init_task` (4 MiB if the wider read
   fails), at pointer stride. A slot is a candidate when its `pgd` is a 4 KiB-aligned image
   address, `mm_count` is 1 to 10 and `mm_users` is 1 to 1000.
4. vmcoreinfo's `SYMBOL(swapper_pg_dir)`, shifted into the runtime frame, confirms a candidate when
   its `pgd` matches. Exactly one match must head its own `mmlist`
   (`next == node`, or `node->next->prev == node`).
5. Without that vmcoreinfo symbol, `_confirm_init_mm_by_walker` builds a page-table walker from
   each distinct candidate `pgd` and keeps the one root whose walk reproduces `init_task`'s known
   mapping. More than 16 distinct `pgd` values, or a second root that also walks, and this route
   declines. The `mmlist` gate then has to leave exactly one candidate on that root.
6. A confirmed candidate overwrites the borrowed value. Nothing confirmed means the borrowed value
   is withdrawn. If BTF gives no offset for `mm_struct.pgd`, steps 2 to 6 do not run, and the
   borrowed value stays published unchecked.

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

Without BTF (the layout leg, rule F of `recovery/layout/derived.py`), rule F matches against the
page-table root, so the walker settles the root first. A named root wins: kallsyms, x86_64's
`init_top_pgt` or `init_level4_pgt` spelling, or the vmcoreinfo adoption. With no name, the
walker derives one from `init_mm.pgd` when the symbol table names `init_mm` (2.6.26, through
`__ksymtab`). When `init_mm` is not named, or its words give no candidate, it derives one from
the data side. That root is the one page-aligned in-image word, up to 63 words before an
`_etext` data word, whose walk reproduces `init_task`'s mapping.
[`swapper_pg_dir`](swapper_pg_dir.md) describes this as route 5. Rule F then runs on that root.

1. Read the data side of the image, from `_etext` up to 64 MiB further.
2. Find every pointer-aligned word equal to the root's address. Keep the hits with `_etext`
   among the 64 words that start at the hit (`end_code`). Exactly one hit must remain:
   `init_mm.pgd`.
3. The base candidates are the up to 48 words before the hit. The list stops at the first kernel
   VA, the first unreadable word or the first base outside the image window. Every member ahead
   of `pgd` is NULL or small at capture.
4. Vote: count code references to each candidate base over the text from `_stext` to `_etext`,
   with the decoder sweep where the architecture has one, else by counting pointer immediates.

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
    R -->|no root| X
    C -->|no base| X
```

## Details

The first three steps are the BTF route, the last two are rule F. Constants link to their rows in
[Thresholds](../../reference/thresholds.md); values without a row are marked as such.

### The borrowed value

**What is read.** `init_task.active_mm` (else `init_task.mm`) at its BTF offset, then the `pgd`
word of the `mm_struct` it names, through the arithmetic address translator, not the page tables.

**The check.** [`recover_borrowed_init_mm`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L268)
publishes the de-shifted pointer provisionally.
[`_pgd_from_borrowed_mm`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm.py#L388) keeps it only when the
`pgd` it holds lies inside the [kernel-image window](../../reference/glossary.md#kernel-image-window),
bounded on both sides. That `pgd` is then also the page-table root
([`SwapperPgDirStep`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm.py#L332)).
An untranslatable `mm`, an unreadable `pgd` or a missing window sends the step to the scan.

**Why.** The initialiser sets
[`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L84) to `&init_mm`,
but the idle task borrows the previous task's address space, so at capture it usually names a
slab `mm_struct`. On x86_64 and arm64 a user `mm_struct`'s `pgd` is a
[direct-map](../../reference/glossary.md#direct-map) address below the image, and `init_mm.pgd`
is `swapper_pg_dir`, inside it. There the window tells them apart with no threshold. The x86_32
window lies inside the direct map, so there a user `pgd` can fall inside it and stand.

![init_task's active_mm names init_mm at boot and a borrowed slab mm_struct at capture; only init_mm's pgd lies in the image](../../assets/diagrams/init-task-chain.svg)

**Pinned by.** [`TestSynthesizeDataSymbols`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py#L237),
[`TestSwapperPgDirStep`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_symbol_synthesis_phases.py#L290)
and [`TestWithdrawalWording`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_init_mm.py#L188).

### Scanning near init_task

**What is read.** `.data` within the [scan radius](../../reference/thresholds.md#init-mm-scan-radius),
8 MiB either side of `init_task`, retried at
[4 MiB](../../reference/thresholds.md#init-mm-scan-fallback-radius) when the wider read fails
([`_INIT_MM_SCAN_RADII`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm_scan.py#L148)).

**The check.** [`_plausible_mm_slots`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm_scan.py#L369) walks
the window at pointer stride and keeps a slot when, at the BTF offsets, `pgd` is non-zero, inside
the runtime image range and 4 KiB-aligned (`& 0xFFF == 0`); `mm_count` is 1 to 10; and
`mm_users` is 1 to 1000.

**Why these values.** The initialiser sets
[`mm_users`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L35) to 2 and
[`mm_count`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L36) to 1, and lazy-TLB
borrowing raises `mm_count` at run time. The upper bounds
[10](../../reference/thresholds.md#init-mm-scan-mm-count-max) and
[1000](../../reference/thresholds.md#init-mm-scan-mm-users-max) are heuristic bounds, not
calibrated; the lower bound 1 has no thresholds row. Too narrow, and a busy kernel's `init_mm`
drops out; too wide, and more `.data` words pass as decoys. The filter only nominates; the next
step decides.
The radius is sized to the corpus, pinned by its own test.

![The kernel image window: .text, .rodata and .data inside the image, the direct map below it](../../assets/diagrams/kernel-image-window.svg)

**Pinned by.** [`TestInitMmScanFilters`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py#L950),
[`TestScanRadiusCoversTheCorpus`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_init_mm.py#L381) and
[`TestNarrowingWhenTheWidestWindowCannotBeRead`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_init_mm.py#L393).

### Confirming a candidate

**What is read.** vmcoreinfo's `SYMBOL(swapper_pg_dir)` when the note carries that symbol, else
nothing new: each candidate's `pgd` is handed to the page-table walker.

**The check.** With that symbol, the expected `pgd` is its value re-shifted into the runtime
frame ([`_expected_pgd_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm.py#L278)). Exactly one
candidate whose `pgd` equals it must head its own `mmlist`: `next == node`, or
`next->prev == node`. Only that candidate is confirmed
([`_heads_its_own_list`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm_scan.py#L151),
[`_pgd_confirmed_verdict`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm_scan.py#L497)). Without
that symbol the scan returns its nearest candidate unconfirmed
([`_nearest_unconfirmed_verdict`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm_scan.py#L545)) and
[`_confirm_init_mm_by_walker`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm.py#L97) tries every
distinct candidate `pgd` as a root. It declines with no candidates or with more than
[16 distinct candidate `pgd` values](../../reference/thresholds.md#init-mm-walker-pgds), and
[`_sole_working_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm.py#L125) stops at a second root
that passes the [self-test](../../reference/glossary.md#self-test). Exactly one candidate on the
one working root must then head its own list. A confirmed `init_mm` overwrites the borrowed value
and publishes `swapper_pg_dir`
([`_publish_swapper_pg_dir`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm.py#L319)); otherwise
[`_file_init_mm_refusals`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm.py#L295) withdraws or refuses.

**Why.** Distance to `init_task` never identifies a static symbol, so only an independent root can
confirm. [`tboot_mm`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/tboot.c#L97)
carries the same [`pgd`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/tboot.c#L99),
but its [`mmlist`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/tboot.c#L105) is
initialised to `init_mm`'s list head, so the [list-head](../../reference/glossary.md#list-head)
test drops it. The cap of 16 distinct `pgd` values is a heuristic bound. Too small, and a crowded
window declines; too large, and Pakunoda builds the walker many times.

**Worked example** (illustrative values). Three slots pass the filter, two with `pgd`
`0xffffffff8340a000` and one with `0xffffffff83411000`. vmcoreinfo names `swapper_pg_dir` at
link VA `0xffffffff82e0a000`; with a slide of `0x600000` the expected `pgd` is
`0xffffffff8340a000`, so two slots match. One has `mmlist.next` pointing at itself, the
other at the first slot's `mmlist`: the first is `init_mm`, the second is `tboot_mm`.

**Pinned by.** [`TestProvableSelection`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_init_mm.py#L112),
[`TestHeadsItsOwnList`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_init_mm.py#L261),
[`TestStaticTwinIsRejected`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_init_mm.py#L290),
[`TestUnconfirmedFallback`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_init_mm.py#L155) and
[`TestConfirmByWalker`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_init_mm_walker_confirmation.py#L34).

### Rule F: the pgd word

**What is read.** The data side, from `_etext` to
[64 MiB](../../reference/thresholds.md#derived-data-scan-cap) further or the image window's end
([`_data_span`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L495)).

**The check.** [`_pgd_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L523) keeps each
pointer-aligned word equal to the root whose
[64 words](../../reference/thresholds.md#derived-end-code-words), counted from the hit itself,
contain `_etext`
([`_end_code_slot`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L514)). Exactly one hit must remain.
[`_base_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L558) then offers the 1 to
[48](../../reference/thresholds.md#derived-max-pgd-words) words below the hit as bases. It stops
at the first kernel VA, the first unreadable word or the first base outside the image window.

**Why these values.** [`setup_initial_init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L50)
writes `_etext` into [`end_code`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L54)
at boot, and `end_code` follows `pgd` in `struct mm_struct`. `tboot_mm` never gets an `end_code`.
The members ahead of `pgd` are callback pointers and counters that are NULL or small in a static
instance, so the first kernel VA below the hit marks the end of the struct before it. 64, 48 and
the 64 MiB cap are heuristic bounds, not calibrated. Their rows say what goes wrong when each is
too small or too large.

![Rule F: init_mm's pgd word with _etext within 64 words, candidate bases back to the first kernel VA, and tboot_mm's pgd without _etext](../../assets/diagrams/init-mm-data-side.svg)

**Pinned by.** [`test_pgd_hits_drop_the_tboot_decoy`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L655),
[`test_base_candidates_stop_at_the_first_kernel_va`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L680)
and [`test_init_mm_refused_without_an_end_code_hit`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L757).

### Rule F: the base vote

**What is read.** The kernel text `[_stext, _etext)`, read once.

**The check.** [`_vote`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L602) counts code references to
each candidate base. Where the architecture has a decoder (x86_64, aarch64),
[`_decoder_votes`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L577) sweeps each function body, at
most 64 KiB of it ([`CHUNK_BYTES`](../../reference/thresholds.md#derived-chunk-bytes)). Elsewhere
[`_immediate_votes`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L596) counts pointer-sized
immediates equal to each base. [`_mm_verdict`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L627)
accepts the best base with at least [8 votes](../../reference/thresholds.md#derived-min-votes)
and a runner-up at most half as many. The layout leg adopts the result de-shifted and
[gap-only](../../reference/glossary.md#gap-only)
([`_adopt_layout_derivations`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L459)), recorded as
[synthesized symbols](../../reference/glossary.md#synthesized-symbols).

**Why.** Kernel code names `&init_mm` directly in many places and never names an interior word of
it. 8 and the factor of two are heuristic margins, not calibrated; the
[`MIN_VOTES` row](../../reference/thresholds.md#derived-min-votes) states no derivation. Too low,
and a stray pointer constant can win; too high, and a small kernel declines.

**Worked example** (illustrative values). The hit sits at `0xffffffff8340b2c8` and three words below
it are NULL, NULL and `3` before a kernel VA, so the bases are `…b2c0`, `…b2b8` and `…b2b0`. The
decoder counts 1, 0 and 214 references: `0xffffffff8340b2b0` wins.

**Pinned by.** [`test_init_mm_by_decoder_vote`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L702),
[`test_init_mm_by_immediates_without_a_decoder`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L736),
[`test_init_mm_vote_without_a_clear_winner_is_refused`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L728)
and, for the gap-only adoption,
[`TestAdoptLayoutDerivations`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_ksymtab_carve_delta.py#L326).

## Why the answer is unique

`init_mm` is image-resident by construction. On x86_64 and arm64, a borrowed `active_mm` whose
`pgd` is a linear-map address is a user `mm_struct` and is not kept. The scan never ranks by
distance to publish:
`InitMmCandidate.confirmed` is set only by a match against an independently known
`swapper_pg_dir`, or by being the one root that walks. The `pgd` alone cannot separate `init_mm`
from `tboot_mm`, because both carry it. The `mmlist` self-link can: `tboot_mm`'s list head names
`init_mm`'s, so following its `next` and reading back `prev` does not land on `tboot_mm`. The
third static `mm_struct`, [`efi_mm`](https://elixir.bootlin.com/linux/v6.12/source/drivers/firmware/efi/efi.c#L67), heads its own
[`mmlist`](https://elixir.bootlin.com/linux/v6.12/source/drivers/firmware/efi/efi.c#L74), so the list test keeps it. It fails the `pgd`
filter instead ([`_plausible_mm_slots`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/init_mm_scan.py#L369)). Its
initialiser sets no `pgd`. On x86_64,
[`efi_alloc_page_tables`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/platform/efi/efi_64.c#L68) sets it to a
[`__get_free_pages`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/platform/efi/efi_64.c#L76) allocation, a direct-map address.

Rule F rests on two facts: the static initialiser sets `pgd`, and `setup_initial_init_mm` writes
`_etext` into `end_code` at boot. Only `init_mm` holds both the root and `_etext`, so the
`end_code` test drops `tboot_mm`, which carries the same `pgd` but never gets an `end_code`. The
base is then decided by code: the kernel names `&init_mm` far more often than any interior word.
The winner needs at least 8 references (`MIN_VOTES`) and the runner-up at most half as many.

### When it declines

- `INIT_MM_WITHDRAWN_WARNING`: no read showed the borrowed `pgd` inside the image window, and
  neither the scan nor the walker confirmed a candidate. The step removes the borrowed value
  rather than publish it. The warning calls it the last process's `mm_struct`, also when only the
  `pgd` read failed.
- `INIT_MM_NOT_IDENTIFIED_WARNING`: no borrowed value existed, and the warning carries one of
  these scan causes:
    - the window could not be read (`INIT_MM_SCAN_UNREADABLE_WARNING`) or was short
      (`INIT_MM_SCAN_TRUNCATED_WARNING`);
    - no slot passed the filters, or the architecture has no image window
      (`INIT_MM_SCAN_NO_CANDIDATE_WARNING`);
    - no candidate carries the expected `pgd`, or two or more carriers head their own list
      (`INIT_MM_SCAN_NOT_CONFIRMED_WARNING`);
    - every match failed the `mmlist` test (`INIT_MM_SCAN_UNLINKED_TWIN_WARNING`);
    - nothing could confirm the nearest candidate (`INIT_MM_UNCONFIRMED_WARNING`, "distance does
      not identify a static symbol").
- Rule F: the root is unknown (`INIT_MM_NO_DTB_REFUSAL`): nothing names it and the walker derived
  none, and the walker report gives the reason. On buildroot 4.19.91 i386 PAE, which has no
  vmcoreinfo note, that reason ends "0 pass the init_task self-test". The 2-level walk cannot
  read a PAE root (roadmap OD-2).
  Rule F also declines when `_stext`/`_text` or `_etext` is not in
  kallsyms (`INIT_MM_NO_TEXT_REFUSAL`), not exactly one root word has `_etext` near it
  (`INIT_MM_HIT_REFUSAL`), no base candidate exists before the hit (`INIT_MM_BASE_REFUSAL`), or
  the vote has no clear winner (`INIT_MM_VOTE_REFUSAL`).

See [regimes](../../how-it-works/regimes.md) for when each route runs and the
[symbol index](index.md) for the other recovered symbols.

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
