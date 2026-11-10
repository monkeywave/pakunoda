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
| Used when | kallsyms has no data symbols (`KALLSYMS_ALL=n`) or no table at all (`KALLSYMS=n`). `init_mm` is never exported, so the `__ksymtab` carve cannot supply it either. |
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
2. `SwapperPgDirStep` reads that `mm_struct`'s `pgd`. If the `pgd` lies inside the kernel-image
   window, the borrowed value really was `init_mm` and it stands.
3. Otherwise `_scan_for_init_mm` scans 8 MiB either side of `init_task` (4 MiB if the wider read
   fails), at pointer stride. A slot is a candidate when its `pgd` is a page-aligned image address,
   `mm_count` is 1 to 10 and `mm_users` is 1 to 1000.
4. vmcoreinfo's `SYMBOL(swapper_pg_dir)`, shifted into the runtime frame, confirms a candidate when
   its `pgd` matches. Among the matches, only one that heads its own `mmlist`
   (`node->next->prev == node`) is accepted.
5. Without vmcoreinfo, `_confirm_init_mm_by_walker` builds a page-table walker from each distinct
   candidate `pgd` (at most 16) and keeps the one root whose walk reproduces `init_task`'s known
   mapping. The `mmlist` gate then has to leave exactly one candidate on that root.
6. A confirmed candidate overwrites the borrowed value. Nothing confirmed means the borrowed value
   is withdrawn.

Without BTF (the layout leg, rule F of `recovery/layout/derived.py`), rule F matches against the
page-table root, so the walker settles the root first. A named root wins: kallsyms, x86_64's
`init_top_pgt` spelling, or the vmcoreinfo adoption. With no name, the walker derives one from
`init_mm.pgd` when kallsyms names `init_mm` (2.6.26, through `__ksymtab`). When `init_mm` is not
named either, it derives one from the data side: the one page-aligned in-image word, up to 63
words before an `_etext` data word, whose walk reproduces `init_task`'s mapping (see
[`swapper_pg_dir`](swapper_pg_dir.md), route 5). Rule F then runs on that root.

1. Read the data side of the image, from `_etext` up to 64 MiB further.
2. Find every pointer-aligned word equal to the root's address. Keep the hits with `_etext`
   among the 64 words that follow (`end_code`). Exactly one hit must remain: `init_mm.pgd`.
3. The base candidates are the up to 48 words before the hit, stopping at the first kernel VA or
   unreadable word. Every member ahead of `pgd` is NULL or small at capture.
4. Vote: count code references to each candidate base over the text from `_stext` to `_etext`,
   with the decoder sweep where the architecture has one, else by counting pointer immediates.

```mermaid
flowchart TD
    A[init_task.active_mm] --> B{pgd in the image window?}
    B -->|yes| P[init_mm published]
    B -->|no| S[scan .data near init_task]
    S --> V{vmcoreinfo swapper_pg_dir known?}
    V -->|yes| M{one pgd match heads its own mmlist?}
    V -->|no| W{one candidate pgd walks init_task?}
    W -->|yes| M
    M -->|yes| P
    M -->|no| D[withdrawn or refused]
    W -->|no| D
    R[no BTF: root named or walker-derived] --> H{one data word == root with _etext near?}
    H -->|yes| T{base wins the code vote?}
    H -->|no| D
    T -->|yes| P
    T -->|no| D
```

## Why the answer is unique

`init_mm` is image-resident by construction, so a borrowed `active_mm` whose `pgd` is a linear-map
address is a user `mm_struct` and is not kept. The scan never ranks by distance to publish:
`InitMmCandidate.confirmed` is set only by a match against an independently known
`swapper_pg_dir`, or by being the one root that walks. The `pgd` alone cannot separate `init_mm`
from `tboot_mm`, because both carry it. The `mmlist` self-link can: `tboot_mm`'s list head names
`init_mm`'s, so following its `next` and reading back `prev` does not land on `tboot_mm`. The
third static `mm_struct`, `efi_mm`, fails the `pgd` test instead (`_heads_its_own_list`).

Rule F rests on two facts: the static initialiser sets `pgd`, and `setup_initial_init_mm` writes
`_etext` into `end_code` at boot. Only `init_mm` holds both the root and `_etext`, so the
`end_code` test drops `tboot_mm`, which carries the same `pgd` but never gets an `end_code`. The base is then decided by
code: the kernel names `&init_mm` far more often than any interior word. The winner needs at least
8 references (`MIN_VOTES`) and the runner-up at most half as many.

### When it declines

- `INIT_MM_WITHDRAWN_WARNING`: `active_mm` held a slab `mm_struct` and the scan could not identify
  the real one, so the borrowed value is removed rather than published.
- `INIT_MM_NOT_IDENTIFIED_WARNING`: no borrowed value existed and the scan named its cause, one of:
  the window could not be read (`INIT_MM_SCAN_UNREADABLE_WARNING`) or was short
  (`INIT_MM_SCAN_TRUNCATED_WARNING`); no slot passed the filters
  (`INIT_MM_SCAN_NO_CANDIDATE_WARNING`); zero or several candidates carry the expected `pgd`
  (`INIT_MM_SCAN_NOT_CONFIRMED_WARNING`); every match failed the `mmlist` test
  (`INIT_MM_SCAN_UNLINKED_TWIN_WARNING`); or nothing could confirm the nearest candidate
  (`INIT_MM_UNCONFIRMED_WARNING`, "distance does not identify a static symbol").
- Rule F: the root is unknown (`INIT_MM_NO_DTB_REFUSAL`): nothing names it and the walker derived
  none, and the walker report gives the reason. On buildroot 4.19.91 i386 PAE, which has no
  vmcoreinfo note, that reason reads "… 2 page-aligned image VA(s) sit where init_mm.pgd would …,
  0 pass the init_task self-test", because the 2-level walk cannot read a PAE root (roadmap OD-2).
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
- Tests: [`test_data_symbols_init_mm.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_init_mm.py),
  [`test_init_mm_walker_confirmation.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_init_mm_walker_confirmation.py),
  [`test_pipeline_pointer_following.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py),
  [`recovery/layout/test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py)
