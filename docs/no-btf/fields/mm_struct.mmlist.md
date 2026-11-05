---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/rules.py
  - src/pakunoda/recovery/layout/anchors.py
  - src/pakunoda/recovery/layout/sizes.py
tests:
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_rules.py
---

# `mm_struct.mmlist`

The `list_head` that strings together every address space that may hold swapped-out pages, with
`init_mm.mmlist` as the list's head. Pakunoda pins it as the second of the two list heads in
`init_mm` that are self-pointing or verifiably live.

## At a glance

| | |
|---|---|
| Kernel object | [`mmlist`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L878) in [`struct mm_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L790) |
| Used when | no BTF; leg A anchors on `init_mm` |
| Architectures | x86_64, aarch64 and x86_32; one `list_head` of two pointers, 16 bytes on x86_64 and aarch64, 8 on x86_32 |
| Kernel versions | every kernel the leg runs on; the rule has no `since` or `until` |
| Tier | ORDINAL |
| Emitted to the ISF | run metadata only |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` (rule kind `self_list`) |

*Run metadata only* means the claim is recorded with the layout leg's results, but the emitter
writes no `mm_struct` member into the ISF (see [what reaches the ISF](../index.md#what-reaches-the-isf)).

## What it is in the kernel

The static initialiser of [`init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L32) sets
[`mmlist`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L41) to `LIST_HEAD_INIT(init_mm.mmlist)`, an empty list
that points at itself; the same holds at [`mmlist`](https://elixir.bootlin.com/linux/v3.10/source/mm/init-mm.c#L23) in v3.10.
Directly before it in declaration order sits [`mmap_lock`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L876)
(`mmap_sem` before 5.8), an `rw_semaphore` whose
[`MMAP_LOCK_INITIALIZER`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L38) also leaves its wait list pointing at
itself. So a freshly booted `init_mm` holds two self-pointing list heads, the semaphore's first.
Once the system swaps, the reclaim path adds each affected address space with
[`mmlist`](https://elixir.bootlin.com/linux/v6.12/source/mm/rmap.c#L1910), and `init_mm.mmlist` becomes a live list whose
nodes sit in slab. The [`init_mm` symbol page](../../no-kallsyms/symbols/init_mm.md) covers the
instance; its `mmlist` self-link is also what tells `init_mm` from `tboot_mm` there.

## How Pakunoda finds it

The rule is `AnchorRule("mm_struct", "mmlist", "init_mm", "self_list", expect=2, ordinal=MM_LIST_PAIR)`,
with `MM_LIST_PAIR = (None, "mmlist")`: kind `self_list`, expect 2, the first hit named nothing
and the second `mmlist` ([anchor rules](../reference/anchor-rules.md)). The
[leg A page](../leg-a-anchors.md#hit-counts-and-tiers) explains ordinal sets.

1. `_scan_window` reads `init_mm` from its base to the next kallsyms symbol, capped at
   `WINDOW_CAP` (16 KiB), and masks every pointer-sized word with `arch.mask_pointer`.
2. `_list_hits` walks every word offset. A list head whose `next` and `prev` both equal its own
   address is a hit with two witnesses.
3. Otherwise `_live_list_hit` takes a list head whose two words are kernel addresses outside the
   image (slab) and checks back-links: `next->prev` and `prev->next` must point back at it. Each
   verified link is one witness; a head with no verified link is no hit. Following the pointers
   needs the page-table reader (Tier B); the image-only reader sees only self-pointing heads.
4. `_resolve_counted` sorts the hits by offset. Exactly two hits are required; the second becomes
   an `ORDINAL` claim for `mmlist`, two pointers wide, and the first claims nothing.

```mermaid
flowchart TD
    A{init_mm has an address?} -->|no| R1[refused: init_mm not in kallsyms]
    A -->|yes| B[read init_mm up to the next symbol, at most 16 KiB]
    B --> C[each word offset: a list_head?]
    C --> S{points at itself?}
    S -->|yes| H[hit, 2 witnesses]
    S -->|no| L{slab pointee links back?}
    L -->|yes| H2[hit, 1 or 2 witnesses]
    L -->|no| X[no hit]
    H --> N{exactly 2 hits?}
    H2 --> N
    N -->|no| R3[refused: expected 2, found n]
    N -->|yes| O[second hit is mmlist, ORDINAL]
```

[Leg B](../leg-b-code-offsets.md) can also claim `mm_struct.mmlist`: the accessor model names 2
x86_64 functions and 1 aarch64 function that touch it
([accessor members](../reference/accessor-members.md)). Leg B needs two independent functions, so
on aarch64 it can only refuse. The [merge](../index.md#the-merge-rule) joins agreeing claims
(source `anchor+code`, tier stays `ORDINAL`) and drops both when the offsets differ.

## Why the answer is unique

Two list heads in `init_mm` are self-pointing or live: the semaphore's wait list and `mmlist`,
in that declaration order. The rule demands exactly that pair and assigns by ascending offset, so
`mmlist` is always the later one. A window with one list head, or a third (a live list the
back-link check accepts, or a self-pointer from some other member), refuses the set rather than
picking. The `ORDINAL` tier says the claim rests on declaration order as well as on the match.

### When it declines

- *"init_mm: not in kallsyms"*: `init_mm` has no address, named or derived.
- *"mm_struct.mmlist: expected 2 self_list hit(s) in init_mm, found N (…)"*: the window does not
  hold exactly two qualifying list heads. The candidate offsets are listed. A live `mmlist` read
  without Tier B counts as no hit, which gives this refusal with one hit.
- *"mm_struct.mmlist: offset disagreement, …; both dropped"*: the merge found leg B placing the
  member elsewhere.

Every refusal is recorded under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py) (`MM_LIST_PAIR`)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py) (`_list_hits`, `_live_list_hit`)
- [`sizes.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py) (`test_live_mmlist_is_pinned_with_both_back_links`)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
