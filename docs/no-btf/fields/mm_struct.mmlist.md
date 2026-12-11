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
itself. So the generic initialiser leaves two self-pointing list heads in `init_mm`, the
semaphore's first. From 5.3 x86 adds a third through its mm context (see [Details](#details)).
Once the system swaps, the reclaim path adds each affected address space with
[`mmlist`](https://elixir.bootlin.com/linux/v6.12/source/mm/rmap.c#L1910), and `init_mm.mmlist` becomes a live list whose
nodes sit in slab. The [`init_mm` symbol page](../../no-kallsyms/symbols/init_mm.md) covers the
instance; its `mmlist` self-link is also what tells `init_mm` from `tboot_mm` there.

## How Pakunoda finds it

The rule is `AnchorRule("mm_struct", "mmlist", "init_mm", "self_list", expect=2, ordinal=MM_LIST_PAIR)`,
with `MM_LIST_PAIR = (None, "mmlist")`: kind `self_list`, expect 2, the first hit named nothing
and the second `mmlist` ([anchor rules](../reference/anchor-rules.md)). The
[leg A page](../leg-a-anchors.md#hit-counts-and-tiers) explains ordinal sets.

1. `_scan_window` reads `init_mm` from its base to the next symbol in the run's symbol table,
   capped at `WINDOW_CAP` (16 KiB), and masks every pointer-sized word with `arch.mask_pointer`.
2. `_list_hits` walks every word offset. A list head whose `next` and `prev` both equal its own
   address is a hit with two witnesses.
3. Otherwise `_live_list_hit` takes a list head whose two words are kernel addresses outside the
   image (slab) and checks back-links: `next->prev` and `prev->next` must point back at it. Each
   verified link is one witness; a head with no verified link is no hit. On x86_64 and aarch64,
   following the pointers needs the page-table reader (Tier B), and the image-only reader sees
   only self-pointing heads. On x86_32 the image-only reader also reads a node inside the image
   window.
4. `_resolve_counted` sorts the hits by offset. Exactly two hits are required; the second becomes
   an `ORDINAL` claim for `mmlist`, two pointers wide, and the first claims nothing.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(read the init_mm window) --> B(self-pointing heads, 2 witnesses)
    A --> C(live heads with a verified back-link)
    B --> D{exactly 2 hits?}
    C --> D
    D -->|yes| E[second hit is mmlist, ORDINAL]
    E --> F(merge with leg B)
    D -->|no| X[refused]
```

[Leg B](../leg-b-code-offsets.md) can also claim `mm_struct.mmlist`: the accessor model names 2
x86_64 functions and 1 aarch64 function that touch it
([accessor members](../reference/accessor-members.md)). Leg B needs two independent functions, so
on aarch64 it can only refuse. The [merge](../index.md#the-merge-rule) joins agreeing claims
(source `anchor+code`, tier stays `ORDINAL`) and drops both when the offsets differ.

## Details

The four steps below follow the chart. The mechanism the rule shares is on the leg A page:
[how far the window reads](../leg-a-anchors.md#anchor-window),
[`self_list` rules](../leg-a-anchors.md#kind-self-list),
[counting hits](../leg-a-anchors.md#counting) and [ordinal sets](../leg-a-anchors.md#ordinal-sets).
This section covers what is specific to `mmlist`.

### Reading `init_mm` and its self-pointing heads

**What is read.** The [instance window](../../reference/glossary.md#instance-window) of `init_mm`,
at most [`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB)
([`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)),
read at every word offset as a [`list_head`](../../reference/glossary.md#list-head) of two words.
The member is [`mmlist`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L878),
declared directly after [`mmap_lock`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L876);
in 3.10 the same pair reads [`mmap_sem`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/mm_types.h#L346)
and [`mmlist`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/mm_types.h#L348) (the
semaphore was renamed in 5.8). The initialiser writes
[`mmlist`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L41) `= LIST_HEAD_INIT(init_mm.mmlist)`,
and the semaphore's [`wait_list`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/rwsem.h#L107)
gets the same treatment through `MMAP_LOCK_INITIALIZER`; 3.10 writes both too
([`mmap_sem`](https://elixir.bootlin.com/linux/v3.10/source/mm/init-mm.c#L21),
[`mmlist`](https://elixir.bootlin.com/linux/v3.10/source/mm/init-mm.c#L23)).

**The check.** [`is_self_list`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L129)
holds when both words equal the head's own address, `init_mm + offset`. Each such head is a hit
with two witnesses, a [detached list head](../../reference/glossary.md#detached-list-head)
([`_list_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L380)).
The second word of a self-pointing head holds the head's address, not its own, so one head never
counts twice.

**Why this value.** No threshold: [`LIST_HEAD_INIT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/list.h#L23)
points both words at the head, so self-pointing is the exact state the source leaves behind.

**Illustration.** ![init_mm's list-head candidates: the mmap_lock wait list, mmlist self-pointing or live into a slab mm_struct, and x86's context.lock wait list as a source-read third head](../../assets/diagrams/anchor-mmlist-heads.svg)

**Worked example** (from the unit tests' synthetic kernel,
[`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)).
On x86_64 the wait list is slot 15, +0x78, and `mmlist` slot 19, +0x98. Both read their own
address twice: two hits.

**Pinned by.** [`test_ordinal_pairs_follow_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L178)
(`mmlist` at `19 * 8`).

### Live heads and their back-links

**What is read.** A head whose words both point outside the image, and the words at the two nodes
they point to.

**The check.** [`_live_list_hit`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L394)
takes a head only when `next` and `prev` are both non-zero kernel addresses outside the span
the run's symbol table names ([`off_image_kernel_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L166)).
[`_back_links`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L407)
then reads `next->prev` and `prev->next`; each that points back at the head is one witness. A
head with no verified link is no hit. The pointees are slab. On x86_64 and aarch64 only
[Tier B](../../reference/glossary.md#tier-a-and-tier-b-reads) can read them, so through Tier A a
live `mmlist` is no hit. On x86_32 the Tier A window lies in lowmem
([`kernel_image_va_range`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_32.py#L290)),
so Tier A also reads a pointee inside it.

**Why this value.** No threshold. Once the system swaps, the reclaim path links each affected
address space into the list ([`mmlist`](https://elixir.bootlin.com/linux/v6.12/source/mm/rmap.c#L1910)),
so `init_mm.mmlist` points into slab `mm_struct`s, which link back. A back-link is the
[live list head](../../reference/glossary.md#live-list-head) test; a pair of slab pointers that
do not point back is no hit.

**Worked example** (from the same synthetic kernel, `live_mmlist=True`). The head at +0x98 points
at a slab node at `slab + 0x90000` twice, and that node's two words point back at
`init_mm+0x98`: a hit with two witnesses, evidence naming `next->prev` and `prev->next`.

**Pinned by.** [`test_live_mmlist_is_pinned_with_both_back_links`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L603)
and [`test_a_list_head_with_no_back_link_is_not_live`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L748)
(shown on `tasks`).

### Two hits, the second is `mmlist`

**What is read.** No memory: the hits of the two previous steps, sorted by offset.

**The check.** The rule is
[`AnchorRule("mm_struct", "mmlist", "init_mm", "self_list", expect=2, ordinal=MM_LIST_PAIR)`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L204)
with [`MM_LIST_PAIR`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L146)
`= (None, "mmlist")`. [`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
needs exactly 2 hits; the first names nothing, the second is an `ORDINAL` claim for `mmlist`, two
pointers wide ([`_claim_width`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L468)),
with the hit's witnesses. Any other count gives *"mm_struct.mmlist: expected 2 self_list hit(s) in
init_mm, found N (…)"* with the candidate offsets.

**Why this value.** `expect` 2 and the assignment come from the generic initialiser: the
semaphore's wait list and `mmlist` are its two self-pointing heads, in that
declaration order, an [ordinal set](../../reference/glossary.md#ordinal-set). The decoy that breaks the count is
x86's mm context, from 5.3. [`INIT_MM_CONTEXT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/mmu.h#L72)
initialises [`lock`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/mmu.h#L75)
with `__MUTEX_INITIALIZER`, whose [`wait_list`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mutex.h#L82)
also points at itself, and [`context`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L933)
sits after `brk` in `mm_struct`.

The lock initialiser arrived in
[`lock`](https://elixir.bootlin.com/linux/v5.3/source/arch/x86/include/asm/mmu.h#L62) at v5.3; at
v5.2 [`INIT_MM_CONTEXT`](https://elixir.bootlin.com/linux/v5.2/source/arch/x86/include/asm/mmu.h#L59)
sets only `ctx_id`, so the wait list stays zero. When the window reaches `context`, that is a
third hit, the count is 3 and the rule refuses rather than picking. This is a reading of the
kernel source and the rule as written; no tracked test or tracked image run checks it on x86. The other
decoys are on the leg A [decoys](../leg-a-anchors.md#decoys) list.

**Worked example** (illustrative). Hits at +0x78 and +0x98: `mmlist` is `ORDINAL` at +0x98, 16
bytes. Add a self-pointing head at +0x3a8 and the refusal reads *"… found 3 (+0x78, +0x98,
+0x3a8)"*.

**Pinned by.** [`test_ordinal_conventions_are_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L48)
(`(None, "mmlist")`), [`test_ordinal_pairs_follow_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L178)
and, for the count refusal, [`test_wrong_hit_count_refuses_the_whole_set_naming_candidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L241)
(shown on `cred`).

### Order witness and merge with leg B

**What is read.** No memory: this run's anchor claims and leg B's claim for `mmlist`.

**The check.** `mmlist` is `ORDINAL`, so the `task_struct`
[order witness](../../reference/glossary.md#order-witness) governs it too. When the `EXACT`
`task_struct` pins contradict declaration order,
[`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)
withholds every `ORDINAL` claim, this one included, with *"mm_struct.{mmlist}: withheld --
declaration order contradicted"* ([`ORDINAL_WITHHELD_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L86)).
It also skips population and leg B ([`leg.py#L387-L389`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L387-L389)).
Otherwise [leg B](../leg-b-code-offsets.md#code-vote) can claim `mmlist` from its 2 x86_64
accessor functions (1 on aarch64, a lone vote that is refused;
[accessor members](../reference/accessor-members.md)), and the
[merge](../leg-b-code-offsets.md#merge-with-leg-a) joins agreeing offsets as `anchor+code`, tier
`ORDINAL`, or drops both on *"mm_struct.mmlist: offset disagreement, …; both dropped"*
([`merge.py#L141`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L141)).

**Why this value.** An ordinal assignment rests on declaration order, so a build that shows the
order is broken (`CONFIG_RANDSTRUCT`) loses it, and a code claim never promotes it.

**Illustration.** ![Declaration order against the pinned offsets: in-order pins pass, an inversion names the first offending pair](../../assets/diagrams/layout-order-witness.svg)

**Worked example** (illustrative). Leg B's two x86_64 functions both read +0x98 and leg A pinned
+0x98: one claim, source `anchor+code`, still `ORDINAL`.

**Pinned by.** [`test_withheld_rules_are_named_per_struct_in_claim_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L490)
(shown on `task_struct` and `nsproxy`),
[`test_a_violation_refuses_population_and_withholds_ordinal_claims`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L440),
[`test_an_order_violation_skips_the_code_stage`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L692),
[`test_a_code_claim_never_promotes_an_ordinal_claim`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L132)
(shown on `fs`) and
[`test_disagreeing_with_an_anchor_drops_both_and_names_both_offsets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L153)
(shown on `comm`).

## Why the answer is unique

In the generic initialiser two list heads in `init_mm` are self-pointing or live: the
semaphore's wait list and `mmlist`, in that declaration order. The rule demands exactly that pair and assigns by ascending offset, so
`mmlist` is always the later one. A window with one list head, or a third (a live list the
back-link check accepts, or a self-pointer from some other member), refuses the set rather than
picking. The `ORDINAL` tier says the claim rests on declaration order as well as on the match.

Read from the kernel source, x86's `context.lock` mutex is such a third head (upstream from 5.3)
when the window reaches `context`. That case is unverified (see [Details](#details)). In such a
window the count does not guard a live `mmlist` that the reader cannot follow. The context lock's
head then becomes the second hit, and the rule pins it as `mmlist` (see
[When it declines](#when-it-declines)).

### When it declines

- *"init_mm: not in kallsyms"*: `init_mm` has no address, named or derived.
- *"mm_struct.mmlist: expected 2 self_list hit(s) in init_mm, found N (…)"*: the window does not
  hold exactly two qualifying list heads. The candidate offsets are listed. A live `mmlist` whose
  nodes the reader cannot follow is no hit, so the refusal reports one hit. That happens on x86_64
  and aarch64 without Tier B. On x86 the mm context adds a third head (upstream from 5.3), and a
  window that reaches it still has two hits. The rule claims the context head as `mmlist` at a
  wrong offset rather than refusing; no test covers this case.
- *"mm_struct.{mmlist}: withheld -- declaration order contradicted"*: the `task_struct` order
  witness fired and every `ORDINAL` claim is withheld.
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
