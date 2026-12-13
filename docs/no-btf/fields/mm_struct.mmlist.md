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

The list headed by `init_mm.mmlist` links the address spaces that can contain swapped-out pages.
Each address space contributes a `list_head`. Pakunoda searches `init_mm` for two list heads
that either point to themselves or have a verified link back from another node. It assigns the
second offset to `mmlist`.

## At a glance

| | |
|---|---|
| Kernel object | [`mmlist`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L878) in [`struct mm_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L790) |
| Used when | Without BTF, leg A uses `init_mm` as the anchor. |
| Architectures | A `list_head` contains two pointers. It occupies 16 bytes on x86_64 and aarch64 and 8 bytes on x86_32. |
| Kernel versions | All releases supported by the layout leg. The rule specifies neither `since` nor `until`. |
| Tier | ORDINAL |
| Emitted to the ISF | No. The claim appears in the run metadata only. |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` (rule kind `self_list`) |

Pakunoda records the claim with the layout results. The emitter does not write any `mm_struct`
members to the ISF (see [what reaches the ISF](../index.md#what-reaches-the-isf)).

## What it is in the kernel

The static initialiser of
[`init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L32) sets
[`mmlist`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L41) to
`LIST_HEAD_INIT(init_mm.mmlist)`. Both pointers refer to the head itself, so the list is empty.
The initialiser of [`mmlist`](https://elixir.bootlin.com/linux/v3.10/source/mm/init-mm.c#L23)
already used this expression in v3.10.

Immediately before `mmlist`, the kernel declares
[`mmap_lock`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L876)
(`mmap_sem` before v5.8). This `rw_semaphore` has a wait list that
[`MMAP_LOCK_INITIALIZER`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L38) also
initialises as an empty list. Thus, the generic initialiser supplies two list heads that point
to themselves. The semaphore's wait list comes first. On x86, the memory context can add a third
head from v5.3 onwards (see [Details](#details)).

When the system starts to swap, the reclaim code links each affected address space into the list
through [`mmlist`](https://elixir.bootlin.com/linux/v6.12/source/mm/rmap.c#L1910). The head in
`init_mm` then points to nodes in slab memory. The
[`init_mm` symbol page](../../no-kallsyms/symbols/init_mm.md) explains how a self-reference in
`mmlist` helps distinguish `init_mm` from `tboot_mm`.

## How Pakunoda finds it

The rule
`AnchorRule("mm_struct", "mmlist", "init_mm", "self_list", expect=2, ordinal=MM_LIST_PAIR)`
requires two matches. With `MM_LIST_PAIR = (None, "mmlist")`, the solver leaves the first match
unnamed and assigns the second to `mmlist` (see [anchor rules](../reference/anchor-rules.md)).
The [leg A page](../leg-a-anchors.md#hit-counts-and-tiers) explains how the solver uses
declaration order.

1. From `init_mm`, `_scan_window` reads up to the next symbol in the table or `WINDOW_CAP` (16
   KiB). It applies `arch.mask_pointer` to non-NULL pointer values.
2. At each word offset, `_list_hits` checks whether `next` and `prev` both contain the address
   of the list head. If they do, the head counts as one match with two witnesses.
3. Otherwise, `_live_list_hit` checks whether both pointers refer to kernel addresses outside
   the image. It then reads `next->prev` and `prev->next`. At least one must point back to the
   head. Each verified link counts as one witness. On x86_64 and aarch64, the solver needs the
   page-table reader (Tier B) to follow these pointers. The image reader alone sees only heads
   that point to themselves. On x86_32, it can also read a node inside its image window.
4. The function `_resolve_counted` sorts the matches by offset and requires exactly two. It
   makes no claim for the first. The second gives an `ORDINAL` claim for `mmlist` with a width
   of two pointers.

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

For `mm_struct.mmlist`, the accessor model lists two x86_64 functions and one aarch64 function
(see [accessor members](../reference/accessor-members.md)). Since
[Leg B](../leg-b-code-offsets.md) requires two independent functions, it can supply a claim only
on x86_64. The [merge](../index.md#the-merge-rule) combines agreeing claims as `anchor+code` and
retains tier `ORDINAL`. If the offsets differ, it drops both claims.

## Details

The leg A page covers [how far the window reads](../leg-a-anchors.md#anchor-window),
[`self_list` rules](../leg-a-anchors.md#kind-self-list),
[counting hits](../leg-a-anchors.md#counting) and
[ordinal sets](../leg-a-anchors.md#ordinal-sets). The following steps show how the solver
identifies `mmlist` and when an additional list head can affect the result.

### Reading `init_mm` and its self-pointing heads

**What is read.** The function
[`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)
reads the [instance window](../../reference/glossary.md#instance-window) of `init_mm` up to
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB). At each word offset,
the solver examines two consecutive words as a possible
[`list_head`](../../reference/glossary.md#list-head).

In v6.12,
[`mmlist`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L878)
immediately follows
[`mmap_lock`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L876). In
v3.10, the corresponding pair was
[`mmap_sem`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/mm_types.h#L346)
followed by
[`mmlist`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/mm_types.h#L348). The
kernel renamed the semaphore in v5.8.

The initialiser sets [`mmlist`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L41)
to `LIST_HEAD_INIT(init_mm.mmlist)`. Through `MMAP_LOCK_INITIALIZER`, the semaphore's
[`wait_list`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/rwsem.h#L107) also
points to itself. In v3.10, the kernel already initialised both heads (see
[`mmap_sem`](https://elixir.bootlin.com/linux/v3.10/source/mm/init-mm.c#L21) and
[`mmlist`](https://elixir.bootlin.com/linux/v3.10/source/mm/init-mm.c#L23)).

**The check.** The function
[`is_self_list`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L129)
requires both words to equal `init_mm + offset`, the address of the head. For each such
[detached list head](../../reference/glossary.md#detached-list-head),
[`_list_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L380)
records one match with two witnesses. The second word contains the address of the first word. It
therefore fails the same check at its own offset.

**Why this value.** The macro
[`LIST_HEAD_INIT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/list.h#L23)
points both links to the head. The solver checks this initial state directly and needs no
threshold.

**Illustration.** ![init_mm's list-head candidates: the mmap_lock wait list, mmlist self-pointing or live into a slab mm_struct, and x86's context.lock wait list as a source-read third head](../../assets/diagrams/anchor-mmlist-heads.svg)

**Worked example.** In the synthetic x86_64 kernel
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)),
the wait list starts at word 15 (`+0x78`) and `mmlist` at word 19 (`+0x98`). Both pointers in
each head refer to that head. The solver counts two matches.

**Pinned by.** The test
[`test_ordinal_pairs_follow_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L178)
expects `mmlist` at `19 * 8`.

### Live heads and their back-links

**What is read.** If the two words point outside the image, the solver reads the links in the
nodes to which they refer.

**The check.** The function
[`_live_list_hit`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L394)
requires `next` and `prev` to be non-zero kernel addresses outside the range covered by the
symbol table
([`off_image_kernel_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L166)).
[`_back_links`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L407)
reads `next->prev` and `prev->next`. Each link back to the head supplies one witness. Without a
verified link, the head does not count.

The nodes reside in slab memory. On x86_64 and aarch64, only
[Tier B](../../reference/glossary.md#tier-a-and-tier-b-reads) can read them. Thus, Tier A alone
misses a live `mmlist`. On x86_32, the Tier A window overlaps lowmem
([`kernel_image_va_range`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_32.py#L290)).
The reader can follow a pointer if its target lies within that window.

**Why this value.** When the system swaps pages out, the reclaim code adds each affected address
space to the list ([`mmlist`](https://elixir.bootlin.com/linux/v6.12/source/mm/rmap.c#L1910)).
Consequently, `init_mm.mmlist` points into `mm_struct` objects in slab memory. A link back from
at least one node identifies a [live list head](../../reference/glossary.md#live-list-head). Two
pointers into slab memory alone are insufficient. No threshold applies.

**Worked example.** With `live_mmlist=True` in the same synthetic kernel, both words at the head
starting at `+0x98` point to the node at `slab + 0x90000`. Both words in this node point back to
`init_mm+0x98`. The solver counts one match with two witnesses and lists `next->prev` and
`prev->next` in the evidence.

**Pinned by.** The test
[`test_live_mmlist_is_pinned_with_both_back_links`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L603)
verifies both links. For a head without a link back, see
[`test_a_list_head_with_no_back_link_is_not_live`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L748)
(`tasks`).

### Two hits, the second is `mmlist`

**What is read.** The solver sorts the matches from the previous two steps by offset. It reads
no further bytes.

**The check.** The rule
[`AnchorRule("mm_struct", "mmlist", "init_mm", "self_list", expect=2, ordinal=MM_LIST_PAIR)`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L204)
uses
[`MM_LIST_PAIR`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L146)
with the value `(None, "mmlist")`. The function
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
requires exactly two matches. It leaves the first unnamed and assigns the second to `mmlist`.
This `ORDINAL` claim spans two pointers
([`_claim_width`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L468))
and retains the witnesses of the second match.

For any other count, the solver lists the candidate offsets and reports *"mm_struct.mmlist:
expected 2 self_list hit(s) in init_mm, found N (…)"*.

**Why this value.** The generic initialiser creates two empty lists. The semaphore's wait list
precedes `mmlist` in declaration order. Together, they form an
[ordinal set](../../reference/glossary.md#ordinal-set).

On x86, the memory context can supply another match. The macro
[`INIT_MM_CONTEXT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/mmu.h#L72)
initialises
[`lock`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/mmu.h#L75) with
`__MUTEX_INITIALIZER`, whose
[`wait_list`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mutex.h#L82) also
points to itself. The kernel declares
[`context`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L933) after
`brk` in `mm_struct`.

In v5.2,
[`INIT_MM_CONTEXT`](https://elixir.bootlin.com/linux/v5.2/source/arch/x86/include/asm/mmu.h#L59)
sets only `ctx_id`, so the wait list remains zero. The initialiser for
[`lock`](https://elixir.bootlin.com/linux/v5.3/source/arch/x86/include/asm/mmu.h#L62) appeared
in v5.3. If the window includes this additional head, the count can reach three. In this case,
the solver refuses the assignment.

We infer this behaviour from the kernel source and the rule. No test in the repository or
recorded run on an x86 image verifies it. For other possible matches, see the list of
[decoys](../leg-a-anchors.md#decoys) on the leg A page.

**Worked example** (illustrative). With matches at `+0x78` and `+0x98`, the solver assigns
`mmlist` an offset of `+0x98`, a width of 16 bytes and tier `ORDINAL`. A further head that
points to itself at `+0x3a8` changes the result to *"… found 3 (+0x78, +0x98, +0x3a8)"*.

**Pinned by.** The test
[`test_ordinal_conventions_are_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L48)
checks `(None, "mmlist")` and
[`test_ordinal_pairs_follow_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L178)
checks the assignment by declaration order. For an incorrect count, see
[`test_wrong_hit_count_refuses_the_whole_set_naming_candidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L241)
(`cred`).

### Order witness and merge with leg B

**What is read.** The solver uses the anchor claims and any claim from leg B for `mmlist`. No
further read is necessary.

**The check.** Since the claim for `mmlist` has tier `ORDINAL`, the `task_struct`
[order witness](../../reference/glossary.md#order-witness) applies to it. If the `EXACT` offsets
for the listed `task_struct` members contradict their declaration order,
[`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)
withholds every `ORDINAL` claim. For this member, it reports *"mm_struct.{mmlist}: withheld --
declaration order contradicted"*
([`ORDINAL_WITHHELD_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L86)).
The solver also skips the population stage and leg B
([`leg.py#L387-L389`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L387-L389)).

If the order check passes, [leg B](../leg-b-code-offsets.md#code-vote) can use two x86_64
functions to identify `mmlist`. On aarch64, a single vote is insufficient (see
[accessor members](../reference/accessor-members.md)). When both legs agree, the
[merge](../leg-b-code-offsets.md#merge-with-leg-a) records `anchor+code` and retains tier
`ORDINAL`. If their offsets differ, it reports *"mm_struct.mmlist: offset disagreement, …; both
dropped"*
([`merge.py#L141`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L141)).

**Why this value.** An ordinal assignment depends on the declaration order. If a build violates
this order, e.g. through `CONFIG_RANDSTRUCT`, the solver withholds the claim. Agreement with a
code offset never raises its tier.

**Illustration.** ![Declaration order against the pinned offsets: in-order pins pass, an inversion names the first offending pair](../../assets/diagrams/layout-order-witness.svg)

**Worked example** (illustrative). Leg A places `mmlist` at `+0x98`. If both x86_64 functions in
leg B also read `+0x98`, the result is one `ORDINAL` claim with source `anchor+code`.

**Pinned by.** For `task_struct` and `nsproxy`,
[`test_withheld_rules_are_named_per_struct_in_claim_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L490)
checks which members the solver withholds. The tests
[`test_a_violation_refuses_population_and_withholds_ordinal_claims`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L440)
and
[`test_an_order_violation_skips_the_code_stage`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L692)
cover the effect of an order violation. The test
[`test_a_code_claim_never_promotes_an_ordinal_claim`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L132)
checks the tier for `fs`, and
[`test_disagreeing_with_an_anchor_drops_both_and_names_both_offsets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L153)
covers conflicting offsets for `comm`.

## Why the answer is unique

The generic initialiser places the semaphore's wait list before `mmlist`. The solver accepts a
head if it points to itself or if at least one node links back to it. Exactly two heads must
qualify. The later offset then identifies `mmlist`. Since this assignment depends on the
declaration order, the claim has tier `ORDINAL`. A single match or an additional qualifying head
causes a refusal.

The x86 kernel source indicates that the `context.lock` mutex can supply a third list head from
v5.3 onwards. This case remains unverified (see [Details](#details)). If the reader cannot
follow a live `mmlist` but the window reaches the mutex, two matches can still remain. The
solver then assigns the offset of the mutex's wait list to `mmlist` in error (see
[When it declines](#when-it-declines)).

### When it declines

- *"init_mm: not in kallsyms"* The solver has no address for `init_mm` and cannot derive one. It
  skips all rules for this instance.
- *"mm_struct.mmlist: expected 2 self_list hit(s) in init_mm, found N (…)"* The diagnostic lists
  the offsets of the qualifying heads. On x86_64 and aarch64 without Tier B, the reader misses a
  live `mmlist` and normally finds only the semaphore's wait list. On x86 from v5.3, the
  additional head in the memory context can bring the count back to two. The rule would then
  accept an incorrect offset. No test in the repository covers this case.
- *"mm_struct.{mmlist}: withheld -- declaration order contradicted"* The `task_struct` order
  check failed, so the solver withheld every `ORDINAL` claim.
- *"mm_struct.mmlist: offset disagreement, …; both dropped"* The two legs reported different
  offsets.

The run records each refusal under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py) (`MM_LIST_PAIR`)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py) (`_list_hits`, `_live_list_hit`)
- [`sizes.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py) (`test_live_mmlist_is_pinned_with_both_back_links`)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
