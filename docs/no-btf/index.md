# Layouts without BTF

How Pakunoda recovers struct layouts when the kernel carries no BTF.

Volatility 3 reads a process list by walking
[`struct task_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L778)
member by member. It needs the byte offset of `tasks` to follow the ring, of `pid` and `comm` to
print a row, of `mm` and `cred` to say who owns it. With BTF
([`DEBUG_INFO_BTF`](https://elixir.bootlin.com/linux/v6.12/source/lib/Kconfig.debug#L377)), the
kernel carries those offsets itself (see [BTF](../how-it-works/btf.md)). Without it, nothing in
the image states them, and the offsets change with every kernel version, configuration and
compiler. A profile without them loads no plugin that touches a task.

This section explains how Pakunoda reads those offsets out of the image anyway, which evidence
each answer rests on, and when it refuses to answer.

## The approach

The member offsets come from three independent evidence legs. Each pins a member only when its
checks leave exactly the expected candidates. That is one candidate, or for an `ORDINAL` claim an
exact set named in declaration order (see [Tiers](#tiers)).

| Leg | Evidence | Page |
|---|---|---|
| A, static anchors | the words of `init_task`, `init_mm` and other statics, matched against named addresses | [Leg A: static anchors](leg-a-anchors.md) |
| A, population | invariants that hold over the live task ring, with a small tolerance for exceptions ([`EPSILON`](../reference/thresholds.md#population-epsilon)) | [Leg A: population](leg-a-population.md) |
| B, code offsets | displacement immediates in named kernel functions that access a member | [Leg B: code-derived offsets](leg-b-code-offsets.md) |
| C, CRC donors | a donor profile whose modversions CRC proves its struct identical to the target's | [Leg C: CRC-certified donors](leg-c-crc-donors.md) |

Legs A and B run together in the layout-recovery leg
([`recovery/layout/leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py)).
Leg C is part of donor selection, the rung below it. Where the legs sit among the other no-BTF
answers is described in [Kernel regimes](../how-it-works/regimes.md) and the
[donor ladder](donor-ladder.md). The layout-recovery leg runs after the vmcoreinfo types leg
and before the donor, because its facts are this build's own while a donor's are a neighbour's.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    G{gate passes?} -->|no| X[declined: donor rung]
    G -->|yes| R(place init_task by Tier A, walk Tier B)
    R -->|no placement| X
    R --> A(derive names, leg A anchors)
    A --> O{order holds?}
    O -->|yes| L(population, leg B)
    O -->|no: ORDINAL withheld| M(merge: agree or drop)
    L --> M
    M --> E(emit ISF, probe pslist)
    E -->|refused| X
```

The whole leg is timed as `layout_types` in the run's timings, and its solver stages (walker,
derive, anchors, order, population, code) one by one. Everything the leg decided lands in the run
metadata under `layout_types`: the merged claims with their evidence, every refusal, both read
reports, the derived instances and the per-stage timings. The probe's verdict sits under
`layout_types_probe`. `pakunoda extract --json` prints the metadata when the run writes a profile.
The chart is the overview. [Details](#details) walks each step in order: the gate, the two
readers, the derivations and anchors, the order witness, the population leg and leg B, the merge
and the emitter.

## Tiers

Every recovered fact is a `LayoutClaim`: a struct, a member (or none, for a size), an offset, a
width, a tier, the leg that made it, replayable evidence strings such as
`init_task+0x7d0 == &init_fs`, and a witness count. The tier says how the claim was established.
The [layout tier](../reference/glossary.md#layout-tier) is `LayoutTier` in
[`core/layout_claims.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/layout_claims.py#L81)
defines seven, from strongest to weakest:

| Tier | Established by | Example |
|---|---|---|
| `EXACT` | a unique anchor, an interior pointer, or a ring-consistency check pinned one possibility | the one word of `init_task` equal to `&init_fs` is `fs` |
| `ORDINAL` | the candidate set is exact, but names are assigned within it by declaration order | the two words equal to `&init_cred` are `real_cred`, then `cred` |
| `POPULATION` | a typed-slot invariant held over at least [`MIN_TASKS`](../reference/thresholds.md#population-min-tasks) (16) instances and exactly one slot survived | the `pid`/`tgid` pair across the task ring |
| `CODE` | a displacement immediate read from a named kernel function | leg B |
| `CRC_CERTIFIED` | a donor struct whose modversions CRC equals the target's | leg C |
| `UPSTREAM_CONSTANT` | a layout upstream fixed from a known version on | `TASK_COMM_LEN` |
| `BOUND` | a size upper bound from kallsyms adjacency, never an offset and never an exact size | the distance from `init_task` to the next symbol |

No leg emits a `CRC_CERTIFIED` or `UPSTREAM_CONSTANT` claim today. Leg C certifies a whole donor
during donor selection, and `TASK_COMM_LEN` sets the width of the `EXACT` `comm` claim.

A `BOUND` claim with a member is rejected at construction
([`_validate_member_claim`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/layout_claims.py#L161)). A `RecoveredLayout` refuses two claims
for one member at different offsets, two different exact sizes for one struct, and an exact size
above a bound for the same struct. It does
not resolve conflicts; the merge must have done that already.

## Details

The subsections follow the chart. Each says what is read, the exact check, where its numbers come
from and which tests pin it. Constants link to their rows in [Thresholds](../reference/thresholds.md).

### The gate {#the-gate}

**What is read.** No memory yet: the run's configuration, its architecture, the symbol table and
the scan results, including any in-kernel config blob.

**The check.** [`_layout_leg_gate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L201)
returns the first reason that applies: the leg is disabled, no architecture was resolved, the
table names no `init_task`, or an IKCONFIG blob states `CONFIG_RANDSTRUCT`
([`_randstruct_enabled`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L52)). Then
[`_place_init_task_for_layout`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_stage.py#L171) tries each
image delta the run holds. A delta places `init_task` when no Tier A self-test fails there and the
16 KiB window at the placed base holds an idle comm. The first placement showing `swapper/0` wins;
else the first showing bare `swapper`.

**Why these conditions.** Tier A's delta is placed from `init_task`, and Tier B is self-tested on
its mapping, so without it nothing can be read. A RANDSTRUCT build breaks the declaration-order assumption the `ORDINAL` and
`POPULATION` tiers rest on (see [the RANDSTRUCT check](#the-randstruct-check)). The idle comm is
the [idle task](../how-it-works/init-task.md)'s own name, so a delta that does not land on it is
not `init_task`'s. `swapper/0` is preferred because, on a kernel that names its idle tasks per CPU, a copy still
reading the compile-time `swapper` belongs to an image that never booted. Older kernels such as
2.6.26 never rename it, so bare `swapper` stays the fallback.

**Worked example** (illustrative). A text-only table, whose `__ksymtab` carve named `init_task`,
passes the gate. The ksymtab delta lands on a window holding `swapper/0`, so `init_task` is placed
there and the run records the placement and its comm.

**Pinned by.** [`TestRandstruct`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_layout_leg.py#L589),
[`TestPlacement`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_layout_leg.py#L618) and
[`test_disabled_by_config_declines_and_names_the_flag`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_layout_leg.py#L356).

### Two tiers of reads

Every solver reads memory through one of two readers in
[`recovery/layout/reads.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py).
Both return `None` when nothing can be read, and a `raw` read stops at the first page that fails,
so callers check its length. Both pass every pointer through the architecture's mask
(see [Tier A and Tier B reads](../reference/glossary.md#tier-a-and-tier-b-reads)).

**Tier A, [`ImageReads`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L163)**, serves kernel-*image* virtual addresses only, through one constant:
`phys = va - delta`. The delta is `init_task`'s kallsyms address minus its physical placement. It
needs no page tables. Two self-tests guard it: the bytes at `linux_banner` must open with
`Linux version `, and on aarch64 the word at `kimage_voffset` must equal the delta. Each test runs
only when the table names its symbol, and a skipped test does not block the reads. An address
outside the image window, a slab object or the linear map, is refused rather than translated
through a delta that does not apply to it.

**Tier B, [`WalkerReads`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L359)**, serves any kernel virtual address by walking the page tables from the
root (`swapper_pg_dir`, or x86_64's `init_top_pgt` or `init_level4_pgt`). It is handed out only
after the walk has reproduced `init_task`'s mapping, which Tier A knows independently (see
[Page tables](../how-it-works/page-tables.md)). With no root named but `init_mm` named, the root is
derived from `init_mm`'s page-aligned words. With neither, or when `init_mm` holds no page-aligned
word that Tier A can place, it comes from the data words shaped like `init_mm.pgd`. Such a word
holds the root value and has `_etext` among the words after it. Either way only a unique
word that passes the self-test is believed. When more than one address width is plausible (LA57 on x86_64, `VA_BITS` on aarch64),
each is tried in turn, and the first walk that passes its self-test is used.

The distinction matters because the tasks live in slab, outside the image. The anchors can read
the named statics through Tier A alone and run on Tier B when it stands. The population leg
cannot: without Tier B it refuses with *"population leg skipped: the page-table walk declined,
and the task ring lives outside the kernel image"*. That is what happens on x86_32 PAE images.
When the kernel release names a PAE flavour, such as `-686-pae`, no walk is tried, because no PAE
paging format is modelled. Otherwise the 2-level walk fails its self-test.

**The check, in numbers.** Tier A's `phys` is `va - delta` for a masked address inside the
inclusive image window, and `None` outside it or below physical 0
([`phys`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L177)). The window is anchored at the lower of
`_text` and `_stext` ([`image_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L216)) and reaches 1 GiB above that
base on x86_64, 128 MiB on aarch64 and 32 MiB on x86_32. With neither symbol named, the
architecture's default window stands. The banner
test reads 14 bytes at `linux_banner` and compares them with `Linux version `
([`_banner_check`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L263)). Tier B's self-test walks
`init_task_phys + delta` and must land on `init_task_phys`
([`_self_test`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L672)). One read of either tier serves
at most [`MAX_RAW_BYTES`](../reference/thresholds.md#layout-max-raw-bytes), 64 KiB.

**Why these tests.** The [image delta](../reference/glossary.md#image-delta) is a fact about the
kernel image's mapping only, so it is never applied outside the
[kernel-image window](../reference/glossary.md#kernel-image-window). `init_task`'s mapping is known
from Tier A, which is why it can [self-test](../reference/glossary.md#self-test) a walk. The 64 KiB
read cap covers the largest struct window (16 KiB) with room to spare and turns a runaway length
into a refusal. Longer scans, such as the data-side search for the root, step through the image in
64 KiB reads.

![Three schematic address lines: the x86_64 1 GiB window from __START_KERNEL_map, the arm64 window from KIMAGE_VADDR reaching 128 MiB, and the x86_32 window inside the direct map](../assets/diagrams/kernel-image-window.svg)

![A 48-bit virtual address split into four 9-bit table indexes and a page offset, each index selecting one descriptor from the root down to the physical page](../assets/diagrams/page-walk.svg)

**Worked example** (illustrative). `init_task` is named at `0xffffffff82a0c140` and placed at
physical `0x2a0c140`, so the delta is `0xffffffff80000000`. The 14 bytes at
`linux_banner − delta` read `Linux version `, so Tier A stands. A 4-level walk from
`init_top_pgt` maps `0xffffffff82a0c140` to `0x2a0c140`, so Tier B stands too, and the anchors
and the population leg read through it.

**Pinned by.** [`test_reads.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_reads.py#L293) (`TestImageReads`,
`TestBannerSelfTest`, `TestKimageVoffsetCrossCheck`, `TestWalkerReadsFor`) and
[`TestWalkerDeclined`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L362).

### Derived names and leg A anchors {#derive-and-anchors}

**What is read.** For the derivations, `init_task`'s own words (rules C, D and E′, with D following
the task ring through Tier B) and the image's data words (rule F). Then the six static instances,
through Tier B when the walk stood and Tier A otherwise
([`_solve`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L351)).

**The check.** [`derive_instances`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L773) names what a
text-only table lacks: `init_cred` (rule C), kthreadd's task (rule D), `init_files` (rule E′) and
`init_mm` (rule F).
[`_derive`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L268)
adds the page-table root the walker derived, as `swapper_pg_dir`. Each is gap-only, and the table
wins every clash ([`leg.py#L375`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L375)). The anchors then
match each instance's words against the rule table, as [Leg A: static anchors](leg-a-anchors.md#details)
describes, rule kind by rule kind.

**Why derive first.** Every anchor rule names its targets, and a `CONFIG_KALLSYMS_ALL=n` table
lacks the data symbols they name, such as `init_cred` and `init_files`
([`KALLSYMS_ALL`](../reference/glossary.md#kallsyms-all)). Each
derivation is the unique survivor of one structural rule, so it adds names without adding guesses.

**Illustration.** [Leg A](leg-a-anchors.md#kind-symbol) shows the words matched; the symbol pages
for [`init_cred`](../no-kallsyms/symbols/init_cred.md#details),
[`kthreadd`](../no-kallsyms/symbols/kthreadd.md), [`init_files`](../no-kallsyms/symbols/init_files.md)
and [`init_mm`](../no-kallsyms/symbols/init_mm.md) show each derivation.

**Pinned by.** [`test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py) and
[`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py).

### The RANDSTRUCT check

[`RANDSTRUCT`](https://elixir.bootlin.com/linux/v6.12/source/security/Kconfig.hardening#L368)
shuffles the members of every struct marked
[`__randomize_layout`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/compiler_types.h#L378),
and of the part of `task_struct` between
[`randomized_struct_fields_start`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L795)
and
[`randomized_struct_fields_end`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1599).
The GCC plugin's
[`full_shuffle`](https://elixir.bootlin.com/linux/v6.12/source/scripts/gcc-plugins/randomize_layout_plugin.c#L225)
permutes the whole member list, seeded per build;
[`RANDSTRUCT_PERFORMANCE`](https://elixir.bootlin.com/linux/v6.12/source/security/Kconfig.hardening#L356)
limits the shuffle to cache-line groups
([`performance_shuffle`](https://elixir.bootlin.com/linux/v6.12/source/scripts/gcc-plugins/randomize_layout_plugin.c#L188)).
Either way the layout is unique to one build, so no rule that assumes upstream order can hold.

Pakunoda checks for it twice.

**The IKCONFIG gate.** When the image holds an in-kernel config blob
([`IKCONFIG`](https://elixir.bootlin.com/linux/v6.12/source/init/Kconfig#L709)) that states
`CONFIG_RANDSTRUCT`, the leg does not run. It declines with *"CONFIG_RANDSTRUCT is enabled: struct
layouts are randomised per build, so the anchor and population legs cannot pin them; a BTF-less
RANDSTRUCT kernel needs its own build's debug info"*. Most images carry no such blob, and a run
without one proceeds.

**The order witness.** A unique symbol anchor pins a member's true offset on this build whether
or not the layout was shuffled. The `ORDINAL` rules and the `POPULATION` invariants do not: they
assume upstream declaration order. So the order witness, `check_declaration_order`
([`recovery/layout/order.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L88)),
sorts the `EXACT` `task_struct` pins by `TASK_STRUCT_DECLARATION_ORDER`, a list that runs from
`stack` to `cgroups`, and requires strictly increasing offsets. `ORDINAL` claims never testify,
because they are what the witness protects. On a violation the refusal names the first inverted
pair (*"task_struct declaration order contradicted by EXACT pins: … CONFIG_RANDSTRUCT suspected
-- ORDINAL and POPULATION tiers refused"*). The leg then withholds every `ORDINAL` anchor claim,
naming the withheld members struct by struct, and skips the population leg and leg B. The `EXACT` pins and `BOUND`
sizes stay.

**The check, in detail.** The witness takes the first `EXACT` anchor claim per `task_struct`
member, keeps the members listed in `TASK_STRUCT_DECLARATION_ORDER`
([`order.py#L34`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L34)), and walks them in that order.
Each adjacent pair must strictly increase; an equal offset is an inversion too. Fewer than two pins
cannot contradict anything. On a violation `_order_witness`
([`leg.py#L221`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)) withholds the anchor leg's `ORDINAL`
claims with one refusal per struct, *"<struct>.{<members>}: withheld -- declaration order
contradicted"*, and the population leg and leg B do not run. Their timed stages are still entered:
the population stage records nothing, and leg B records *"code leg skipped: declaration order
contradicted, so the model's member order is unsafe"*.

**Why only EXACT pins testify.** A `symbol` anchor finds the word wherever the compiler put it, so
its offset is true on a shuffled build as well. An `ORDINAL` assignment is only as good as the
order it assumes, so letting it testify would let the assumption vouch for itself.

![EXACT task_struct pins sorted by declaration order: in the upper row every offset increases; in the lower, shuffled row sibling at 0x5c0 precedes comm at 0x2c8, so ORDINAL claims are withheld and the population leg and leg B are skipped](../assets/diagrams/layout-order-witness.svg)

**Worked example** (illustrative). The pins are `sibling` at 0x5c0 and `comm` at 0x2c8. The
refusal reads *"task_struct declaration order contradicted by EXACT pins: sibling@0x5c0 precedes
comm@0x2c8; CONFIG_RANDSTRUCT suspected -- ORDINAL and POPULATION tiers refused"*, followed by
*"task_struct.{real_cred,cred,…}: withheld -- declaration order contradicted"*.

**Pinned by.** [`test_order.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_order.py#L63)
(`TestPermutedPins`, `TestOnlyExactTaskPinsTestify`) and
[`TestDeclarationOrderWitness`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L437).

### The population leg and leg B {#population-and-leg-b}

**What is read.** The live task ring through Tier B, for the population leg; the bodies of named
kernel functions through Tier A, for leg B
([`_population`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L288),
[`_code`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L319)).

**The check.** Both legs are skipped when the order witness fired. The population leg also needs
Tier B and refuses without it (*"population leg skipped: the page-table walk declined, and the task
ring lives outside the kernel image"*). Leg B also needs an accessor model for the architecture
and kallsyms bounds on kernel text. When they run, both legs receive every anchor offset, and the
population leg also receives the `task_struct` size bound.

**Why this order.** The population leg samples the [task ring](../reference/glossary.md#task-ring)
by `tasks`, which the anchors pin, and needs at least
[`MIN_TASKS`](../reference/thresholds.md#population-min-tasks) tasks for an invariant to mean
anything. Leg B's displacements are an independent second opinion on the same members, which is
what the merge needs.

**Illustration and examples.** See [Leg A: population](leg-a-population.md) and
[Leg B: code-derived offsets](leg-b-code-offsets.md).

**Pinned by.** [`TestWalkerDeclined`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L362) and
[`test_an_order_violation_skips_the_code_stage`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L692).

### The merge rule

`merge_layout_claims`
([`recovery/layout/merge.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L207))
combines the anchor, population and code claims. Its rule is deliberately small:

- Claims that agree on a member become one claim. The sources are joined
  (`anchor+population`), the witnesses summed and the evidence concatenated. The tier is the
  strongest among the non-`CODE` claims: a `CODE` claim that agrees never promotes an `ORDINAL`
  or `POPULATION` claim, and a member only leg B claimed stays `CODE`.
- Claims that disagree on the offset or the width drop *every* claim for that member. The
  refusal names both sides: *"…: offset disagreement, …; both dropped"*. Two independent solvers
  that place a member differently mean one of them mis-pinned it, and nothing here can tell which.
- Per struct, an exact size wins over bounds; with no exact size, the tightest bound stands; an
  exact size above a bound drops both.
- A member claim that does not fit inside its struct's known size is dropped.

Nothing is averaged and nothing is tie-broken.

**The check, in detail.** Claims are grouped by `(struct, member)` in first-seen order: anchors,
then population, then code. A group with more than one offset, or more than one known width, is
dropped ([`_settle_member`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L144)); a missing width is
filled from the claim that knows it. Agreeing claims combine
([`_combine`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L115)): the source atoms are joined and
sorted, the evidence deduplicated, the witnesses summed. Sizes settle first
([`_settle_size`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L155)), and a member whose offset plus
width exceeds its struct's known size is dropped
([`_fits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L193)).

**Why no tie-break.** Two solvers that read different evidence and place a member differently mean
one of them mis-pinned it; nothing here can tell which, so neither is believed. A `CODE` claim
does not promote an agreeing `ORDINAL` or `POPULATION` claim. Its agreement is corroboration, not a
stronger proof, and leg B's model rests on the same declaration order as those two tiers.

![Three members: parent agrees between the anchor and code legs and stays ORDINAL with the sources joined; pid is placed differently by the population leg and leg B and both are dropped; comm is claimed by the anchor leg alone and kept](../assets/diagrams/layout-merge-agree-disagree.svg)

**Worked example** (illustrative). The population leg places `task_struct.pid` at 1440 and leg B
at 1448. The refusal reads *"task_struct.pid: offset disagreement, 1440 (population), 1448
(code); both dropped"*, with the offsets in decimal as the code prints them.

**Pinned by.** [`test_merge.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L270)
(`TestConflictingMembers`, `TestAgreeingMembers`, `TestCodeLeg`, `TestSizeFit`).

### What reaches the ISF

The merged claims are emitted through `build_layout_type_store`
([`generators/vmcoreinfo_types.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/vmcoreinfo_types.py)),
the same minimal-ISF builder the vmcoreinfo leg uses. It writes only what Volatility's loader and
automagic stacker, `linux.pslist` and `linux.pstree` need:

- `task_struct`, with each member of
  [`_TASK_MEMBER_TYPES`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/vmcoreinfo_types.py#L105) that has a claimed offset, typed as the
  emitter fixes it (`comm` as a 16-byte char array, `tasks` as a `list_head`, `mm` as a pointer
  to `mm_struct`, and so on). Members the leg pins but the emitter does not list, such as
  `children` or `cgroups`, stay in the run metadata.
- `cred`, with `uid` and every other id the layout pins, when `uid` is pinned.
- `list_head`, and name-only stubs for every other type Volatility's loader requires and for every
  struct an emitted member points at.
- The base types, and the symbols the stacker reads (`init_task`, `init_mm`, `init_files`,
  `linux_banner` with its bytes, a page-table root and `pkmap_count`), each when the run holds its
  address.

Every other claim, `mm_struct.pgd` or `nsproxy.net_ns` for example, is recorded in the run
metadata only. The [recovered fields](fields/index.md) table says which is which for every field.

`sizeof(task_struct)` is the population leg's
[allocation stride](../reference/glossary.md#allocation-stride) when that leg claimed one, which it
does only without a kallsyms bound. Otherwise `BoundedSizeOracle` lets the tightest kallsyms bound
stand in for it. The run records which one it used, with its tier, under `task_struct_size`. `pslist` never
reads the size; it walks `tasks` and reads members at their offsets.

The emitter returns nothing when a load-bearing fact is missing, and the leg declines with
*"load-bearing layout not pinned: …"*. The reason names each of `task_struct.comm`,
`task_struct.pid`, `task_struct.tasks` and `sizeof(task_struct)` that the layout lacks, and adds why
Tier B declined when it did
([`_unwalkable_reason`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L313)).
A profile that is emitted must still pass the Volatility loadability check, the structural probe
and the `linux.pslist.PsList` contract. A refusal at any of them is the leg's decline too. In both
cases the claims stay on the result and in the run metadata, but no later rung reads them yet.

**The check, in detail.** [`_layout_is_walkable`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/vmcoreinfo_types.py#L324)
needs `sizeof(task_struct)` and the offsets of `comm`, `pid` and `tasks`; the size may be the
tightest `BOUND` through [`BoundedSizeOracle`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L249). `cred`
is shaped only when `uid` is pinned, its size `SIZE(cred)` when known, else the span of the pinned
ids ([`_cred_type`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/vmcoreinfo_types.py#L227)).

**Why these members.** `linux.pslist` walks `tasks` and prints `pid` and `comm`; without them there
is no process list to describe, and a donor is the better answer. A guessed `uid` offset would make
`pslist` print wrong UIDs without warning, so `cred` falls back to a name-only stub instead.

**Worked example** (illustrative). The merged layout pins the nine `task_struct` members the
`linux.pslist` contract names: `comm`, `pid`, `tgid`, `tasks`, `real_parent`, `parent`, `mm`,
`cred` and `files`. It also pins the `cred` ids `uid`, `gid`, `euid` and `egid`. `sizeof(task_struct)` is a
`BOUND` of 0x2a40. The profile carries a `task_struct` of 0x2a40 bytes with those nine members, a
`cred` with the pinned ids, and the run records that the size is a bound.

**Pinned by.** [`TestDeclines`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_vmcoreinfo_types.py#L256) and
[`test_missing_load_bearing_members_decline_but_keep_the_claims`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_layout_leg.py#L772).

## When the leg declines

The gate (`_layout_leg_gate` in
[`pipeline_stages/layout_leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py))
the placement step, the emitter and the checks after it decline with these reasons, recorded under
`layout_types.declined`:

| Condition | Reason |
|---|---|
| `--no-layout-leg` | *"disabled for this run (--no-layout-leg)"* |
| no architecture | *"no architecture resolved"* |
| no kallsyms table at all | *"no kallsyms table (CONFIG_KALLSYMS=n or undecoded): the layout leg anchors on kallsyms' init_task"*; when other sources put names in the table, *"(measured: no decoded kallsyms table; N synthesised names in the table)"* follows |
| a text-only table with no `init_task` from any source | *"kallsyms is text-only (CONFIG_KALLSYMS_ALL=n): init_task is not named, …"*, with the measured census and what the `__ksymtab` carve did |
| a full table that names no `init_task` | *"kallsyms names no init_task"* |
| `RANDSTRUCT` in an IKCONFIG blob | the RANDSTRUCT decline above |
| no candidate delta reads the idle task's `comm` in a self-tested window | *"init_task could not be placed physically: …"*, naming each delta tried, or *"no image delta held by the run"* |
| a load-bearing member or the size is still missing after the merge | *"load-bearing layout not pinned: …"*, with *"; Tier B declined: …"* when the walk declined |
| the emitted profile fails the loadability check, the structural probe or the `linux.pslist` contract | that check's refusal |
| a `PakunodaError` raised inside the leg | *"leg failed: …"*, with the error's message |

The placement step hands the leg only Tier A reads that no self-test failed. The leg's own guard, which fails
with *"leg failed: layout legs need verified image reads (…)"*, therefore does not fire in a
pipeline run.

A text-only table is not a decline by itself. `init_task` is exported, so the
[`__ksymtab` carve](../no-kallsyms/index.md) usually names it. The leg then derives `init_cred`,
`init_files` and kthreadd's task from `init_task`'s own words, and `init_mm` from the image's data
words.

## Related pages

- [Leg A: static anchors](leg-a-anchors.md) and [Leg A: population](leg-a-population.md)
- [Leg B: code-derived offsets](leg-b-code-offsets.md) and [Leg C: CRC-certified donors](leg-c-crc-donors.md)
- [Donor ladder](donor-ladder.md)
- [Recovered fields](fields/index.md), and the generated [anchor rules](reference/anchor-rules.md)
  and [accessor members](reference/accessor-members.md) tables
- [Kernel regimes](../how-it-works/regimes.md), [init_task](../how-it-works/init-task.md) and
  [ISF output](../how-it-works/isf-output.md)
