# Layouts without BTF

How does Pakunoda recover the layout of a kernel structure when the image contains no BTF?

To enumerate processes, Volatility 3 follows the `tasks` member of
[`struct task_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L778).
It reads `pid` and `comm` for each row and uses members such as `mm` and `cred` to obtain
information about the process and its owner. Each read requires the byte offset of the
corresponding member.

With [`DEBUG_INFO_BTF`](https://elixir.bootlin.com/linux/v6.12/source/lib/Kconfig.debug#L377)
enabled, the kernel can supply these offsets directly (see [BTF](../how-it-works/btf.md)).
Without BTF, the image lacks this description of its types. The offsets can vary with the kernel
version, configuration and compiler. A plugin that reads tasks therefore needs a profile that
describes the layout of this particular build.

This section explains how Pakunoda derives the offsets from a memory image, which observations
support each result and when the available evidence is insufficient.

## The approach

Pakunoda uses three sources of evidence, referred to as legs A, B and C. A rule assigns an
offset only if its checks leave exactly the expected candidates. Usually, one candidate must
remain. For an `ORDINAL` claim, the rule requires an exact set and assigns names in declaration
order (see [Tiers](#tiers)).

| Leg | Evidence | Page |
|---|---|---|
| A, static anchors | Words in `init_task`, `init_mm` and other static objects that match known addresses | [Leg A: static anchors](leg-a-anchors.md) |
| A, population | Properties that hold across the live task ring, allowing a small fraction of exceptions ([`EPSILON`](../reference/thresholds.md#population-epsilon)) | [Leg A: population](leg-a-population.md) |
| B, code offsets | Displacements encoded in named kernel functions that access a member | [Leg B: code-derived offsets](leg-b-code-offsets.md) |
| C, CRC donors | A matching modversions CRC that certifies the donor structure for the target | [Leg C: CRC-certified donors](leg-c-crc-donors.md) |

Legs A and B run together during layout recovery
([`recovery/layout/leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py)).
Leg C belongs to the subsequent donor selection step. Pakunoda first tries the types in
vmcoreinfo, then recovers layouts from the current image and finally considers a donor. This
order gives evidence from the running build precedence over information from a related build.
See [Kernel regimes](../how-it-works/regimes.md) and the [donor ladder](donor-ladder.md) for the
complete sequence.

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

The run records the total time in `timings.layout_types`. Once the solver completes,
`metadata.layout_types.timings` gives the times for the walker, derivation, anchors, order
check, population and code stages. The `layout_types` record also contains the available claims
and their evidence, refusals, read reports and derived instances. If the probe runs, its verdict
appears under `layout_types_probe`. When Pakunoda writes a profile, `pakunoda extract --json`
includes this metadata.

The diagram gives an overview. The [Details](#details) section describes the initial checks,
memory reads, derivations, anchors and order check, followed by the population and code stages,
the merge and the ISF output.

## Tiers

Each `LayoutClaim` identifies a structure and, for an offset claim, a member. It records the
offset, width, tier, source leg, witness count and evidence that can be checked again, e.g.
`init_task+0x7d0 == &init_fs`. A size claim has no member.

The [layout tier](../reference/glossary.md#layout-tier) indicates how Pakunoda obtained the
result. The enumeration `LayoutTier` in
[`core/layout_claims.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/layout_claims.py#L81)
defines seven tiers, listed below from strongest to weakest.

| Tier | Established by | Example |
|---|---|---|
| `EXACT` | A unique anchor, an interior pointer or a consistency check on the ring leaves one possibility. | The only word in `init_task` equal to `&init_fs` identifies `fs`. |
| `ORDINAL` | An exact set of candidates receives names in declaration order. | Two words equal to `&init_cred` identify `real_cred` and then `cred`. |
| `POPULATION` | A property of a slot of the expected type holds across at least 16 instances ([`MIN_TASKS`](../reference/thresholds.md#population-min-tasks)) and leaves one candidate. | The `pid`/`tgid` pair across the task ring |
| `CODE` | A named kernel function encodes the displacement of a member. | Leg B |
| `CRC_CERTIFIED` | The modversions CRC for a donor structure matches the target's CRC. | Leg C |
| `UPSTREAM_CONSTANT` | The upstream kernel fixes the layout from a known version onwards. | `TASK_COMM_LEN` |
| `BOUND` | Adjacent kallsyms entries give an upper limit on the size. This tier cannot establish a member offset or an exact size. | Distance from `init_task` to the next symbol |

The current implementation emits no individual `CRC_CERTIFIED` or `UPSTREAM_CONSTANT` claims.
Leg C certifies an entire donor during selection. The constant `TASK_COMM_LEN` determines the
width of the `EXACT` claim for `comm`.

A `BOUND` claim cannot specify a member
([`_validate_member_claim`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/layout_claims.py#L161)).
A `RecoveredLayout` also rejects conflicting offsets for one member, conflicting exact sizes for
one structure and an exact size above the corresponding bound. The merge must resolve these
conflicts before constructing the layout.

## Details

The following steps correspond to the diagram. Each identifies the data, the checks, the reasons
for the numerical limits and the tests. The constants link to their entries in
[Thresholds](../reference/thresholds.md).

### The gate {#the-gate}

**What is read.** Before reading memory, Pakunoda examines the configuration of the run, the
architecture, the symbol table and the scan results, including any kernel configuration found in
the image.

**The check.** The function
[`_layout_leg_gate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L201)
returns the first applicable reason for declining the leg. It checks, in order, that the leg is
enabled, that the architecture is known and that the symbol table contains `init_task`. Finally,
no IKCONFIG result may indicate `CONFIG_RANDSTRUCT` (see
[`_randstruct_enabled`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L52)).

The function
[`_place_init_task_for_layout`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_stage.py#L171)
then considers the available image deltas. For a proposed location of `init_task`, no Tier A
self-test may fail and the first 16 KiB must contain an idle task name. Pakunoda selects the
first location containing `swapper/0`. If none qualifies, it uses the first one with the bare
name `swapper`.

**Why these conditions.** Tier A obtains its delta from the location of `init_task`. Tier B uses
the same mapping to verify its page-table walk. Both therefore require a physical address for
this task. On a RANDSTRUCT build, the `ORDINAL` and `POPULATION` tiers cannot rely on
declaration order (see [the RANDSTRUCT check](#the-randstruct-check)).

The name of the [idle task](../how-it-works/init-task.md) helps distinguish possible mappings.
On kernels that rename idle tasks for each CPU, `swapper/0` identifies the boot CPU. A copy that
retains the initial name `swapper` can belong to an image that never booted. Kernels built
without `CONFIG_SMP` and older kernels such as 2.6.26 retain the bare name at runtime. The check
therefore accepts both forms.

**Worked example** (illustrative). A text-only kallsyms table lacks `init_task`, but the
`__ksymtab` carve supplies its address. The image delta from the carve leads to a window
containing `swapper/0`, and no Tier A check fails. The run records the physical location and the
name.

**Pinned by.** [`TestRandstruct`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_layout_leg.py#L589),
[`TestPlacement`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_layout_leg.py#L618) and
[`test_disabled_by_config_declines_and_names_the_flag`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_layout_leg.py#L356).

### Two tiers of reads

All solvers use one of the two readers in
[`recovery/layout/reads.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py).
Both apply the architecture's mask to pointers and return `None` if they cannot read any bytes.
A `raw` read stops at the first unreadable page, so the caller checks the returned length (see
[Tier A and Tier B reads](../reference/glossary.md#tier-a-and-tier-b-reads)).

**Tier A, [`ImageReads`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L163)**,
translates virtual addresses in the kernel *image* with `phys = va - delta`. The delta is the
runtime virtual address of `init_task` minus its physical address. This calculation requires no
page tables. It does not apply to a slab object or an address in the linear map outside the
image window.

Two self-tests check the translation. The bytes at `linux_banner` must start with
`Linux version `. On aarch64, the word at `kimage_voffset` must equal the delta. Each check runs
only if the corresponding symbol is available. An omitted check does not prevent Tier A reads.

**Tier B, [`WalkerReads`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L359)**,
can read kernel virtual addresses by walking the page tables. The root is `swapper_pg_dir` or,
on x86_64, `init_top_pgt` or `init_level4_pgt`. Before Pakunoda uses the reader, the walk must
reproduce the mapping of `init_task` that Tier A established independently (see
[Page tables](../how-it-works/page-tables.md)).

Tier A must be able to translate the address of a named root. If no named root can be placed,
Pakunoda examines the first 48 pointer-sized words of `init_mm` for page-aligned values. If
`init_mm` is unavailable or Tier A cannot place any of these candidates, the solver searches the
data for a value consistent with `init_mm.pgd`. A failed self-test on a placeable candidate does
not trigger this search. This word contains a possible root and is followed by `_etext` within
the search window. In either search, exactly one candidate must pass the self-test.

Several address widths can be plausible, e.g. with LA57 on x86_64 or different values of
`VA_BITS` on aarch64. Pakunoda tries them in order and uses the first walk that reproduces the
mapping.

Apart from static objects such as `init_task`, tasks reside in the slab outside the kernel
image. The anchor rules can examine the named static objects with Tier A alone and use Tier B
when available. The population rules require Tier B. Without it, Pakunoda records *"population
leg skipped: the page-table walk declined, and the task ring lives outside the kernel image"*.

This limitation affects x86_32 PAE images. Pakunoda has no model for PAE paging. It skips the
walk when the release identifies a PAE flavour, e.g. `-686-pae`. Otherwise, a two-level walk of
a PAE image fails the self-test.

**The check, in numbers.** Tier A calculates `phys` as `va - delta` for a masked address within
the inclusive image window. It returns `None` for an address outside the window or a result
below physical address 0
([`phys`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L177)).
The lower of `_text` and `_stext` determines the base
([`image_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L216)).
The window extends 1 GiB above it on x86_64, 128 MiB on aarch64 and 32 MiB on x86_32. Without
either symbol, the reader uses the architecture's default window.

The banner check compares 14 bytes at `linux_banner` with `Linux version `
([`_banner_check`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L263)).
For Tier B, a walk of `init_task_phys + delta` must return `init_task_phys`
([`_self_test`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L672)).
Both readers limit a single read to 64 KiB
([`MAX_RAW_BYTES`](../reference/thresholds.md#layout-max-raw-bytes)).

**Why these tests.** The [image delta](../reference/glossary.md#image-delta) describes only the
mapping of the kernel image. Tier A therefore restricts translations to the
[kernel-image window](../reference/glossary.md#kernel-image-window). Its independent mapping of
`init_task` provides the [self-test](../reference/glossary.md#self-test) for Tier B.

A single read of 64 KiB covers even the largest structure window of 16 KiB. The limit also
prevents an excessive read if a length is incorrect. Longer searches, such as the search for the
page-table root in the data section, proceed in steps of 64 KiB.

![Three schematic address lines: the x86_64 1 GiB window from __START_KERNEL_map, the arm64 window from KIMAGE_VADDR reaching 128 MiB, and the x86_32 window inside the direct map](../assets/diagrams/kernel-image-window.svg)

![A 48-bit virtual address split into four 9-bit table indexes and a page offset, each index selecting one descriptor from the root down to the physical page](../assets/diagrams/page-walk.svg)

**Worked example** (illustrative). The virtual address of `init_task` is `0xffffffff82a0c140`
and its physical address is `0x2a0c140`. Their difference gives a delta of `0xffffffff80000000`.
The 14 bytes at `linux_banner − delta` read `Linux version `, confirming the Tier A translation.
A four-level walk from `init_top_pgt` maps `0xffffffff82a0c140` to `0x2a0c140`. Both the anchor
and population rules can now use Tier B.

**Pinned by.** [`test_reads.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_reads.py#L293) (`TestImageReads`,
`TestBannerSelfTest`, `TestKimageVoffsetCrossCheck`, `TestWalkerReadsFor`) and
[`TestWalkerDeclined`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L362).

### Derived names and leg A anchors {#derive-and-anchors}

**What is read.** Rules C, D and E′ examine words in `init_task`. Rule D also follows the task
ring through Tier B. Rule F reads words in the data section of the image. The anchor rules then
examine the six static instances, using Tier B if the walk succeeded and Tier A otherwise
([`_solve`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L351)).

**The check.** The function
[`derive_instances`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L773)
can identify objects that a text-only table omits. Rule C locates `init_cred`, rule D the task
of kthreadd, rule E′ `init_files` and rule F `init_mm`. The function
[`_derive`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L268)
also makes a root derived by the walker available as `swapper_pg_dir`. These derivations fill
gaps only. Existing symbol addresses take precedence
([`leg.py#L375`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L375)).

The anchor rules then compare the words in each instance with known addresses. See
[Leg A: static anchors](leg-a-anchors.md#details) for the individual rules.

**Why derive first.** Each anchor rule refers to its targets by name. With
`CONFIG_KALLSYMS_ALL=n`, data symbols such as `init_cred` and `init_files` are absent from
kallsyms ([`KALLSYMS_ALL`](../reference/glossary.md#kallsyms-all)). To supply a missing address,
the corresponding structural rule must identify a unique candidate.

**Illustration.** The diagram in [Leg A](leg-a-anchors.md#kind-symbol) shows the words that the
anchor rules compare. The pages for [`init_cred`](../no-kallsyms/symbols/init_cred.md#details),
[`kthreadd`](../no-kallsyms/symbols/kthreadd.md),
[`init_files`](../no-kallsyms/symbols/init_files.md) and
[`init_mm`](../no-kallsyms/symbols/init_mm.md) describe the corresponding derivations.

**Pinned by.** [`test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py) and
[`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py).

### The RANDSTRUCT check

[`RANDSTRUCT`](https://elixir.bootlin.com/linux/v6.12/source/security/Kconfig.hardening#L368)
changes the order of the members of structures marked with
[`__randomize_layout`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/compiler_types.h#L378).
In `task_struct`, this applies to the members between
[`randomized_struct_fields_start`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L795)
and
[`randomized_struct_fields_end`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1599).
The GCC plugin uses a seed for the build to permute the entire member list
([`full_shuffle`](https://elixir.bootlin.com/linux/v6.12/source/scripts/gcc-plugins/randomize_layout_plugin.c#L225)).
With
[`RANDSTRUCT_PERFORMANCE`](https://elixir.bootlin.com/linux/v6.12/source/security/Kconfig.hardening#L356),
the permutation is restricted to cache-line groups
([`performance_shuffle`](https://elixir.bootlin.com/linux/v6.12/source/scripts/gcc-plugins/randomize_layout_plugin.c#L188)).
In both cases, the resulting layout depends on the build. Rules that assume the upstream
declaration order can therefore fail.

Pakunoda checks for this condition at two stages.

**The IKCONFIG gate.** If the kernel configuration in the image
([`IKCONFIG`](https://elixir.bootlin.com/linux/v6.12/source/init/Kconfig#L709)) indicates
`CONFIG_RANDSTRUCT`, the leg declines with *"CONFIG_RANDSTRUCT is enabled: struct layouts are
randomised per build, so the anchor and population legs cannot pin them; a BTF-less RANDSTRUCT
kernel needs its own build's debug info"*. Most images contain no such configuration. In that
case, Pakunoda continues with the next check.

**The order witness.** A unique symbol anchor identifies the actual offset in this build even if
the compiler reordered the members. The `ORDINAL` rules and `POPULATION` invariants, however,
depend on the upstream order. To test this assumption, `check_declaration_order`
([`recovery/layout/order.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L88))
arranges the `EXACT` offsets of `task_struct` according to `TASK_STRUCT_DECLARATION_ORDER`, from
`stack` to `cgroups`. Only these independent observations can establish whether the offsets
increase in declaration order.

If the order is inconsistent, Pakunoda identifies the first offending pair in *"task_struct
declaration order contradicted by EXACT pins: … CONFIG_RANDSTRUCT suspected -- ORDINAL and
POPULATION tiers refused"*. The leg withholds the `ORDINAL` anchor claims and skips the
population rules and leg B. It retains the `EXACT` offsets and `BOUND` sizes.

**The check, in detail.** For each `task_struct` member in `TASK_STRUCT_DECLARATION_ORDER`
([`order.py#L34`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L34)),
the check takes the first available `EXACT` anchor claim. Each offset must exceed the preceding
one. Equal offsets also violate the rule. Fewer than two observations cannot establish a
contradiction.

On failure, `_order_witness`
([`leg.py#L221`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221))
lists the withheld `ORDINAL` members in one refusal per structure, *"`<struct>.{<members>}`:
withheld -- declaration order contradicted"*. Pakunoda still records timings for both stages. It
bypasses the population stage entirely, and leg B reports *"code leg skipped: declaration order
contradicted, so the model's member order is unsafe"*.

**Why only EXACT pins testify.** A `symbol` anchor locates the word wherever the compiler placed
it. An `ORDINAL` assignment already assumes a specific order. Using that assignment to verify
the order would make the check circular.

![The upper row shows EXACT task_struct offsets increasing in declaration order. In the lower row, sibling at 0x5c0 precedes comm at 0x2c8. Pakunoda withholds ORDINAL claims and skips the population stage and leg B.](../assets/diagrams/layout-order-witness.svg)

**Worked example** (illustrative). In declaration order, `sibling` at 0x5c0 precedes `comm` at
0x2c8. The second offset is smaller. Pakunoda reports *"task_struct declaration order
contradicted by EXACT pins: sibling@0x5c0 precedes comm@0x2c8; CONFIG_RANDSTRUCT suspected --
ORDINAL and POPULATION tiers refused"*, followed by *"task_struct.{real_cred,cred,…}: withheld
-- declaration order contradicted"*.

**Pinned by.** [`test_order.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_order.py#L63)
(`TestPermutedPins`, `TestOnlyExactTaskPinsTestify`) and
[`TestDeclarationOrderWitness`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L437).

### The population leg and leg B {#population-and-leg-b}

**What is read.** The population stage follows the live task ring through Tier B
([`_population`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L288)).
Leg B reads the instructions of named kernel functions through Tier A
([`_code`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L319)).

**The check.** A contradiction in the declaration order prevents both analyses. The population
stage also requires Tier B. Without it, the refusal reads *"population leg skipped: the
page-table walk declined, and the task ring lives outside the kernel image"*. Leg B requires an
accessor model for the architecture and the bounds of the kernel text from kallsyms. Both stages
receive all anchor offsets. The population stage also receives the size bound for `task_struct`.

**Why this order.** The population rules use the offset of `tasks` from the anchors to sample
the [task ring](../reference/glossary.md#task-ring). They need at least
[`MIN_TASKS`](../reference/thresholds.md#population-min-tasks) tasks to test an invariant. Leg B
obtains offsets for the same members from the instructions. The merge can then compare these
observations.

**Illustration and examples.** See [Leg A: population](leg-a-population.md) and
[Leg B: code-derived offsets](leg-b-code-offsets.md).

**Pinned by.** [`TestWalkerDeclined`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L362) and
[`test_an_order_violation_skips_the_code_stage`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L692).

### The merge rule

The function `merge_layout_claims`
([`recovery/layout/merge.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L207))
combines the results of the anchor, population and code stages. It applies the following rules.

- If the claims for a member agree, Pakunoda combines the sources (e.g. `anchor+population`),
  adds the witness counts and retains the evidence. The strongest tier other than `CODE`
  determines the result. Agreement with a `CODE` claim cannot promote an `ORDINAL` or
  `POPULATION` claim. A member identified only by leg B retains the `CODE` tier.
- If the offsets or known widths differ, Pakunoda discards *all* claims for this member. The
  refusal identifies the conflicting values, e.g. *"…: offset disagreement, …; both dropped"*.
- An exact structure size takes precedence over a consistent upper bound. Without an exact size,
  Pakunoda uses the smallest upper bound. If an exact size exceeds the bound, it discards both.
- A member must fit within the known size of its structure. Otherwise, Pakunoda discards the
  claim.

The merge neither averages values nor selects a preferred source to settle a disagreement.

**The check, in detail.** The merge groups the claims by `(struct, member)` in order of
occurrence, starting with the anchors, followed by population and code. The function
[`_settle_member`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L144)
rejects a group with more than one offset or more than one known width. A known width can
complete another claim that lacks it.

For agreeing claims,
[`_combine`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L115)
sorts and joins the distinct source names, removes duplicate evidence and adds the witness
counts. Before checking whether a member fits,
[`_settle_size`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L155)
resolves the sizes. If exact sizes disagree, it discards them but retains an independent upper
bound when available. The function
[`_fits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L193)
rejects a member whose offset plus width exceeds the known size.

**Why no tie-break.** When two methods derive different offsets for the same member, at least
one result is incorrect. The evidence available at this stage cannot identify which one.
Although instructions can confirm an `ORDINAL` or `POPULATION` result, the model in leg B relies
on the same declaration order. Agreement with a `CODE` claim therefore leaves the tier
unchanged.

![The anchor and code stages agree on parent, which retains the ORDINAL tier and both sources. Different pid offsets from the population and code stages cause both claims to be discarded. The anchor stage alone identifies comm, which the merge retains.](../assets/diagrams/layout-merge-agree-disagree.svg)

**Worked example** (illustrative). The population stage places `task_struct.pid` at byte offset
`1440`. Leg B gives `1448`. The refusal shows both values in decimal, *"task_struct.pid: offset
disagreement, 1440 (population), 1448 (code); both dropped"*.

**Pinned by.** [`test_merge.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L270)
(`TestConflictingMembers`, `TestAgreeingMembers`, `TestCodeLeg`, `TestSizeFit`).

### What reaches the ISF

The function `build_layout_type_store`
([`generators/vmcoreinfo_types.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/vmcoreinfo_types.py))
constructs a minimal ISF from the merged claims. The vmcoreinfo leg uses the same builder. It
includes the following information for Volatility's loader, the automagic stacker,
`linux.pslist` and `linux.pstree`.

- For `task_struct`, the builder includes each member of
  [`_TASK_MEMBER_TYPES`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/vmcoreinfo_types.py#L105)
  with a known offset. The table specifies a 16-byte character array for `comm`, a `list_head`
  for `tasks` and a pointer to `mm_struct` for `mm`. Recovered members outside the table, such
  as `children` and `cgroups`, remain in the run metadata.
- If the offset of `uid` is known, `cred` contains `uid` and the other recovered ID fields.
- The builder defines `list_head`. It adds name-only stubs for the remaining types required by
  the loader and for structures referenced by pointers that would otherwise lack a definition.
- The profile also contains the base types and the symbols that the stacker reads, where their
  addresses are known. These include `init_task`, `init_mm`, `init_files`, `linux_banner` with
  its bytes, a page-table root and `pkmap_count`.

Other claims, e.g. `mm_struct.pgd` and `nsproxy.net_ns`, appear only in the run metadata. The
[recovered fields](fields/index.md) table gives the destination of each field.

If the population stage recovers the
[allocation stride](../reference/glossary.md#allocation-stride), Pakunoda uses it for
`sizeof(task_struct)`. This stage estimates the stride only if kallsyms provides no bound.
Otherwise, `BoundedSizeOracle` supplies the smallest kallsyms bound. The run records the source
of the size and its tier under `task_struct_size`. The plugin `pslist` follows `tasks` and reads
the members at their offsets without consulting the size.

If essential information is missing, the builder returns no profile. The leg declines with
*"load-bearing layout not pinned: …"*. The message identifies each missing item among
`task_struct.comm`, `task_struct.pid`, `task_struct.tasks` and `sizeof(task_struct)`. If Tier B
declined,
[`_unwalkable_reason`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L313)
also gives the reason when available.

A completed profile must pass the Volatility loadability assessment and the
`linux.pslist.PsList` contract. The structural probe must find no contradiction. An inconclusive
probe can still permit the profile. The result and the run metadata retain the claims even if
the leg declines. Subsequent rungs do not yet use them.

**The check, in detail.** The function
[`_layout_is_walkable`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/vmcoreinfo_types.py#L324)
requires `sizeof(task_struct)` and the offsets of `comm`, `pid` and `tasks`. The smallest
`BOUND` from
[`BoundedSizeOracle`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L249)
can supply the size. For `cred`,
[`_cred_type`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/vmcoreinfo_types.py#L227)
requires the offset of `uid`. It uses `SIZE(cred)` if available and otherwise calculates the
span of the recovered ID fields.

**Why these members.** The plugin `linux.pslist` follows `tasks` and displays `pid` and `comm`.
If any of these members is missing, Pakunoda continues to donor selection. An assumed `uid`
offset could cause `pslist` to report an incorrect UID without warning. In the absence of this
offset, the builder supplies only the name `cred`.

**Worked example** (illustrative). The merged layout identifies the nine `task_struct` members
in the `linux.pslist` contract, i.e. `comm`, `pid`, `tgid`, `tasks`, `real_parent`, `parent`,
`mm`, `cred` and `files`. It also supplies `uid`, `gid`, `euid` and `egid` in `cred` and a
`BOUND` of 0x2a40 for `sizeof(task_struct)`.

The builder writes a `task_struct` of 0x2a40 bytes with these nine members and a `cred`
definition with the four ID fields. The run metadata identifies the size as an upper bound.

**Pinned by.** [`TestDeclines`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_vmcoreinfo_types.py#L256) and
[`test_missing_load_bearing_members_decline_but_keep_the_claims`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_layout_leg.py#L772).

## When the leg declines

The initial check (`_layout_leg_gate` in
[`pipeline_stages/layout_leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py)),
placement, construction of the ISF and subsequent checks can all cause the leg to decline.
Pakunoda records the reason under `layout_types.declined`.

| Condition | Reason |
|---|---|
| `--no-layout-leg` | *"disabled for this run (--no-layout-leg)"* |
| no architecture | *"no architecture resolved"* |
| no decoded kallsyms table and no `init_task` | *"no kallsyms table (CONFIG_KALLSYMS=n or undecoded): the layout leg anchors on kallsyms' init_task"*. If other sources supplied names, the message continues with *"(measured: no decoded kallsyms table; N synthesised names in the table)"*. |
| a text-only table with no `init_task` from any source | *"kallsyms is text-only (CONFIG_KALLSYMS_ALL=n): init_task is not named, …"* with the measured counts and the result of the `__ksymtab` carve when available |
| a full table that names no `init_task` | *"kallsyms names no init_task"* |
| `RANDSTRUCT` in an IKCONFIG record | The RANDSTRUCT refusal described above |
| no candidate delta places the idle task's `comm` in a window that passes the available self-tests | *"init_task could not be placed physically: …"* with the recorded attempts, or *"no image delta held by the run"* if there are none. A delta that gives a negative physical address leaves no record. |
| the merged layout lacks an essential member or the size | *"load-bearing layout not pinned: …"* with *"; Tier B declined: …"* when the walk supplies a reason for declining |
| the profile fails the loadability assessment, structural probe or `linux.pslist` contract | The reason given by the failed check |
| the leg raises a `PakunodaError` | *"leg failed: …"* followed by the error message |

The placement step supplies Tier A reads only when no self-test has failed. Consequently, the
additional check in the leg itself cannot produce *"leg failed: layout legs need verified image
reads (…)"* during a pipeline run.

A text-only table can still support layout recovery. Since the kernel exports `init_task`, the
[`__ksymtab` carve](../no-kallsyms/index.md) usually supplies its address. Pakunoda can then
derive `init_cred`, `init_files` and the task of kthreadd from `init_task` and locate `init_mm`
in the data section of the image.

## Related pages

- [Leg A: static anchors](leg-a-anchors.md) and [Leg A: population](leg-a-population.md)
- [Leg B: code-derived offsets](leg-b-code-offsets.md) and [Leg C: CRC-certified donors](leg-c-crc-donors.md)
- [Donor ladder](donor-ladder.md)
- [Recovered fields](fields/index.md) and the generated tables for
  [anchor rules](reference/anchor-rules.md) and
  [accessor members](reference/accessor-members.md)
- [Kernel regimes](../how-it-works/regimes.md), [init_task](../how-it-works/init-task.md) and
  [ISF output](../how-it-works/isf-output.md)
