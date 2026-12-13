# Leg B: code-derived offsets

Leg B recovers member offsets from the machine code of the kernel under analysis. A model
derived from kernels with BTF supplies the member names.

When a kernel function accesses a member of a structure, the compiler can encode the offset as a
displacement in an instruction. In
[`__set_task_comm`](https://elixir.bootlin.com/linux/v6.12/source/fs/exec.c#L1207), for example,
`strscpy_pad(tsk->comm, buf, sizeof(tsk->comm))` requires the address of
[`comm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1128). An
instruction adds its offset to the pointer `tsk`.

Even if the kernel lacks BTF, the image still contains this instruction. The displacement alone
gives no indication of which member the function accesses. Leg B uses the model to identify it.

The bundled model and the field access decoders support **x86_64 and aarch64 only** (see
`decode_field_accesses` in
[`arch/decode_x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_x86_64.py)
and
[`arch/decode_aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_aarch64.py)).
On other architectures, including x86_32, leg B reports *"code leg: the accessor model has no
functions for {arch}"*. The layout then relies on the two stages of leg A.

## The accessor model

The wheel includes the accessor model from `src/pakunoda/vendor/accessor_model.json.gz`. The
module
[`recovery/accessor_model.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/accessor_model.py)
reads this file. For each architecture, the model lists a fixed set of kernel functions and one
or more *variants* of each function.

A variant consists of an ordered sequence of *labels* and the releases that produced this
sequence. Each label describes one access. It specifies the base, the width and the operation
(load, store or address calculation). BTF identifies the corresponding `struct.member`, and
`sub` gives the number of bytes from the start of that member to the access.

If the compiler inlined a function in a particular release, the format allows the model to mark
the function as *absent*. On an image of that release, the solver can then account for the
missing function. The bundled model contains no such entries.

The script `experiments/mine_accessor_model.py` generates the model offline. The repository does
not include `experiments/`. For each kernel with BTF, the script reads the functions from the
captured kernel text with the same reader as the solver. It then uses the BTF of that kernel to
determine the structure at the base address, the member at the displacement and the offset
within this member.

The generated [accessor members](reference/accessor-members.md) table lists each `struct.member`
that the model can identify. For each architecture, it also gives the number of functions that
access the member.

A label records the displacement observed on the kernel from which it was derived. This value
applies to that build. To calculate an offset for another image, the solver always uses the
instructions in that image. The model contains no addresses, structure sizes or type information
beyond the member path.

If the model file is missing or unreadable, Pakunoda issues one warning and continues without
leg B.

## How a body is read

For each function in the model,
[`recovery/layout/bodies.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/bodies.py)
uses the following procedure.

1. Look up the function in the symbol table. This table includes kallsyms and the names derived
   earlier or by the layout leg itself. Reject a missing entry (*"{name} is not in kallsyms
   (inlined or absent)"*) or an address outside `[_stext|_text, _etext)` (*"{name} lies outside
   [_stext,_etext)"*). If both bounds of `[__init_begin, __init_end)` are known, also reject an
   address in this range (*"{name} lies inside __init text (freed after boot)"*).
2. Read the function body through Tier A. This read uses the kernel-image delta and requires no
   page tables (see [Layouts without BTF](index.md#two-tiers-of-reads)).
3. Stop at the next symbol or after 4,096 bytes, whichever comes first. The limit (`BODY_CAP`)
   corresponds to the maximum number of bytes that the decoders examine. Reject an empty read or
   one that returns fewer than 4 bytes (*"{name}: the image read came back short"*).
4. Call `decode_field_accesses` for the architecture. The decoder processes each function name
   only once.

The decoder tracks the contents of registers symbolically. It assigns `arg<n>` to argument
register *n*. On x86_64, a `gs:` load of `current_task` or, on other kernel versions, `pcpu_hot`
identifies `current`. On aarch64, the kernel uses `sp_el0` for this purpose.

The decoder follows a base through `mov`, `lea` and additions or subtractions of an immediate
value. A load from a field of an argument or of `current` can supply a new base (`deref`), up to
one level of indirection. Each `[base + disp]` operand that uses a tracked register gives one
field access. An absolute reference into the first 16 KiB from a named static instance, e.g.
`init_task`, can also give an access with a `static(...)` base.

The symbol table must identify both ends of kernel text. Leg B uses `_stext` as the start or, if
that symbol is missing, `_text`. The end is `_etext`. If either bound is missing, leg B reports
*"code leg: kallsyms names no _stext/_text or no _etext, so text has no bounds"*.

A table with only text symbols (`CONFIG_KALLSYMS_ALL=n`) still identifies the functions.
However, it lacks `current_task` and `pcpu_hot`. On x86_64, the decoder can then recognise a
`gs:` load as `current` only if an earlier step supplied the corresponding symbol.

## Alignment

To associate the decoded accesses with the labels of a variant,
[`recovery/layout/accessor_align.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessor_align.py)
sorts both sequences by `(base, disp)`. Member offsets can change between releases even when the
declaration order remains the same. For a given base, the solver therefore preserves the order
of the displacements when it pairs the entries. Displacements relative to different bases refer
to separate objects and cannot establish this order.

The solver determines a longest common subsequence. An access and a label can form a pair if
their base, width and kind agree. If several sequences have the same length, the solver selects
the one with the smallest total change in displacement. A fixed rule resolves any remaining tie.

Three conditions determine whether the solver accepts the alignment.

| Number | Meaning | Accepted at |
|---|---|---|
| `score` | Fraction of the variant's labels that match | `MIN_SCORE` = 0.6 or higher |
| `tau` | Kendall's tau-a for the instruction order in the image and the original label order of the matched pairs | `MIN_TAU` = 0.5 or higher |
| pairs | Number of matched pairs | At least `MIN_PAIRS` = 2, as tau is undefined for fewer pairs |

The displacements establish the order of members in a structure. Independently of this order,
tau measures how closely the sequence of accesses in the function agrees with that in the model.

The solver considers variants in order of increasing release distance. It compares the
components of `major.minor.patch` separately and takes the first variant that meets all three
conditions. A higher score for a more distant release cannot change this choice.

If no variant qualifies, the function receives the status `below_threshold`. The record gives
the score and tau of the attempt with the highest score. In the case of a tie, the higher tau
determines which attempt to report.

For each member in an accepted alignment, the function votes for `observed.disp - label.sub`. If
two accesses give different offsets for the same member, the function casts no vote for that
member. The code calls this *internal dissent*.

## The vote

The module
[`recovery/layout/accessors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessors.py)
counts the votes for each member separately. A function can contribute at most one vote per
member.

| Outcome | Result |
|---|---|
| At least two functions agree on a non-negative offset and no function votes for another offset | A `CODE` claim with one line of evidence per matched access and one witness per function |
| Functions vote for different offsets | *"{member}: functions disagree ({where})"*, with each function and its offset |
| Only one function votes | *"{member}: one function ({name}) -- two independent functions are required (...)"* |
| The offset is negative | *"{member}: {name} votes a negative offset ({offset})"* |
| All functions withdraw their votes for this member because of internal dissent | *"{member}: every vote withdrawn for internal dissent ({names})"* |

A single function cannot establish an offset. According to the module docstring, the
leave-one-kernel-out evaluation showed that one function could identify a neighbouring slot.
Offsets on which two functions agreed were exact.

An alignment can also reproduce the offsets of at least two other members that the static
anchors identified. In this case, the refusal for a single vote includes *"anchors corroborate N
other members"*. This information does not change the result.

To verify a vote, use the function name and the instruction offset relative to its address in
kallsyms. Each line of evidence also identifies the access and the corresponding label. For the
illustrative function below, the entry reads
`__set_task_comm@+0x14: address_of [arg0+0xac0] (model: task_struct.comm, 5.10.0-39-cloud-amd64, score 1.00)`.

## A worked example

For x86_64, the bundled model includes a variant of `__set_task_comm` from
`5.10.0-39-cloud-amd64`. The first label describes the address of `task_struct.alloc_lock` at
`0xba0` for the call to `task_lock`. Next, the function calculates the address of
`task_struct.comm` at `0xab0`. The last label describes a one-byte store to `alloc_lock` at
`0xba0` to release the lock.

The following **illustrative** listing shows how the function could appear in another image. The
instructions do not refer to a particular build.

```nasm
; __set_task_comm(struct task_struct *tsk, const char *buf, bool exec)  -- illustrative x86_64
push   rbp
push   rbx
mov    rbx, rdi                  ; rbx carries arg0
mov    rbp, rsi
lea    rdi, [rdi+0xbb0]          ; address_of [arg0+0xbb0]
call   _raw_spin_lock
lea    rdi, [rbx+0xac0]          ; address_of [arg0+0xac0]
mov    rsi, rbp
mov    edx, 0x10
call   strscpy_pad
mov    byte ptr [rbx+0xbb0], 0   ; store, width 1, [arg0+0xbb0]
```

After sorting by `(base, disp)`, each of the three accesses matches one label. The score is 3/3
= 1.0. As the instruction and label orders also agree, tau is 1.0. The alignment gives
`0xac0 - 0` for `task_struct.comm` and `0xbb0` for `task_struct.alloc_lock`.

Both members have moved by `0x10` relative to the build in the model. The change has no effect
on the pairing because the base, width, kind and relative order of the accesses still agree.

A second function must confirm the offset. For example,
[`__get_task_comm`](https://elixir.bootlin.com/linux/v6.12/source/fs/exec.c#L1192) takes the
task as its third argument, locks it and reads `comm` through `arg2`. If its accepted alignment
also gives `0xac0` for `comm` and no other function votes for this member, leg B records a
`CODE` claim with two witnesses.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    B("read each model function's body, Tier A") --> D("decode the [base + disp] accesses")
    D --> A{"a variant aligns?"}
    A -->|"no (below_threshold)"| X[no claim]
    A -->|yes| V("vote disp - sub per member")
    V --> T{"two or more agree?"}
    T -->|"no, or negative"| X
    T -->|"yes, offset ≥ 0"| C("CODE claim, then the merge")
```

## Merge with leg A {#merge-overview}

Leg B follows the static anchors and the population analysis. The alignment relies on the
declaration order. If the `EXACT` offsets in `task_struct` contradict the upstream order, the
kernel may use `CONFIG_RANDSTRUCT`. Pakunoda then reports *"code leg skipped: declaration order
contradicted, so the model's member order is unsafe"*.

The merge procedure in [Layouts without BTF](index.md#the-merge-rule) combines the claims. Where
leg A and leg B agree, the `CODE` claim adds evidence and witnesses. The tier from leg A remains
unchanged. A member that only leg B identifies retains `CODE`. If the legs disagree, the merge
discards all claims for that member.

Thus, leg B can recover additional members and independently check the offsets that leg A
identified. The [Recovered fields](fields/index.md) page shows which members reach the ISF.

## Details

The following sections describe how Pakunoda reads the displacements, aligns the accesses,
counts the votes and merges the results. Each section gives the checks, the origin of the limits
and the corresponding tests. The constants link to [Thresholds](../reference/thresholds.md). The
generated [accessor members](reference/accessor-members.md) table shows how many functions
access each member on each architecture.

### Reading displacements out of a body {#code-displacement}

**What is read.** For each function that the model lists for the architecture, the solver reads
machine code from the kernel image through Tier A (see
[Tier A and Tier B reads](../reference/glossary.md#tier-a-and-tier-b-reads)). The read ends at
the next symbol in the table or at
[`BODY_CAP`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/bodies.py#L40).
This limit equals the maximum number of bytes that the decoders examine,
[`MAX_SWEEP_BYTES`](../reference/thresholds.md#data-ref-sweep-bytes) (4 KiB).

The symbol table includes the names that the layout leg derived. Where available, it also
supplies the addresses of `init_task`, `init_mm`, `init_nsproxy`, `init_cred`, `init_struct_pid`
and `init_files`.

**The check.** The function
[`observed_from`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessor_align.py#L122)
lists the accesses in instruction order. Each entry specifies the base, displacement, width,
kind (`load`, `store` or `address_of`) and position in the sequence. A `[register + disp]`
operand gives one access if the decoder tracks the register. Its base can be `arg<n>`, `current`
or `deref(<base>+<disp>)` for one level of indirection.

For an absolute reference,
[`_static_row`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessor_align.py#L147)
selects the nearest named static instance at or below the target address. The base is
`static(<name>)`. The difference between the target and the base address must be less than
`WINDOW_CAP`. An instruction that constructs an address from immediate values gives an
`address_of` access because it does not read or write memory. Finally,
[`sort_observed`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessor_align.py#L171)
sorts the entries by `(base, disp, order)`.

**Why this value.** The layout solvers use
[`WINDOW_CAP`](../reference/thresholds.md#layout-window-cap) (16 KiB) to limit the distance from
the base of an instance. This is a heuristic. Across 27 measured kernels, the largest
`task_struct` occupied 14,016 bytes (`task_struct_size` in `measurements.json`). The window thus
covers all members of this object.

A smaller limit could exclude members near the end. With a larger window, the solver could
attribute a reference to the next object to the preceding one. If both instances have known
addresses, the choice of the nearest base prevents this error.

**Worked example** (illustrative). In the listing for `__set_task_comm`, `rdi` initially holds
`arg0`. The instruction `mov rbx, rdi` copies this base to `rbx`. The decoder records
`address_of [arg0+0xbb0]` first (order 0), followed by `address_of [arg0+0xac0]` (order 1) and a
one-byte `store [arg0+0xbb0]` (order 2). After sorting, the displacements are `0xac0` (order 1),
`0xbb0` (order 0) and `0xbb0` (order 2).

**Pinned by.**
[`TestObservedFrom`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_accessor_align.py#L61)
covers the accesses. The tests in
[`TestWindow`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_bodies.py#L91)
and
[`TestRefusals`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_bodies.py#L127)
check the limits on the read.

### Aligning against a variant {#variant-alignment}

**What is read.** The solver compares the sorted accesses with the variants of this function in
the model. Each variant contains a sequence of labels. A label specifies the base, displacement,
access width and kind, as well as the `struct.member` from the original kernel's BTF. The value
`sub` gives the offset within the member. For the comparison, the solver sorts the labels by
`(base, disp, label index)`.

**The check.** The function
[`variants_for`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/accessor_model.py#L176)
orders variants by their distance from the release under analysis. For this purpose,
[`release_distance`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/accessor_model.py#L144)
calculates the absolute differences in `major.minor.patch` and compares the major component
first. If the release is unknown, the variants retain their file order.

After aligning all variants,
[`_solve_function`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessors.py#L191)
selects the first acceptable one. For each variant,
[`align_sorted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessor_align.py#L176)
proceeds in three steps.

1. **Bound.** For each combination of `(base, width, kind)`,
   [`_match_bound`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessor_align.py#L200)
   takes the smaller of the two counts. Their sum gives an upper bound on the number of matches.
   If this sum divided by the number of labels falls below `MIN_SCORE`, the solver ends the
   attempt for this variant. It reports this upper bound on the score, with no matched pairs and
   a tau of 0.
2. **Pair.** The functions
   [`_lcs_table`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessor_align.py#L220)
   and
   [`_backtrack`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessor_align.py#L236)
   determine the longest common subsequence of the sorted lists. A match requires the same base,
   width and kind. For sequences of equal length, the solver minimises the sum of
   `|observed.disp − label.disp|` over all pairs. When backtracking, it resolves ties by giving
   priority to a match, then to skipping an access.
3. **Score.** Divide the number of matches by the number of labels in the variant to obtain
   `score`. For `tau`,
   [`kendall_tau`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessor_align.py#L256)
   calculates Kendall's tau-a between the instruction positions and the original label indices
   of the `n` matches. All `n(n−1)/2` comparisons contribute to the denominator. A tie
   contributes 0 to the numerator.

The solver marks an alignment as
[`accepted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessor_align.py#L104)
if it has at least `MIN_PAIRS` pairs, `score ≥ MIN_SCORE` and `tau ≥ MIN_TAU`. For each member,
[`votes`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessor_align.py#L278)
calculates `observed.disp − label.sub`. If this calculation gives two different offsets within
one alignment, the function withdraws its vote for that member because of internal dissent.

**Why these values.** Kendall's tau is undefined for fewer than two matches. Thus,
[`MIN_PAIRS`](../reference/thresholds.md#accessor-min-pairs) is 2. The limits
[`MIN_SCORE`](../reference/thresholds.md#accessor-min-score) (0.6) and
[`MIN_TAU`](../reference/thresholds.md#accessor-min-tau) (0.5) are provisional heuristics. The
code states that they still require calibration in a leave-one-kernel-out evaluation.

Higher limits can exclude a function whose implementation changed between releases. The solver
could then miss a member. Lower limits can admit an incorrect alignment. Two checks reduce this
risk. At least two functions must agree, and the merge discards a member if the legs disagree.

The order of members can remain the same across kernel releases even if their offsets change.
For this reason, the amount by which a displacement changes matters only for sequences of equal
length. The dependence on member order also explains why the solver skips this leg if it detects
evidence of [RANDSTRUCT](../reference/glossary.md#randstruct).

![Three accesses in the illustrative __set_task_comm match the three labels for 5.10.0-39-cloud-amd64. Both score and tau are 1.00. The offsets are 0xac0 for comm and 0xbb0 for alloc_lock.](../assets/diagrams/accessor-alignment.svg)

**Worked example.** In the bundled model, the first two labels describe `address_of alloc_lock`
at `0xba0` (index 0) and `address_of comm` at `0xab0` (index 1). The third describes a one-byte
`store alloc_lock` at `0xba0` (index 2). After sorting, `comm` at `0xab0` precedes the two
accesses to `alloc_lock` at `0xba0`, in index order 0, 2.

Each access from the previous step matches a label. The score is 3/3 = 1.00. Both the
instruction positions and the label indices form the sequence `(1, 0, 2)`. All three comparisons
agree, which gives a tau of 1.00. The function votes for `comm = 0xac0 − 0 = 0xac0` and
`alloc_lock = 0xbb0`.

**Pinned by.**
[`TestAlign`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_accessor_align.py#L99)
includes `test_thresholds_gate_acceptance`. The tests in
[`TestKendallTau`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_accessor_align.py#L183)
and
[`TestVotes`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_accessor_align.py#L199)
cover the order comparison and votes. For the order of the variants, see
[`test_variants_for_nearest_first`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_accessor_model.py#L100)
and
[`test_variants_for_exact_release_first_and_none_keeps_file_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_accessor_model.py#L108).
The test
[`test_older_variant_is_used_only_when_the_nearest_fails`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_accessors.py#L252)
checks the fallback to an older variant. No test checks which variant the solver selects if a
more distant release gives a higher score than the first acceptable variant.

### Two functions must agree {#code-vote}

**What is read.** Each accepted alignment contributes at most one vote per function and member.

**The check.** For each member,
[`_decide`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessors.py#L305)
first checks whether the functions agree. If the offsets differ, the refusal lists the functions
and their offsets. The solver also rejects a negative offset or a single vote. If two or more
functions agree on one non-negative offset,
[`_claim`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessors.py#L343)
records a claim with tier `CODE` and source `code`.

The label supplies the member width (`mwidth`). The number of functions gives the witness count,
and
[`_evidence`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessors.py#L362)
records one line of evidence per matched access.

For a single vote,
[`_corroboration`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessors.py#L334)
counts the other members for which the same alignment reproduces a static anchor offset. It
excludes population claims. When the count reaches `MIN_CORROBORATING_ANCHORS`, the refusal
includes this number. The offset remains unconfirmed.

**Why these values.** According to the module docstring, a single function sometimes identified
a neighbouring slot in the leave-one-kernel-out evaluation. Two functions that agreed gave the
exact offset. The repository contains no figures for this evaluation. The threshold
[`MIN_CORROBORATING_ANCHORS`](../reference/thresholds.md#accessor-corroborating-anchors) (2)
determines only whether the refusal reports the number of matching anchors.

**Worked example** (illustrative). The function `__set_task_comm` gives `comm = 0xac0`. A second
function, `__get_task_comm`, accesses `comm` through `arg2` and gives the same offset. With no
further votes, the solver records `task_struct.comm` at `0xac0` with tier `CODE` and two
witnesses.

If only `__set_task_comm` voted and the anchors provided no corroboration, the refusal would
read *"task_struct.comm: one function (__set_task_comm) -- two independent functions are
required (no anchor corroboration)"*.

**Pinned by.**
[`TestVoting`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_accessors.py#L112).

### Merge with leg A {#merge-with-leg-a}

**What is read.** The merge uses the claims from the static anchors, the population analysis and
the code.

**The check.** The function
[`merge_layout_claims`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L207)
groups the claims by `struct.member`. For each group,
[`_settle_member`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L144)
compares the offsets and the known widths. A difference in either value invalidates the entire
group. The refusal lists the conflicting offsets or widths and their sources.

A single claim retains its tier. Thus, a member that only leg B identifies remains at `CODE`.
For matching claims,
[`_combine`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L115)
joins the sources in sorted order (e.g. `anchor+code` or `code+population`), preserves the
evidence and adds the witness counts. The strongest tier among the other claims takes precedence
over `CODE`. In particular, agreement with leg B cannot promote an `ORDINAL` or `POPULATION`
claim.

The merge also discards a member that extends beyond the known size of its structure. Leg B
contributes only after the two stages of leg A and only if the
[order witness](index.md#the-randstruct-check) detected no contradiction (see
[`_code`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L319)).

**Why these values.** The merge requires agreement. If two independent legs give different
offsets, at least one must be wrong. The available evidence cannot establish which one.
Therefore, the solver neither selects one of the offsets nor averages them. Since the model uses
data from other kernels, a `CODE` claim can corroborate an offset without increasing its tier.

![A matching CODE claim preserves the EXACT or POPULATION tier of a member. A member identified only by code retains CODE. A disagreement invalidates both claims.](../assets/diagrams/accessor-merge-outcomes.svg)

**Worked example** (illustrative). From `swapper/0` in `init_task`, leg A identifies
`task_struct.comm` at `0xac0` with tier `EXACT`. Two functions in leg B give the same offset.
The merged claim retains `EXACT`, lists `anchor+code` as its source and includes the witnesses
from both legs.

If leg B gave `0xac8`, the merge would discard both claims. The refusal gives the offsets in
decimal, *"task_struct.comm: offset disagreement, 2752 (anchor), 2760 (code); both dropped"*.

**Pinned by.**
[`TestCodeLeg`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L118)
in `test_merge.py` and
[`test_an_order_violation_skips_the_code_stage`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L692).

## When it declines

| Condition | Recorded as |
|---|---|
| The model has no section for the architecture (all except x86_64 and aarch64) | *"code leg: the accessor model has no functions for {arch}"* |
| kallsyms lacks both `_stext` and `_text`, or lacks `_etext` | *"code leg: kallsyms names no _stext/_text or no _etext, so text has no bounds"* |
| The order witness detected a contradiction | *"code leg skipped: declaration order contradicted, so the model's member order is unsafe"* |
| The model contains no variant for the function | Function status `no_model` |
| The model marks the function as absent for this release and kallsyms lacks its name (no such entry in the bundled model) | Function status `absent` |
| The solver could not read the function body | Function status `unreadable` and the reason for the refusal |
| No variant met the alignment criteria | Function status `below_threshold` and the score and tau of the best attempt |

The first three conditions prevent the entire leg from running. The function `_code` checks the
declaration order first, then the model section and finally the text bounds. It records only the
first applicable refusal.

For each function, the run stores the result in `layout_types.code_functions`, including
unsuccessful alignments. Refusals for individual members appear with the other refusals of the
layout leg.

## Source

- [`recovery/layout/accessors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessors.py),
  [`accessor_align.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessor_align.py),
  [`bodies.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/bodies.py)
- [`recovery/accessor_model.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/accessor_model.py),
  [`arch/field_access.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/field_access.py)
- The tests are in `tests/unit/recovery/layout/test_accessors.py`, `test_accessor_align.py`,
  `test_bodies.py`, `tests/unit/recovery/test_accessor_model.py`,
  `tests/unit/arch/test_decode_x86_64_fields.py` and `test_decode_aarch64_fields.py`.

## Related pages

- [Layouts without BTF](index.md), [Leg A: static anchors](leg-a-anchors.md),
  [Leg A: population](leg-a-population.md), [Leg C: CRC-certified donors](leg-c-crc-donors.md)
- [Accessor members](reference/accessor-members.md), [Recovered fields](fields/index.md)
- [Kernel regimes](../how-it-works/regimes.md), [kallsyms](../how-it-works/kallsyms.md)
