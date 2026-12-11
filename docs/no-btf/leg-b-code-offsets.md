# Leg B: code-derived offsets

Member offsets read out of the kernel's own machine code, named by a model mined from BTF kernels.

A compiled kernel function that touches a struct member carries that member's offset as a
displacement in its instructions. In
[`__set_task_comm`](https://elixir.bootlin.com/linux/v6.12/source/fs/exec.c#L1207), the line
`strscpy_pad(tsk->comm, buf, sizeof(tsk->comm))` becomes an instruction that adds the offset of
[`comm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1128) to the
`tsk` pointer. The image holds those bytes whether or not it holds BTF. What it does not say is
which member a given displacement belongs to. Leg B supplies that from a model.

Leg B runs on **x86_64 and aarch64 only**. Those are the two ports with a field-access decoder
(`decode_field_accesses` in
[`arch/decode_x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_x86_64.py)
and
[`arch/decode_aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_aarch64.py))
and a section in the bundled model. On every other architecture, x86_32 included, the leg declines
with *"code leg: the accessor model has no functions for {arch}"* and legs A carry the layout alone.

## The accessor model

The model ships in the wheel as `src/pakunoda/vendor/accessor_model.json.gz` and is read by
[`recovery/accessor_model.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/accessor_model.py).
For each architecture it lists a fixed set of kernel functions. For each function it holds one or
more *variants*: an ordered sequence of *labels*, each saying "this function made an access of
this kind (load, store or address-of), at this width, through this base, and BTF named the member
`struct.member`, `sub` bytes into it". Every variant lists the kernel releases that produced it.
The format can also mark a function *absent* for a release that inlined it away. Then its silence
on a matching image is not read as a gap in the model. The bundled model marks no release absent.

The model is mined offline by `experiments/mine_accessor_model.py`, a script that is not part of
the repository (`experiments/` is untracked). For each BTF-carrying kernel it mines, the miner
decodes the same functions out of the dump's own text, with the same reader the solver uses. It
names each access with that dump's BTF: the base's struct, the member covering the displacement,
and the sub-offset into it. The generated [accessor members](reference/accessor-members.md) table lists
every `struct.member` the model can name and how many functions per architecture carry it.

The model holds no offset as truth. A label records the displacement it was seen at on the mined
kernel, which is evidence about that build only. The vote on an image is always computed from that
image's own instructions. The model carries no addresses, no struct sizes and no types beyond the
member path. A missing or unreadable model file costs the run its code leg, with one warning, not
the run.

## How a body is read

[`recovery/layout/bodies.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/bodies.py)
serves the function bodies. For each name the model lists:

1. Look the name up in the run's symbol table: kallsyms plus the names that earlier steps and the
   leg's own derivations added. Refuse a name the table does not carry (*"{name} is not in
   kallsyms (inlined or absent)"*). Refuse an address outside `[_stext|_text, _etext)` (*"{name}
   lies outside [_stext,_etext)"*). Refuse an address inside `[__init_begin, __init_end)`
   (*"{name} lies inside __init text (freed after boot)"*).
2. Read the body through Tier A (the kernel-image delta, no page tables; see
   [Layouts without BTF](index.md#two-tiers-of-reads)).
3. Stop the read at the next symbol in the table, where the function ends. Never read more than
   4,096 bytes (`BODY_CAP`, the decoders' own sweep limit). Refuse a read that returns nothing or
   fewer than 4 bytes (*"{name}: the image read came back short"*).
4. Decode the bytes once with the architecture's `decode_field_accesses`.

The decoder tracks registers symbolically. The *n*-th argument register starts as `arg<n>`. On
x86_64 a `gs:` load of `current_task` (or `pcpu_hot`, by era) yields `current`; on aarch64
`current` is `sp_el0`. `mov`, `lea` and `add`/`sub` with an immediate carry a base along, and one
load from an `arg` or `current` field yields a one-level `deref` base. Every `[base + disp]`
operand through a tracked register becomes one field access. Absolute references into a named
static instance such as `init_task` are added as accesses on a `static(...)` base, when they land
within 16 KiB of that symbol.

Text bounds are a hard requirement. Without `_stext` or `_text` and `_etext` in kallsyms, the
leg declines with *"code leg: kallsyms names no _stext/_text or no _etext, so text has no
bounds"*. A text-only table (`CONFIG_KALLSYMS_ALL=n`) still names every function, so the leg runs
there. It names no `current_task` or `pcpu_hot`, though. Unless an earlier step added one of them
to the run's symbol table, a `gs:` load on x86_64 is then not recognised as `current`.

## Alignment

[`recovery/layout/accessor_align.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessor_align.py)
pairs the decoded accesses with a variant's labels. Both sides are sorted by `(base, disp)`.
Struct member order survives kernel versions even where offsets move, so a correct pairing is
monotone in the displacement. Two different bases are two different objects, so their relative
displacements carry no information.

The pairing is a longest common subsequence. A pair needs the same base, access width and kind.
Among equally long matchings, the one whose displacements moved least is kept, with a fixed
tie-break, so the answer is deterministic. Two numbers come out:

| Number | Meaning | Accepted at |
|---|---|---|
| `score` | matched pairs divided by the variant's label count | at least `MIN_SCORE` = 0.6 |
| `tau` | Kendall tau-a between the image's instruction order and the variant's label order, over the matched pairs | at least `MIN_TAU` = 0.5 |
| pairs | number of matched pairs | at least `MIN_PAIRS` = 2 (tau is undefined below two) |

The tau is a second, independent check: it asks whether the code was laid out in the same order
as the mined function, not only whether the displacements line up.

Variants are tried nearest kernel release first, by per-component distance of
`major.minor.patch`. The first accepted variant wins. Release distance selects the variant; it
never breaks a tie between scores. When no variant is accepted, the function is recorded as
`below_threshold`, with the best score and tau among its variants. The highest score wins, and tau
breaks a tie.

An accepted alignment votes `observed.disp - label.sub` for each member it touched. If one
alignment places a member at two different offsets, that is internal dissent and the function
casts no vote for that member.

## The vote

[`recovery/layout/accessors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessors.py)
tallies the votes across functions. A function contributes at most one offset per member. Per
member:

| Outcome | Result |
|---|---|
| two or more functions vote the same non-negative offset, none votes another | a `CODE` claim, with one evidence line per matched access and the function count as witnesses |
| functions vote different offsets | *"{member}: functions disagree ({where})"*, naming each function and offset |
| only one function votes | *"{member}: one function ({name}) -- two independent functions are required (...)"* |
| the offset is negative | *"{member}: {name} votes a negative offset ({offset})"* |
| every vote was withdrawn for internal dissent | *"{member}: every vote withdrawn for internal dissent ({names})"* |

A lone function never claims. The module docstring records why: in leave-one-kernel-out
evaluation, lone-function claims could land one neighbouring slot off, while two-function claims
were exact. Sometimes a lone function's alignment also places at least two other members exactly
where the static anchors pinned them. Then the refusal says *"anchors corroborate N other
members"*. That is information only, never a claim.

Each evidence line is replayable. It names the function, the instruction offset from the
function's kallsyms address, the access, and the model label it was paired with. For the
illustrative body below it would read
`__set_task_comm@+0x14: address_of [arg0+0xac0] (model: task_struct.comm, 5.10.0-39-cloud-amd64, score 1.00)`.

## A worked example

The bundled model holds a variant of `__set_task_comm` for x86_64 mined from
`5.10.0-39-cloud-amd64`. Its labels, in the variant's order, are an address-of
`task_struct.alloc_lock` at `0xba0` (the `task_lock` call), an address-of `task_struct.comm` at
`0xab0`, and a one-byte store to `alloc_lock` at `0xba0` (the unlock).

Suppose an image's body decodes as below. The listing is **illustrative**: it shows the shape of
the code, not the bytes of any one build.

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

Sorted by `(base, disp)`, the three accesses pair one-to-one with the three labels: score 3/3 =
1.0. The instruction order matches the label order exactly: tau 1.0. The alignment votes
`task_struct.comm` = `0xac0 - 0` and `task_struct.alloc_lock` = `0xbb0`. Every offset moved by
the same `0x10` against the mined build. The alignment still pairs them, because a pair needs only
the same base, width and kind, in the same order.

That vote alone claims nothing. A second function must agree.
[`__get_task_comm`](https://elixir.bootlin.com/linux/v6.12/source/fs/exec.c#L1192) takes the
task as its third argument and also locks it and reads `comm`, so its accesses run through
`arg2`. If its accepted alignment also votes `0xac0` for `comm`, and no other function votes for
`comm`, then `comm` gets a `CODE` claim with two witnesses.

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

Leg B runs after the anchor and population stages of the layout leg, and only when the order
witness found no contradiction. When the `EXACT` `task_struct` pins contradict upstream
declaration order (`CONFIG_RANDSTRUCT` suspected), the leg is skipped with *"code leg skipped:
declaration order contradicted, so the model's member order is unsafe"*, because the alignment
assumes that order too.

Its claims then join the merge described in
[Layouts without BTF](index.md#the-merge-rule). A `CODE` claim that agrees with an anchor or
population claim adds its evidence and witnesses but never promotes their tier. A member only leg
B claimed stays `CODE`. A `CODE` claim that disagrees with another leg drops every claim for that
member. Leg B therefore adds members that leg A left unpinned, and acts as an independent check
on the members leg A pinned. Which members it actually reaches into the ISF is listed
on [Recovered fields](fields/index.md).

## Details

The subsections follow the chart above: read the displacements, align them, vote, merge. Each
says what is read, the exact check, where every number comes from, and which test pins it.
Constants link to their rows in [Thresholds](../reference/thresholds.md). The model's vocabulary
(functions, variants, labels) is listed member by member on the generated
[accessor members](reference/accessor-members.md) page.

### Reading displacements out of a body {#code-displacement}

**What is read.** For each function the model lists for the architecture, its machine code from
the kernel image, read through Tier A ([Tier A and Tier B reads](../reference/glossary.md#tier-a-and-tier-b-reads)).
The read stops at the next symbol in the run's table and never exceeds
[`BODY_CAP`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/bodies.py#L40),
the decoders' own sweep limit
[`MAX_SWEEP_BYTES`](../reference/thresholds.md#data-ref-sweep-bytes) (4 KiB). The same table also
holds the leg's own derived names. It supplies the addresses of the named static instances
(`init_task`, `init_mm`, `init_nsproxy`, `init_cred`, `init_struct_pid`, `init_files`), when it
names them.

**The check.**
[`observed_from`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessor_align.py#L122)
turns the decoded body into a list of accesses in the model's terms. Each has a base, a
displacement, a width, a kind (`load`, `store` or `address_of`) and its position in instruction
order. Every `[register + disp]` operand through a register the decoder tracks becomes one
access, with the base spelt `arg<n>`, `current` or a one-level `deref(<base>+<disp>)`. An absolute reference
becomes an access on `static(<name>)` only when it lands at or above a named static and less than
`WINDOW_CAP` bytes past it. The nearest static at or below the target owns it
([`_static_row`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessor_align.py#L147)).
An address built from immediates counts as `address_of`, because it touches no memory. The
accesses are then sorted by `(base, disp, order)`
([`sort_observed`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessor_align.py#L171)).

**Why this value.** [`WINDOW_CAP`](../reference/thresholds.md#layout-window-cap) (16 KiB) is the
layout solvers' shared reach past an instance's base. No kernel constant gives it, so it is a
heuristic bound. The largest `task_struct` in the corpus is 14,016 bytes (`task_struct_size` in
`measurements.json`, 27 kernels), so 16 KiB covers every member of the largest instance. A smaller
cap would drop references to late members. A larger one would let a reference into the next
static be filed under the previous one, except that the nearest-static rule already prevents
that between two named statics.

**Worked example** (illustrative). In the `__set_task_comm` listing above, `rdi` starts as
`arg0`. `mov rbx, rdi` carries the base into `rbx`. The three operands give
`address_of [arg0+0xbb0]` (order 0), `address_of [arg0+0xac0]` (order 1) and a one-byte
`store [arg0+0xbb0]` (order 2). Sorted, they read `0xac0` (order 1), `0xbb0` (order 0),
`0xbb0` (order 2).

**Pinned by.**
[`TestObservedFrom`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_accessor_align.py#L61)
and the body bounds in
[`TestWindow`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_bodies.py#L91)
and [`TestRefusals`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_bodies.py#L127).

### Aligning against a variant {#variant-alignment}

**What is read.** The sorted accesses from the previous step, and the function's variants from
the model, each a sequence of labels. A label holds a base, a displacement, a width, a kind, the
`struct.member` BTF named on the mined kernel, and `sub`, how far into that member the access
landed. Labels are sorted the same way, by `(base, disp, label index)`.

**The check.**
[`variants_for`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/accessor_model.py#L176)
orders the variants by
[`release_distance`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/accessor_model.py#L144)
to the image's release: the per-component absolute difference of `major.minor.patch`, compared
major first. Without a release, file order is kept.
[`_solve_function`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessors.py#L191)
aligns every variant and takes the first one that is accepted.
[`align_sorted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessor_align.py#L176)
does the alignment in three steps:

1. **Bound.** [`_match_bound`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessor_align.py#L200)
   counts the most pairs any matching could have: per `(base, width, kind)`, the smaller side's
   count. If that bound divided by the label count is below `MIN_SCORE`, the alignment stops
   there with no pairs and tau 0. The reported score is then that quotient, an upper limit, not a
   coverage achieved.
2. **Pair.** [`_lcs_table`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessor_align.py#L220)
   and [`_backtrack`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessor_align.py#L236)
   find the longest common subsequence of the two sorted lists. An access and a label may pair
   only when base, width and kind are equal. Among equally long matchings, the one with the least
   total `|observed.disp − label.disp|` wins. The backtrack prefers a match, then skipping an
   access, so the answer is deterministic.
3. **Score.** `score` is matched pairs divided by the variant's label count. `tau` is
   [`kendall_tau`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessor_align.py#L256),
   Kendall's tau-a between the accesses' instruction order and the labels' original index over
   the pairs. Every one of the `n(n−1)/2` pairs counts in the denominator, and ties count 0.

The alignment is
[`accepted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessor_align.py#L104)
when it has at least `MIN_PAIRS` pairs, `score ≥ MIN_SCORE` and `tau ≥ MIN_TAU`. An accepted
alignment's [`votes`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessor_align.py#L278)
are `observed.disp − label.sub` per member. A member that one alignment places at two offsets is
internal dissent, and that alignment casts no vote for it.

**Why these values.** [`MIN_PAIRS`](../reference/thresholds.md#accessor-min-pairs) is 2 because
tau is undefined over fewer than two pairs.
[`MIN_SCORE`](../reference/thresholds.md#accessor-min-score) (0.6) and
[`MIN_TAU`](../reference/thresholds.md#accessor-min-tau) (0.5) are heuristic bounds, not
calibrated. The code calls them provisional, not yet re-pinned from a leave-one-kernel-out
evaluation. Set higher, they refuse functions whose code changed shape between releases, and
members go unplaced. Set lower, they let a wrong alignment name offsets. Two safeguards limit the
damage of a wrong alignment: one function never claims a member on its own, and the merge drops
a member when the legs disagree. The pairing does not require the offsets of the mined build,
because member order survives kernel versions even where offsets move. The shift only chooses
between equally long matchings. This reliance on member order is also why the leg is skipped under
[RANDSTRUCT](../reference/glossary.md#randstruct).

![Three accesses decoded from an illustrative __set_task_comm body paired one to one with the three labels of the model's 5.10.0-39-cloud-amd64 variant; score 1.00, tau 1.00, three pairs; votes comm at 0xac0 and alloc_lock at 0xbb0](../assets/diagrams/accessor-alignment.svg)

**Worked example.** The variant's labels (from the bundled model) are `address_of alloc_lock`
at `0xba0` (index 0), `address_of comm` at `0xab0` (index 1) and a one-byte `store alloc_lock` at
`0xba0` (index 2). Sorted, they read `comm 0xab0`, `alloc_lock 0xba0` (0), `alloc_lock 0xba0` (2).
The sorted accesses from the previous step pair with them one to one, so the score is 3/3 = 1.00.
Over the pairs, the instruction orders are `(1, 0, 2)` and the label indices `(1, 0, 2)`. All three
pairs are concordant, so tau is 1.00. The votes are `comm = 0xac0 − 0 = 0xac0` and
`alloc_lock = 0xbb0`.

**Pinned by.**
[`TestAlign`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_accessor_align.py#L99)
(including `test_thresholds_gate_acceptance`),
[`TestKendallTau`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_accessor_align.py#L183),
[`TestVotes`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_accessor_align.py#L199),
and the release order in
[`test_variants_for_nearest_first`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_accessor_model.py#L100)
and [`test_variants_for_exact_release_first_and_none_keeps_file_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_accessor_model.py#L108).
[`test_older_variant_is_used_only_when_the_nearest_fails`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_accessors.py#L252)
pins the fallback to a variant that aligns. No test pins that the first accepted variant wins
over a farther one that scores higher.

### Two functions must agree {#code-vote}

**What is read.** The votes of every accepted alignment, one per function and member.

**The check.**
[`_decide`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessors.py#L305)
settles each member in this order. Votes for two different offsets are refused, naming every
function and offset. A negative offset is refused. A single vote is refused, with or without
corroboration. Two or more votes for one offset become a claim
([`_claim`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessors.py#L343)).
The claim has tier `CODE` and source `code`. Its width is the member width the label carries
(`mwidth`). Its witnesses are the number of functions. It carries one evidence line per matched
access, written by
[`_evidence`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessors.py#L362).
For a lone function,
[`_corroboration`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessors.py#L334)
counts the other members the same alignment places exactly where the static anchors pinned them.
Population claims do not count. The refusal
reports that count only when it reaches `MIN_CORROBORATING_ANCHORS`; it never turns into a claim.

**Why these values.** Two functions, because the module docstring records that in
leave-one-kernel-out evaluation lone-function claims could land one neighbouring slot off, while
two-function claims were exact. The repository does not track that evaluation's figures.
[`MIN_CORROBORATING_ANCHORS`](../reference/thresholds.md#accessor-corroborating-anchors) (2)
only decides whether the refusal mentions the anchors.

**Worked example** (illustrative). `__set_task_comm` votes `comm = 0xac0`. `__get_task_comm`
reaches `comm` through `arg2` and votes `0xac0` as well. No other function votes for `comm`, so
`task_struct.comm` is claimed at `0xac0`, tier `CODE`, two witnesses. Had only `__set_task_comm`
voted, the refusal would read *"task_struct.comm: one function (__set_task_comm) -- two
independent functions are required (no anchor corroboration)"*.

**Pinned by.**
[`TestVoting`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_accessors.py#L112).

### Merge with leg A {#merge-with-leg-a}

**What is read.** The claims of all three stages: anchors, population and code.

**The check.**
[`merge_layout_claims`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L207)
groups the claims by `struct.member`.
[`_settle_member`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L144)
drops the whole group when the claims differ in offset or in width. The refusal names every
offset, or every width, with its source. A group with one claim is kept as it is, so a member only leg B claimed
stays `CODE`. Agreeing claims are combined by
[`_combine`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L115):
the sources are joined in sorted order (`anchor+code`, `code+population`), the evidence lines are
kept, and the witnesses are summed. The tier is the strongest among the claims that are not
`CODE`, so an agreeing `CODE` claim never raises an `ORDINAL` or `POPULATION` claim. A merged
member that does not fit inside the struct's known size is dropped as well. Leg B runs only after
the anchor and population stages, and only when the
[order witness](index.md#the-randstruct-check) found no contradiction
([`_code`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L319)).

**Why these values.** No threshold is involved. The merge never averages and never prefers a
leg, because two independent legs that place one member differently mean that one of them is
wrong, and nothing tells which. A `CODE` claim rests on a model mined from other kernels, so it
corroborates the other legs but does not promote them.

![Four members: an EXACT anchor and an agreeing CODE claim merge to EXACT; a POPULATION and an agreeing CODE claim stay POPULATION; a CODE-only member stays CODE; a disagreement drops both claims](../assets/diagrams/accessor-merge-outcomes.svg)

**Worked example** (illustrative). Leg A pinned `task_struct.comm` at `0xac0` (`EXACT`, from
`init_task`'s `swapper/0`). Leg B claims `0xac0` from two functions. The merged claim is
`EXACT`, source `anchor+code`, with both legs' witnesses added. Had leg B claimed `0xac8`, both
claims would be dropped with *"task_struct.comm: offset disagreement, 2752 (anchor), 2760 (code);
both dropped"* (the offsets are printed in decimal).

**Pinned by.**
[`TestCodeLeg`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L118)
in `test_merge.py` and
[`test_an_order_violation_skips_the_code_stage`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L692).

## When it declines

| Condition | Recorded as |
|---|---|
| no model section for the architecture (every port but x86_64 and aarch64) | *"code leg: the accessor model has no functions for {arch}"* |
| kallsyms names no `_stext`/`_text` or no `_etext` | *"code leg: kallsyms names no _stext/_text or no _etext, so text has no bounds"* |
| the order witness fired | *"code leg skipped: declaration order contradicted, so the model's member order is unsafe"* |
| the model has no variant for one function | function status `no_model` |
| the function is mined absent on this exact release and kallsyms lacks it (the bundled model marks no release absent) | function status `absent` |
| the body could not be read | function status `unreadable`, with the body refusal |
| no variant aligned | function status `below_threshold`, with the best score and tau among its variants |

The first three rows decline the whole leg. `_code` checks the order witness first, then the model
section, then the text bounds, and records only the first refusal that applies.

Every function's record, aligned or not, lands in the run metadata under
`layout_types.code_functions`. The per-member refusals sit with the rest of the leg's refusals.

## Source

- [`recovery/layout/accessors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessors.py),
  [`accessor_align.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessor_align.py),
  [`bodies.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/bodies.py)
- [`recovery/accessor_model.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/accessor_model.py),
  [`arch/field_access.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/field_access.py)
- Tests: `tests/unit/recovery/layout/test_accessors.py`, `test_accessor_align.py`,
  `test_bodies.py`, `tests/unit/recovery/test_accessor_model.py`,
  `tests/unit/arch/test_decode_x86_64_fields.py`, `test_decode_aarch64_fields.py`

## Related pages

- [Layouts without BTF](index.md), [Leg A: static anchors](leg-a-anchors.md),
  [Leg A: population](leg-a-population.md), [Leg C: CRC-certified donors](leg-c-crc-donors.md)
- [Accessor members](reference/accessor-members.md), [Recovered fields](fields/index.md)
- [Kernel regimes](../how-it-works/regimes.md), [kallsyms](../how-it-works/kallsyms.md)
