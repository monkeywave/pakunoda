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
A function that a release inlined away is recorded as *absent* for that release, so its silence
on a matching image is not read as a gap in the model.

The model is mined offline by
[`experiments/mine_accessor_model.py`](https://github.com/monkeywave/pakunoda/blob/main/experiments/mine_accessor_model.py).
For every BTF-carrying kernel in the corpus, the miner decodes the same functions out of the
dump's own text, with the same reader the solver uses, and names each access with that dump's
BTF: the base's struct (from the function prototype), the member covering the displacement, and
the sub-offset into it. The generated [accessor members](reference/accessor-members.md) table lists
every `struct.member` the model can name and how many functions per architecture carry it.

The model holds no offset as truth. A label records the displacement it was seen at on the mined
kernel, which is evidence about that build only. The vote on an image is always computed from that
image's own instructions. The model carries no addresses, no struct sizes and no types beyond the
member path. A missing or damaged model file costs the run its code leg, with one warning, not the
run.

## How a body is read

[`recovery/layout/bodies.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/bodies.py)
serves the function bodies. For each name the model lists:

1. Look the name up in kallsyms. The body is read through Tier A (the kernel-image delta, no page
   tables; see [Layouts without BTF](index.md#two-tiers-of-reads)).
2. Stop the read at the next kallsyms symbol, because that is where the function ends, and never
   read more than 4,096 bytes (`BODY_CAP`, the decoders' own sweep limit).
3. Refuse a name kallsyms does not carry (*"{name} is not in kallsyms (inlined or absent)"*), an
   address outside `[_stext|_text, _etext)` (*"{name} lies outside [_stext,_etext)"*), an
   address inside `[__init_begin, __init_end)` (*"{name} lies inside __init text (freed after
   boot)"*), and a read that came back short.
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
there. It names no `current_task` or `pcpu_hot`, though, so on x86_64 a `gs:` load is then not
recognised as `current`.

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
`below_threshold` with its best score and tau.

An accepted alignment votes `observed.disp - label.sub` for each member it touched. If one
alignment places a member at two different offsets, that is internal dissent and the function
casts no vote for that member.

## The vote

[`recovery/layout/accessors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/accessors.py)
tallies the votes across functions. A function contributes at most one offset per member. Per
member:

| Outcome | Result |
|---|---|
| two or more functions vote the same offset, none votes another | a `CODE` claim, with one evidence line per matched access and the function count as witnesses |
| functions vote different offsets | *"{member}: functions disagree ({where})"*, naming each function and offset |
| only one function votes | *"{member}: one function ({name}) -- two independent functions are required (...)"* |
| the offset is negative | *"{member}: {name} votes a negative offset ({offset})"* |
| every vote was withdrawn for internal dissent | *"{member}: every vote withdrawn for internal dissent ({names})"* |

A lone function never claims. The module docstring records why: a leave-one-kernel-out run found
lone-function claims off by one neighbouring slot, while every two-function claim was exact. When
a lone function's alignment also places at least two other members exactly where leg A pinned
them, the refusal says *"anchors corroborate N other members"*. That is information only, never a
claim.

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
the same `0x10` against the mined build; the alignment does not care, because only order and
kind must match.

That vote alone claims nothing. A second function must agree.
[`__get_task_comm`](https://elixir.bootlin.com/linux/v6.12/source/fs/exec.c#L1192) takes the
task as its third argument and also locks it and reads `comm`, so its accesses run through
`arg2`. If its accepted alignment also votes `0xac0` for `comm`, and no other function votes
otherwise, the member is claimed at tier `CODE` with two witnesses.

```mermaid
flowchart TD
    M[(accessor model<br/>variants per function)] --> V1
    M --> V2
    K[kallsyms text bounds] --> B1[read __set_task_comm body<br/>Tier A, up to the next symbol]
    K --> B2[read __get_task_comm body]
    B1 --> D1[decode: arg0+0xbb0, arg0+0xac0, arg0+0xbb0]
    B2 --> D2[decode: arg2+0xbb0, arg2+0xac0, ...]
    D1 --> V1{align nearest-release variant<br/>score ≥ 0.6, tau ≥ 0.5?}
    D2 --> V2{align nearest-release variant}
    V1 -->|accepted| W1[vote comm = 0xac0]
    V2 -->|accepted| W2[vote comm = 0xac0]
    W1 --> T{two or more functions,<br/>one offset, no dissent?}
    W2 --> T
    T -->|yes| C[CODE claim<br/>task_struct.comm at 0xac0]
    T -->|no| R[refusal names the functions]
```

## Merge with leg A

Leg B runs after the anchor and population stages of the layout leg, and only when the order
witness found no contradiction. When the `EXACT` `task_struct` pins contradict upstream
declaration order (`CONFIG_RANDSTRUCT` suspected), the leg is skipped with *"code leg skipped:
declaration order contradicted, so the model's member order is unsafe"*, because the alignment
assumes that order too.

Its claims then join the merge described in
[Layouts without BTF](index.md#the-merge-rule). A `CODE` claim that agrees with an anchor or
population claim adds its evidence and witnesses but never promotes their tier. A member only leg
B claimed stays `CODE`. A `CODE` claim that disagrees with another leg drops every claim for that
member. Leg B therefore mostly adds members the static instances leave zero or indistinct, and
acts as an independent check on the rest. Which members it actually reaches into the ISF is listed
on [Recovered fields](fields/index.md).

## When it declines

| Condition | Recorded as |
|---|---|
| no model section for the architecture (every port but x86_64 and aarch64) | *"code leg: the accessor model has no functions for {arch}"* |
| kallsyms names no `_stext`/`_text` or no `_etext` | *"code leg: kallsyms names no _stext/_text or no _etext, so text has no bounds"* |
| the order witness fired | *"code leg skipped: declaration order contradicted, so the model's member order is unsafe"* |
| the model has no variant for one function | function status `no_model` |
| the function is mined absent on this exact release and kallsyms lacks it | function status `absent` |
| the body could not be read | function status `unreadable`, with the body refusal |
| no variant aligned | function status `below_threshold`, with the best score and tau |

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
