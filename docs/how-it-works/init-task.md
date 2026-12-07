# init_task

How Pakunoda identifies the idle task, the root of every process walk, and why so much else
hangs off it.

## What init_task is

[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) is the one
[`task_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L778) the
kernel does not allocate. It is a static object in the kernel image, filled in at compile time.
It is PID 0, the boot CPU's idle task. Every other task is created from it, directly or
indirectly: the boot path starts PID 1 with
[`user_mode_thread`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L712) and then
[`kthreadd`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L725), PID 2, the parent of
all kernel threads.

Three properties make it findable in raw memory:

- **Its name.** The initialiser sets
  [`comm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L123) to
  [`INIT_TASK_COMM`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/init_task.h#L38),
  which is `"swapper"`. During boot,
  [`init_idle`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7675) renames
  each idle task to `swapper/<cpu>`
  ([`comm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7742)), so a running
  modern kernel reads `swapper/0`. An image that never booted, or an old kernel that does not
  rename it (the code names 2.6.26), reads the bare, NUL-padded `swapper`. Pakunoda accepts both
  spellings.
- **Its pointers to other statics.** The initialiser points
  [`fs`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L125) at `init_fs`,
  [`files`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L126) at `init_files`,
  [`signal`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L130) at
  `init_signals`,
  [`nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L132) at
  `init_nsproxy`, and both
  [`real_cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L121) and
  [`cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L122) at `init_cred`.
- **Its list heads.** The process list starts here:
  [`tasks`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L96) is initialised to
  point at itself, and every task created later is linked into that ring.

## The task ring

Each `task_struct` embeds a
[`list_head`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/types.h#L193) called
[`tasks`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L915). Its `next` and
`prev` pointers do not point at the neighbouring task. They point at the neighbour's embedded
`list_head`. To get from a node back to its task, the kernel subtracts the member's offset,
which is what
[`container_of`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/container_of.h#L18)
does.

![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head, with next and prev pointing at embedded nodes](../assets/diagrams/task-ring.svg)

That is why `init_task` is the anchor of a process listing. A tool that knows where `init_task`
is, and the offset of `tasks` in `task_struct`, can walk every process on the system. Volatility 3
does exactly that with the `init_task` symbol from the ISF. It also explains why the offset
matters as much as the address: from a node, a wrong offset lands on the wrong bytes of every
task.

## Finding it without symbols

When kallsyms names `init_task`, Pakunoda uses that address (the `kallsyms` source). When the
symbol is missing, for example on a `CONFIG_KALLSYMS_ALL=n` kernel whose table holds only text
symbols, Pakunoda finds it in the dump. The code lives in
[`src/pakunoda/init_task.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py).

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    S(scan and validate the swapper comm hits) --> D(vote the image delta)
    D --> K{comm offset known?}
    K -->|yes| A(base = comm - offset, 64-byte aligned)
    K -->|no| B(score bases by self-pointers)
    A --> P{near _stext?}
    B --> P
    P -->|yes| R[init_task: VA and PA]
    P -->|no candidate| X[declined]
```

**Candidates.** `find_init_task_blind` scans all of physical memory for the two `comm` spellings,
`swapper/0\0` and `swapper\0\0`. The pipeline keeps at most 256 hits of each spelling; the
library's single-pass scan keeps every `swapper/0` hit and caps only the bare ones.
Each hit is validated: when a donor layout gives the offset of `comm`, the base is
`comm − offset` and must agree with whatever else the donor states (`pid == 0`, and both words
of `tasks` kernel virtual addresses). Without a layout, or when that fails, the validator
searches backwards from `comm` for a zero 32-bit word followed by a pointer-aligned pair of
kernel addresses. It does not check that the pair is `tasks`.

**Self-reference voting.** The validated hit gives a physical address. The virtual address needs
the image delta. `synthesize_init_task_va` reads it from the struct itself. PID 0 is
single-threaded and never ptraced, so list heads such as `thread_group`, `ptraced` and
`ptrace_entry` point at themselves: `next == prev ==` their own virtual address. Each such pair
votes for one VA-to-PA delta. The majority wins, but only with at least two votes, and only if
the delta is a whole number of pages (`is_page_mapping_delta`).

**Picking the base.** When BTF or a donor gives the offset of `comm`, the base is
`comm − offset`, kept only when it is 64-byte aligned. Otherwise, below each `comm` hit, every pointer-aligned address from 4096 to 64 bytes
below is a candidate base. Pakunoda counts pointers to each candidate: `self_ptrs` from inside the
struct (`real_parent`, `parent` and `group_leader` all point at `init_task`) and `external_refs`
from the rest of memory. A base is trusted only when it is the unique leader on both counts, with
at least three self-pointers and at least one outside reference.

### Decoy copies

A memory image can hold more than one `init_task`. A host that runs virtual machines exposes its
own plus one per guest, and a kernel image that was never booted carries its own static copy. A
stale byte copy of the live struct is the hardest case, because its list heads still hold the
live struct's virtual addresses.

Pakunoda rejects them on two grounds. A byte copy sits at an unrelated physical address, so the
delta it votes is not a page-mapping delta of the image. And when several copies still pass, the
running one is the one the rest of memory points at: Pakunoda keeps the unique most externally
referenced candidate. The code puts it plainly: *"A copy of the kernel nobody points at is a
never-booted image, not the running one."* If no anchor separates several candidates, the lowest
physical address is taken and a *"Multiple init_task candidates detected"* warning says so.

The result is an `InitTaskResult` with `va`, `phys`, `va_to_pa_delta`, `source`, `verified`,
`checks` and `candidates`. `source` is one of `kallsyms`, `vmcoreinfo`, `btf_comm`,
`donor_layout`, `self_reference`, `heuristic` or `unspecified`.

## Reading the layout from its words

Because `init_task` is a static initialiser, its bytes are a code book. Every pointer in it names
another static whose address kallsyms knows. Leg A of the no-BTF layout recovery
([static anchors](../no-btf/leg-a-anchors.md)) walks the struct one pointer-aligned word at a
time and compares each word with the named addresses. A word equal to
[`init_fs`](https://elixir.bootlin.com/linux/v6.12/source/fs/fs_struct.c#L163) pins the offset of
`task_struct.fs`. A word equal to
[`init_files`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L454) pins `files`, and
likewise for [`init_nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L32),
[`init_signals`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L20) and
[`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44).

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../assets/diagrams/init-task-words.svg)

A rule pins a member only when its hit count is the count it expects. One hit is `EXACT`. The
expected several, assigned in declaration order, are `ORDINAL`: the two words equal to
`init_cred` become `real_cred` then `cred`. Any other count is a refusal that names the
candidates. The anchor module says it directly: *"Nothing here guesses, averages or prefers."*
The full rule table is in [anchor rules](../no-btf/reference/anchor-rules.md).

### The kthreadd witness

The list members need one hop beyond matching. `init_task.children.prev` points at `kthreadd`'s
`sibling` node, which fixes `sibling` and `children` together. `tasks` is then the one live list
head left in `init_task`.

On a text-only kallsyms the window around `init_task` is not bounded by a following symbol, so
list heads of unrelated objects can fall inside it, and more than one live list can remain. In
that case Pakunoda keeps only the list that `kthreadd` sits two hops along: the `prev` of
`kthreadd`'s node at that offset must equal `init_task`'s `next` at the same offset, because PID 1
sits between them. Exactly one list must survive. Otherwise the layout leg refuses with
*"task_struct.tasks: expected 1 live list_head besides children in ... with kthreadd two hops along
it"*, naming both the survivors and every live candidate.

When kallsyms does not name `kthreadd_task`, `init_cred` or `init_files` either, the layout leg
derives them from `init_task`'s own words first (`recovery/layout/derived.py`). `kthreadd` is
found by walking a live list two hops into slab and requiring the task there to read `kthreadd`
at `comm`. Every derivation fills a gap only, and every non-unique count is a refusal.

## Why everything else depends on it

`init_task` is the first fixed point of a run that lacks full symbols:

| Consumer | What it takes from `init_task` |
|---|---|
| ISF symbols | the `init_task` address itself, when kallsyms has none |
| Image delta | `va_to_pa_delta`, the first source tried ([KASLR](kaslr.md)) |
| Page-table proof | the known VA-to-PA mapping a root must reproduce ([page tables](page-tables.md)) |
| Layout leg | the window leg A reads; the leg declines with *"init_task could not be placed physically"* without it |
| Derived symbols | `kthreadd`, `init_cred` and `init_files` |
| `__ksymtab` delta vet | the `swapper/0` read-back that confirms a carve delta |
| Banner choice | the banner copy below `init_task`'s virtual address ([banner](banner.md)) |

`init_mm` reaches the profile by two routes, and only one of them goes through `init_task`.
With BTF, the data-symbol synthesis reads `init_task.active_mm` first and keeps that
`mm_struct` only when its `pgd` lies in the kernel image. The static initialiser sets
[`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L84) to
`&init_mm`, but the idle task borrows the last process's `mm` at run time, so the fallback is a
scan of `.data` within 8 MiB of `init_task` ([page tables](page-tables.md#root-candidates-in-order)).
Without BTF, the layout leg derives `init_mm` from the data side (rule F): the one word equal to
the page-table root with `_etext` close behind it. That rule reads no word of `init_task`, but
the root it matches was itself proven by walking `init_task`'s mapping. `init_task` itself is
never located through `init_mm`.

## Details

The steps below follow the chart in [Finding it without symbols](#finding-it-without-symbols).
Each says what is read, the exact check, where every number comes from, and which test pins it.
Constants link to their rows in [Thresholds](../reference/thresholds.md).

### Scanning and validating the comm hits

**What is read.** All of physical memory, for the idle task's name in
[`task_struct.comm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1128),
then a window of bytes below each hit.

**The check.** The needles are `"swapper/0\0"` and `"swapper\0"`
([`IDLE_COMM_NEEDLES`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/layout_claims.py#L46)).
The whole-image scan adds one more NUL to the bare needle, `"swapper\0\0"`
([`SWAPPER_COMM_HIT_PATTERNS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1524)).
The pipeline scans once per pattern and keeps at most 256 hits of each
([`_swapper_comm_hit_groups`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1569)).
The library's single-pass scan keeps every `swapper/0` hit, keeps
[`MAX_BARE_COMM_HITS`](../reference/thresholds.md#bare-swapper-hits) (256) bare hits, and counts
the rest in `bare_dropped`
([`scan_swapper_comm_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1588)).

Each hit then goes to
[`validate_init_task_at`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1044).
When a donor states the offset of `comm`, the base is `comm - offset`, and the bytes there must
agree with every other offset the donor states: `pid == 0`, and both words of `tasks` kernel
virtual addresses. Without a stated `comm` offset, or when that check fails, the validator
reads the window `[comm - span, comm)`, where `span` is
[`VALIDATOR_BACKWARD_SPAN`](../reference/thresholds.md#validator-backward-span) (2400 bytes)
narrowed to the donor's `sizeof(task_struct)` and `comm` offset when it states them. A window
under [`MIN_VALIDATOR_BACKWARD_SPAN`](../reference/thresholds.md#min-validator-backward-span)
(56 bytes) is declined. Pass 1 collects every 4-byte-aligned 32-bit zero as a `pid` candidate.
Pass 2 returns the first one that is followed, before `comm`, by a pointer-aligned pair of
kernel virtual addresses. The answer is a proxy for `pid`, not the struct base.

**Why these values.** The NUL is part of each needle so bare `swapper` never matches the start
of `swapper/0`, `swapper/1` or `swapper_pg_dir`; the extra NUL is the zero-filled tail of the
16-byte `comm` ([comm pinning](../reference/glossary.md#comm-pinning)). The window has to reach
back past [`task_struct.pid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1018),
which sits 256 to 560 bytes before `comm` in the corpus kernels (the code's
[`COMM_TO_PID_DISTANCE_RANGE`](../reference/thresholds.md#comm-to-pid-max), logged, not a gate).
The value 2400 is a heuristic bound, not calibrated. A smaller span could stop short of `pid`
on a large struct. A larger one lets a zero word in the object before `init_task` pass as
`pid`, which is why a stated `sizeof` narrows it. The 256-hit cap is a heuristic bound too.
Too small, and the real hit could be cut off on an image full of stale copies. Too large, and
every `.rodata` string table that spells `swapper` gets validated.

**Pinned by.** [`TestValidateInitTaskAtAcrossKernels`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_validate_init_task.py#L115)
and [`TestSingleScanAndCap`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_probes_init_task_decision.py#L259).

### Voting the image delta

**What is read.** The window `[pid proxy - 4096, comm + 2048)`, rounded down to a pointer
boundary ([`sweep_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L359)).

**The check.** Every pointer-aligned pair with `next == prev`, non-zero and a kernel virtual
address, is a self-pointing list head. Each pair votes `delta = value - physical address`. The
most common delta wins only with at least two votes and only when it is a whole number of
pages ([`_vote_on_delta`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1445),
[`is_page_mapping_delta`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1158)).
This delta is the [image delta](../reference/glossary.md#image-delta): `VA = PA + delta`.

**Why it works.** PID 0 is single-threaded and never ptraced, so list heads such as
[`ptraced`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1050)
and [`ptrace_entry`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1051)
stay empty, and an empty `list_head` points at itself. A VA and its PA share their in-page
offset, so a stale byte copy of the struct at an unrelated address votes a delta that is not a
page multiple. The spans [`_SWEEP_BACKWARD_SPAN`](../reference/thresholds.md#sweep-backward-span)
(4 KiB) and [`_SWEEP_FORWARD_SPAN`](../reference/thresholds.md#sweep-forward-span) (2 KiB) are
inherited, not calibrated. Too small, and the window misses the list heads that vote. Too
large, and list heads of neighbouring objects add votes of their own.

**Pinned by.** [`test_init_task_self_reference.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_init_task_self_reference.py#L336)
and [`test_init_task_page_mapping_delta.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_init_task_page_mapping_delta.py).

### Base from a known comm offset

**What is read.** The offset of `comm` in `task_struct`, from BTF or, without BTF, from the
donor ([`_known_comm_offset`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1291)).

**The check.** The base is `comm_phys - comm_offset`. It is kept only when it is 64-byte aligned
and its [de-shifted](../reference/glossary.md#de-shift) VA passes the `_stext` bound
([`_resolve_by_comm_anchor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L2218)).
The result is `verified`, with source `btf_comm` or `donor_layout`. A misaligned or implausible
base falls through to the self-pointer strategies below.

**Why 64 bytes.** `init_task` is declared
[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65)
`__aligned(L1_CACHE_BYTES)`. That is 64 bytes on arm64
([`L1_CACHE_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/cache.h#L8) 6)
and on x86 builds with a 64-byte line
([`L1_CACHE_BYTES`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/cache.h#L9)
is `1 << CONFIG_X86_L1_CACHE_SHIFT`). The literal 64 lives in the code and has no thresholds row.

!!! note
    [`X86_L1_CACHE_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/Kconfig.cpu#L318)
    is 5 on some 32-bit CPU choices (for example `M686` without `X86_GENERIC`), where
    `init_task` is only guaranteed 32-byte alignment. On such a build a correct comm-anchored
    base can fail the 64-byte test and fall through to the weaker strategies.

**Pinned by.** `test_misaligned_comm_anchor_falls_through` and `test_comm_anchor_accepted` in
[`test_r251_init_task_characterization.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r251_init_task_characterization.py#L80).

### Base from self-pointers

**What is read.** Without a `comm` offset, every pointer-aligned candidate base in
`[comm - 4096, comm - 64]` ([`_self_base_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1618)),
and a window of ±4 MiB around the hit
([`SELF_BASE_EXTERNAL_SPAN`](../reference/thresholds.md#self-base-external-span)), halved down
to 64 KiB when a read crosses a physical-range boundary.

**The check.** Each candidate's runtime VA is `base + delta`. A word equal to it counts as a
self-pointer when it lies in `[base, base + 16 KiB)` and is not the word at the base itself,
and as an external reference otherwise
([`_score_self_base`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1669)).
A base is accepted only when it is the unique leader on both counts, with at least
[`SELF_BASE_MIN_SELF_POINTERS`](../reference/thresholds.md#self-base-min-self-pointers) (3)
self-pointers and [`SELF_BASE_MIN_EXTERNAL_REFS`](../reference/thresholds.md#self-base-min-external-refs)
(1) external reference ([`_decide_self_base`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1749)),
and when its de-shifted VA passes the `_stext` bound. At most
[`DEFAULT_MAX_HITS`](../reference/thresholds.md#init-task-comm-hits) (8) hits are scored.
The result has source `self_reference` and is `verified`.

When this decides nothing, each hit goes through two weaker strategies that are never
`verified` (source `heuristic`)
([`_resolve_base_with_provenance`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L2170)).
With BTF, each self-pointing pair minus the offset of `ptraced`, `ptrace_entry` or
`thread_group` proposes a 64-byte-aligned base, and at least two fields must agree on one
unique base. Otherwise every 64-byte-aligned base 200 to 3200 bytes below the `pid` proxy is
scored on its first bytes and its distance from `_stext`, and the first highest score wins.

**Why these values.** The initialiser sets
[`real_parent`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L116),
[`parent`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L117) and
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L120) to
`&init_task`, so the true base collects three self-pointers; the code notes that other
candidates score at most 2 on the validation kernels. An empty list head points at its own
address, which is why the word at a base is not counted. One external reference is required
because a copy of the kernel nobody points at is a never-booted image, not the running one.
[`SELF_BASE_SEARCH_BACKWARD`](../reference/thresholds.md#self-base-search-backward) (4096)
matches the sweep span, and `comm` sits 1.2 to 3.2 KiB into the struct on the corpus kernels.
[`SELF_BASE_SEARCH_FORWARD`](../reference/thresholds.md#self-base-search-forward) (64) holds
because `comm` is never in the first cache line.
[`SELF_BASE_SIZE_BOUND`](../reference/thresholds.md#self-base-size-bound) (16 KiB) is
`MAX_TASK_STRUCT_SIZE` rounded up, so the whole struct counts as inside on every corpus kernel.

![Physical words around a swapper/0 hit: three candidate bases, the true one named by real_parent, parent and group_leader inside the struct and by one word outside it, one named by nothing, and one at an empty list_head that scores a single self-pointer](../assets/diagrams/init-task-self-base.svg)

**Worked example** (illustrative values). The hit is at physical `0x11a0cd00` and the voted
delta is `0xffffffff71000000`. The candidate `0x11a0c140` has runtime VA `0xffffffff82a0c140`.
Three words at `+0x9a8`, `+0x9b0` and `+0x9e8` hold that value, and one word at `0x11a2e7a8`,
outside the struct, holds it too: self 3, external 1. No other candidate reaches 3, so the base
is accepted. Its de-shifted VA is `0xffffffff82a0c140` minus the slide.

**Pinned by.** [`TestDecideSelfBase`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_init_task_self_reference.py#L126),
[`TestCandidateRange`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_init_task_self_reference.py#L173)
and [`TestHeuristicAdmissibility`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_init_task_self_reference.py#L490).

### The `_stext` bound

**What is read.** The start of kernel text: kallsyms' `_stext`, else `_text`, else the hardware
anchor carved from the x86_64 IDT ([`text_anchor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L2006)).

**The check.** A candidate's de-shifted VA must be a kernel virtual address and satisfy
`0 <= va - text <= MAX_STEXT_TO_INIT_TASK`
([`_is_plausible_init_task_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L2055)).
With no text anchor at all, only the kernel-VA test applies. Every base strategy applies the
bound, and a rejected comm-anchored base is logged with *"This is the signature of a candidate
derived against a different copy of the kernel image than the running one."*

**Why this value.** [`MAX_STEXT_TO_INIT_TASK`](../reference/thresholds.md#stext-to-init-task)
is 128 MiB. `init_task` lives in `.data`, which the linker places after `.text`, so the
distance is never negative. The largest `init_task - _stext` in the ground-truth corpus is
51.2 MiB (53,648,000 bytes, an arm64 6.8 build) across 32 kernels; x86_64 peaks at 38.1 MiB
(`stext_to_init_task` in `docs/_tools/measurements.json`). The bound is 2.5 times the largest
gap. A smaller bound would reject a real `init_task` on a large build. A larger one would let
through a candidate de-shifted against a second, never-booted copy of the image.

**Pinned by.** [`TestPlausibilityGuard`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_validate_init_task.py#L1130)
and [`TestPlausibilityWithoutKallsyms`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_validate_init_task.py#L1220).

### Choosing among several candidates

**The check.** Two rules, one per entry point. The self-pointer strategy keeps, among the
copies that each passed, the one with the unique most external references
([`_pick_among_copies`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1924));
a tie decides nothing. The physical-only scan used by the vmcoreinfo leg and profile selection
([`find_init_task_blind`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L738))
hands its validated candidates to
[`disambiguate_init_task_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L841).
One candidate wins outright. With an independently derived anchor, the one candidate in
`[anchor - VALIDATOR_BACKWARD_SPAN, anchor + MAX_TASK_STRUCT_SIZE)` wins. Otherwise the lowest
physical address is taken, among the in-window candidates when there are several, with a
*"Multiple init_task candidates detected"* warning.

**Why this value.** [`MAX_TASK_STRUCT_SIZE`](../reference/thresholds.md#max-task-struct-size) is
14,336 bytes. The largest `task_struct` in the ground-truth corpus is 14,016 bytes (an x86_64
6.14 build) across 27 kernels (`task_struct_size`), so as a size it has only 2 % headroom. It is
used only as a position bound, and there that margin is wider: the window and the heuristic's
pair-fit test place positions that lie before
[`thread`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1602), which the
kernel requires to be the last member because its x86 `fpstate` is variable-sized. Those
positions sit kilobytes below the end of the struct.

**Pinned by.** [`TestDisambiguateInitTaskCandidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_validate_init_task.py#L253)
and [`TestSynthesizeSelfReference`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_init_task_self_reference.py#L336).

## Related pages

- [Leg A: static anchors](../no-btf/leg-a-anchors.md)
- [Address frames](address-frames.md)
- [ISF output](isf-output.md)
