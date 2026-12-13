# init_task

A process walk starts at the idle task. How does Pakunoda identify it in a memory dump, and what
else can it infer from this task?

## What init_task is

The kernel defines
[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) as a static
[`task_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L778) in the
kernel image and initialises it at compile time. This is the idle task of the boot CPU, PID 0.
Every other task originates from it, directly or indirectly. During boot, the kernel first
creates PID 1 with
[`user_mode_thread`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L712) and then
starts [`kthreadd`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L725) (PID 2), the
parent of the kernel threads.

Three properties help identify this object in raw memory.

- **Its name.** The initialiser assigns
  [`INIT_TASK_COMM`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/init_task.h#L38)
  (`"swapper"`) to
  [`comm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L123). During boot on
  modern SMP kernels,
  [`init_idle`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7675) changes
  each idle task's name to `swapper/<cpu>` (see
  [`comm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7742)). The idle
  task on the boot CPU is therefore called `swapper/0`. An image that never booted still
  contains `swapper` padded with NULs. The same applies to builds without `CONFIG_SMP` and to
  older kernels that omit the rename, e.g. 2.6.26 according to the code. Pakunoda accepts both
  names.
- **Its pointers to other static objects.** The initialiser sets
  [`fs`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L125) to point to
  `init_fs`, [`files`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L126) to
  `init_files`, [`signal`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L130)
  to `init_signals` and
  [`nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L132) to
  `init_nsproxy`. Both
  [`real_cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L121) and
  [`cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L122) point to
  `init_cred`.
- **Its list heads.** Initially,
  [`tasks`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L96) points to
  itself. As the kernel creates processes, it links them into this circular list.

## The task ring

Each `task_struct` contains a
[`list_head`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/types.h#L193) named
[`tasks`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L915). Its `next`
and `prev` pointers refer to the embedded `list_head` of the next and previous processes,
respectively. To obtain the address of the surrounding structure, the kernel subtracts the
offset of this member from the address of the list node
([`container_of`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/container_of.h#L18)).

![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head, with next and prev pointing at embedded nodes](../assets/diagrams/task-ring.svg)

Volatility 3 starts the process walk at the `init_task` symbol in the ISF. Given this address
and the offset of `tasks` in `task_struct`, it can follow the ring and locate each process. An
error in the offset affects every step. Even if the list pointers are correct, the resulting
addresses refer to the wrong bytes in each task.

## Finding it without symbols

When kallsyms contains `init_task`, Pakunoda uses the recorded address and identifies the source
as `kallsyms`. On a kernel with `CONFIG_KALLSYMS_ALL=n`, for example, the table can contain only
text symbols. If `init_task` is missing, Pakunoda searches the dump as described in
[`src/pakunoda/init_task.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py).

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    D(validate swapper comm hits, vote the image delta) --> K{comm offset known?}
    K -->|yes| A(base = comm - offset, 64-byte aligned)
    K -->|no| B(score bases by self-pointers)
    A --> P{near _stext?}
    B --> P
    P -->|yes| R[init_task: VA and PA]
    P -->|no| F(BTF field vote, then heuristic)
    F -->|plausible base| R
    F -->|no candidate| X[declined]
```

**Candidates.** The function `find_init_task_blind` searches physical memory for `swapper/0\0`
and `swapper\0\0` in `comm`. The pipeline retains at most 256 matches per pattern. Of the
matches returned by the single-pass library scan, only those for the bare name have a separate
limit.

If a donor specifies the offset of `comm`, subtracting it from the address of the match gives
the proposed base (`comm − offset`). The validator checks the other available donor offsets. It
expects `pid == 0` and two kernel virtual addresses in `tasks`. If this check fails or the
layout is unavailable, the validator searches the bytes preceding `comm` for a 32-bit zero
followed by a pointer-aligned pair of kernel addresses. This pattern alone cannot establish that
the pair belongs to `tasks`.

**Self-reference voting.** A match gives a physical location. To derive a virtual address,
`synthesize_init_task_va` estimates the image delta from the structure itself. PID 0 has a
single thread and no tracer. Empty list heads such as `ptraced` and `ptrace_entry`, and
`thread_group` where present, contain their own virtual address in both `next` and `prev`. Each
such pair suggests one VA-to-PA delta. Pakunoda takes the most frequent value if it occurs at
least twice and is a multiple of the page size (`is_page_mapping_delta`).

**Picking the base.** Given a `comm` offset from BTF or a donor, the address synthesis step
calculates `comm − offset` and requires 64-byte alignment. Without this offset, it considers
each pointer-aligned address from 4096 to 64 bytes before `comm`.

For each proposed base, Pakunoda counts references from within the candidate structure
(`self_ptrs`) and from outside it (`external_refs`). Since `real_parent`, `parent` and
`group_leader` all point to `init_task`, the self-pointer strategy requires at least three
self-pointers. It also requires one or more external references. A single candidate must lead
both counts without a tie.

### Decoy copies

A dump of a host running virtual machines can contain the host's `init_task` and one copy for
each guest. Even an unbooted kernel image contains the initialised object. A stale copy of the
running task is particularly difficult to distinguish because its list heads still contain the
virtual addresses of the original.

The first check uses the position within a page. If a copy lies at a different offset, the
resulting delta is no longer a multiple of the page size and cannot describe a page mapping. A
copy at the same offset within another page still passes.

The second check uses references from other objects. Among the surviving copies, the
self-pointer strategy selects the one with the unique highest number of external references. The
code explains the rationale. *"A copy of the kernel nobody points at is a never-booted image,
not the running one."* If no anchor distinguishes several candidates on the blind or donor path,
Pakunoda selects the lowest applicable physical address and logs a warning. A supplied result
object records *"Multiple init_task candidates detected"*.

The result, `InitTaskResult`, contains `va`, `phys`, `va_to_pa_delta`, `source`, `verified`,
`checks` and `candidates`. The `source` field identifies how Pakunoda obtained the address. Its
possible values are `kallsyms`, `vmcoreinfo`, `btf_comm`, `donor_layout`, `self_reference`,
`heuristic` and `unspecified`.

## Reading the layout from its words

Many pointers in `init_task` still refer to the static objects specified by the initialiser. Leg
A of the no-BTF layout recovery ([static anchors](../no-btf/leg-a-anchors.md)) reads one
pointer-aligned word at a time and compares it with known symbol addresses. A word equal to the
address of [`init_fs`](https://elixir.bootlin.com/linux/v6.12/source/fs/fs_struct.c#L163)
identifies the offset of `task_struct.fs`. Similarly,
[`init_files`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L454) identifies `files`.
The same principle applies to
[`init_nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L32),
[`init_signals`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L20) and
[`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44).

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../assets/diagrams/init-task-words.svg)

A rule assigns an offset only if the number of matches equals the expected count. An `EXACT`
rule requires one match. An `ORDINAL` rule assigns several matches in declaration order. For
example, the two words that contain the address of `init_cred` identify `real_cred` and `cred`,
in that order. For any other count, the rule reports the candidates and declines the assignment.
The solver never averages the offsets. As the module states, *"Nothing here guesses or
prefers."* See [anchor rules](../no-btf/reference/anchor-rules.md) for the complete table.

### The kthreadd witness

To distinguish the list members, Pakunoda follows one additional pointer. The member
`init_task.children.prev` points to the `sibling` node of `kthreadd`. This relationship
identifies both `sibling` and `children`. If only one other live list head remains in
`init_task`, it identifies `tasks`.

With a text-only kallsyms table, no subsequent data symbol limits the read at `init_task`. The
window can therefore include live list heads from neighbouring objects. When several remain,
Pakunoda checks which list reaches `kthreadd` in two steps. PID 1 lies between the two tasks. At
the proposed offset, the `prev` pointer in `kthreadd` must therefore equal the `next` pointer in
`init_task`.

Exactly one list must pass. Otherwise, the layout leg reports *"task_struct.tasks: expected 1
live list_head besides children in ... with kthreadd two hops along it"* and lists both the
surviving and the original live candidates.

If kallsyms omits `kthreadd_task`, the layout leg can still locate the `task_struct` of
`kthreadd`. It follows a live list two steps into the slab, verifies the link back to the first
node and checks that `comm` reads `kthreadd`. The same module (`recovery/layout/derived.py`)
derives `init_cred` and `init_files` from `init_task` if their names are missing. Each
derivation requires a unique answer and fills a gap only.

## Why everything else depends on it

Without a full symbol table, the following steps can use `init_task` as a reference.

| Consumer | What it takes from `init_task` |
|---|---|
| ISF symbols | The address of `init_task` when kallsyms omits it |
| Image delta | The first source considered, `va_to_pa_delta` (see [KASLR](kaslr.md)) |
| Page-table proof | A known VA-to-PA mapping that a candidate root must reproduce (see [page tables](page-tables.md)) |
| Layout leg | The memory window that leg A examines. Without it, the leg declines with *"init_task could not be placed physically"*. |
| Derived symbols | The addresses of `kthreadd`, `init_cred` and `init_files` |
| `__ksymtab` delta check | The `swapper/` prefix of `swapper/0`, which can confirm the proposed delta |
| Banner choice | The matching copy physically closest to `init_task` among those with a runtime address in the kernel-image window (see [banner](banner.md)) |

Of the two ways to derive `init_mm`, only one reads `init_task` directly. With BTF, the symbol
synthesis step first follows `init_task.active_mm` and accepts the resulting `mm_struct` only if
its `pgd` lies in the kernel image. Although the initialiser sets
[`active_mm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L84) to `&init_mm`,
the idle task can borrow the last process's `mm` at runtime. The alternative is to search
`.data` within 8 MiB of `init_task` (see
[page tables](page-tables.md#root-candidates-in-order)).

Without BTF, rule F of the layout leg looks for a unique word equal to the page-table root and
followed shortly afterwards by `_etext`. This rule reads no member of `init_task`. A root named
in the symbol table takes precedence. If the root comes from a page-table walk, that walk must
already have reproduced the mapping of `init_task`. Pakunoda never uses `init_mm` to locate
`init_task`.

## Details

The following steps correspond to the diagram in
[Finding it without symbols](#finding-it-without-symbols). Each step describes the data, the
check, the reason for the numerical limits and the tests. The constants link to their entries in
[Thresholds](../reference/thresholds.md).

### Scanning and validating the comm hits

**What is read.** Pakunoda searches physical memory for the idle task's name in
[`task_struct.comm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1128).
For each match, it examines a window of bytes at lower addresses.

**The check.** The two names include their terminating NUL, i.e. `"swapper/0\0"` and
`"swapper\0"`
([`IDLE_COMM_NEEDLES`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/layout_claims.py#L46)).
For a whole-image scan, the second pattern also includes a padding byte, giving `"swapper\0\0"`
([`SWAPPER_COMM_HIT_PATTERNS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1524)).
The pipeline scans once per pattern and retains at most 256 matches for each
([`_swapper_comm_hit_groups`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1569)).

In a single pass, the library function
[`scan_swapper_comm_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1588)
retains every `swapper/0` match returned by the scan and up to 256 matches for the bare name
([`MAX_BARE_COMM_HITS`](../reference/thresholds.md#bare-swapper-hits)). The scan itself returns
at most `1 << 20` matches. For the bare name, `bare_dropped` counts the returned matches in
excess of 256.

For each match,
[`validate_init_task_at`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1044)
first checks whether the donor specifies the offset of `comm`. If so, it calculates
`comm - offset` and checks the available `pid` and `tasks` offsets at this base. The expected
values are `pid == 0` and two kernel virtual addresses in `tasks`.

If the offset is missing or the check fails, the validator reads `[comm - span, comm)`, limiting
the start to physical address zero if necessary. Initially, `span` is 2400 bytes
([`VALIDATOR_BACKWARD_SPAN`](../reference/thresholds.md#validator-backward-span)). When
available, the donor's `sizeof(task_struct)` and `comm` offset can reduce this span. The
validator declines windows shorter than 56 bytes
([`MIN_VALIDATOR_BACKWARD_SPAN`](../reference/thresholds.md#min-validator-backward-span)).

The first pass collects 4-byte-aligned 32-bit zeros as possible `pid` values. In the second
pass, the validator selects the first such location followed by a pointer-aligned pair of kernel
virtual addresses before `comm`. The result gives an approximate location for `pid`. It does not
identify the base of the structure.

**Why these values.** The NUL prevents the bare name `swapper` from matching the start of
`swapper/0`, `swapper/1` or `swapper_pg_dir`. The additional NUL belongs to the zero-filled
remainder of the 16-byte `comm` array ([comm pinning](../reference/glossary.md#comm-pinning)).

The search must extend back to
[`task_struct.pid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1018).
In the kernels in the corpus, `pid` precedes `comm` by 256 to 560 bytes. Pakunoda logs a donor
distance outside this range
([`COMM_TO_PID_DISTANCE_RANGE`](../reference/thresholds.md#comm-to-pid-max)) without using it to
reject a candidate. The limit of 2400 bytes is a heuristic bound, not calibrated. A shorter
window could miss `pid` in a large structure. A longer one could include a zero from the
preceding object, which explains the additional limit from `sizeof`.

The limit of 256 matches is also heuristic. A smaller limit could exclude the running task if
the image contains many stale copies. Increasing it would add checks for occurrences of
`swapper` in `.rodata` string tables.

**Pinned by.** [`TestValidateInitTaskAtAcrossKernels`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_validate_init_task.py#L115)
and [`TestSingleScanAndCap`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_probes_init_task_decision.py#L259).

### The order in which hits are visited {#visiting-order}

When the sweep examines matches individually, it returns the first one that yields a base. The
order can therefore determine which copy it selects.

**What is read.** In the pipeline,
[`_sweep_for_init_task`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/synthesis_stage.py#L95)
calls
[`synthesize_init_task_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1169)
without `comm_hits`. The function obtains the matches from
[`_swapper_comm_hit_groups`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1569),
which scans once per pattern. It returns the `swapper/0\0` matches first, followed by those for
`swapper\0\0`. Each group contains at most
[256](../reference/thresholds.md#swapper-comm-pattern-hits) matches.

The scanner visits the readable ranges in sequence and searches each range in ascending physical
address order
([`_scan_regions`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/memory_dump.py#L1198)).
Pakunoda retains this order within each group. Consequently, even a bare name at the lowest
address follows all `swapper/0` matches. The probes supply their own list through `comm_hits=`.
The single-pass function `scan_swapper_comm_hits` puts the two groups in the same order.

**The check.** For each match,
[`_synthesize_from_comm_hit`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1345)
performs the following steps in order.

1. Obtain a `pid` proxy from `validate_init_task_at`.
2. Read the entire [sweep window](#voting-the-image-delta).
3. Determine the delta with [`_vote_on_delta`](#voting-the-image-delta).
4. Try the [comm anchor](#base-from-a-known-comm-offset), followed by the BTF field vote and the
   heuristic score
   ([`_resolve_base_with_provenance`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L2170)).

If any of the first three steps fails, the
[loop](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1229-L1235)
continues with the next match. A base derived from `comm` can fail the alignment or `_stext`
check. In this case, Pakunoda still tries the BTF field vote and then the heuristic for the same
match.

The first successful match determines the base. The `source` is `btf_comm` for a verified base
from the anchor and `heuristic` for either unverified alternative. Once a strategy succeeds, the
loop stops even if a later match would have passed the anchor check.

The pipeline supplies no donor `layout` to this function. Only BTF can therefore provide the
`comm` offset here. If the offset is missing, Pakunoda first tries the
[self-pointer strategy](#base-from-self-pointers)
([L1222-L1228](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1222-L1228)).
In the same order as above,
[`_rank_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1728)
ranks the first [8](../reference/thresholds.md#init-task-comm-hits) matches that yield a delta
and skips those that do not.

If this comparison identifies a base, the sweep returns it. If no base qualifies or several
copies tie, Pakunoda returns to the per-match loop. It excludes only the matches that the
ranking already examined and found to have no delta
([`_hits_without_delta`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1983)).
Without BTF, the remaining strategy gives `heuristic` as the source.

The donor leg starts with the matches that `find_init_task_blind` collected without BTF. Once
the donor supplies a `comm` offset,
[`resolve_init_task_from_comm_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L800)
examines these matches again. For each match,
[`locate_init_task_from_comm`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L272)
calculates the base and checks `pid == 0` and both words of `tasks` where the donor gives the
offsets. Neither 64-byte alignment nor the `_stext` bound applies here. The function
[`disambiguate_init_task_candidates`](#choosing-among-several-candidates) considers all
corroborated bases before making a selection.

![The physical-address axis shows two swapper/0 matches and two bare swapper matches. Numbers indicate the order of the checks. The second swapper/0 match yields the base.](../assets/diagrams/init-task-hit-order.svg)

**Worked example** (illustrative addresses). The image contains `swapper/0\0` at `0x0b3f2600`
and `0x11a0cd00` and the bare name `swapper\0\0` at `0x0189a000` and `0x1c004e60`. The order is
therefore `0x0b3f2600`, `0x11a0cd00`, `0x0189a000` and `0x1c004e60`.

The first match belongs to a stale copy. Its delta is not a multiple of the page size. At the
second match, two votes give the same page-aligned delta and the base derived from `comm` is
64-byte aligned. The sweep returns this base with source `btf_comm` without examining either
bare name.

**Pinned by.** The test
[`test_one_pass_finds_both_comm_patterns_in_priority_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_probes_init_task_decision.py#L260)
verifies the order of the two groups for the single-pass probe scan. No test checks the order in
`_swapper_comm_hit_groups` itself. The cases in
[`TestHitsWithoutDelta`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_probes_init_task_decision.py#L390)
cover the matches that the per-match loop skips. The test
`test_misaligned_comm_anchor_falls_through` in
[`test_r251_init_task_characterization.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r251_init_task_characterization.py#L125)
checks that the other strategies can still use the same match.

### Voting the image delta

**What is read.** The function
[`sweep_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L359)
defines the window `[pid proxy - 4096, comm + 2048)`. It limits the start to physical addresses
at or above zero and rounds it down to a pointer boundary.

**The check.** Pakunoda examines pointer-aligned pairs in which `next == prev` and the common
value is a non-zero kernel virtual address. An empty list head contains its own address twice.
However, verifying that address would require the very delta that Pakunoda is trying to
determine. A list with one element therefore also qualifies, since both pointers refer to that
element.

Each pair contributes one vote for `delta = value - physical address`
([`_self_referential_pairs`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1420)).
The function
[`_vote_on_delta`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1445)
evaluates the votes in three steps.

1. Require at least two pairs in the window
   ([L1456](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1456)).
2. Use `Counter.most_common(1)` to select the most frequent delta. This value must have at least
   two votes
   ([L1460-L1461](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1460-L1461)).
3. Check that the delta is a multiple of the page size, i.e. `delta % page_size == 0`
   ([`is_page_mapping_delta`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1158)).

A failure excludes only the current match. The sweep proceeds to the
[next hit](#visiting-order).

If two deltas each have two votes, `Counter.most_common` selects the first one encountered.
Since the scan proceeds in ascending address order, the pair at the lowest address among the
tied votes determines the result. A comment describes the same behaviour in the former base
vote, where *"a decoy can tie them (`Counter.most_common` then favours the lower address)"*
([L1299-L1301](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1299-L1301)).
The current base vote rejects ties. The delta vote still uses the first value.

If this value fails the page-size check, the match yields no delta even if the other value would
pass. On success, the result is the [image delta](../reference/glossary.md#image-delta) used in
`VA = PA + delta`.

**Why it works.** PID 0 has one thread and no tracer. Its
[`ptraced`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1050) and
[`ptrace_entry`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1051)
lists remain empty, so each `list_head` points to itself. Virtual and physical addresses of the
same byte have identical offsets within a page. A stale copy at a different offset thus gives a
delta that fails the page-size check. A copy at the same offset can still pass.

The inherited search spans of 4 KiB
([`_SWEEP_BACKWARD_SPAN`](../reference/thresholds.md#sweep-backward-span)) and 2 KiB
([`_SWEEP_FORWARD_SPAN`](../reference/thresholds.md#sweep-forward-span)) have no empirical
calibration. Shorter spans can miss the relevant list heads. Longer spans can include votes from
neighbouring objects.

**Why two votes.** The code specifies the minimum of
[`2`](../reference/thresholds.md#init-task-delta-min-votes) directly. The docstring states the
rule without deriving it, and there is no named constant. This is a heuristic bound, not
calibrated.

The vote considers every qualifying pair without identifying its field. The comment on
[`_SWEEP_FORWARD_SPAN`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L109)
also names `cg_list`, `pi_state_list` and `perf_event_list`. With a single vote, even a
one-element list in a neighbouring object or a stale pair could determine the delta. A higher
minimum could exclude the running task if too few empty lists fall within the window.

![In the live init_task, ptraced and ptrace_entry give the same page-aligned delta and outvote a one-element list. In a stale copy, the same list heads give a delta that fails the alignment check.](../assets/diagrams/init-task-delta-vote.svg)

**Worked example** (separate example with 4 KiB pages and illustrative addresses as in the
figure). At physical address `0x11a0ca00`, both words of `ptraced` contain `0xffffffff82a0ca00`.
At `0x11a0ca10`, both words of `ptrace_entry` contain `0xffffffff82a0ca10`. Each pair gives
`0xffffffff71000000`. A one-element list at `0x11a0d6c0` contains `0xffffffff82d4e5a8` and
contributes one vote for `0xffffffff71340ee8`. The first delta has two votes and its low 12 bits
are zero. It passes both checks.

In a stale copy, `ptraced` lies at `0x2f6b4300` but the pointers retain their original values.
Both pairs now give `0xffffffff53358700`. Its low 12 bits are `0x700`, so this copy yields no
delta.

**Pinned by.** The test `test_insufficient_self_ref_pairs_skipped` in
[`TestSynthesizeInitTaskVa`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_validate_init_task.py#L1095)
verifies that one pair cannot establish a delta. The tests in
[`test_init_task_self_reference.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_init_task_self_reference.py#L336)
and
[`test_init_task_page_mapping_delta.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_init_task_page_mapping_delta.py)
exercise the complete vote with a real delta. Two cases lack a specific test. Each of several
pairs can give a different delta, or two deltas can tie with two votes each.

### Base from a known comm offset

**What is read.** The function
[`_known_comm_offset`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1291)
obtains the offset of `comm` within `task_struct` from BTF. If BTF provides no offset, a donor
layout can supply it.

**The check.** Pakunoda calculates `comm_phys - comm_offset`. The resulting base must be 64-byte
aligned and its [de-shifted](../reference/glossary.md#de-shift) virtual address must satisfy the
`_stext` bound
([`_resolve_by_comm_anchor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L2218)).
On success, the result is `verified` with source `btf_comm` or `donor_layout`.

If the proposed base fails either check, the two weaker strategies described below can still use
the match. The self-reference strategy for the base applies only when the `comm` offset is
unknown
([L1222](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1222)).

**Why 64 bytes.** The kernel declares
[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) with
`__aligned(L1_CACHE_BYTES)`. On arm64,
[`L1_CACHE_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/cache.h#L8)
is 6, giving an alignment of 64 bytes. On x86,
[`L1_CACHE_BYTES`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/cache.h#L9)
is `1 << CONFIG_X86_L1_CACHE_SHIFT`. Builds with a 64-byte line therefore give the same
alignment. See [`init-task-base-alignment`](../reference/thresholds.md#init-task-base-alignment)
for the limit used in the code.

!!! note
    Some 32-bit configurations, e.g. `M686` without `X86_GENERIC`, set
    [`X86_L1_CACHE_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/Kconfig.cpu#L318)
    to 5. This guarantees only 32-byte alignment for `init_task`. A correct base derived from
    `comm` can therefore fail the 64-byte check and require one of the weaker strategies.

**Pinned by.** `test_misaligned_comm_anchor_falls_through` and `test_comm_anchor_accepted` in
[`test_r251_init_task_characterization.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r251_init_task_characterization.py#L80).

### Base from self-pointers

**What is read.** Without a `comm` offset, Pakunoda considers every pointer-aligned base in
`[comm - 4096, comm - 64]`
([`_self_base_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1618)).
It searches up to 4 MiB on either side of the match
([`SELF_BASE_EXTERNAL_SPAN`](../reference/thresholds.md#self-base-external-span)). If the read
crosses a physical range boundary, Pakunoda halves this span repeatedly down to a minimum of 64
KiB.

**The check.** For each base, Pakunoda calculates the runtime virtual address as `base + delta`
and searches the window for words with that value. A match within `[base, base + 16 KiB)` counts
as a self-pointer, and one outside this interval counts as an external reference. The word at
the base itself counts towards neither total
([`_score_self_base`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1669)).

A single candidate must lead both counts without a tie
([`_decide_self_base`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1749)).
It needs at least 3 self-pointers
([`SELF_BASE_MIN_SELF_POINTERS`](../reference/thresholds.md#self-base-min-self-pointers)) and 1
external reference
([`SELF_BASE_MIN_EXTERNAL_REFS`](../reference/thresholds.md#self-base-min-external-refs)). In
addition, the de-shifted address must satisfy the `_stext` bound. The strategy scores at most 8
matches that yield a delta
([`DEFAULT_MAX_HITS`](../reference/thresholds.md#init-task-comm-hits)). It marks a successful
result as `verified` with source `self_reference`.

Two weaker strategies can provide a base in the per-match loop
([`_resolve_base_with_provenance`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L2170)).
Both give `heuristic` as the source and leave `verified` false. With BTF, Pakunoda subtracts the
offset of `ptraced`, `ptrace_entry` or `thread_group` from the location of each pair that voted
for the selected delta. At least two fields must agree on a unique 64-byte-aligned base. When
BTF supplies the `comm` offset, this vote follows a failed `comm` check. The self-reference
strategy for the base does not run in that case.

The last strategy considers bases at distances from 200 bytes up to, but excluding, 3200 bytes
before the `pid` proxy. Among admissible 64-byte-aligned bases, it scores the initial bytes and,
when available, the distance from `_stext`. It keeps the first base with the highest score.

**Why these values.** The initialiser assigns `&init_task` to
[`real_parent`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L116),
[`parent`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L117) and
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L120). These
fields give the correct base three self-pointers. According to the code, other candidates had at
most 2 on the validation kernels. Excluding the word at the proposed base prevents an empty list
head from contributing its own address. The external reference helps distinguish the running
kernel from an unbooted image that no other object refers to.

The backward limit of 4096 bytes
([`SELF_BASE_SEARCH_BACKWARD`](../reference/thresholds.md#self-base-search-backward)) matches
the sweep span. In the kernels in the corpus, `comm` lies 1.2 to 3.2 KiB into the structure. The
search ends 64 bytes before `comm`
([`SELF_BASE_SEARCH_FORWARD`](../reference/thresholds.md#self-base-search-forward)) because this
member lies beyond the first cache line. Rounding `MAX_TASK_STRUCT_SIZE` up to 16 KiB gives
[`SELF_BASE_SIZE_BOUND`](../reference/thresholds.md#self-base-size-bound), which covers the
entire structure on every kernel in the corpus.

![Physical words around a swapper/0 hit: three candidate bases, the true one named by real_parent, parent and group_leader inside the struct and by one word outside it, one named by nothing, and one at an empty list_head that scores a single self-pointer](../assets/diagrams/init-task-self-base.svg)

**Worked example** (illustrative values). A match at physical address `0x11a0cd00` gives a delta
of `0xffffffff71000000`. For the proposed base `0x11a0c140`, the runtime virtual address is
`0xffffffff82a0c140`. The words at `+0x9a8`, `+0x9b0` and `+0x9d8` contain this address. An
additional word outside the structure, at `0x11a2e7a8`, contains the same value.

The candidate has three self-pointers and one external reference. No other base has three
self-pointers, and none has an external reference. Pakunoda accepts the base and subtracts the
slide from `0xffffffff82a0c140` to obtain the link address.

**Pinned by.** [`TestDecideSelfBase`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_init_task_self_reference.py#L126),
[`TestCandidateRange`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_init_task_self_reference.py#L173)
and [`TestHeuristicAdmissibility`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_init_task_self_reference.py#L490).

### The `_stext` bound

**What is read.** To locate the start of the kernel text,
[`text_anchor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L2006)
first looks for `_stext` in kallsyms and then for `_text`. If neither symbol is available, it
can use the hardware anchor obtained from the x86_64 IDT.

**The check.** Each strategy in the address synthesis step requires a kernel virtual address
after de-shifting. When a text anchor is available, the address must also satisfy
`0 <= va - text <= MAX_STEXT_TO_INIT_TASK`
([`_is_plausible_init_task_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L2055)).
Without an anchor, only the address check applies. For a base derived from `comm` that fails the
plausibility check, the log states *"This is the signature of a candidate derived against a
different copy of the kernel image than the running one."*

**Why this value.** The linker places `.data` after `.text`. Since `init_task` lies in `.data`,
its distance from `_stext` cannot be negative. Across 32 kernels in the ground-truth corpus, the
largest `init_task - _stext` was 51.2 MiB (53,648,000 bytes on an arm64 6.8 build). On x86_64,
the maximum was 38.1 MiB (see `stext_to_init_task` in `docs/_tools/measurements.json`).

The limit of 128 MiB ([`MAX_STEXT_TO_INIT_TASK`](../reference/thresholds.md#stext-to-init-task))
is about 2.5 times the largest observed distance. A smaller value could exclude `init_task` on a
large build. A larger value could admit an address de-shifted against a second copy of the image
that never booted.

**Pinned by.** [`TestPlausibilityGuard`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_validate_init_task.py#L1130)
and [`TestPlausibilityWithoutKallsyms`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_validate_init_task.py#L1220).

### Choosing among several candidates

**The check.** The selection rule depends on the entry point. Of the copies that passed the
self-pointer checks,
[`_pick_among_copies`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1924)
selects the one with the unique highest number of external references
([`_unique_most_referenced`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1915)).
If several copies tie, this step selects none. The sweep then examines the matches in
[visiting order](#visiting-order) and returns the first base it can derive with source
`heuristic`.

The vmcoreinfo leg and profile selection use the physical scan in
[`find_init_task_blind`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L738).
The donor path reuses its matches in
[`resolve_init_task_from_comm_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L800).
Both pass the candidates to
[`disambiguate_init_task_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L841).
A single candidate suffices. If an independent anchor is available, Pakunoda first looks for a
unique candidate in `[anchor - VALIDATOR_BACKWARD_SPAN, anchor + MAX_TASK_STRUCT_SIZE)`.

With several candidates in this window, Pakunoda chooses the lowest physical address among them.
If no candidate lies in the window or no anchor is available, it chooses the lowest address
among all candidates. Pakunoda logs the choice. If the caller supplies a result object, it also
records a *"Multiple init_task candidates detected"* warning. Without an anchor, Pakunoda
records this warning only once per result.

**Why this value.** The limit
[`MAX_TASK_STRUCT_SIZE`](../reference/thresholds.md#max-task-struct-size) is 14,336 bytes.
Across 27 kernels in the ground-truth corpus, the largest `task_struct` occupied 14,016 bytes on
an x86_64 6.14 build (`task_struct_size`). The difference is only about 2 % of the measured
size.

However, the limit constrains positions within the structure. Both the anchor window and the
heuristic check for the positions of pointer pairs concern members that precede
[`thread`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1602). On x86,
the variable size of `fpstate` requires `thread` to be the last member. The positions of
interest lie several kilobytes before the end of the structure.

**Pinned by.** [`TestDisambiguateInitTaskCandidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_validate_init_task.py#L253)
and [`TestSynthesizeSelfReference`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_init_task_self_reference.py#L336).

## Related pages

- [Leg A: static anchors](../no-btf/leg-a-anchors.md)
- [Address frames](address-frames.md)
- [ISF output](isf-output.md)
