---
kernel_ref: v6.12
regimes: [BTF, KALLSYMS_ALL=n, KALLSYMS=n, no-BTF]
arch: [x86_64, aarch64, x86_32]
technique: [anchor]
source:
  - src/pakunoda/init_task.py
  - src/pakunoda/pipeline_stages/synthesis.py
  - src/pakunoda/donor_data_symbols.py
tests:
  - tests/unit/test_init_task_self_reference.py
  - tests/unit/test_pipeline_validate_init_task.py
  - tests/unit/test_init_task_page_mapping_delta.py
  - tests/unit/test_donor_data_symbols.py
---

# `init_task`

The statically allocated idle task, PID 0, whose `tasks` list is the root of every process
walk. Volatility 3's `LinuxStacker` takes its address, and `linux.pslist`, `linux.pstree`,
`linux.psaux`, `linux.lsof`, `linux.kthreads` and most other process plugins start from it
(`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `struct task_struct init_task` defined in [`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) |
| Used when | kallsyms does not name it: a `CONFIG_KALLSYMS_ALL=n` table holds only text symbols and, from v6.10, `__start_`/`__stop_` section markers, and a `CONFIG_KALLSYMS=n` kernel has no table |
| Architectures | x86_64, aarch64 and x86_32; every route reads words at the architecture's pointer width, and the self-reference tests run on x86_64, x86_32 and 32-bit MIPS |
| Kernel versions | every release. Once booted, an SMP kernel from v3.2 names the idle task `swapper/0`. A `CONFIG_SMP=n` build and an older kernel such as 2.6.26 keep bare `swapper` |
| Pakunoda function | `init_task.synthesize_init_task_va`, `init_task.find_init_task_blind` |

## What it is in the kernel

[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) is the one
[`task_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L778) the
kernel does not allocate. Its initialiser fills it in at compile time, and the kernel exports it
([`EXPORT_SYMBOL`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L223)). The
initialiser leaves three marks that Pakunoda reads:

- [`comm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L123) is
  [`INIT_TASK_COMM`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/init_task.h#L38),
  `"swapper"`. Only an SMP kernel from v3.2 renames it to `swapper/0` at boot
  ([`CONFIG_SMP`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7741);
  [`CONFIG_SMP`](https://elixir.bootlin.com/linux/v3.2/source/kernel/sched.c#L6116) at v3.2).
- Several list heads point at themselves, such as
  [`ptraced`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L114) and
  [`ptrace_entry`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L115). Before
  v2.6.27 the initialiser sets
  [`ptrace_children`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L143)
  and [`ptrace_list`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L144)
  instead. From v2.6.35 to v6.6 it also points
  [`thread_group`](https://elixir.bootlin.com/linux/v6.1/source/init/init_task.c#L135) at itself.
  PID 0 is single-threaded and never traced, so these stay empty.
- [`real_parent`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L116),
  [`parent`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L117) and
  [`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L120) all point
  at `init_task` itself.

The members Pakunoda relies on are
[`task_struct.pid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1018),
[`task_struct.comm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1128)
and [`task_struct.tasks`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L915).
The [init_task explainer](../../how-it-works/init-task.md) covers the struct in more depth.

![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head](../../assets/diagrams/task-ring.svg)

## How Pakunoda finds it

When the symbol table already names `init_task`, from
[kallsyms](../../reference/glossary.md#kallsyms) or an earlier carve, that address
wins. The synthesis still computes its own anchor when another recovery needs it, or when a
forced or verifying run asks for it. It records the anchor in the run metadata. Otherwise
`synthesize_init_task_va` derives it from memory, and `absorb_init_task_anchor` writes the
result into the symbol table. The pipeline runs this synthesis on the
[BTF](../../reference/glossary.md#btf) path only. The chart
is the overview; [Details](#details) gives every check and number, and the
[init_task explainer](../../how-it-works/init-task.md#details) covers the shared machinery.

1. **Find `comm` hits.** The synthesis scans physical memory for `swapper/0\0` and
   `swapper\0\0`, at most 256 hits per spelling, `swapper/0` first.
2. **Validate each hit and vote the [image delta](../../reference/glossary.md#image-delta).** `validate_init_task_at` needs a zero 32-bit
   word (a proxy for `pid`) followed by a pointer-aligned pair of kernel virtual addresses in the
   bytes before `comm`. Every self-pointing list head near the hit then votes for `VA − PA`. The
   most common delta wins only with at least two votes, and only when it is a whole number of
   pages.
3. **Place the base.** With the `comm` offset from BTF, the base is `comm_phys − offset`,
   accepted only when it is 64-byte aligned. Without it, the
   [self-pointer](../../reference/glossary.md#self-pointer) vote runs first. The vote scores
   every pointer-aligned address 64 to 4096 bytes below a hit by the words that hold its virtual
   address. A base must lead both on the words inside the struct and on those outside it.
   Weaker, never-verified strategies follow when neither decides, and also when the `comm` base
   of one hit fails.
4. **Check the `_stext` bound.** The [de-shifted](../../reference/glossary.md#de-shift) address
   must be a kernel virtual address at most 128 MiB past `_stext` (or `_text`, or the x86_64 IDT
   [hardware anchor](../../reference/glossary.md#hardware-anchor)). 128 MiB is 2.5 times the
   largest `init_task − _stext` gap in the ground-truth profiles, 51.2 MiB.
5. **Publish.** Pakunoda publishes the chosen base, de-shifted to the
   [link frame](../../reference/glossary.md#link-frame), only where the symbol table left
   `init_task` unnamed.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    H(swapper comm hits) --> V(validate, vote delta)
    V --> K{BTF comm offset?}
    K -->|yes| A(base = comm - offset)
    K -->|no| S(self-pointer vote)
    A -->|aligned, in _stext bound| R[init_task published]
    S -->|unique copy, in bound| R
    A -->|else, same hit| W(field vote, heuristic)
    S -->|else, per hit| W
    W -->|in bound| R
    W -->|no hit passes| X[declined]
```

The result is an `InitTaskResult` that carries `source` (`btf_comm`, `self_reference`,
`heuristic` and others) and `verified`.

On a kernel without BTF, such as an [x86_32](../../reference/glossary.md#x86-32) kernel built
without `CONFIG_DEBUG_INFO_BTF`, the pipeline does not run this synthesis. There the
[donor](../../reference/glossary.md#donor) leg (`donor_data_symbols.py`) can supply
`init_task`. It adopts the donor profile's link address when the first nine bytes of `comm`
there, cut at the first NUL, read `swapper/0` or `swapper`.

## Details

The five steps below follow the chart. Each says what is read, the exact check, where every
number comes from, and which test pins it. The
[init_task explainer](../../how-it-works/init-task.md#details) explains the shared steps once:
the validator's windows, the delta vote and the self-pointer scoring. This section adds what
decides the published symbol. Constants link to their rows in
[Thresholds](../../reference/thresholds.md).

### The comm hits

**What is read.** All of physical memory, for the idle task's name in
[`comm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1128), a
[`TASK_COMM_LEN`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L306)
(16-byte) array.

**The check.** The spellings are the shared needles `"swapper/0\0"` and `"swapper\0"`
([`IDLE_COMM_NEEDLES`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/layout_claims.py#L46)). The whole-image scan adds
one more NUL to the bare needle, `"swapper\0\0"`
([`SWAPPER_COMM_HIT_PATTERNS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1524)). The pipeline scans once per
pattern, `swapper/0` first, and keeps at most
[256 hits of each](../../reference/thresholds.md#swapper-comm-pattern-hits)
([`_swapper_comm_hit_groups`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1569)). The pipeline tries
the hits in that order. On an SMP kernel from v3.2, the live `swapper/0` therefore comes before any
bare `swapper`.

**Why these values.** The static initialiser sets
[`comm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L123) to
[`INIT_TASK_COMM`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/init_task.h#L38),
`"swapper"`. [`sched_init`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L8366)
calls [`init_idle`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L8549) on
the boot task, which renames it with
[`sprintf`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7742)
`"%s/%d"`. The rename sits inside
[`CONFIG_SMP`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7741) and
first appears in v3.2 ([`CONFIG_SMP`](https://elixir.bootlin.com/linux/v3.2/source/kernel/sched.c#L6116)),
so a running SMP kernel from v3.2 reads `swapper/0`. A `CONFIG_SMP=n` build, an older kernel such
as 2.6.26 and a kernel image that never booted keep the bare name. The NUL in each needle keeps bare
`swapper` from matching `swapper/0`, `swapper/1` or `swapper_pg_dir`
([comm pinning](../../reference/glossary.md#comm-pinning)).

The cap of 256 is a heuristic bound, not calibrated. Too small, and the live `comm` can sit behind
page-cache and log copies of the string. Too large, and the validator checks more decoys.

**Pinned by.** [`TestSwapperCommHitPatterns`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_init_task_shared_predicates.py#L62)
pins the two patterns and their order. No test pins the pipeline's 256-hit cap or its visiting
order. [`TestSingleScanAndCap`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_probes_init_task_decision.py#L259)
pins the one-pass scan that the probes use instead (`scan_swapper_comm_hits`).

### Validating a hit and voting the delta

**What is read.** The bytes before the hit, then a window around it.

**The check.** [`validate_init_task_at`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1044) returns the first
4-byte-aligned zero word, a proxy for `pid`, that is followed, before `comm`, by a
pointer-aligned pair of kernel virtual addresses. [`_vote_on_delta`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1445) then counts the
self-pointing list heads (`next == prev`, non-zero, a kernel virtual address) by the delta
`VA − PA` each implies. It needs at least two pairs and a most common delta with at least two
votes. [`is_page_mapping_delta`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1158) must also accept that delta as a whole
multiple of the page size. A tie is not refused: the delta seen first wins. That delta is the
[image delta](../../reference/glossary.md#image-delta).

**Why these values.** PID 0 is single-threaded and never traced, so
[`ptraced`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L114) and
[`ptrace_entry`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L115) stay empty
and point at themselves. A virtual address and its physical address share their in-page offset.
A byte copy at a different in-page offset therefore votes a delta that is not a page multiple. A
copy at the same in-page offset, such as a whole-page copy, votes a page multiple and passes. The
window sizes are explained, with their thresholds rows, in
[Voting the image delta](../../how-it-works/init-task.md#voting-the-image-delta).

**Pinned by.** [`TestIsPageMappingDelta`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_init_task_page_mapping_delta.py#L44)
and [`TestStaleInitTaskCopies`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_init_task_page_mapping_delta.py#L160)
pin the page-multiple test. No test covers a best delta with one vote among two or more pairs,
or a tie.

### Placing the base

**What is read.** The offset of `comm` in `task_struct`, from BTF
([`_known_comm_offset`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1291)). Without a `comm` offset, the words around up to
[8 hits](../../reference/thresholds.md#init-task-comm-hits).

**The check.** [`synthesize_init_task_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1169) ranks the
strategies like this:

1. **BTF states `comm`.** The self-pointer vote is skipped. Each hit, in order, gets the base
   `comm_phys − offset`, kept only when it is
   [64-byte aligned](../../reference/thresholds.md#init-task-base-alignment) and passes the
   `_stext` bound ([`_resolve_by_comm_anchor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L2218)). Source
   `btf_comm`, `verified`.
2. **No `comm` offset.** The self-pointer vote runs first, over the first 8 hits that vote a
   delta ([`_synthesize_by_self_reference`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1935)). Per hit, the
   base must be the unique leader on self-pointers (at least
   [3](../../reference/thresholds.md#self-base-min-self-pointers)) and on outside references (at
   least [1](../../reference/thresholds.md#self-base-min-external-refs)). It must also pass the
   `_stext` bound. Among hits that each pass, the copy with the unique most outside references wins
   ([`_pick_among_copies`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L1924)). Source `self_reference`,
   `verified`.
3. **Neither decided.** Each remaining hit, in order, tries a vote over BTF's self-referential
   fields ([`_resolve_by_btf_vote`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L2291)). The vote runs only when BTF names
   `ptraced`, `ptrace_entry` or `thread_group`, and needs at least two fields on one unique
   base. Then it tries a scoring heuristic over 64-byte-aligned bases from 200 bytes
   up to, but not including, [3200](../../reference/thresholds.md#init-task-heuristic-reach) bytes below the `pid` proxy
   ([`_resolve_by_heuristic`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L2346)). Source `heuristic`, never
   `verified`.

A misaligned or implausible `comm` base falls through to step 3, not to step 2. It falls through
for that hit, before the next hit is tried. An unverified base from one hit can therefore win over
a verified `btf_comm` base from a later hit.
`synthesize_init_task_va` also accepts a donor layout's `comm` offset (source `donor_layout`),
but the pipeline's synthesis stage passes none
([`_sweep_for_init_task`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/synthesis_stage.py#L95)).

**Why these values.** From v5.9, `init_task` is declared
[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65)
`__aligned(L1_CACHE_BYTES)`. The initialiser points
[`real_parent`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L116),
[`parent`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L117) and
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L120) at itself:
three [self-pointers](../../reference/glossary.md#self-pointer). `L1_CACHE_BYTES` is 64 or 128
on every x86_64 and arm64 build, and both are multiples of 64. On x86 the CPU type sets it
([`X86_L1_CACHE_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/Kconfig.cpu#L318)),
and arm64 used 128 from v4.4 to v4.17
([`L1_CACHE_SHIFT`](https://elixir.bootlin.com/linux/v4.17/source/arch/arm64/include/asm/cache.h#L36)).

`task_struct` itself also keeps `init_task` on the 64-byte grid on every x86_64, x86_32 and arm64
kernel with BTF, which first appears in v4.18. On x86 from v4.2 it embeds the FPU state
([`struct fpu`](https://elixir.bootlin.com/linux/v4.2/source/arch/x86/include/asm/processor.h#L420)),
whose [`xregs_state`](https://elixir.bootlin.com/linux/v4.2/source/arch/x86/include/asm/fpu/types.h#L174-L178)
is 64-byte aligned. On an SMP build from v4.17 it embeds
[`struct sched_avg`](https://elixir.bootlin.com/linux/v4.17/source/include/linux/sched.h#L397-L407),
which is cache-line aligned, and every arm64 build from v4.18 is
[`SMP`](https://elixir.bootlin.com/linux/v4.18/source/arch/arm64/Kconfig#L243). An x86_32 build
for an older CPU type can have a 16- or 32-byte line, but the FPU state still keeps `init_task` on
the grid. From v6.16 the FPU state leaves `task_struct`, and `task_struct` is then
[64-byte aligned](https://elixir.bootlin.com/linux/v6.16/source/include/linux/sched.h#L1661) itself.

The `comm` anchor, the field vote and the heuristic all apply the same 64-byte test, so none of
them accepts an off-grid base. The derivations of 64, 3 and 1
are in [Base from a known comm offset](../../how-it-works/init-task.md#base-from-a-known-comm-offset)
and [Base from self-pointers](../../how-it-works/init-task.md#base-from-self-pointers).

The cap of 8 hits is a heuristic bound, not calibrated. Too small, and the running copy can sit
behind it. Too large, and the route scores more copies. The heuristic's lower bound of 200 bytes
is likewise uncalibrated.

![Physical words around a swapper/0 hit, with three candidate bases. Inside the struct, real_parent, parent and group_leader name the true base, and one word outside it does too](../../assets/diagrams/init-task-self-base.svg)

**Worked example** (illustrative values). BTF puts `comm` at `+0xbc0`. A `swapper/0` hit sits at
physical `0x11a0cd00`, so the base is `0x11a0c140`, which is 64-byte aligned. The voted delta is
`0xffffffff71000000`, so the runtime address is `0xffffffff82a0c140`; with a
[slide](../../reference/glossary.md#slide) of `0x1600000` it de-shifts to `0xffffffff8140c140`.

**Pinned by.** [`TestSynthesizeProvenance`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_init_task_self_reference.py#L398)
(`test_btf_comm_offset_is_verified_and_skips_self_reference`),
[`TestSynthesizeSelfReference`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_init_task_self_reference.py#L336) and
[`TestResolveInitTaskBase`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r251_init_task_characterization.py#L80).

### The `_stext` bound

**What is read.** The start of kernel text: kallsyms' `_stext`, else `_text`, else the text base
carved from the x86_64 IDT ([`text_anchor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L2006)).

**The check.** Every strategy requires the de-shifted candidate to be a kernel virtual address
with `0 <= va − text <= MAX_STEXT_TO_INIT_TASK`
([`_is_plausible_init_task_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L2055)). With no text base at all,
only the kernel-VA test applies. Only the `comm`-anchored route gives a reason. It logs a
rejected candidate past the bound with
*"it follows _stext (…) by … MiB, beyond the 128 MiB bound (2.5 times the largest gap in the
ground-truth profiles)"* ([`_distance_reason`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L2106)).
The other routes reject a candidate past the bound without a log line.

**Why this value.** [`MAX_STEXT_TO_INIT_TASK`](../../reference/thresholds.md#stext-to-init-task)
is 128 MiB. `init_task` lives in `.data`, which the linker places after `.text`, so the gap is
never negative. The bound is 2.5 times the largest `init_task − _stext` gap across the
ground-truth profiles of 32 kernels: 51.2 MiB (53,648,000 bytes, arm64 6.8.0-106-generic).
On x86_64 the largest gap is 38.1 MiB (39,915,392 bytes). Both figures are `stext_to_init_task` in
`docs/_tools/measurements.json`.

The bound is a margin over link-time profiles, not a distance observed in memory images. A
smaller bound can reject a real `init_task` on a large build. A larger one can admit a candidate
derived against a different copy of the kernel image.

![A link-frame address line from _stext, with the 128 MiB accepted window and the measured maxima at 38.1 and 51.2 MiB. Rejected candidates lie before _stext and beyond the bound](../../assets/diagrams/init-task-stext-bound.svg)

**Pinned by.** [`TestPlausibilityGuard`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_validate_init_task.py#L1130),
[`TestImplausibilityReason`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_validate_init_task.py#L1188) and
[`TestPlausibilityWithoutKallsyms`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_validate_init_task.py#L1220).

### Publishing

**What is read.** Nothing more: the result of the previous steps.

**The check.** [`absorb_init_task_anchor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/synthesis.py#L346)
first records the anchor (`va`, `phys`, `va_to_pa_delta`) in the run metadata. When the symbol
table already names `init_task`, it stops there: the anchor positions the recoveries only.
Otherwise it writes the de-shifted address into the symbol table, or, with no result, warns
*"init_task absent from kallsyms and VA synthesis failed. Vol3 will lack process listing."* The
stage runs when the table lacks `init_task` or another synthesizable symbol. It also runs under
verification, and under `--force-recovery` with the `synthesis` or `hardware` tier or all tiers
([`_init_task_stage`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/synthesis_stage.py#L60),
[`_forces_synthesis`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/synthesis.py#L215)).

The donor leg publishes the donor's own link address instead. It reads the first nine bytes of
`comm` there through the banner-anchored displacement and cuts them at the first NUL. It adopts
the address only when the result equals `swapper/0` or `swapper`
([`_idle_comm_evidence`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_data_symbols.py#L298)), and only after the donor's
self-referential witnesses agreed on one slide. A longer name that starts with `swapper/0` also
passes, because the read stops after nine bytes.

**Why.** Volatility's `LinuxStacker` reads [ISF](../../reference/glossary.md#isf) symbols in the
[link frame](../../reference/glossary.md#link-frame) and adds its own measured shift. A runtime
address in the ISF therefore gets the shift twice ([de-shift](../../reference/glossary.md#de-shift)).

![init_task's pointer chains: active_mm to init_mm to swapper_pg_dir, and tasks to PID 1 and kthreadd](../../assets/diagrams/init-task-chain.svg)

**Pinned by.** [`TestVerifyLiftsBothGates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_verify_recovery.py#L309)
(the anchor is computed even when kallsyms wins) and, for the donor leg,
`test_a_wrong_comm_refuses_only_init_task` in
[`TestRefusals`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_donor_data_symbols.py#L368).

## Why the answer is unique

The secondary CPUs' idle tasks are the closest relatives.
[`fork_idle`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2694) creates them, so
they live in the slab. On an SMP kernel from v3.2, `init_idle` names them `swapper/1`, `swapper/2`
and so on. The NUL in each needle keeps them out of the scan: `swapper/1\0` matches neither
`swapper/0\0` nor `swapper\0\0`. The donor check compares the NUL-cut name with whole names, so
`swapper/1` fails there too.

Before v3.2, [`init_idle`](https://elixir.bootlin.com/linux/v3.1/source/kernel/sched.c#L5915)
does not rename them. Each keeps the `comm` that
[`fork_idle`](https://elixir.bootlin.com/linux/v3.1/source/kernel/fork.c#L1450) copied from its
caller, which can be bare `swapper`. Then the needles cannot keep them out by name. Their PID is
0 too ([`init_struct_pid`](https://elixir.bootlin.com/linux/v3.1/source/kernel/fork.c#L1456)), so
`find_init_task_blind` validates them like `init_task` and chooses by the rules in
[When it declines](#when-it-declines).

A byte copy of the live struct is just as self-consistent as the original, because its list heads
still hold the live virtual addresses. A copy at a different in-page offset votes a delta that is
not a page multiple, and the vote rejects it. A whole-page copy votes a page multiple and passes
this test.

A never-booted kernel image is a genuine copy with its own consistent delta. Its `comm` reads bare
`swapper`. On an SMP kernel from v3.2 the live copy reads `swapper/0`, so the never-booted copy's
hits are tried after every `swapper/0` hit. On a `CONFIG_SMP=n` build or an older kernel both
copies read bare `swapper`, and the hit order does not separate them.

The self-reference route counts outside references only within
[4 MiB](../../reference/thresholds.md#self-base-external-span) of each hit. It assumes that no
word there points at the never-booted copy, so the outside-reference count separates it. The code
states the rule as *"A copy of the kernel nobody points at is a never-booted image, not the running
one."* The `btf_comm` route counts no outside references and takes the first hit whose base
passes. There, only the [`_stext` bound](#the-_stext-bound) can reject a never-booted copy
([`MAX_STEXT_TO_INIT_TASK`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L46-L56)).
A copy whose de-shifted address passes the bound wins when its hit comes first.

The self-reference route trusts a base only when it is the unique leader on both counts. It needs
at least three self-pointers (`SELF_BASE_MIN_SELF_POINTERS`) and at least one outside reference
(`SELF_BASE_MIN_EXTERNAL_REFS`). The three pointers are `real_parent`, `parent` and
`group_leader`.

### When it declines

- No hit validates, the most common delta has fewer than two votes or is not a page multiple, or
  no base passes the plausibility bound. When the table lacks `init_task`, the run then warns
  *"init_task absent from kallsyms and VA synthesis failed. Vol3 will lack process listing."*
- On the `comm`-anchored route, a log line gives the reason for a candidate outside the bound and
  names the oracle. An example is
  *"it follows _stext (…) by … MiB, beyond the 128 MiB bound (2.5 times the largest gap in the
  ground-truth profiles)"*. The bound is 2.5 times the largest measured `init_task − _stext`
  gap, 51.2 MiB.
- Several self-reference copies tie on outside references: that route returns no answer and the
  per-hit sweep continues with the weaker, never-verified strategies.
- `find_init_task_blind` never declines between validated candidates. With an anchor, a single
  candidate inside the anchor's `task_struct` window wins. Otherwise it picks the lowest physical
  address, among the in-window candidates when there are several. It logs a warning and, given a
  run result, also files a run warning. Without an anchor it files that run warning only once per
  result: *"Multiple init_task candidates detected (…); no kallsyms anchor available; selected
  lowest-physical candidate …"*.

See [regimes](../../how-it-works/regimes.md) for when each route runs, and the
[symbol index](index.md) for the other recovered names.

## Source and tests

- [`init_task.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py)
- [`pipeline_stages/synthesis.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/synthesis.py)
- [`donor_data_symbols.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_data_symbols.py)
- [`pipeline_stages/synthesis_stage.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/synthesis_stage.py)
- [`test_init_task_self_reference.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_init_task_self_reference.py)
- [`test_pipeline_validate_init_task.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_validate_init_task.py)
- [`test_init_task_page_mapping_delta.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_init_task_page_mapping_delta.py)
- [`test_donor_data_symbols.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_donor_data_symbols.py)
