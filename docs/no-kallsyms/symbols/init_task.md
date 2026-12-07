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
| Used when | kallsyms does not name it: a `CONFIG_KALLSYMS_ALL=n` table holds text symbols only, and a `CONFIG_KALLSYMS=n` kernel has no table |
| Architectures | x86_64 and aarch64 (BTF and self-reference routes); x86_32 through a donor's `comm` offset |
| Kernel versions | every release; the idle `comm` reads `swapper/0` once booted and bare `swapper` on old kernels such as 2.6.26 |
| Pakunoda function | `init_task.synthesize_init_task_va`, `init_task.find_init_task_blind` |

## What it is in the kernel

[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) is the one
[`task_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L778) the
kernel does not allocate. Its initialiser fills it in at compile time, and the kernel exports it
([`EXPORT_SYMBOL`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L223)). The
initialiser leaves three marks that Pakunoda reads:

- [`comm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L123) is
  [`INIT_TASK_COMM`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/init_task.h#L38),
  `"swapper"`. A booted kernel renames it to `swapper/0`.
- Several list heads point at themselves, such as
  [`ptraced`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L114) and
  [`ptrace_entry`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L115). Older
  kernels also have
  [`thread_group`](https://elixir.bootlin.com/linux/v6.1/source/init/init_task.c#L135). PID 0 is
  single-threaded and never traced, so these stay empty.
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

When kallsyms names `init_task`, that address wins. The synthesis still computes its own anchor
for the recoveries, and records it in the run metadata. Otherwise
`synthesize_init_task_va` derives it from memory, and `absorb_init_task_anchor` writes the
result into the symbol table.

1. **Find `comm` hits.** Physical memory is scanned for `swapper/0\0` and `swapper\0\0`.
2. **Validate each hit.** `validate_init_task_at` needs a zero 32-bit word (the `pid`) followed by
   a pointer-aligned pair of kernel virtual addresses (a `list_head`) in the bytes before `comm`.
   With a donor layout that states the `comm` offset, the base is `comm − offset` instead, checked
   in the bytes.
3. **Vote the image delta.** Every list head in the window with `next == prev`, both a kernel
   virtual address, votes for `VA − PA`. The majority wins only with at least two votes, and only
   when the delta is a whole number of pages (`is_page_mapping_delta`).
4. **Place the base.** With a `comm` offset from BTF (or, failing that, a donor), the base is
   `comm_phys − offset`, accepted only when it is 64-byte aligned; a misaligned base falls
   through to a vote over the BTF self-referential fields and then a scoring heuristic. Without
   an offset, every pointer-aligned address 64 to 4096 bytes below
   the hit is scored by pointers to its virtual address: `self_ptrs` from inside the next 16 KiB,
   `external_refs` from the rest of a window of up to 4 MiB on either side of the hit.
5. **Check plausibility.** The de-shifted address must be a kernel virtual address that follows
   `_stext` (or `_text`, or the hardware-anchor text base) by at most 128 MiB
   (`MAX_STEXT_TO_INIT_TASK`), because `.data` follows `.text`.
6. **Choose among copies.** When several kernel copies pass, the one with the unique most
   external references is kept.

```mermaid
flowchart TD
    A[scan memory for swapper/0 and bare swapper] --> B{pid 0 and a live list_head before comm?}
    B -->|no| X[next hit]
    B -->|yes| C{self-pointing list heads vote one page-aligned delta, 2+ votes?}
    C -->|no| X
    C -->|yes| D{BTF or donor states comm offset?}
    D -->|yes| E[base = comm minus offset, 64-byte aligned]
    D -->|no| F[score bases by self and external pointers]
    E --> G{within 128 MiB after _stext?}
    F --> G
    G -->|no| X
    G -->|yes| H{one copy most referenced?}
    H -->|yes| R[init_task VA, PA and delta]
    H -->|tie| X
```

The result is an `InitTaskResult` that carries `source` (`btf_comm`, `donor_layout`,
`self_reference`, `heuristic` and others) and `verified`.

On a kernel without BTF, such as the 32-bit x86 kernels Pakunoda has been run on, the donor leg (`donor_data_symbols.py`) also derives `init_task` from
a donor profile's link address plus a measured slide. It adopts the address only when `comm` at
the derived location reads a swapper spelling.

## Why the answer is unique

A byte copy of the live struct is just as self-consistent as the original, because its list heads
still hold the live virtual addresses. It sits at an unrelated physical address, though, so the
delta it votes is not a page multiple and the vote rejects it. A never-booted kernel image is a
genuine copy with its own consistent delta. Nothing else in memory points at it, so the external
reference count separates it: *"A copy of the kernel nobody points at is a never-booted image, not
the running one."*

In the self-reference route a base is trusted only when it is the unique leader on both counts,
with at least three self-pointers (`SELF_BASE_MIN_SELF_POINTERS`) and at least one external
reference (`SELF_BASE_MIN_EXTERNAL_REFS`). The three pointers are `real_parent`, `parent` and
`group_leader`.

### When it declines

- No hit validates, no delta gets two page-aligned votes, or no base passes the plausibility
  bound. The run then warns *"init_task absent from kallsyms and VA synthesis failed. Vol3 will
  lack process listing."*
- A candidate outside the bound is rejected with a reason that names the oracle, for example
  *"it follows _stext (…) by … MiB, beyond the 128 MiB bound (2.5 times the largest gap in the
  ground-truth profiles)"*.
- Several self-reference copies tie on external references: that route returns no answer and the
  per-hit sweep continues.
- `find_init_task_blind` never declines between validated candidates. Without an anchor it picks
  the lowest physical address and warns *"Multiple init_task candidates detected (…); no kallsyms
  anchor available; selected lowest-physical candidate …"*.

See [regimes](../../how-it-works/regimes.md) for when each route runs, and the
[symbol index](index.md) for the other recovered names.

## Source and tests

- [`init_task.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py)
- [`pipeline_stages/synthesis.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/synthesis.py)
- [`donor_data_symbols.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_data_symbols.py)
- [`test_init_task_self_reference.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_init_task_self_reference.py)
- [`test_pipeline_validate_init_task.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_validate_init_task.py)
- [`test_init_task_page_mapping_delta.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_init_task_page_mapping_delta.py)
- [`test_donor_data_symbols.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_donor_data_symbols.py)
