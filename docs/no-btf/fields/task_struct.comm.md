---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/rules.py
  - src/pakunoda/recovery/layout/anchors.py
  - src/pakunoda/recovery/layout/order.py
  - src/pakunoda/core/layout_claims.py
  - src/pakunoda/recovery/layout/population.py
tests:
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_rules.py
---

# `task_struct.comm`

The task's 16-byte name. `core/vol3_contract.py` lists it for every process plugin, among them
`linux.pslist.PsList`, `linux.pstree.PsTree` and `linux.psscan.PsScan`, and for the
`LinuxStacker` automagic. It is
load-bearing for the layout leg: the emitter declines without it, and the population leg needs it
to walk the task ring.

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.comm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1128) |
| Used when | no BTF; leg A anchors on `init_task` |
| Architectures | x86_64, aarch64 and x86_32; the width is `TASK_COMM_LEN` (16) everywhere |
| Kernel versions | every kernel the leg runs on; the rule has no `since` or `until` |
| Tier | EXACT |
| Emitted to the ISF | yes, as a 16-byte char array |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) sets [`comm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L123) to [`INIT_TASK_COMM`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/init_task.h#L38), the string `"swapper"`. On an SMP kernel
[`init_idle`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7675) renames the boot CPU's idle task at boot: [`sprintf`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7742) writes `"swapper/0"`. A
uniprocessor kernel keeps `"swapper"`, and so did 2.6.26, whose static initialiser wrote
[`comm`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L157) and never renamed it. `core.layout_claims.IDLE_TASK_COMMS` holds both spellings.

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("task_struct", "comm", "init_task", "string", IDLE_COMM_SPELLINGS,
width=TASK_COMM_LEN)`: kind `string`, expect 1, no version window
([anchor rules](../reference/anchor-rules.md)). The [leg A page](../leg-a-anchors.md) explains
the solver in full.

1. `_scan_window` reads `init_task` from its base to the next symbol in the run's symbol table, capped at
   `WINDOW_CAP` (16 KiB). The `string` kind searches these raw bytes, not the masked words, so
   `arch.mask_pointer` plays no part.
2. `_string_hits` searches for `"swapper/0\0"` and `"swapper\0"`. Each needle carries its own
   NUL, so `"swapper"` never matches as the prefix of `"swapper/0"`.
3. `_resolve_counted` turns exactly one hit into an `EXACT` claim 16 bytes wide, with the evidence
   `init_task+0x… == "swapper/0"`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A{init_task named?} -->|yes| B("read the window, at most 16 KiB")
    B --> C("search both needles")
    C --> D{one hit?}
    D -->|yes| E["EXACT, 16 bytes"]
    E --> F("order witness, merge")
    F --> G("population walks the ring")
    A -->|no| X[declined]
    D -->|0 or 2+| X
```

The rule needs no kallsyms name besides `init_task`, so it also runs on a text-only table.

[Leg B](../leg-b-code-offsets.md) can also claim `task_struct.comm`: the accessor model names 7 x86_64 and 5 aarch64 functions that read it ([accessor members](../reference/accessor-members.md)). The [merge](../index.md#the-merge-rule) joins the two claims when they agree (source `anchor+code`, tier stays `EXACT`) and drops both when the offsets differ.

## Details

The three subsections follow the chart. The byte search is the leg's `string` kind, explained
once on [Leg A: `string` rules](../leg-a-anchors.md#kind-string); `comm` is the only rule of that
kind. This section covers what is specific to `comm`. Constants link to their rows in
[Thresholds](../../reference/thresholds.md).

### The window and the two needles {#comm-needles}

**What is read.** `struct task_struct` declares
[`comm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1128) as
`char comm[TASK_COMM_LEN]`, after `real_cred` and `cred`. The array has the same form on 2.6.26
([`comm`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/sched.h#L1151)). The leg
reads `init_task`'s raw bytes once, from its base to the next symbol in the run's symbol table, at most
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap)
([`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258);
see [instance window](../../reference/glossary.md#instance-window) and
[how far the scan reads](../leg-a-anchors.md#anchor-window)). The search runs at every byte
offset, on the bytes as read; no pointer mask applies.

**The check.** [`_string_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L366)
records every occurrence of `swapper/0\0` and of `swapper\0`
([`IDLE_COMM_NEEDLES`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/layout_claims.py#L46),
built from [`IDLE_TASK_COMMS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/layout_claims.py#L40)).
The rule names no kallsyms target besides its instance, so it is never refused as unnamed and runs
on a text-only table ([`KALLSYMS_ALL=n`](../../reference/glossary.md#kallsyms-all)).

**Why these values.** Both strings are kernel facts: the initialiser writes
[`INIT_TASK_COMM`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/init_task.h#L38),
and the boot CPU's idle task is renamed with
[`"%s/%d", INIT_TASK_COMM`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7742).
2.6.26 writes [`comm`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L157)
as bare `"swapper"` and never renames it. The 16 KiB cap must hold a whole `task_struct`; the
largest measured is 14,016 bytes across 27 kernels (`task_struct_size` in
`docs/_tools/measurements.json`), about 1.17× headroom. A smaller cap would leave the members
near the end of `task_struct` outside the window on the largest builds. A larger one takes in
more bytes of the statics that follow.

![The window's bytes at +0x7b8 read swapper/0 and a NUL; the needle swapper/0 with its NUL matches, the needle swapper with its NUL does not because the eighth byte is a slash](../../assets/diagrams/anchor-string-needles.svg)

**Worked example** (illustrative). `init_task` is followed by a named symbol 0x2a40 bytes on, so
the window is 0x2a40 bytes. `swapper/0\0` sits at +0x7b8. The needle `swapper\0` finds nothing,
because the byte after `swapper` at +0x7b8 is `/`, not NUL.

**Pinned by.** [`test_swapper_slash_0_comm_yields_exactly_one_hit`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L302)
and [`test_bare_swapper_comm_pins_comm_on_a_pre_per_cpu_kernel`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L292).

### One hit, sixteen bytes wide

**What is read.** The hit offsets from the search, sorted.

**The check.** The rule is
[`AnchorRule("task_struct", "comm", "init_task", "string", IDLE_COMM_SPELLINGS, width=TASK_COMM_LEN)`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L158-L160),
with the default `expect=1`.
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
turns exactly one hit into an `EXACT` claim of width
[`TASK_COMM_LEN`](../../reference/thresholds.md#task-comm-len), 16 bytes, with evidence
`init_task+0x… == "swapper/0"`. Any other count is refused with every candidate offset listed
([counting](../leg-a-anchors.md#counting)).

**Why this value.** The width is the kernel's
[`TASK_COMM_LEN`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L306), 16
since 2.6 ([`TASK_COMM_LEN`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/sched.h#L228)).
One hit is required because the leg does not choose between copies.

**Decoys.** Each ends in a refusal or never matches
([decoys](../leg-a-anchors.md#decoys)):

- both spellings in one window, or a second copy of one: two hits, refused;
- `swapper_pg_dir` or another CPU's `swapper/1`: the NUL in `swapper\0` stops the match;
- bytes of the next object when a text-only table leaves the window at the 16 KiB cap: a name
  there adds a hit and the rule refuses rather than picks.

**Illustration.** The [needle figure](#comm-needles) above shows the hit.

**Worked example** (illustrative). With `swapper/0\0` at +0x7b8 and a stray `swapper\0` at
+0x1f0, the refusal reads *"task_struct.comm: expected 1 string hit(s) in init_task, found 2
(+0x1f0, +0x7b8)"*.

**Pinned by.** [`test_both_comm_spellings_in_one_window_refuse_with_two_hits`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L311).

### What the claim feeds

**What is read.** Nothing new: the claim's offset.

**The check.** The `EXACT` pin joins the [order witness](../../reference/glossary.md#order-witness)
([the RANDSTRUCT check](../index.md#the-randstruct-check)) and the
[merge with leg B](../leg-b-code-offsets.md#merge-with-leg-a). A contradiction withholds the
`ORDINAL` claims and skips population and leg B, but keeps this pin
([`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)).
The population leg will not walk the
ring without it
([`population.py#L336-L338`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L336-L338)).
It reads each sampled task's 16 bytes at that offset up to the first NUL
([`_comm`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L286)),
proves kthreadd by the name `kthreadd`
([`population.py#L298-L311`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L298-L311)),
and tells workqueue workers by the `kworker/` prefix ([`flags`](../leg-a-population.md#pin-flags)); see the [ring walk](../leg-a-population.md#ring-walk).
The `init_cred` and kthreadd derivations (rules C and D) pin `comm` separately with the same needles
([`_comm_pinned`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L206);
see [`init_cred`](../../no-kallsyms/symbols/init_cred.md#details) and
[`kthreadd`](../../no-kallsyms/symbols/kthreadd.md#details)).

**Why this value.** No constant: kthreadd names itself with
[`set_task_comm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kthread.c#L744)`(tsk, "kthreadd")`.

**Illustration.** ![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head, with next and prev pointing at embedded nodes](../../assets/diagrams/task-ring.svg)

**Worked example** (illustrative). `comm` at +0x7b8; the task `*kthreadd_task` names reads
`kthreadd\0` at its own +0x7b8, so the ring is identified.

**Pinned by.** [`test_kthreadd_comm_mismatch`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L476)
and [`test_missing_anchor_and_symbol`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L493).

## Why the answer is unique

The idle task's name occurs once in `init_task`. The two spellings are mutually exclusive
needles, so one offset can match at most one of them, and a window that holds both at different
offsets counts two hits and is refused. The `EXACT` pin joins the
[order witness](../index.md#the-randstruct-check); on a contradiction the `ORDINAL` claims are
withheld, but this pin stays.

### When it declines

- *"task_struct.comm: expected 1 string hit(s) in init_task, found N (…)"*: neither spelling, or
  more than one occurrence, is in the window. The candidate offsets are listed.
- *"init_task: not in kallsyms"*: `init_task` has no address, so no `init_task` rule runs.
- *"task_struct.comm: offset disagreement, …; both dropped"*: the merge found leg B placing the
  member elsewhere.

Without a `comm` claim, but with `tasks` pinned, the population leg refuses with *"population rules were not run: the
anchor leg pinned no task_struct.comm, without which the ring cannot be walked."*, and the emitter
declines with *"load-bearing layout not pinned: …"*. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`order.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py)
- [`layout_claims.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/layout_claims.py)
- [`population.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
