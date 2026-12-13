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

The 16-byte array `comm` holds the task name. In `core/vol3_contract.py`, every process plugin
requires this member, including `linux.pslist.PsList`, `linux.pstree.PsTree` and
`linux.psscan.PsScan`. The `LinuxStacker` automagic also uses it.

Without the offset of `comm`, the population stage cannot walk the task ring and the emitter
cannot produce a profile.

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.comm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1128) |
| Used when | Without BTF, leg A uses `init_task` as the anchor. |
| Architectures | On x86_64, aarch64 and x86_32, `TASK_COMM_LEN` is 16 bytes. |
| Kernel versions | All releases supported by the layout leg. The rule specifies neither `since` nor `until`. |
| Tier | EXACT |
| Emitted to the ISF | Yes, as an array of 16 characters. |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

The static initialiser of
[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) sets
[`comm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L123) to
[`INIT_TASK_COMM`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/init_task.h#L38)
(`"swapper"`). On SMP kernels from v3.2 onwards,
[`init_idle`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7675) renames
the idle task of the boot CPU. During boot,
[`sprintf`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7742) writes
`"swapper/0"` to the array.

A uniprocessor kernel retains `"swapper"`. In v2.6.26, the static initialiser also set
[`comm`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L157) to
`"swapper"` and the name remained unchanged. Pakunoda lists both names in
`core.layout_claims.IDLE_TASK_COMMS`.

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule
`AnchorRule("task_struct", "comm", "init_task", "string", IDLE_COMM_SPELLINGS, width=TASK_COMM_LEN)`
requires one string match and has no release limits (see
[anchor rules](../reference/anchor-rules.md)). The [leg A page](../leg-a-anchors.md) describes
the complete procedure.

1. Starting at `init_task`, `_scan_window` reads up to the next symbol in the table or
   `WINDOW_CAP` (16 KiB). The `string` rule searches the raw bytes, so it does not use
   `arch.mask_pointer`.
2. The function `_string_hits` searches for `"swapper/0\0"` and `"swapper\0"`. Each string
   includes its terminating NUL. Thus, the prefix `"swapper"` in `"swapper/0"` cannot give a
   second match.
3. If exactly one string matches, `_resolve_counted` issues an `EXACT` claim for 16 bytes. For
   `"swapper/0"`, the evidence reads `init_task+0x… == "swapper/0"`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A("locate init_task") -->|address known| B("search for both names in up to 16 KiB")
    A -->|no address| X[no anchor claim]
    B --> C{one hit?}
    C -->|yes| D["EXACT, 16 bytes"]
    C -->|0 or 2+| X
    D --> E{order holds?}
    E -->|yes| F("population stage, then leg B")
    E -->|no| G("merge claims")
    F --> G
```

Since the rule needs only the address of `init_task`, it can also run with a text-only symbol
table.

On x86_64 and aarch64, [Leg B](../leg-b-code-offsets.md) can also locate `task_struct.comm`. The
accessor model lists seven x86_64 and five aarch64 functions that read this member (see
[accessor members](../reference/accessor-members.md)). If both legs find the same offset, the
[merge](../index.md#the-merge-rule) records one `EXACT` claim with source `anchor+code`. If the
offsets differ, it drops both claims.

## Details

Of all the anchor rules, only `comm` uses a byte string. See
[Leg A: `string` rules](../leg-a-anchors.md#kind-string) for the search procedure. Here we
follow the three steps in the diagram and examine how the choice of search strings affects the
result. Each constant links to its entry in [Thresholds](../../reference/thresholds.md).

### The window and the two needles {#comm-needles}

**What is read.** In `struct task_struct`, the declaration `char comm[TASK_COMM_LEN]` places
[`comm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1128) after
`real_cred` and `cred`. The array had the same form in v2.6.26 (see
[`comm`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/sched.h#L1151)).

For this search,
[`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)
reads the raw bytes of the [instance window](../../reference/glossary.md#instance-window) once,
starting at `init_task`. The reader obtains the pointer-sized words separately. The window ends
at the next indexed symbol or at [`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap)
(see [how far the scan reads](../leg-a-anchors.md#anchor-window)). At every offset, the search
compares the original bytes without applying a pointer mask.

**The check.** The function
[`_string_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L366)
records each occurrence of `swapper/0\0` or `swapper\0`. Pakunoda constructs
[`IDLE_COMM_NEEDLES`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/layout_claims.py#L46)
from
[`IDLE_TASK_COMMS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/layout_claims.py#L40).
Since this rule requires no target symbol, a text-only table
([`KALLSYMS_ALL=n`](../../reference/glossary.md#kallsyms-all)) cannot cause a missing-target
refusal.

**Why these values.** The initialiser writes
[`INIT_TASK_COMM`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/init_task.h#L38).
On SMP kernels such as v6.12, the kernel then uses
[`"%s/%d", INIT_TASK_COMM`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7742)
to name the idle task of the boot CPU. In v2.6.26,
[`comm`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L157)
retained the initial name `"swapper"`.

The window must accommodate a complete `task_struct`. Across 27 kernels, the largest structure
we measured occupied 14,016 bytes (`task_struct_size` in `docs/_tools/measurements.json`). The
16 KiB limit is approximately 1.17 times this size. A smaller window could exclude members near
the end of the largest structures. Increasing the limit would include more bytes of the static
objects that follow.

![At +0x7b8 the bytes match swapper/0 followed by NUL. The slash in the eighth byte rules out a match for swapper followed by NUL.](../../assets/diagrams/anchor-string-needles.svg)

**Worked example** (illustrative). The next named symbol lies `0x2a40` bytes after `init_task`.
This gives a window of `0x2a40` bytes. The string `swapper/0\0` starts at `+0x7b8`. Since a
slash follows `swapper` there, the search for `swapper\0` finds no match.

**Pinned by.** [`test_swapper_slash_0_comm_yields_exactly_one_hit`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L302)
and [`test_bare_swapper_comm_pins_comm_on_a_pre_per_cpu_kernel`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L292).

### One hit, sixteen bytes wide

**What is read.** The solver sorts the offsets of all matches.

**The check.** The rule
[`AnchorRule("task_struct", "comm", "init_task", "string", IDLE_COMM_SPELLINGS, width=TASK_COMM_LEN)`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L158-L160)
uses the default `expect=1`. For a single match,
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
returns an `EXACT` claim with a width of
[`TASK_COMM_LEN`](../../reference/thresholds.md#task-comm-len) (16 bytes). For example, the
evidence can read `init_task+0x… == "swapper/0"`. With any other count, the solver refuses the
claim and lists all candidate offsets (see [counting](../leg-a-anchors.md#counting)).

**Why this value.** The kernel has defined
[`TASK_COMM_LEN`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L306) as
16 since the 2.6 series (see
[`TASK_COMM_LEN`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/sched.h#L228)).
If the name occurs twice, the solver has no basis for choosing one copy.

**Decoys.** The terminating NUL excludes partial matches. The count excludes duplicate names
(see [decoys](../leg-a-anchors.md#decoys)).

- If the window contains both names or two copies of one name, the solver counts two matches and
  rejects both.
- Neither `swapper_pg_dir` nor the name of another CPU's idle task, such as `swapper/1`, matches
  either search string.
- With a text-only table, the window can extend to the 16 KiB limit and include the next object.
  A second name in that object invalidates the count.

**Illustration.** The [needle figure](#comm-needles) shows the comparison at a single offset.

**Worked example** (illustrative). In addition to `swapper/0\0` at `+0x7b8`, the window contains
`swapper\0` at `+0x1f0`. The solver reports *"task_struct.comm: expected 1 string hit(s) in
init_task, found 2 (+0x1f0, +0x7b8)"*.

**Pinned by.** [`test_both_comm_spellings_in_one_window_refuse_with_two_hits`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L311).

### What the claim feeds

**What is read.** The solver uses the offset of `comm`. This step requires no further reads of
`init_task`.

**The check.** The `EXACT` claim contributes to the
[order witness](../../reference/glossary.md#order-witness) (see
[the RANDSTRUCT check](../index.md#the-randstruct-check)) and can enter the
[merge with leg B](../leg-b-code-offsets.md#merge-with-leg-a). If the offsets contradict the
declaration order, the solver keeps the offset of `comm`, withholds the `ORDINAL` claims and
skips the population stage and leg B
([`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)).

The population stage requires the anchored offset of `comm` before it can walk the ring
([`population.py#L336-L338`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L336-L338)).
For each sampled task,
[`_comm`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L286)
reads up to 16 bytes at this offset and takes the name up to the first NUL. The name `kthreadd`
identifies the task referenced by `kthreadd_task`
([`population.py#L298-L311`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L298-L311)).
Without this symbol, exactly one sampled task must have that name. The `kworker/` prefix
identifies workqueue workers (see [`flags`](../leg-a-population.md#pin-flags) and the
[ring walk](../leg-a-population.md#ring-walk)).

Rules C and D use the same search strings to locate `comm` independently of the anchor rule
([`_comm_pinned`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L206)).
See the derivations of [`init_cred`](../../no-kallsyms/symbols/init_cred.md#details) and
[`kthreadd`](../../no-kallsyms/symbols/kthreadd.md#details).

**Why this value.** The kernel thread sets its own name with
[`set_task_comm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kthread.c#L744)`(tsk, "kthreadd")`.

**Illustration.** ![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head, with next and prev pointing at embedded nodes](../../assets/diagrams/task-ring.svg)

**Worked example** (illustrative). The solver locates `comm` at `+0x7b8`. At the same offset in
the sampled task identified by the pointer stored in `kthreadd_task`, the name reads
`kthreadd\0`. This confirms the identity of the task on the ring.

**Pinned by.** [`test_kthreadd_comm_mismatch`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L476)
and [`test_missing_anchor_and_symbol`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L493).

## Why the answer is unique

The idle task's name must occur exactly once in the window. Including the NUL in each search
string ensures that only one spelling can match at a given offset. If both names occur at
different offsets, the solver counts two matches and makes no claim.

A unique `EXACT` offset contributes to the [order witness](../index.md#the-randstruct-check). If
this check fails, the solver keeps the offset of `comm` and withholds the `ORDINAL` claims.

### When it declines

- *"task_struct.comm: expected 1 string hit(s) in init_task, found N (…)"* The window contains
  no matching name or more than one. The diagnostic lists the candidate offsets.
- *"init_task: not in kallsyms"* The solver has no address for `init_task` from the symbol table
  or placement. It skips all rules for this instance.
- *"task_struct.comm: offset disagreement, …; both dropped"* The two legs reported different
  offsets.

If the population stage reaches the ring check with an anchor for `tasks` but none for `comm`,
it reports *"population rules were not run: the anchor leg pinned no task_struct.comm, without
which the ring cannot be walked."* If the final layout still lacks `comm`, the emitter reports
*"load-bearing layout not pinned: …"*. See [regimes](../../how-it-works/regimes.md) and the
[field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`order.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py)
- [`layout_claims.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/layout_claims.py)
- [`population.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
