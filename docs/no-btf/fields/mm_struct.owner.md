---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/rules.py
  - src/pakunoda/recovery/layout/anchors.py
  - src/pakunoda/recovery/layout/sizes.py
tests:
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_rules.py
---

# `mm_struct.owner`

The task regarded as the canonical user of an address space, kept for the memory cgroup. Pakunoda
pins its offset from the one word of `init_mm` that equals the address of `init_task`.

## At a glance

| | |
|---|---|
| Kernel object | [`owner`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L952) in [`struct mm_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L790), under [`CONFIG_MEMCG`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L941) |
| Used when | no BTF; leg A anchors on `init_mm`, and kallsyms names `init_task` |
| Architectures | x86_64, aarch64 and x86_32; one pointer, 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | before 3.16 (rule `until=(3, 16)`, exclusive): `start_kernel` set the word to `&init_task` only up to v3.15; the member exists only in a kernel built with `CONFIG_MM_OWNER` (v3.15 and older) or `CONFIG_MEMCG` (v3.16 on) |
| Tier | EXACT |
| Emitted to the ISF | run metadata only |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` (rule kind `symbol`) |

*Run metadata only* means the claim is recorded with the layout leg's results, but the emitter
writes no `mm_struct` member into the ISF (see [what reaches the ISF](../index.md#what-reaches-the-isf)).

## What it is in the kernel

[`owner`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L952) is compiled in only with
[`CONFIG_MEMCG`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L941); in v3.10 the guard was
[`CONFIG_MM_OWNER`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/mm_types.h#L391). A forked address space gets
its owner from [`mm_init_owner`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1241), and
[`mm_update_next_owner`](https://elixir.bootlin.com/linux/v6.12/source/kernel/exit.c#L477) hands it on when the owner exits.

The static initialiser of [`init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L32) does not set `owner`.
Up to v3.15, `start_kernel` wrote it at boot with
[`mm_init_owner`](https://elixir.bootlin.com/linux/v3.10/source/init/main.c#L502)`(&init_mm, &init_task)`;
v3.16 dropped that call (commit
[`dc6f6c97f1d3`](https://github.com/torvalds/linux/commit/dc6f6c97f1d3d58fef81f0f9db0c7d068b2cf392),
"memcg: kill start_kernel()->mm_init_owner(&init_mm)"), so on later kernels nothing writes `&init_task` there,
and the rule stops at v3.16. The tracked anchor acceptance output
([`anchor_acceptance.out.txt`](https://github.com/monkeywave/pakunoda/blob/main/experiments/layout_spikes/anchor_acceptance.out.txt))
records the rule pinning `init_mm+0x330 == &init_task` on two CentOS 7 3.10 kernels, and, before the bound was added,
refusing with no hit on a 4.15 and a 4.19 kernel. The
[`init_mm` symbol page](../../no-kallsyms/symbols/init_mm.md) covers the instance and the
[`init_task` symbol page](../../no-kallsyms/symbols/init_task.md) the task.

![init_task's words matched against named symbol addresses, each match pinning one member; init_mm is read the same way](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("mm_struct", "owner", "init_mm", "symbol", ("init_task",),
until=(3, 16))`: kind `symbol`, expect 1, no inner words, version window "before 3.16"
([anchor rules](../reference/anchor-rules.md)). The [leg A page](../leg-a-anchors.md) explains the
solver in full.

1. `rules_for` applies the rule only to a release before 3.16; an unknown release withholds it
   as *kernel version unknown*.
2. `_scan_window` reads `init_mm` from its base to the next kallsyms symbol, capped at
   `WINDOW_CAP` (16 KiB), and masks every pointer-sized word with `arch.mask_pointer`.
3. `rule_targets` resolves `init_task` to its kallsyms address. No port declares an alias for it.
4. `_symbol_hits` collects every word equal to that address.
5. Exactly one hit becomes an `EXACT` claim of pointer width, with the evidence
   `init_mm+0x… == &init_task`.

```mermaid
flowchart TD
    K[kernel release] --> L{before 3.16?}
    L -->|unknown| V[refused: kernel version unknown]
    L -->|no| S[rule not run, member not claimed]
    L -->|yes| A
    A{init_mm has an address?} -->|no| R1[refused: init_mm not in kallsyms]
    A -->|yes| B[read init_mm up to the next symbol, at most 16 KiB]
    B --> D{kallsyms names init_task?}
    D -->|no| R2[refused: target not in kallsyms]
    D -->|yes| E[count words equal to init_task]
    E --> F{exactly 1?}
    F -->|no| R3[refused: expected 1, found n]
    F -->|yes| G[EXACT claim, then the merge]
```

`test_anchors.py` checks that a 3.15 release pins `owner` and a 3.16 release produces neither a
claim nor a refusal for it, even though the synthetic `init_mm` still holds `&init_task`.

[Leg B](../leg-b-code-offsets.md) can also claim `mm_struct.owner`: the accessor model names 2
x86_64 and 2 aarch64 functions that touch it, `mm_init` and `mm_update_next_owner` among them
([accessor members](../reference/accessor-members.md)). The [merge](../index.md#the-merge-rule)
joins agreeing claims (source `anchor+code`, tier stays `EXACT`) and drops both when the offsets
differ. Where the anchor refuses for want of a hit, a two-function `CODE` claim can still stand
alone.

## Why the answer is unique

No other member of `init_mm` points at `init_task`, so when the owner word reads `&init_task`
it is the only match. The rule demands one hit and has no tie-break: a second match refuses it. An
`owner` word that reads anything else, such as NULL, gives zero hits and a refusal, and so does a
kernel built without `CONFIG_MM_OWNER`, which has no such member. From v3.16 the rule is not
applied at all, so a stray `&init_task` word in a newer `init_mm` cannot pin it.

### When it declines

- *"mm_struct.owner: kernel version unknown"*: the rule is version-bounded, and no kernel release
  was read.
- *"init_mm: not in kallsyms"*: `init_mm` has no address, named or derived.
- *"mm_struct.owner: target(s) init_task not in kallsyms"*: the table does not name
  `init_task`.
- *"mm_struct.owner: expected 1 symbol hit(s) in init_mm, found N (…)"*: no word, or more than
  one, equals `&init_task`. On v3.16 and later the rule is out of its window and yields neither a
claim nor a refusal.
- *"mm_struct.owner: offset disagreement, …; both dropped"*: the merge found leg B placing the
  member elsewhere.

Every refusal is recorded under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`sizes.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
