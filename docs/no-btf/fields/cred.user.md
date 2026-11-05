---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/rules.py
  - src/pakunoda/recovery/layout/anchors.py
tests:
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_rules.py
---

# `cred.user`

`user` points at the `user_struct` that accounts the task's real user (process counts, locked memory). Pakunoda pins its offset from the one word of `init_cred` that holds the address of `root_user`.

## At a glance

| | |
|---|---|
| Kernel object | [`cred.user`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L138) |
| Used when | no BTF; leg A anchors on `init_cred`, and kallsyms names `root_user` |
| Architectures | x86_64, aarch64 and x86_32; the claim is one pointer: 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | every kernel with `struct cred`; the rule has no `since` or `until` |
| Tier | EXACT |
| Emitted to the ISF | run metadata only: the claim is recorded under `layout_types` in the run metadata, but the emitter does not write it as a member of `cred` (see [what reaches the ISF](../index.md#what-reaches-the-isf)) |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

[`user`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L138) is declared after the eight ids and the capability sets of
[`struct cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L111). The static
[`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44) sets
[`user`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L59) to
[`INIT_USER`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched/user.h#L44), which expands to `&root_user`, the static
[`root_user`](https://elixir.bootlin.com/linux/v6.12/source/kernel/user.c#L112). The idle task never changes its credentials, so the word
still reads `&root_user` in a memory image. The member is already there in 2.6.29, where
`struct cred` first appears ([`user`](https://elixir.bootlin.com/linux/v2.6.29/source/include/linux/cred.h#L139)).

![init_task's words matched against named symbol addresses; init_cred is read the same way](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("cred", "user", "init_cred", "symbol", ("root_user",))` in
`rules.ANCHOR_RULES`: kind `symbol`, expect 1, no inner words, no version window
([anchor rules](../reference/anchor-rules.md)). The [leg A page](../leg-a-anchors.md) explains the
solver in full.

1. `_scan_window` reads `init_cred` from its base to the next kallsyms symbol, capped at
   `WINDOW_CAP`, and takes every pointer-sized word, each masked by `arch.mask_pointer`.
   On a text-only table the `init_cred` address can come from the layout leg's derivation
   (see [`init_cred`](../../no-kallsyms/symbols/init_cred.md)).
2. `rule_targets` resolves `root_user` to its kallsyms addresses.
3. `_symbol_hits` collects every word equal to one of those addresses.
4. `_resolve_counted` turns exactly one hit into an `EXACT` claim of pointer width at that offset,
   with the evidence `init_cred+0x… == &root_user`.

```mermaid
flowchart TD
    A{init_cred placed?} -->|no| R1[refused: init_cred not in kallsyms]
    A -->|yes| B[read init_cred up to the next symbol]
    B --> D{kallsyms names root_user?}
    D -->|no| R2[refused: target not in kallsyms]
    D -->|yes| E[count words equal to &root_user]
    E --> F{exactly 1?}
    F -->|no| R3[refused: expected 1, found n]
    F -->|yes| G[EXACT claim at that offset]
    G --> H[merge]
```

The pin has a second use. When it stands, the [population leg](../leg-a-population.md) ends the window of the [id octet rule](cred.uid.md) at `cred.user`, because the eight ids are declared before it; a consistent-looking run deeper in the cred can then not survive.

[Leg B](../leg-b-code-offsets.md) can also claim `cred.user` on x86_64 and aarch64: the accessor model names it in 1 aarch64 and 3 x86_64 functions ([accessor members](../reference/accessor-members.md)). The [merge](../index.md#the-merge-rule) joins the two claims when they agree (tier stays `EXACT`, both sources listed) and drops both when the offsets differ.

## Why the answer is unique

The kernel writes `&root_user` into exactly one member of `init_cred`, so exactly one word of the window
equals that address. The rule demands one hit and takes no tie-break: two such words refuse it.
The [order witness](../index.md#the-randstruct-check) checks only `task_struct` pins, so this
`EXACT` claim is not subject to it.

### When it declines

- *"cred.user: target(s) root_user not in kallsyms"*: kallsyms has no address for `root_user`. A
  text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`) names no data symbols, so this is the usual outcome
  there.
- *"cred.user: expected 1 symbol hit(s) in init_cred, found N (…)"*: no word, or more than
  one, equals the target. The candidate offsets are listed.
- *"init_cred: not in kallsyms"*: `init_cred` has no address, named or derived, so no `init_cred`
  rule runs. A kernel before 2.6.29 has no `init_cred`.
- *"cred.user: offset disagreement, …; both dropped"*: the merge found leg B placing the member elsewhere.

Every refusal is recorded under `layout_types.refusals`. See [regimes](../../how-it-works/regimes.md)
and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
