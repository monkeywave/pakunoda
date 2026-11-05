---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/population.py
  - src/pakunoda/core/layout_claims.py
  - src/pakunoda/generators/vmcoreinfo_types.py
tests:
  - tests/unit/recovery/layout/test_population.py
  - tests/unit/generators/test_vmcoreinfo_types.py
---

# `cred.uid`

`uid` is the real user ID of a task's credentials, the first of the eight `kuid_t`/`kgid_t` ids in `struct cred`. `linux.pslist.PsList` reads it, together with `gid`, `euid` and `egid`, for its UID and GID columns (the contract in `core/vol3_contract.py` lists those four). This page holds the shared explanation of the **id octet rule**, which pins all eight ids at once; the other seven id pages link here.

## At a glance

| | |
|---|---|
| Kernel object | [`cred.uid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L113) |
| Used when | no BTF; leg A population, over the live task ring (Tier B reads) |
| Architectures | x86_64, aarch64 and x86_32. Each id is 4 bytes on every port; only the `cred` pointer width differs. |
| Kernel versions | every kernel with `struct cred` (2.6.29 and later); the population rules carry no version gate |
| Tier | POPULATION; slot 0 of the id octet, at the octet base `u` |
| Emitted to the ISF | yes, as an `unsigned int` member of `cred` |
| Pakunoda function | `recovery.layout.population._pin_cred_uid` |

## What it is in the kernel

[`struct cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L111) opens
with the reference count
[`usage`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L112) and then
declares eight ids back to back:
[`uid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L113),
[`gid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L114),
[`suid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L115),
[`sgid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L116),
[`euid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L117),
[`egid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L118),
[`fsuid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L119) and
[`fsgid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L120), followed by
[`securebits`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L121).
Each id is a [`kuid_t`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/uidgid_types.h#L9)
or [`kgid_t`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/uidgid_types.h#L13), a
one-member wrapper around a 32-bit `uid_t` or `gid_t`. In 2.6.29, where `struct cred` first
appears, the same eight ids are plain
[`uid_t`](https://elixir.bootlin.com/linux/v2.6.29/source/include/linux/cred.h#L116) words in the
same order and the same width.

The idle task's credentials are the static
[`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44), which sets
[`uid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L46) and every other id to
[`GLOBAL_ROOT_UID`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/uidgid.h#L47) or
[`GLOBAL_ROOT_GID`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/uidgid.h#L48),
both 0. Every other task's `cred` is a slab copy made at fork and changed by `setuid`-family
calls, so its ids are whatever the process runs as.

A process normally holds `uid == suid == euid == fsuid` and `gid == sgid == egid == fsgid`. They
differ only while a process uses a set-ID binary or changes its IDs on purpose.

## How Pakunoda finds it

No word of `init_cred` holds a named address at `uid`, so the [static anchors](../leg-a-anchors.md)
cannot pin it. The [population leg](../leg-a-population.md) reads every task's credentials
instead.

1. **Require `init_cred`.** Without the symbol (from kallsyms, or derived from `init_task` on a
   text-only table) the cred pins are skipped.
2. **Find the `task_struct.cred` slot.** The leg takes the anchors' [`task_struct.cred`](task_struct.cred.md).
   Without it, it looks for the pointer slots that read `&init_cred` on `init_task`, hold a kernel
   pointer on every task and take at least two values across the ring. One or two such slots are
   accepted and the upper one is used (`cred` follows `real_cred`); any other count refuses.
3. **Read the creds.** `_cred_objects` follows the slot on every ring task and reads the first
   `CRED_WINDOW` (`0x80`) bytes of each distinct `cred` object. `init_cred` itself must read.
4. **Bound the window.** When the anchors pinned [`cred.user`](cred.user.md), the octet must end
   before it, because `user` is declared after the eight ids. Otherwise the bound is `0x80`.
5. **Test every 4-aligned candidate `u`.** At `u` the leg reads eight u32 words, the candidate
   octet `(uid, gid, suid, sgid, euid, egid, fsuid, fsgid)`. `_uid_slot_holds` accepts `u` only if
   all of these hold:
    - `init_cred` reads 0 at `u`;
    - the creds carry at least two distinct values at `u`;
    - an octet is *consistent* when its even words are equal, its odd words are equal and all
      eight are below 2^31; at least `CRED_CONSISTENT_FRACTION` (0.9) of all creds, and
      separately of the non-root creds, are consistent. `_consistency_floor` forgives one
      inconsistent cred whenever there are at least two, so a single `sudo` or `passwd` process does not break the rule.
6. **Decide.** Exactly one surviving `u` pins `uid` at `u` and `gid` at `u + 4`, both
   `POPULATION`. `_cred_octet_claims` then names the six slots after them, `suid` to `fsgid` at
   `u + 8` to `u + 28`, as `ORDINAL`.

```mermaid
flowchart TD
    A{init_cred known?} -->|no| R1[refused: no init_cred]
    A -->|yes| B[task_struct.cred slot: anchored, else upper init_cred slot]
    B -->|none found| R2[refused: no cred slot]
    B --> C[read 0x80 bytes of every distinct cred]
    C --> D{init_cred readable?}
    D -->|no| R3[refused: init_cred unreadable]
    D -->|yes| E[window ends at cred.user if anchored]
    E --> F[test every 4-aligned octet]
    F --> G{exactly one survivor?}
    G -->|no| R4[refused: withheld or not recovered]
    G -->|yes| H[uid at u, gid at u+4: POPULATION]
    H --> I[suid to fsgid at u+8 to u+28: ORDINAL]
```

Each claim carries the number of creds that witnessed it, and the `uid` evidence reads
*"cred.uid: uid/gid/suid/sgid/euid/egid/fsuid/fsgid self-consistent on n/m creds, k distinct
uids, init_cred uid 0 (through task_struct.cred over t tasks …)"*.

[Leg B](../leg-b-code-offsets.md) can also claim `cred.uid`: the accessor model names it in 5
aarch64 and 5 x86_64 functions ([accessor members](../reference/accessor-members.md)). Leg B does
not run on x86_32. When both legs claim it, the [merge](../index.md#the-merge-rule) keeps the
`POPULATION` tier with both sources if they agree (a `CODE` claim never promotes another tier) and
drops the member if they disagree.

**What reaches the ISF.** `_cred_type` in `generators/vmcoreinfo_types.py` writes `cred` as a real struct only when `uid`
is pinned. It then adds every other pinned id from `CRED_ID_MEMBERS`, each an `unsigned int` at
its offset, and sizes the struct from `SIZE(cred)` when the VMCOREINFO note gives one, else to the
end of the last id. Without `uid`, `cred` stays a name-only stub rather than carry a guessed
offset.

## Why the answer is unique

The ring holds many creds, root and non-root. Only the true octet base makes the even words and
the odd words of each cred agree with each other on almost every cred. The non-root clause is what
rules out the neighbour four bytes on: for a root cred the shifted octet `(gid, suid, …, securebits)`
is all zeros and passes, but on a non-root cred it mixes uids with gids and fails. The window
bound at `cred.user` rules out a consistent-looking run deeper in the struct. If two candidates
still survive, the leg refuses and names both; there is no tie-break.

The rule assumes the upstream declaration order of the eight ids. The population leg does not run
when the [order witness](../index.md#the-randstruct-check) found `task_struct` out of order.

### When it declines

- *"population rules were not run: kallsyms has no 'init_cred'."*: no `init_cred`, as on a
  pre-cred kernel (before 2.6.29). Only the cred pins are skipped.
- *"'cred.uid' was not recovered: n task_struct pointer slots read &init_cred on init_task and
  kernel pointers on every task (…); the (real_cred, cred) pair has exactly two."*: the
  anchors gave no `cred` slot, and the population found none, or more than two.
- *"'cred.uid' was not recovered: init_cred's object could not be read through the cred slot."*
- *"'cred.uid' was withheld: n slots survive its population invariant (…)."*: two or more
  octet bases survive.
- *"'cred.uid' was not recovered: no slot satisfies its population invariant over n tasks."*
- Any ring-level refusal of the [population leg](../leg-a-population.md#when-it-declines) (too
  few tasks, broken ring, no Tier B walk) stops this pin too.

A refusal for `cred.uid` also withholds the other seven ids: they are only claimed with it.
See [regimes](../../how-it-works/regimes.md), the [`init_cred`](../../no-kallsyms/symbols/init_cred.md)
page and the [recovered fields](index.md).

## Source and tests

- [`recovery/layout/population.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py)
- [`core/layout_claims.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/layout_claims.py) (`CRED_ID_MEMBERS`)
- [`generators/vmcoreinfo_types.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/vmcoreinfo_types.py)
- [`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)
- [`test_vmcoreinfo_types.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_vmcoreinfo_types.py)
