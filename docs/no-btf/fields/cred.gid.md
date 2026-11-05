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

# `cred.gid`

`gid` is the real group ID, slot 1 of the eight ids in `struct cred`. `linux.pslist.PsList` reads it by name for its GID/EUID/EGID columns (the contract in `core/vol3_contract.py` lists `uid`, `gid`, `euid` and `egid`). Pakunoda pins it together with the other seven ids by one population rule, the id octet rule, explained in full on [`cred.uid`](cred.uid.md).

## At a glance

| | |
|---|---|
| Kernel object | [`cred.gid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L114) |
| Used when | no BTF; leg A population, over the live task ring (Tier B reads), and only when `cred.uid` is pinned |
| Architectures | x86_64, aarch64 and x86_32; the id is 4 bytes on every port |
| Kernel versions | every kernel with `struct cred` (2.6.29 and later); no version gate |
| Tier | POPULATION; slot 1 of the id octet, at `u + 4` |
| Emitted to the ISF | yes, as an `unsigned int` member of `cred` |
| Pakunoda function | `recovery.layout.population._pin_cred_uid` (claimed by `_cred_claims`) |

## What it is in the kernel

[`gid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L114) is a [`kgid_t`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/uidgid_types.h#L13),
a wrapper around one 32-bit id, declared as slot 1 of the eight ids that follow
[`usage`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L112) in
[`struct cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L111). The static
[`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44) sets
[`gid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L47) to
[`GLOBAL_ROOT_GID`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/uidgid.h#L48), which is 0. On a live task it normally equals
its partners in `gid == sgid == egid == fsgid`.

## How Pakunoda finds it

1. The [population leg](../leg-a-population.md) reads every distinct `cred` the ring's tasks
   point at, through `task_struct.cred`.
2. The id octet rule ([`cred.uid`](cred.uid.md#how-pakunoda-finds-it)) finds the one 4-aligned
   base `u` where the even words and the odd words of the octet agree on at least 90 %
   (`CRED_CONSISTENT_FRACTION`) of all creds and of the non-root creds.
3. `_cred_claims` pins `gid` at `u + 4`, right after `uid`, with the same `POPULATION` tier and the same witness count, because the octet rule tests the gid words as directly as the uid words. Its evidence is the `uid` line with the prefix `cred.gid:`.

```mermaid
flowchart TD
    A[id octet rule on the ring's creds] --> B{exactly one base u?}
    B -->|no| R[refused with cred.uid]
    B -->|yes| C[uid at u, gid at u+4]
    C --> D[cred.gid at u + 4]
```

[Leg B](../leg-b-code-offsets.md) can also claim `cred.gid`: the accessor model names it in 1 aarch64 and 2 x86_64 functions ([accessor members](../reference/accessor-members.md)); leg B does not run on x86_32. When both legs claim it, the [merge](../index.md#the-merge-rule) keeps the `POPULATION` tier with both sources if they agree and drops the member if they disagree.

## Why the answer is unique

`gid` is not guessed from `uid`: the octet rule requires the four odd words (`gid`, `sgid`, `egid`, `fsgid`) to agree on nearly every cred, and the true base `u` is the only one where they do. `gid` is the first of them, so it sits at `u + 4`.

### When it declines

`cred.gid` has no refusal of its own. It is claimed only together with `cred.uid`, so every
refusal listed on [`cred.uid`](cred.uid.md#when-it-declines) withholds it too: a missing or
unreadable `init_cred`, no `task_struct.cred` slot, or zero or several surviving octet bases.
See [regimes](../../how-it-works/regimes.md) and the [recovered fields](index.md).

## Source and tests

- [`recovery/layout/population.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py)
- [`core/layout_claims.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/layout_claims.py) (`CRED_ID_MEMBERS`)
- [`generators/vmcoreinfo_types.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/vmcoreinfo_types.py)
- [`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)
- [`test_vmcoreinfo_types.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_vmcoreinfo_types.py)
