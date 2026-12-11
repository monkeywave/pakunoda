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

# `cred.egid`

`egid` is the effective group ID, slot 5 of the eight ids in `struct cred`. `linux.pslist.PsList` reads it by name for its EGID column (the contract in `core/vol3_contract.py` lists `uid`, `gid`, `euid` and `egid`). Pakunoda pins it together with the other seven ids by one population rule, the id octet rule, explained in full on [`cred.uid`](cred.uid.md).

## At a glance

| | |
|---|---|
| Kernel object | [`cred.egid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L118) |
| Used when | no BTF; leg A population, over the live task ring (Tier B reads), and only when `cred.uid` is pinned |
| Architectures | x86_64, aarch64 and x86_32; the id is 4 bytes on every port |
| Kernel versions | every kernel with `struct cred` (2.6.29 and later); no version gate |
| Tier | ORDINAL; slot 5 of the id octet, at `u + 20` |
| Emitted to the ISF | yes, as an `unsigned int` member of `cred`, when `cred.uid` is pinned too |
| Pakunoda function | `recovery.layout.population._cred_octet_claims` |

## What it is in the kernel

[`egid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L118) is a [`kgid_t`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/uidgid_types.h#L13),
a wrapper around one 32-bit id, declared as slot 5 of the eight ids that follow
[`usage`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L112) in
[`struct cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L111). The static
[`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44) sets
[`egid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L51) to
[`GLOBAL_ROOT_GID`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/uidgid.h#L48), which is 0. On a live task it normally equals
its partners in `gid == sgid == egid == fsgid`.

In 2.6.29, where `struct cred` first appears, the same slot is a plain `gid_t`
([`egid`](https://elixir.bootlin.com/linux/v2.6.29/source/include/linux/cred.h#L121)); 3.5 made it a `kgid_t`
([`egid`](https://elixir.bootlin.com/linux/v3.5/source/include/linux/cred.h#L131)). The width stays 4 bytes and
the position stays slot 5, so the octet reads the same on every version.

## How Pakunoda finds it

1. The [population leg](../leg-a-population.md) reads every distinct `cred` the ring's tasks
   point at, through `task_struct.cred`.
2. The id octet rule ([`cred.uid`](cred.uid.md#how-pakunoda-finds-it)) finds the one 4-aligned
   base `u` where the even words and the odd words of the octet agree. All creds and,
   separately, the non-root creds must reach 90 % (`CRED_CONSISTENT_FRACTION`), rounded up.
   Each count forgives at least one inconsistent cred whenever there are two or more.
3. `_cred_octet_claims` names `egid` as slot 5 of the verified octet, at `u + 20`, tier `ORDINAL`, with the evidence *"cred.egid: slot 5 of the verified id octet (ordinal by declaration order)"* and the same witness count as `uid`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(id octet rule on the creds) --> B{one base u?}
    B -->|yes| C[uid at u, gid at u + 4]
    C --> D[cred.egid at u + 20]
    B -->|0 or 2+| X[refused with cred.uid]
```

[Leg B](../leg-b-code-offsets.md) can also claim `cred.egid` on x86_64, where the accessor model names it in 2 functions ([accessor members](../reference/accessor-members.md)). On aarch64 the model names it in 1 function only, and a member only one function votes for is never claimed. Leg B does not run on x86_32. When both legs claim it, the [merge](../index.md#the-merge-rule) keeps the `ORDINAL` tier with both sources if they agree and drops the member if they disagree.

## Details

`egid` has no step of its own until the last one. Finding `task_struct.cred`, reading the creds
and testing every base `u` are shared by all eight ids and explained once on
[`cred.uid`](cred.uid.md#details) ([the cred slot](cred.uid.md#cred-slot),
[the creds](cred.uid.md#cred-objects), [the octet test](cred.uid.md#octet-test)); the family
section is [the cred ids](../leg-a-population.md#pin-cred-ids) on the population page. This
section covers what is specific to `egid`.

### Slot 5 of the octet {#octet-slot}

**What is read.** No further memory: the one base `u` the octet test left. The member is
[`egid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L118), slot 5 of the eight ids after
[`usage`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L112); `init_cred` sets
[`egid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L51) to 0.

**The check.** One surviving base `u` gives `egid` at `u + 20` (`u + 4 × 5`), 4 bytes, tier `ORDINAL`,
with the witness count of `uid` and the evidence *"cred.egid: slot 5 of the verified id
octet (ordinal by declaration order)"* ([`_cred_octet_claims`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L880)). Zero or several bases withhold `egid` together with `uid`.

**Why this value.** The octet rule proves only that slots 0, 2, 4, 6 agree and slots 1, 3, 5, 7 agree. `egid` is
the third of the gid-type words (`gid`, `sgid`, `egid`, `fsgid`), which read the same value on almost every
cred, so the data cannot name it; the name comes from its declaration position in
`CRED_ID_MEMBERS`. That is an [ordinal set](../leg-a-anchors.md#ordinal-sets), and it is
only as good as declaration order: `struct cred` is `__randomize_layout`, and what that
means on a RANDSTRUCT build is on [`cred.uid`](cred.uid.md#octet-claims). The offset `4 × 5` is the kernel's: each id is 4 bytes and
`egid` is declared in slot 5 on every version since 2.6.29.

**Illustration.** The `egid` column of the octet figure.

![The head of struct cred with the eight ids for init_cred, a root daemon, a user shell and a sudo process; the true octet is consistent except on sudo, and the octet shifted by four bytes fails on the user shell](../../assets/diagrams/population-cred-octet.svg)

**Worked example** (octet base from the unit test). With `cred.user` anchored at `0x28` the octet
test keeps only `u = 0x8`, so `egid` is claimed at `0x8 + 0x14 = 0x1c`, tier `ORDINAL`.

**Pinned by.** [`test_every_id_of_the_verified_octet_is_claimed_in_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L364)
(offset `u + 4 × index`, width 4, `ORDINAL`, same witnesses as `uid`) and
[`test_the_octet_is_withheld_with_uid`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L377).

## Why the answer is unique

The octet rule proves the eight slots as a set: it only holds where uid-type and gid-type words alternate from `u` to `u + 28`, so it fixes the slots but not which uid-type or gid-type id sits in which. Which equal-valued word is `egid` follows from declaration order alone, since on almost every cred `egid` reads the same value as its partners in `gid == sgid == egid == fsgid`. That assumption is why the claim is `ORDINAL`, like the parent pointers of `task_struct`.

### When it declines

`cred.egid` has no refusal of its own. The population leg claims it only together with `cred.uid`, so every
refusal listed on [`cred.uid`](cred.uid.md#when-it-declines) withholds it too: a missing or
unreadable `init_cred`, no `task_struct.cred` slot, or zero or several surviving octet bases.
See [regimes](../../how-it-works/regimes.md) and the [recovered fields](index.md).

## Source and tests

- [`recovery/layout/population.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py)
- [`core/layout_claims.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/layout_claims.py) (`CRED_ID_MEMBERS`)
- [`generators/vmcoreinfo_types.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/vmcoreinfo_types.py)
- [`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)
- [`test_vmcoreinfo_types.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_vmcoreinfo_types.py)
