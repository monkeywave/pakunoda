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

The real group ID, `gid`, occupies slot 1 in the sequence of eight IDs in `struct cred`. For its
GID column, `linux.pslist.PsList` reads this field by name. Its contract in
`core/vol3_contract.py` lists `uid`, `gid`, `euid` and `egid`. The ID octet rule described on
[`cred.uid`](cred.uid.md) locates all eight fields together.

## At a glance

| | |
|---|---|
| Kernel object | [`cred.gid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L114) |
| Used when | Without BTF, the population stage of leg A reads the live task ring through Tier B. It assigns this ID only with `cred.uid`. |
| Architectures | x86_64, aarch64 and x86_32. The ID occupies 4 bytes on each architecture. |
| Kernel versions | Kernels with `struct cred` (v2.6.29 onwards). The population stage has no version check. |
| Tier | POPULATION, slot 1 at `u + 4` |
| Emitted to the ISF | Yes, as an `unsigned int` member of `cred` if `cred.uid` is also available |
| Pakunoda function | `recovery.layout.population._pin_cred_uid` (claimed by `_cred_claims`) |

## What it is in the kernel

In [`struct cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L111), the
eight IDs follow the reference count
[`usage`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L112). The member
[`gid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L114) occupies slot 1
and has type
[`kgid_t`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/uidgid_types.h#L13), a
wrapper around a 32-bit ID. The initialiser of
[`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44) sets
[`gid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L47) to
[`GLOBAL_ROOT_GID`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/uidgid.h#L48)
(0). For most tasks, `gid == sgid == egid == fsgid`.

In v2.6.29, the first kernel with `struct cred`,
[`gid`](https://elixir.bootlin.com/linux/v2.6.29/source/include/linux/cred.h#L117) had type
`gid_t`. In v3.5, the type of
[`gid`](https://elixir.bootlin.com/linux/v3.5/source/include/linux/cred.h#L127) changed to
`kgid_t`. The width of 4 bytes and the position in the sequence remained unchanged.

## How Pakunoda finds it

1. For each sampled task on the ring, the [population leg](../leg-a-population.md) follows
   `task_struct.cred`. Each distinct object counts once if Pakunoda can read its first 128
   bytes.
2. The ID octet rule (see [`cred.uid`](cred.uid.md#how-pakunoda-finds-it)) requires a unique
   4-byte-aligned base `u`. In a consistent sequence, the even-numbered words agree and the
   odd-numbered words agree. The solver applies the 90 % threshold (`CRED_CONSISTENT_FRACTION`)
   separately to all readable credentials and to those with a non-zero candidate UID. It rounds
   the required count up, but allows at least one exception in any group of two or more.
3. The rule tests the group IDs as well as the user IDs. Thus, `_cred_claims` assigns `gid` to
   `u + 4` with the same `POPULATION` tier and witness count as `uid`. The evidence differs only
   in the prefix `cred.gid:`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(id octet rule on the creds) --> B{one base u?}
    B -->|yes| C[uid at u, gid at u + 4]
    C --> D[cred.gid at u + 4]
    B -->|0 or 2+| X[refused with cred.uid]
```

On x86_64, [Leg B](../leg-b-code-offsets.md) can identify `cred.gid` from two functions in the
model (see [accessor members](../reference/accessor-members.md)). The aarch64 model has only one
such function. A single vote cannot establish an offset, and leg B does not run on x86_32. If
both legs agree, the [merge](../index.md#the-merge-rule) records both sources and retains
`POPULATION`. A disagreement removes the member.

## Details

The first steps apply to all eight IDs. The page on [`cred.uid`](cred.uid.md#details) describes
how Pakunoda finds [the cred slot](cred.uid.md#cred-slot), reads
[the creds](cred.uid.md#cred-objects) and performs [the octet test](cred.uid.md#octet-test). For
the rule in the context of the other population checks, see
[the cred ids](../leg-a-population.md#pin-cred-ids). Only the final assignment depends on the
position of `gid`.

### Slot 1 of the octet {#octet-slot}

**What is read.** This step needs only the base `u` from the preceding check. It requires no
further reads. The member
[`gid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L114) occupies slot 1
in the sequence after
[`usage`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L112). In
`init_cred`, the initial value of
[`gid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L47) is 0.

**The check.** Given a unique base `u`,
[`_cred_claims`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L860)
assigns `gid` to `u + 4`. The member occupies 4 bytes and receives `POPULATION`. The claim has
the same witness count as `uid`, and its evidence begins with *"cred.gid: …"*. If no base
qualifies or several remain, the solver withholds both IDs.

**Why this value.** The rule tests whether the group IDs in slots 1, 3, 5 and 7 agree in the
required fraction of credentials. This
[population invariant](../../reference/glossary.md#population-invariant) gives the first of
these words, `gid`, the same `POPULATION` [tier](../../reference/glossary.md#layout-tier) as
`uid`. Since v2.6.29, the kernel has declared `gid` in slot 1. Each ID occupies 4 bytes, so this
slot lies `4 × 1` bytes after the base.

**Illustration.** The `gid` column shows the real group ID in the four example credentials.

![The eight IDs at the start of struct cred are shown for init_cred, a root daemon, a user shell and a sudo process. The correct sequence is consistent except for sudo. A sequence displaced by four bytes fails on the user shell.](../../assets/diagrams/population-cred-octet.svg)

**Worked example** (base from the unit test). With `cred.user` at `0x28`, only `u = 0x8`
satisfies the rule. This places `gid` at `0x8 + 0x4 = 0xc` with tier `POPULATION`.

**Pinned by.** In
[`test_cred_is_found_through_init_cred_and_pid_without_group_leader`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L341),
`_expect_pins` checks that `cred.gid` is at `cred_uid + 4`. The refusal is covered by
[`test_the_octet_is_withheld_with_uid`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L377).

## Why the answer is unique

The values of `gid`, `sgid`, `egid` and `fsgid` must agree in the required fraction of
credentials. This condition tests the odd-numbered words independently of the values in the
even-numbered positions. At the only base `u` that satisfies the full rule, `gid` is the first
group ID and lies at `u + 4`.

### When it declines

The population stage records no separate refusal for `cred.gid`. A missing or unreadable
`init_cred`, an unresolved `task_struct.cred` pointer or a search that leaves zero or several
bases prevents the entire assignment. Each refusal listed on
[`cred.uid`](cred.uid.md#when-it-declines) therefore also applies to `gid`. See
[regimes](../../how-it-works/regimes.md) and the [recovered fields](index.md).

## Source and tests

- [`recovery/layout/population.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py)
- [`core/layout_claims.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/layout_claims.py) (`CRED_ID_MEMBERS`)
- [`generators/vmcoreinfo_types.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/vmcoreinfo_types.py)
- [`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)
- [`test_vmcoreinfo_types.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_vmcoreinfo_types.py)
