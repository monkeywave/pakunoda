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

# `cred.sgid`

The saved group ID, `sgid`, occupies slot 3 of the eight IDs in `struct cred`. The ID octet rule
described on [`cred.uid`](cred.uid.md) identifies these fields in a single population check.

## At a glance

| | |
|---|---|
| Kernel object | [`cred.sgid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L116) |
| Used when | Without BTF, the population stage of leg A reads the live task ring through Tier B. It assigns this ID only with `cred.uid`. |
| Architectures | x86_64, aarch64 and x86_32. The ID occupies 4 bytes on each architecture. |
| Kernel versions | Kernels with `struct cred` (v2.6.29 onwards). The population stage has no version check. |
| Tier | ORDINAL, slot 3 at `u + 12` |
| Emitted to the ISF | Yes, as an `unsigned int` member of `cred` if `cred.uid` is also available |
| Pakunoda function | `recovery.layout.population._cred_octet_claims` |

## What it is in the kernel

In [`struct cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L111), the
eight IDs follow the reference count
[`usage`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L112). The member
[`sgid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L116) occupies slot
3 and has type
[`kgid_t`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/uidgid_types.h#L13), a
wrapper around a 32-bit ID. The initialiser of
[`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44) sets
[`sgid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L49) to
[`GLOBAL_ROOT_GID`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/uidgid.h#L48)
(0). For most tasks, `gid == sgid == egid == fsgid`.

In v2.6.29, the first kernel with `struct cred`,
[`sgid`](https://elixir.bootlin.com/linux/v2.6.29/source/include/linux/cred.h#L119) had type
`gid_t`. In v3.5, the type of
[`sgid`](https://elixir.bootlin.com/linux/v3.5/source/include/linux/cred.h#L129) changed to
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
3. From the declaration order, `_cred_octet_claims` assigns `sgid` to slot 3 at `u + 12`. The
   claim has tier `ORDINAL` and the same witness count as `uid`. The evidence reads *"cred.sgid:
   slot 3 of the verified id octet (ordinal by declaration order)"*.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(id octet rule on the creds) --> B{one base u?}
    B -->|yes| C[uid at u, gid at u + 4]
    C --> D[cred.sgid at u + 12]
    B -->|0 or 2+| X[refused with cred.uid]
```

The bundled model contains no function that accesses `cred.sgid` (see
[accessor members](../reference/accessor-members.md)). Consequently,
[Leg B](../leg-b-code-offsets.md) cannot identify this field.

## Details

The first steps apply to all eight IDs. The page on [`cred.uid`](cred.uid.md#details) describes
how Pakunoda finds [the cred slot](cred.uid.md#cred-slot), reads
[the creds](cred.uid.md#cred-objects) and performs [the octet test](cred.uid.md#octet-test). For
the rule in the context of the other population checks, see
[the cred ids](../leg-a-population.md#pin-cred-ids). Only the final assignment depends on the
position of `sgid`.

### Slot 3 of the octet {#octet-slot}

**What is read.** This step needs only the base `u` from the preceding check. It requires no
further reads. The member
[`sgid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L116) occupies slot
3 in the sequence after
[`usage`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L112). In
`init_cred`, the initial value of
[`sgid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L49) is 0.

**The check.** For a unique base `u`,
[`_cred_octet_claims`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L880)
places the 4-byte `sgid` field at `u + 4 × 3`, i.e. `u + 12`. The claim receives `ORDINAL` and
as many witnesses as `uid`. Its evidence reads *"cred.sgid: slot 3 of the verified id octet
(ordinal by declaration order)"*. If no base qualifies or several remain, the population stage
withholds both `sgid` and `uid`.

**Why this value.** The rule checks agreement within slots 0, 2, 4 and 6 and within slots 1, 3,
5 and 7. The group IDs (`gid`, `sgid`, `egid` and `fsgid`) usually have identical values. To
identify the saved group ID, the solver therefore uses the second position in this group
according to `CRED_ID_MEMBERS`.

The names form an [ordinal set](../leg-a-anchors.md#ordinal-sets). Since v2.6.29, `sgid` has
occupied slot 3 in the declaration, `4 × 3` bytes from the base. The kernel marks `struct cred`
with `__randomize_layout`, so the order in memory can differ on a RANDSTRUCT build. See
[`cred.uid`](cred.uid.md#octet-claims) for the consequences.

**Illustration.** The `sgid` column shows the saved group ID in the four example credentials.

![The eight IDs at the start of struct cred are shown for init_cred, a root daemon, a user shell and a sudo process. The correct sequence is consistent except for sudo. A sequence displaced by four bytes fails on the user shell.](../../assets/diagrams/population-cred-octet.svg)

**Worked example** (base from the unit test). With `cred.user` at `0x28`, only `u = 0x8`
satisfies the rule. This places `sgid` at `0x8 + 0xc = 0x14` with tier `ORDINAL`.

**Pinned by.**
[`test_every_id_of_the_verified_octet_is_claimed_in_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L364)
checks the offset `u + 4 × index`, the width of 4 bytes, the `ORDINAL` tier and the witness
count shared with `uid`. The refusal is covered by
[`test_the_octet_is_withheld_with_uid`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L377).

## Why the answer is unique

The solver requires a single sequence of alternating user and group IDs from `u` to `u + 28`.
The values establish the positions of the two groups. They rarely distinguish `sgid` from the
other group IDs, as `gid == sgid == egid == fsgid` in most credentials.

As with the parent pointers in `task_struct`, the individual name follows from the declaration
order. This is why the claim receives `ORDINAL`.

### When it declines

The population stage records no separate refusal for `cred.sgid`. A missing or unreadable
`init_cred`, an unresolved `task_struct.cred` pointer or a search that leaves zero or several
bases prevents the entire assignment. Each refusal listed on
[`cred.uid`](cred.uid.md#when-it-declines) therefore also applies to `sgid`. See
[regimes](../../how-it-works/regimes.md) and the [recovered fields](index.md).

## Source and tests

- [`recovery/layout/population.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py)
- [`core/layout_claims.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/layout_claims.py) (`CRED_ID_MEMBERS`)
- [`generators/vmcoreinfo_types.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/vmcoreinfo_types.py)
- [`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)
- [`test_vmcoreinfo_types.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_vmcoreinfo_types.py)
