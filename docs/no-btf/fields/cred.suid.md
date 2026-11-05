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

# `cred.suid`

`suid` is the saved user ID, which a set-user-ID program can switch back to, slot 2 of the eight ids in `struct cred`. Pakunoda pins it together with the other seven ids by one population rule, the id octet rule, explained in full on [`cred.uid`](cred.uid.md).

## At a glance

| | |
|---|---|
| Kernel object | [`cred.suid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L115) |
| Used when | no BTF; leg A population, over the live task ring (Tier B reads), and only when `cred.uid` is pinned |
| Architectures | x86_64, aarch64 and x86_32; the id is 4 bytes on every port |
| Kernel versions | every kernel with `struct cred` (2.6.29 and later); no version gate |
| Tier | ORDINAL; slot 2 of the id octet, at `u + 8` |
| Emitted to the ISF | yes, as an `unsigned int` member of `cred` |
| Pakunoda function | `recovery.layout.population._cred_octet_claims` |

## What it is in the kernel

[`suid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L115) is a [`kuid_t`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/uidgid_types.h#L9),
a wrapper around one 32-bit id, declared as slot 2 of the eight ids that follow
[`usage`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L112) in
[`struct cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L111). The static
[`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44) sets
[`suid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L48) to
[`GLOBAL_ROOT_UID`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/uidgid.h#L47), which is 0. On a live task it normally equals
its partners in `uid == suid == euid == fsuid`.

## How Pakunoda finds it

1. The [population leg](../leg-a-population.md) reads every distinct `cred` the ring's tasks
   point at, through `task_struct.cred`.
2. The id octet rule ([`cred.uid`](cred.uid.md#how-pakunoda-finds-it)) finds the one 4-aligned
   base `u` where the even words and the odd words of the octet agree on at least 90 %
   (`CRED_CONSISTENT_FRACTION`) of all creds and of the non-root creds.
3. `_cred_octet_claims` names `suid` as slot 2 of the verified octet, at `u + 8`, tier `ORDINAL`, with the evidence *"cred.suid: slot 2 of the verified id octet (ordinal by declaration order)"* and the same witness count as `uid`.

```mermaid
flowchart TD
    A[id octet rule on the ring's creds] --> B{exactly one base u?}
    B -->|no| R[refused with cred.uid]
    B -->|yes| C[uid at u, gid at u+4]
    C --> D[cred.suid at u + 8]
```

[Leg B](../leg-b-code-offsets.md) does not claim `cred.suid`: the bundled accessor model names no function that reads it ([accessor members](../reference/accessor-members.md)).

## Why the answer is unique

The octet rule proves the eight slots as a set: it only holds if the ids sit at `u` to `u + 28` in `CRED_ID_MEMBERS` order. Which equal-valued word is `suid` follows from declaration order alone, since on almost every cred `suid` reads the same value as its partners in `uid == suid == euid == fsuid`. That assumption is why the claim is `ORDINAL`, like the parent pointers of `task_struct`.

### When it declines

`cred.suid` has no refusal of its own. It is claimed only together with `cred.uid`, so every
refusal listed on [`cred.uid`](cred.uid.md#when-it-declines) withholds it too: a missing or
unreadable `init_cred`, no `task_struct.cred` slot, or zero or several surviving octet bases.
See [regimes](../../how-it-works/regimes.md) and the [recovered fields](index.md).

## Source and tests

- [`recovery/layout/population.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py)
- [`core/layout_claims.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/layout_claims.py) (`CRED_ID_MEMBERS`)
- [`generators/vmcoreinfo_types.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/vmcoreinfo_types.py)
- [`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)
- [`test_vmcoreinfo_types.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_vmcoreinfo_types.py)
