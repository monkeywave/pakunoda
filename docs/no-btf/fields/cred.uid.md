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

`uid` is the real user ID of a task's credentials, the first of the eight `kuid_t`/`kgid_t` ids in `struct cred`. `linux.pslist.PsList` reads it, together with `gid`, `euid` and `egid`, for its UID, GID, EUID and EGID columns (the contract in `core/vol3_contract.py` lists those four). This page holds the shared explanation of the **id octet rule**, which pins all eight ids at once; the other seven id pages link here.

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
[`uid_t`](https://elixir.bootlin.com/linux/v2.6.29/source/include/linux/cred.h#L116) and `gid_t`
words in the same order and the same width. Version 3.5 switched them to the namespaced types
([`uid`](https://elixir.bootlin.com/linux/v3.5/source/include/linux/cred.h#L126) is a `kuid_t`
there); without `CONFIG_UIDGID_STRICT_TYPE_CHECKS` that `kuid_t` was still a plain
[`kuid_t`](https://elixir.bootlin.com/linux/v3.5/source/include/linux/uidgid.h#L46) typedef of
`uid_t`. Either way each id is 4 bytes, so the octet looks the same in memory on every version.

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
3. **Read the creds.** `_cred_objects` follows the slot on every sampled task and reads the first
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
      separately of the non-root creds, are consistent. `_consistency_floor` forgives at least one
      inconsistent cred whenever there are at least two, so a single `sudo` or `passwd` process does not break the rule.
6. **Decide.** Exactly one surviving `u` pins `uid` at `u` and `gid` at `u + 4`, both
   `POPULATION`. `_cred_octet_claims` then names the six slots after them, `suid` to `fsgid` at
   `u + 8` to `u + 28`, as `ORDINAL`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(find task_struct.cred) --> B(read each distinct cred)
    B --> C{init_cred read?}
    C -->|yes| D(test every 4-aligned u)
    D --> E{one base u?}
    E -->|yes| F[uid, gid: POPULATION]
    F --> G[suid to fsgid: ORDINAL]
    A -->|no slot| X[refused]
    C -->|no| X
    E -->|0 or 2+| X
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
its offset. The struct size comes from
[`BoundedSizeOracle`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L249).
On this leg it is the `BOUND` from `init_cred` to the next symbol in the run's symbol table, when
that is at most 16 KiB
([`size_bound_claim`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py#L82)).
Without that bound, the size ends at the last id. Without `uid`, `cred` stays a name-only stub
rather than carry a guessed offset.

## Details

The four steps below follow the chart. The ring walk that supplies the tasks, and the rules
every population pin shares, are on the leg page: [walking and sampling the
ring](../leg-a-population.md#ring-walk) and [the cred ids](../leg-a-population.md#pin-cred-ids).
This section is the one full account of the id octet; the other seven id pages link here.

### Finding `task_struct.cred` {#cred-slot}

**What is read.** The pointer-sized words of every sampled task in the
[task ring](../../reference/glossary.md#task-ring), read through the
[Tier B](../../reference/glossary.md#tier-a-and-tier-b-reads) walker. The members are
[`real_cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1111) and
[`cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1114); the idle
task's initialiser sets both to `&init_cred`
([`real_cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L121),
[`cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L122)).

**The check.** Without an `init_cred` address the pin stops first, with *"population rules were
not run: kallsyms has no 'init_cred'."* ([`_pin_cred_uid`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L815)).
Then [`_cred_slot`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L729)
takes the anchors' `task_struct.cred` when leg A pinned it (the `real_cred`/`cred`
[ordinal set](../leg-a-anchors.md#ordinal-sets)). Otherwise it scans the free pointer-aligned
slots of the sampled window and keeps each slot that (1) reads `&init_cred` on `init_task`,
(2) holds a kernel address on every sampled task and (3) takes at least two distinct values
across the ring. One or two survivors are accepted and the higher offset is used; zero or three
and more give *"'cred.uid' was not recovered: n task_struct pointer slots read &init_cred on
init_task and kernel pointers on every task (…); the (real_cred, cred) pair has exactly two."*

**Why this value.** No threshold is tuned. "Two" is the kernel's own count: `init_task` holds
`&init_cred` in exactly `real_cred` and `cred`. The higher slot is `cred` because it is declared
after `real_cred`; that is an [ordinal](../../reference/glossary.md#ordinal-set) choice, and the
two pointers name the same object on nearly every task, so the octet test reads the same creds
either way. Clause (3) drops a slot that only ever reads `&init_cred`, which cannot tell user
creds apart.

**Illustration.** The two `init_cred` rows of the figure: two words of `init_task` equal one
named address and are named by declaration order.

![init_task's words compared with named addresses; two words equal init_cred and are assigned real_cred then cred](../../assets/diagrams/init-task-words.svg)

**Worked example** (synthetic x86_64 ring of the unit tests). Without the anchors' cred pair, the
slots `0x5d8` and `0x5e0` both pass and `cred` is taken at `0x5e0`. When a third slot at `0x700`
copies `cred` on every task, the pin refuses with *"… 3 task_struct pointer slots … (0x5d8,
0x5e0, 0x700) …"* and no `cred.*` member is claimed.

**Pinned by.** [`test_cred_is_found_through_init_cred_and_pid_without_group_leader`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L341),
[`test_a_cred_slot_count_other_than_one_or_two_refuses_cred_uid`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L349)
and [`test_missing_init_cred_withholds_only_cred_uid`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L511).

### Reading the creds {#cred-objects}

**What is read.** For every sampled task, the `cred` pointer, then the first
[`CRED_WINDOW`](../../reference/thresholds.md#population-cred-window) (`0x80`) bytes of the
[`struct cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L111) it names.
Each distinct cred that reads in full counts once, so a thousand tasks that share one cred count once
([`_cred_objects`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L757)).
The leg tries a cred that does not read again for each task that points at it.

**The check.** A cred whose 128 bytes do not all read is left out. `init_cred` itself must be
among those read; otherwise the pin refuses with *"'cred.uid' was not recovered: init_cred's
object could not be read through the cred slot."* The other population pins are unaffected.

**Why this value.** `CRED_WINDOW` is a heuristic bound, not calibrated. By source reading (not
measured) the octet ends well inside it: on v6.12 a 64-bit
[`usage`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L112)
(`atomic_long_t`) puts `uid` at `0x8` and `fsgid` ends at `0x28`. Before v6.7 `usage` was a 4-byte
[`usage`](https://elixir.bootlin.com/linux/v3.5/source/include/linux/cred.h#L118) and an optional
[`CONFIG_DEBUG_CREDENTIALS`](https://elixir.bootlin.com/linux/v3.5/source/include/linux/cred.h#L119)
block sat before the ids, which moves the octet but keeps it near the head
([`atomic_long_t`](https://elixir.bootlin.com/linux/v6.7/source/include/linux/cred.h#L112) from
v6.7). A smaller window could cut the octet off on a build with a larger header; a larger one gives
words deeper in the struct more chances to imitate it.

**Illustration.** The window and the candidate bases inside it are drawn in the next step's
second figure.

**Worked example** (illustrative). 212 sampled tasks name 64 distinct creds; all 64 read in
full, `init_cred` among them, so 64 is the witness count every `cred.*` claim carries.

**Pinned by.** [`test_an_unreadable_init_cred_withholds_cred_uid_only`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L965).

### Testing every base `u` {#octet-test}

**What is read.** At each candidate base `u`, eight u32 words of every cred, in
the arch's byte order: the candidate `(uid, gid, suid, sgid, euid, egid, fsuid, fsgid)`
([`_id_octet`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L770)).

**The check.** The candidates are every 4-aligned `u` from 0 with `u + 0x20 <= end`
([`_uid_survivors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L840)).
`end` is `0x80`, or the anchors' [`cred.user`](cred.user.md) offset when that is smaller
([`_octet_window_end`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L849)).
An octet is *consistent* when all eight words are below 2^31, words 0, 2, 4 and 6 are equal, and
words 1, 3, 5 and 7 are equal
([`_octet_consistent`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L774)).
[`_uid_slot_holds`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L783)
keeps `u` only if all of these hold:

1. `init_cred` reads 0 at `u`;
2. word 0 takes at least two distinct values across the creds;
3. at least `floor(n)` of all `n` creds are consistent, and separately at least `floor(m)` of the
   `m` creds whose word 0 is not 0 ("non-root").

The floor is `max(1, min(n − 1, ceil(n × 0.9)))`
([`_consistency_floor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L804),
[`CRED_CONSISTENT_FRACTION`](../../reference/thresholds.md#population-cred-fraction)). It forgives
at least one inconsistent cred whenever there are two or more, and none when there is one:
`floor(1) = 1`, `floor(2) = 1`, `floor(9) = 8`, `floor(10) = 9`, `floor(20) = 18`. Clause 2
guarantees one non-root cred, so a ring with a single non-root cred needs that cred consistent.

**Why this value.** The equalities are the kernel's normal state, not a tuned rule: `fork` copies
the cred, and [`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44) sets
[`uid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L46) and the other seven to
`GLOBAL_ROOT_UID`/`GID`, 0. Only a set-ID program or a deliberate ID change splits them. The
fraction 0.9 is a heuristic bound, not calibrated: higher refuses rings with many `sudo`/`su`
processes, lower lets a wrong base pass. The forgiven cred exists because with few non-root creds
`ceil(n × 0.9)` equals `n` (`ceil(9 × 0.9) = 9`) and one `sudo` would sink the pin. The code
gives no derivation for 2^31; it rejects a word that reads negative as a 32-bit value, such as
[`INVALID_UID`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/uidgid.h#L50) (`-1`) or
the upper half of a kernel pointer.

The non-root clause is the discriminator against the base four bytes on. There a root cred reads
the shifted octet `(gid, suid, …, fsgid, securebits)` as all zeros, which is consistent. On a host
where most tasks run as root, that base would pass the all-creds count alone. On a non-root cred
its odd words pair `suid`, `euid` and `fsuid` with `securebits` and fail. The `cred.user` bound removes
consistent-looking runs past the ids, since
[`user`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L138) is declared after
them.

**Illustration.** The first figure shows the octet on four creds at the true base and four bytes
on; the second shows which bases are tried and how `cred.user` cuts them.

![The head of struct cred with the eight ids for init_cred, a root daemon, a user shell and a sudo process; the true octet is consistent except on sudo, and the octet shifted by four bytes fails on the user shell](../../assets/diagrams/population-cred-octet.svg)

![The 0x80-byte cred window with candidate bases 0x0 to 0x60; a ten-word run of ids holds at 0x8 and 0x10, and the anchored cred.user at 0x28 leaves only 0x8](../../assets/diagrams/population-cred-candidates.svg)

**Worked example** (illustrative values). 64 creds, 19 of them non-root, one a `sudo` cred with
uid 1000 and euid 0. At `u = 0x8`: 63 of 64 consistent against `floor(64) = 58`, 18 of 19
non-root against `floor(19) = 18`; it holds. At `u = 0xc` the 45 root creds still read zeros,
but on the user creds the shifted odd words pair `suid`, `euid` and `fsuid` (1000) with
`securebits` (0), so the non-root count fails; it does not
hold.

**Pinned by.** [`test_octet_consistency`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L750),
[`test_consistency_floor_forgives_one_and_never_all`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L728),
[`test_one_setuid_root_cred_among_few_non_root_creds_is_tolerated`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L713),
[`test_mostly_root_creds_do_not_let_the_shifted_octet_survive`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L703)
(a mostly-root ring; its root cred has gid 1, so `init_cred` already fails clause 1 at the
shifted base)
and [`test_the_anchored_cred_user_bounds_the_octet_from_the_right`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L738).

### One base, eight names {#octet-claims}

**What is read.** No memory: the surviving bases of the previous step.

**The check.** [`_decide`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L390)
needs exactly one survivor. None gives *"'cred.uid' was not recovered: no slot satisfies its
population invariant over n tasks."*; two or more give *"'cred.uid' was
[withheld](../../reference/glossary.md#withheld): k slots survive its population invariant (…)."*
with the bases listed. One survivor `u` gives
([`_cred_claims`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L860)):
`uid` at `u` and `gid` at `u + 4`, 4 bytes, tier `POPULATION`; then
([`_cred_octet_claims`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L880))
`suid` `u + 8`, `sgid` `u + 12`, `euid` `u + 16`, `egid` `u + 20`, `fsuid` `u + 24`, `fsgid`
`u + 28`, tier `ORDINAL`, each with the evidence *"cred.&lt;name&gt;: slot i of the verified id
octet (ordinal by declaration order)"*. All eight carry the number of creds read as witnesses.

**Why this value.** The [layout tier](../../reference/glossary.md#layout-tier) follows what the
data proves. The octet test checks the uid group and the gid group directly, and `uid` and `gid`
are the first word of each, so they are
[population invariants](../../reference/glossary.md#population-invariant). Inside each group the
four words read the same value on almost every cred, so the data cannot say which is `euid` and
which is `suid`; the names come from the declaration order in
[`CRED_ID_MEMBERS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/layout_claims.py#L66)
(`uid, gid, suid, sgid, euid, egid, fsuid, fsgid`), the order of
[`uid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L113) to
[`fsgid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L120) in v6.12 and of
[`uid`](https://elixir.bootlin.com/linux/v2.6.29/source/include/linux/cred.h#L116) to
[`fsgid`](https://elixir.bootlin.com/linux/v2.6.29/source/include/linux/cred.h#L123) in 2.6.29.
That makes them an [ordinal set](../leg-a-anchors.md#ordinal-sets). `struct cred` is declared
[`__randomize_layout`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L147)
(since [`__randomize_layout`](https://elixir.bootlin.com/linux/v4.13/source/include/linux/cred.h#L148)
in 4.13): on a [RANDSTRUCT](../../reference/glossary.md#randstruct) build the compiler can reorder
its members, and declaration order then says nothing about memory order. A shuffle that breaks
the uid/gid alternation leaves no base and the pin refuses; a shuffle that keeps it but swaps,
say, `euid` and `suid` would pass the test and the `ORDINAL` names would be wrong. The code makes
no order check on `struct cred` itself. It relies on the leg's gates: an IKCONFIG blob that states
`CONFIG_RANDSTRUCT` stops the whole leg, and the
[order witness](../../reference/glossary.md#order-witness) skips the population leg when the
`EXACT` `task_struct` pins are out of order (see [the RANDSTRUCT check](../index.md#the-randstruct-check)).

**Illustration.** The column labels of the octet figure above: one proven base, eight names by
position.

**Worked example** (from the unit tests). The synthetic creds carry ids from `0x4`; a run of ten
alternating ids leaves `0x4` and `0xc`, and the pin refuses with *"'cred.uid' was withheld: 2
slots survive its population invariant (0x4, 0xc)."* With the octet at `0x8` and `cred.user`
anchored at `0x28`, only `0x8` survives; the claims are `uid` `0x8`, `gid` `0xc`, then `suid`
`0x10` to `fsgid` `0x24`, and the evidence ends *"octet ends by cred.user+0x28)"*.

**Pinned by.** [`test_a_longer_consistent_run_leaves_several_slots_and_refuses`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L731),
[`test_every_id_of_the_verified_octet_is_claimed_in_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L364)
and [`test_the_octet_is_withheld_with_uid`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L377).

## Why the answer is unique

The ring holds many creds, root and non-root. Only the true octet base makes the even words and
the odd words of each cred agree with each other on almost every cred. The non-root clause rules
out the neighbour four bytes on, where a root cred reads all zeros and passes. On a non-root cred
the odd words there pair `suid`, `euid` and `fsuid` with `securebits` and fail. The window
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

A refusal for `cred.uid` also withholds the population leg's other seven ids, which it claims only
with `uid`. [Leg B](../leg-b-code-offsets.md) votes on ids independently, but the emitter writes no
id without `uid`
([`_cred_type`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/vmcoreinfo_types.py#L227)).
See [regimes](../../how-it-works/regimes.md), the [`init_cred`](../../no-kallsyms/symbols/init_cred.md)
page and the [recovered fields](index.md).

## Source and tests

- [`recovery/layout/population.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py)
- [`core/layout_claims.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/layout_claims.py) (`CRED_ID_MEMBERS`)
- [`generators/vmcoreinfo_types.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/vmcoreinfo_types.py)
- [`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)
- [`test_vmcoreinfo_types.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_vmcoreinfo_types.py)
