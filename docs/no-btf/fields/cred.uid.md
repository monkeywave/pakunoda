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

The first of the eight `kuid_t` and `kgid_t` members of `struct cred` is `uid`, the real user
ID. For the UID, GID, EUID and EGID columns, `linux.pslist.PsList` reads `uid`, `gid`, `euid`
and `egid` (see `core/vol3_contract.py`).

Pakunoda locates all eight IDs in one step. The other seven field pages refer to the
**ID octet rule** described here.

## At a glance

| | |
|---|---|
| Kernel object | [`cred.uid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L113) |
| Used when | Without BTF, the population stage of leg A reads the live task ring through Tier B. |
| Architectures | x86_64, aarch64 and x86_32. Each ID occupies 4 bytes. Only the width of the `cred` pointer differs. |
| Kernel versions | Kernels with `struct cred` (v2.6.29 onwards). The population stage has no version check. |
| Tier | POPULATION, slot 0 at the base `u` of the eight IDs |
| Emitted to the ISF | Yes, as an `unsigned int` member of `cred` |
| Pakunoda function | `recovery.layout.population._pin_cred_uid` |

## What it is in the kernel

The reference count
[`usage`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L112) is the first
member of
[`struct cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L111). Eight
consecutive IDs follow, namely
[`uid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L113),
[`gid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L114),
[`suid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L115),
[`sgid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L116),
[`euid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L117),
[`egid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L118),
[`fsuid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L119) and
[`fsgid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L120). Next comes
[`securebits`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L121). Each ID
has type
[`kuid_t`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/uidgid_types.h#L9) or
[`kgid_t`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/uidgid_types.h#L13), a
wrapper around a single 32-bit `uid_t` or `gid_t`.

When the kernel introduced `struct cred` in v2.6.29, it used
[`uid_t`](https://elixir.bootlin.com/linux/v2.6.29/source/include/linux/cred.h#L116) and `gid_t`
directly. The order and width of the IDs were the same. In v3.5, the kernel introduced the
namespace-aware types. For example,
[`uid`](https://elixir.bootlin.com/linux/v3.5/source/include/linux/cred.h#L126) became a
`kuid_t`. Without `CONFIG_UIDGID_STRICT_TYPE_CHECKS`,
[`kuid_t`](https://elixir.bootlin.com/linux/v3.5/source/include/linux/uidgid.h#L46) was still a
typedef for `uid_t`. In all cases, each ID occupies 4 bytes.

The idle task uses the static object
[`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44). Its initialiser
sets [`uid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L46) and the other
seven IDs to
[`GLOBAL_ROOT_UID`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/uidgid.h#L47) or
[`GLOBAL_ROOT_GID`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/uidgid.h#L48).
Both constants are 0. Other tasks can share credentials or use a copy allocated from the slab at
fork. Calls in the `setuid` family can subsequently change the IDs.

Normally, `uid == suid == euid == fsuid` and `gid == sgid == egid == fsgid`. These equalities
can fail when a process runs a set-ID program or explicitly changes its IDs.

## How Pakunoda finds it

The value of `uid` in `init_cred` is an integer. It provides no named address for the
[static anchors](../leg-a-anchors.md). The [population leg](../leg-a-population.md) therefore
compares the credentials of the sampled tasks.

1. **Locate `init_cred`.** Use the symbol from kallsyms or, for a text-only table, the address
   derived from `init_task`. Without this address, the population stage skips the credential
   IDs.
2. **Find the `task_struct.cred` slot.** Use the offset of
   [`task_struct.cred`](task_struct.cred.md) if the anchors identified it. Otherwise, look for a
   slot that contains `&init_cred` in `init_task`, holds a kernel pointer in every sampled task
   and has at least two distinct values. Accept a single candidate or the higher of two
   candidates, as `cred` follows `real_cred`. Any other count causes a refusal.
3. **Read the credentials.** For each sampled task, `_cred_objects` follows the pointer and
   reads the first `CRED_WINDOW` (`0x80`) bytes of each distinct `cred` object. The complete
   reads must include `init_cred`.
4. **Limit the search.** The eight IDs precede [`cred.user`](cred.user.md) in the declaration.
   If the anchors place this member within the first `0x80` bytes, end the search window at its
   offset. Otherwise, use all `0x80` bytes.
5. **Test each 4-byte-aligned base `u`.** Read eight `u32` words as the candidate sequence
   `(uid, gid, suid, sgid, euid, egid, fsuid, fsgid)`. The function `_uid_slot_holds` requires
   all three conditions below.
    - The first word of the sequence in `init_cred` is 0.
    - Across the credentials, this word takes at least two distinct values.
    - A sequence is *consistent* if its even-numbered words agree, its odd-numbered words agree
      and all eight values are below 2^31. The consistency threshold (`CRED_CONSISTENT_FRACTION`
      = 0.9) applies separately to all readable credentials and to those with a non-zero
      candidate UID. For a group of at least two, `_consistency_floor` allows at least one
      exception, e.g. for a `sudo` or `passwd` process.
6. **Assign the offsets.** A unique base gives `uid` at `u` and `gid` at `u + 4`. Both receive
   `POPULATION`. The function `_cred_octet_claims` assigns the remaining six names, from `suid`
   at `u + 8` to `fsgid` at `u + 28`, with tier `ORDINAL`.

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

The number of distinct credentials read gives the witness count for each claim. For `uid`, the
evidence reads *"cred.uid: uid/gid/suid/sgid/euid/egid/fsuid/fsgid self-consistent on n/m creds,
k distinct uids, init_cred uid 0 (through task_struct.cred over t tasks …)"*.

The model for [Leg B](../leg-b-code-offsets.md) identifies `cred.uid` in five aarch64 functions
and five x86_64 functions (see [accessor members](../reference/accessor-members.md)). This leg
does not run on x86_32. If both legs identify the same offset, the
[merge](../index.md#the-merge-rule) retains `POPULATION` and records both sources. A `CODE`
claim cannot raise another tier. A disagreement removes the member.

**What reaches the ISF.** The function `_cred_type` in `generators/vmcoreinfo_types.py` emits a
structure with fields only if the layout supplies `uid`. It includes each recovered ID in
`CRED_ID_MEMBERS` as an `unsigned int` at its recovered offset. Without `uid`, the ISF contains
only the name of the structure.

The
[`BoundedSizeOracle`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L249)
supplies the size. On this leg, the distance from `init_cred` to the next symbol gives a `BOUND`
if it is at most 16 KiB (see
[`size_bound_claim`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py#L82)).
In the absence of a size, the structure extends to the end of the last ID emitted.

## Details

The four steps below describe the rule shared by all eight IDs. For the prerequisites and the
checks common to the population stage, see
[walking and sampling the ring](../leg-a-population.md#ring-walk) and
[the cred ids](../leg-a-population.md#pin-cred-ids).

### Finding `task_struct.cred` {#cred-slot}

**What is read.** Through the [Tier B](../../reference/glossary.md#tier-a-and-tier-b-reads)
walker, Pakunoda reads pointer-sized words from the sampled tasks on the
[task ring](../../reference/glossary.md#task-ring). The relevant members are
[`real_cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1111) and
[`cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1114). In the idle
task, the kernel initialises both
[`real_cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L121) and
[`cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L122) to `&init_cred`.

**The check.** If the address of `init_cred` is missing,
[`_pin_cred_uid`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L815)
reports *"population rules were not run: kallsyms has no 'init_cred'."* Otherwise,
[`_cred_slot`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L729)
uses the anchored offset of `task_struct.cred` if available (the `real_cred` and `cred`
[ordinal set](../leg-a-anchors.md#ordinal-sets)).

Without this offset, the solver examines the unreserved, pointer-aligned slots in the sample.
Each candidate must contain `&init_cred` in `init_task` and a kernel address in every sampled
task. At least two distinct addresses must occur at that offset.

The solver takes the only surviving slot or the higher of two slots. If none or more than two
survive, it reports *"'cred.uid' was not recovered: n task_struct pointer slots read &init_cred
on init_task and kernel pointers on every task (…); the (real_cred, cred) pair has exactly
two."*

**Why this value.** The two members `real_cred` and `cred` both point to `init_cred` in the idle
task. Since `cred` follows `real_cred`, the higher offset identifies `cred`. This is an
[ordinal](../../reference/glossary.md#ordinal-set) choice. The two pointers refer to the same
object on almost all tasks, so either pointer usually gives the same IDs. Requiring two distinct
addresses across the sample excludes a slot that always contains `&init_cred` and gives no
information about other users.

**Illustration.** The two rows for `init_cred` show how the declaration order distinguishes the
members that contain the same address.

![Two words in init_task contain the address of init_cred. The first is real_cred and the second is cred.](../../assets/diagrams/init-task-words.svg)

**Worked example** (synthetic x86_64 ring from the unit tests). Without an anchored credential
pair, the slots at `0x5d8` and `0x5e0` both qualify. The solver selects `0x5e0` for `cred`. If a
third slot at `0x700` copies `cred` on every task, the result is *"… 3 task_struct pointer slots
… (0x5d8, 0x5e0, 0x700) …"*. The population stage then makes no `cred.*` claims.

**Pinned by.** [`test_cred_is_found_through_init_cred_and_pid_without_group_leader`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L341),
[`test_a_cred_slot_count_other_than_one_or_two_refuses_cred_uid`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L349)
and [`test_missing_init_cred_withholds_only_cred_uid`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L511).

### Reading the creds {#cred-objects}

**What is read.** For each sampled task, Pakunoda follows the `cred` pointer and requests the
first [`CRED_WINDOW`](../../reference/thresholds.md#population-cred-window) (`0x80`) bytes of
the referenced
[`struct cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L111). The
function
[`_cred_objects`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L757)
counts each complete read once per address. Thus, a thousand tasks that share one credential
object contribute one witness. If a read fails, the next task that points to the same object
causes a new attempt.

**The check.** Only complete reads of 128 bytes qualify. If these do not include `init_cred`,
the solver reports *"'cred.uid' was not recovered: init_cred's object could not be read through
the cred slot."* This refusal does not affect the other population rules.

**Why this value.** The window `CRED_WINDOW` is a heuristic without empirical calibration. The
offsets below come from the declarations in the source. We did not measure them. On a 64-bit
v6.12 kernel, [`usage`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L112)
has type `atomic_long_t`, so `uid` starts at `0x8` and `fsgid` ends at `0x28`.

Before v6.7, the 4-byte
[`usage`](https://elixir.bootlin.com/linux/v3.5/source/include/linux/cred.h#L118) and an
optional
[`CONFIG_DEBUG_CREDENTIALS`](https://elixir.bootlin.com/linux/v3.5/source/include/linux/cred.h#L119)
block preceded the IDs. The kernel switched to
[`atomic_long_t`](https://elixir.bootlin.com/linux/v6.7/source/include/linux/cred.h#L112) in
v6.7. These differences move the sequence within the header. A smaller window could omit part of
it in a build with a large header. A larger one would include more unrelated words that could
satisfy the rule.

**Illustration.** The second figure in the next step shows the read window and the candidate
bases within it.

**Worked example** (illustrative). The 212 sampled tasks refer to 64 distinct credentials. All
64 reads succeed, including the read of `init_cred`. Each resulting `cred.*` claim therefore has
64 witnesses.

**Pinned by.** [`test_an_unreadable_init_cred_withholds_cred_uid_only`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L965).

### Testing every base `u` {#octet-test}

**What is read.** For each candidate base `u`,
[`_id_octet`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L770)
reads eight `u32` words from each credential in the byte order of the architecture. They
correspond to the candidate sequence `(uid, gid, suid, sgid, euid, egid, fsuid, fsgid)`.

**The check.** Starting at 0,
[`_uid_survivors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L840)
examines each 4-byte-aligned position `u` for which `u + 0x20 <= end`. The value of `end` is
`0x80` or the anchored offset of [`cred.user`](cred.user.md), whichever is smaller
([`_octet_window_end`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L849)).

A sequence is *consistent* if all eight words are below 2^31, words 0, 2, 4 and 6 agree, and
words 1, 3, 5 and 7 agree
([`_octet_consistent`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L774)).
For
[`_uid_slot_holds`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L783)
to accept the base, three additional conditions must hold.

1. The word at `u` in `init_cred` is 0.
2. At least two distinct values occur in word 0 across the credentials.
3. Of all `n` credentials, at least `floor(n)` are consistent. Of the `m` credentials with a
   non-zero value in word 0 (the non-root group), at least `floor(m)` are consistent.

For a group of `n` distinct credentials, `floor(n)` denotes the minimum required count. Its
value is `max(1, min(n − 1, ceil(n × 0.9)))` (see
[`_consistency_floor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L804)
and [`CRED_CONSISTENT_FRACTION`](../../reference/thresholds.md#population-cred-fraction)). For
example, `floor(1) = 1`, `floor(2) = 1`, `floor(9) = 8`, `floor(10) = 9` and `floor(20) = 18`. A
group of two or more credentials always permits at least one exception.

The first two conditions ensure that the non-root group contains at least one credential. If it
contains only one, that credential must be consistent.

**Why this value.** A process normally inherits its credentials at `fork`. The initialiser of
[`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44) sets
[`uid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L46) and the other seven IDs
to `GLOBAL_ROOT_UID` or `GLOBAL_ROOT_GID`, both 0. A set-ID program or an explicit change of IDs
can break the usual equalities.

The fraction of 0.9 is a heuristic without empirical calibration. A higher fraction can exclude
samples with many `sudo` or `su` processes. A lower one can admit an incorrect base. In small
groups, rounding up can require every credential to be consistent, e.g. `ceil(9 × 0.9) = 9`.
Allowing one exception prevents a single `sudo` process from invalidating such a group.

The code gives no derivation for the limit of 2^31. It excludes words that would be negative as
signed 32-bit values, e.g.
[`INVALID_UID`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/uidgid.h#L50) (`-1`)
or the upper half of a kernel pointer.

The separate check of non-root credentials helps exclude a base four bytes beyond the actual
one. In a root credential, the shifted sequence `(gid, suid, …, fsgid, securebits)` can consist
entirely of zeros. If enough distinct credentials belong to root, the overall consistency check
alone can therefore accept the wrong base.

In a non-root credential, the shifted sequence compares `suid`, `euid` and `fsuid` with
`securebits`. A different value breaks the pattern. Since
[`user`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L138) follows the
IDs, the `cred.user` bound also excludes similar sequences further into the structure.

**Illustration.** The first figure compares the correct base with a base four bytes higher for
four credentials. The second shows which candidates remain when the offset of `cred.user` is
known.

![The eight IDs at the start of struct cred are shown for init_cred, a root daemon, a user shell and a sudo process. The correct sequence is consistent except for sudo. A sequence displaced by four bytes fails on the user shell.](../../assets/diagrams/population-cred-octet.svg)

![In the 0x80-byte window, candidate bases range from 0x0 to 0x60. A ten-word sequence satisfies the rule at 0x8 and 0x10. With cred.user at 0x28, only 0x8 remains.](../../assets/diagrams/population-cred-candidates.svg)

**Worked example** (illustrative values). Of 64 credentials, 19 have a non-zero UID. All 19 have
UID and GID 1000. In 18 of them, the other IDs also equal 1000 and `securebits` is 0. The
remaining credential belongs to a `sudo` process with effective UID 0. At `u = 0x8`, 63
credentials are consistent, above the minimum of `floor(64) = 58`. The 18 consistent non-root
credentials meet the second minimum, `floor(19) = 18`.

At `u = 0xc`, the 45 root credentials still contain only zeros. The first word is now the GID,
so all 19 user credentials remain in the non-root group. For the 18 ordinary credentials, the
shifted sequence compares `suid`, `euid` and `fsuid` (1000) with `securebits` (0). All 18 fail.
At most one sequence can pass, well below the minimum of 18.

**Pinned by.**
[`test_octet_consistency`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L750),
[`test_consistency_floor_forgives_one_and_never_all`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L728),
[`test_one_setuid_root_cred_among_few_non_root_creds_is_tolerated`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L713),
[`test_mostly_root_creds_do_not_let_the_shifted_octet_survive`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L703)
and
[`test_the_anchored_cred_user_bounds_the_octet_from_the_right`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L738).
In the mostly-root test, the root credential has GID 1. At the shifted base, `init_cred`
therefore already fails the first condition.

### One base, eight names {#octet-claims}

**What is read.** This step uses the candidate bases from the previous check. It requires no
further reads.

**The check.** The function
[`_decide`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L390)
requires exactly one base. If none qualifies, the refusal reads *"'cred.uid' was not recovered:
no slot satisfies its population invariant over n tasks."* If several qualify, the message lists
the bases in *"'cred.uid' was [withheld](../../reference/glossary.md#withheld): k slots survive
its population invariant (…)."*

For a unique base `u`,
[`_cred_claims`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L860)
assigns `uid` to `u` and `gid` to `u + 4`. Each occupies 4 bytes and receives `POPULATION`. The
function
[`_cred_octet_claims`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L880)
assigns the remaining six IDs in order, `suid` at `u + 8`, `sgid` at `u + 12`, `euid` at
`u + 16`, `egid` at `u + 20`, `fsuid` at `u + 24` and `fsgid` at `u + 28`. These claims receive
`ORDINAL` and the evidence *"cred.&lt;name&gt;: slot i of the verified id octet (ordinal by
declaration order)"*. All eight claims have one witness per distinct credential read.

**Why this value.** The [layout tier](../../reference/glossary.md#layout-tier) reflects how the
solver identifies each ID. Since the checks apply directly to the UID and GID groups, the solver
uses [population invariants](../../reference/glossary.md#population-invariant) to locate the
first member of each group (`uid` or `gid`). Within a group, all four values are usually
identical. For example, the values alone cannot distinguish `euid` from `suid`.

For the remaining members, the solver uses the order in
[`CRED_ID_MEMBERS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/layout_claims.py#L66)
(`uid, gid, suid, sgid, euid, egid, fsuid, fsgid`). The declaration from
[`uid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L113) to
[`fsgid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L120) in v6.12
follows the same order as
[`uid`](https://elixir.bootlin.com/linux/v2.6.29/source/include/linux/cred.h#L116) to
[`fsgid`](https://elixir.bootlin.com/linux/v2.6.29/source/include/linux/cred.h#L123) in v2.6.29.
The six remaining members thus form an [ordinal set](../leg-a-anchors.md#ordinal-sets).

The kernel marks `struct cred` with
[`__randomize_layout`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L147).
This annotation dates back to v4.13 (see
[`__randomize_layout`](https://elixir.bootlin.com/linux/v4.13/source/include/linux/cred.h#L148)).
On a [RANDSTRUCT](../../reference/glossary.md#randstruct) build, the compiler can change the
order in memory. A layout that breaks the alternating pattern of user and group IDs can leave no
valid base. A change that preserves the pattern, e.g. exchanging `euid` and `suid`, can pass the
check with incorrect `ORDINAL` assignments.

Pakunoda does not check the order of `struct cred` directly. An IKCONFIG entry that enables
`CONFIG_RANDSTRUCT` stops the entire layout leg. If the `EXACT` offsets of `task_struct`
contradict the declaration order, the [order witness](../../reference/glossary.md#order-witness)
prevents the population stage from running (see
[the RANDSTRUCT check](../index.md#the-randstruct-check)).

**Illustration.** The column headings in the first figure give the eight member names relative
to the same base.

**Worked example** (from the unit tests). In the first test, the IDs start at `0x4`. A sequence
of ten alternating IDs leaves two bases. The refusal reads *"'cred.uid' was withheld: 2 slots
survive its population invariant (0x4, 0xc)."*

In the second test, the IDs start at `0x8` and the anchors place `cred.user` at `0x28`. Only
`0x8` qualifies. The solver assigns `uid` to `0x8`, `gid` to `0xc` and the six IDs from `suid`
to `fsgid` to offsets `0x10` through `0x24`. The evidence ends with *"octet ends by
cred.user+0x28)"*.

**Pinned by.** [`test_a_longer_consistent_run_leaves_several_slots_and_refuses`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L731),
[`test_every_id_of_the_verified_octet_is_claimed_in_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L364)
and [`test_the_octet_is_withheld_with_uid`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L377).

## Why the answer is unique

A candidate must reproduce the alternating pattern of user and group IDs in both the full sample
and the non-root group. A sequence displaced by four bytes can satisfy this condition for root
credentials that contain only zeros. The separate check of non-root credentials can exclude it
because the shifted positions compare `suid`, `euid` and `fsuid` with `securebits`.

The offset of `cred.user`, if known, excludes later sequences. If two possible bases remain, the
solver reports both and withholds the IDs.

This rule assumes that the eight IDs follow their upstream declaration order. If the
[order witness](../index.md#the-randstruct-check) detects a contradiction in `task_struct`, the
population stage does not run.

### When it declines

- *"population rules were not run: kallsyms has no 'init_cred'."* The symbol is missing, e.g. on
  kernels before v2.6.29. Only the credential search is skipped.
- *"'cred.uid' was not recovered: n task_struct pointer slots read &init_cred on init_task and
  kernel pointers on every task (…); the (real_cred, cred) pair has exactly two."* The anchors
  supplied no `cred` offset, and the search found either no candidate or more than two.
- *"'cred.uid' was not recovered: init_cred's object could not be read through the cred slot."*
- *"'cred.uid' was withheld: n slots survive its population invariant (…)."* At least two bases
  satisfy the rule.
- *"'cred.uid' was not recovered: no slot satisfies its population invariant over n tasks."*
- A refusal that stops the [population leg](../leg-a-population.md#when-it-declines) also
  prevents this search. Examples include too few tasks, a broken ring or an unavailable Tier B
  walk.

If the population stage cannot identify `cred.uid`, it withholds the other seven IDs as well.
Although [Leg B](../leg-b-code-offsets.md) can vote independently on the IDs in its model, the
ISF generator needs `uid` before it can include any of them (see
[`_cred_type`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/vmcoreinfo_types.py#L227)).
For related information, see [regimes](../../how-it-works/regimes.md), the
[`init_cred`](../../no-kallsyms/symbols/init_cred.md) page and the [recovered fields](index.md).

## Source and tests

- [`recovery/layout/population.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py)
- [`core/layout_claims.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/layout_claims.py) (`CRED_ID_MEMBERS`)
- [`generators/vmcoreinfo_types.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/vmcoreinfo_types.py)
- [`test_population.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py)
- [`test_vmcoreinfo_types.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_vmcoreinfo_types.py)
