---
kernel_ref: v6.12
regimes: [KALLSYMS_ALL=n, KALLSYMS=n]
arch: [x86_64, aarch64]
technique: [code-anchored, data scan, post-merge]
source:
  - src/pakunoda/symbol_synthesis/timekeeping.py
  - src/pakunoda/recovery/timekeeping.py
  - src/pakunoda/generators/isf_generator.py
  - src/pakunoda/arch/decode_x86_64.py
  - src/pakunoda/arch/decode_aarch64.py
tests:
  - tests/unit/recovery/test_timekeeping.py
  - tests/unit/test_timekeeping_wiring.py
  - tests/unit/generators/test_isf_symbol_aliases.py
---

# `tk_core` and `timekeeper_data`

`tk_core` is the kernel's core timekeeper, the clock state behind every time getter;
`linux.boottime` probes it (`core/vol3_contract.py`). From 6.17 the object is the array
`timekeeper_data`, and `tk_core` is a macro for one of its elements.

## At a glance

| | |
|---|---|
| Kernel object | an anonymous `static struct { seqcount_raw_spinlock_t seq; struct timekeeper timekeeper; }` named [`tk_core`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L53) |
| Used when | the symbol table names neither `tk_core` nor `timekeeper_data`: `KALLSYMS_ALL=n`, or `KALLSYMS=n` (the getters are exported, so they still have names). The layout comes from BTF. |
| Architectures | x86_64 and aarch64. Two of the three routes decode code, and only these two architectures have a decoder. |
| Kernel versions | Any kernel whose BTF has the container: `struct tk_data` (6.13 and later) or the one anonymous struct with exactly the members `seq` and `timekeeper`. Older field spellings are accepted: `tkr` and `base_mono` (both before v4.1). |
| Pakunoda function | `recovery.timekeeping.recover_timekeeper`, run by `symbol_synthesis.timekeeping.TimekeepingStep` or, after the merge, by `recover_timekeeping_symbols` |

## What it is in the kernel

At v6.12, [`tk_core`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L53)
is a cache-line-aligned, file-static object. Its type has no name: a sequence counter `seq`
followed by a
[`struct timekeeper`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/timekeeper_internal.h#L92).
The kernel names the type in 6.13, as
[`struct tk_data`](https://elixir.bootlin.com/linux/v6.13/source/kernel/time/timekeeping.c#L49),
and declares [`tk_core`](https://elixir.bootlin.com/linux/v6.13/source/kernel/time/timekeeping.c#L56)
with it. That struct also holds
[`shadow_timekeeper`](https://elixir.bootlin.com/linux/v6.13/source/kernel/time/timekeeping.c#L52)
and a lock. From 6.17 the static is the array
[`timekeeper_data`](https://elixir.bootlin.com/linux/v6.17/source/kernel/time/timekeeping.c#L59),
and [`tk_core`](https://elixir.bootlin.com/linux/v6.17/source/kernel/time/timekeeping.c#L62) is a
`#define` for its element
[`TIMEKEEPER_CORE`](https://elixir.bootlin.com/linux/v6.17/source/include/linux/timekeeper_internal.h#L22).
A macro is never in kallsyms, so a 6.17 table names `timekeeper_data` instead.

The `struct timekeeper` members Pakunoda reads include
[`xtime_sec`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/timekeeper_internal.h#L95),
[`ktime_sec`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/timekeeper_internal.h#L96),
[`wall_to_monotonic`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/timekeeper_internal.h#L97),
[`offs_real`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/timekeeper_internal.h#L98),
[`offs_boot`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/timekeeper_internal.h#L99),
[`offs_tai`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/timekeeper_internal.h#L100),
[`tai_offset`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/timekeeper_internal.h#L101),
and the two clock readers
[`tkr_mono`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/timekeeper_internal.h#L93)
and [`tkr_raw`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/timekeeper_internal.h#L94).
Each reader is a
[`struct tk_read_base`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/timekeeper_internal.h#L34)
whose [`clock`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/timekeeper_internal.h#L35)
names the clocksource.

Three facts about the kernel make the recovery possible:

- Exported getters read fixed fields.
  [`ktime_get_real_seconds`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L1022)
  reads `xtime_sec`,
  [`ktime_get_seconds`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L1003)
  reads `ktime_sec`, and
  [`getboottime64`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L2375)
  reads `offs_real` and `offs_boot`.
- A static table, [`offsets`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L875),
  holds `&tk_core.timekeeper.offs_real`, `offs_boot` and `offs_tai`, indexed by
  [`enum tk_offsets`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/timekeeping.h#L61).
  The linker writes it, so it does not depend on any instruction.
- The writers keep fields in exact relations.
  [`tk_set_wall_to_mono`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L151)
  sets `offs_real` to minus `wall_to_monotonic`, and
  [`tk_update_ktime_data`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L723)
  derives `tkr_mono.base` and `ktime_sec` from `xtime_sec` and `wall_to_monotonic`.

The same layout appears more than once in memory:
[`shadow_timekeeper`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L57)
is a copy of the timekeeper. From 6.17, under `CONFIG_POSIX_AUX_CLOCKS`, `timekeeper_data` also holds
auxiliary timekeepers
([`TIMEKEEPER_AUX_FIRST`](https://elixir.bootlin.com/linux/v6.17/source/include/linux/timekeeper_internal.h#L24)).
A structure scan alone
cannot tell the copies apart.

## How Pakunoda finds it

!!! note "What decoding a function means here"
    Pakunoda reads a function's machine code out of the image and walks it one instruction at a
    time. It does not run the code. For each instruction it records the data address that the
    instruction touches, and the access width. It also records how the instruction touches it: a
    load, a store, or an address that is only built (x86 `lea` or `mov r64, imm32`, arm64
    `adrp`+`add`). The decoders are
    [`arch/decode_x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_x86_64.py)
    and
    [`arch/decode_aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_aarch64.py).
    A decode that does not reach the function's end
    [nominates](../../reference/glossary.md#nomination) nothing.

The step runs only when the table holds neither name, or under `--force-recovery synthesis`
([`_Gaps.timekeeping`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/phases.py#L207)).
Every offset comes from BTF
(`TimekeeperLayout.from_btf`). All three routes work in the [live frame](../../reference/glossary.md#link-frame).

1. **Route 1, field-semantic getters.** Pakunoda decodes six exported getters
   (`GETTER_RECIPES`): `ktime_get_real_seconds`, `ktime_get_seconds` and `getboottime64`, plus
   `ktime_get`, `ktime_get_raw` and `ktime_get_with_offset`, which must also load `seq`. A getter
   votes for a base `B` only when every field it must read is a load of exactly that field's BTF
   width at `B`. The veto drops a getter that stores into the container, or loads anything that is
   not inside one field. One vote names a base, and votes for two bases refuse.
2. **Route 2, the `offsets[]` relocation.** `ktime_get_with_offset`,
   `ktime_get_coarse_with_offset` and `ktime_mono_to_any` index `offsets[]`. Every address they
   load or build is a candidate. Exactly one candidate outside the container must hold three
   pointers, at the `tk_offsets` indices, that agree on one base. A search stands in only when no
   getter names any address and Route 1 has a base. It looks in the
   [data window](../../reference/glossary.md#data-window) for the three pointers that this base
   predicts.
3. **Route 3, exact identities.** Pakunoda reads the container once at the agreed base. It checks
   every identity that BTF has the fields for. The first four are an even `seq` (a), cache-line
   alignment (b), `offs_real == -wall_to_monotonic` (c) and `offs_tai == offs_real + tai_offset × 10⁹`
   (d). Next come `tkr_mono.base` (e) and `ktime_sec` (f) from `xtime_sec` and `wall_to_monotonic`,
   and the shared clock, mask, shift and `cycle_last` of both readers (g). Then come
   `xtime_interval` (h) and `raw_interval` (i) as `cycle_interval` times `mult`, and a non-negative
   `offs_boot` (j). Last, `tkr_mono.clock` must name a clocksource with a printable name and the
   same mask, whose `read` callback lies in the image or in module space (k).
4. **Publish.** Pakunoda publishes the name only when Route 1 has at least two votes, Route 2 names the
   same base, and Route 3 holds there. On 6.17 and later the published name is
   `timekeeper_data`, at `B - TIMEKEEPER_CORE * sizeof(struct tk_data)`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(BTF timekeeper layout) --> R1(Route 1: getters vote for B)
    A --> R2(Route 2: offsets triple pins B)
    R1 --> C{one base B?}
    R2 --> C
    C -->|yes| R3(Route 3: identities at B)
    R3 -->|all hold| Q{2+ votes, offsets?}
    Q -->|yes| P[published]
    A -->|no symbol table, or no layout| X[withheld or refused]
    C -->|conflict, or none| X
    R3 -->|a failure| X
    Q -->|no: withheld| X
```

The ISF generator adds one more name. When the emitted profile has `timekeeper_data`,
`struct tk_data` and the `timekeeper_ids` enum, `ISFGenerator._prove_tk_core_alias` emits a
`tk_core` symbol at `timekeeper_data + TIMEKEEPER_CORE * sizeof(struct tk_data)`.
`linux.boottime` then finds the name it tests for. The alias reads only facts the profile itself
states, and it is skipped when `tk_core` is already present.

## Details

The steps below follow the chart. Every address is a runtime address; the adoption step
[de-shifts](../../reference/glossary.md#de-shift) the published one. Instruction decoding is
explained in the note above. The constants link to their rows in
[Thresholds](../../reference/thresholds.md).

![The tk_core container at base B with its fields; getters on the left load fields at fixed offsets from B, one vote per getter; the offsets array on the right points at offs_real, offs_boot and offs_tai; shadow_timekeeper has the same struct timekeeper, but no getter loads it and the offsets array does not point at it; the identities a to k and the publish and withhold rule below](../../assets/diagrams/timekeeping-three-routes.svg)

### The layout from BTF

**What is read.** BTF only. The container is
[`struct tk_data`](https://elixir.bootlin.com/linux/v6.13/source/kernel/time/timekeeping.c#L49) from
6.13. Before that it has no name, so Pakunoda takes the one struct whose members are exactly `seq`
and `timekeeper`, as at v6.12
([`seq`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L51),
[`tk_core`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L53)). The
sequence word is `seq.seqcount.sequence` (a `seqcount_raw_spinlock_t`, v5.9 on) or
`seq.sequence` (a plain
[`seqcount_t`](https://elixir.bootlin.com/linux/v5.8/source/kernel/time/timekeeping.c#L47) before).
Pakunoda looks up the `struct timekeeper` fields by their current and older spellings:
[`tkr`](https://elixir.bootlin.com/linux/v4.0/source/include/linux/timekeeper_internal.h#L79) became
[`tkr_mono`](https://elixir.bootlin.com/linux/v4.1/source/include/linux/timekeeper_internal.h#L79) and
[`base_mono`](https://elixir.bootlin.com/linux/v4.0/source/include/linux/timekeeper_internal.h#L38)
became [`base`](https://elixir.bootlin.com/linux/v4.1/source/include/linux/timekeeper_internal.h#L38)
in the same release, v4.1. Also read: `struct clocksource`'s `name`, `read` and `mask`, `enum tk_offsets`, and
from 6.17 `enum timekeeper_ids` for `TIMEKEEPER_CORE`.

**The check**
([`TimekeeperLayout.from_btf`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/timekeeping.py#L278),
[`_find_container`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/timekeeping.py#L318)).
The group is refused with `TIMEKEEPING_NO_LAYOUT_WARNING` when BTF has neither `tk_data` nor one
`{seq, timekeeper}` struct, or has more than one such struct. It is also refused when the
container lacks a `timekeeper` member or a sequence word, or has none of the fields the routes
read. Pakunoda also flattens the container into leaves: every scalar and pointer, with its offset
and size. It descends through nested structs, unions and arrays, at most
[`_MAX_FLATTEN_DEPTH`](../../reference/thresholds.md#timekeeping-flatten-depth) (16) levels deep.
Route 1's veto uses the leaves.

**Why this value.** 16 is a recursion bound on untrusted BTF, not calibrated. Too small would drop
leaves of a deeply nested timekeeper, so a legal load could be vetoed; too large lets malicious BTF
recurse longer.

**Pinned by.**
[`TestLayoutFromBtf`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_timekeeping.py#L390)
and
[`TestFlattenLeaves`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_timekeeping.py#L447).

### Route 1: getters vote for a base

**What is read.** The bodies of six exported getters, by name from the symbol table, up to
[`_FUNCTION_READ_LIMIT`](../../reference/thresholds.md#function-read-limit) (512) bytes each
([`GETTER_RECIPES`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/timekeeping.py#L424)):

| Getter (v6.12) | Fields it must load |
|---|---|
| [`ktime_get_real_seconds`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L1022) | `xtime_sec` |
| [`ktime_get_seconds`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L1003) | `ktime_sec` |
| [`getboottime64`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L2375) | `offs_real`, `offs_boot` |
| [`ktime_get`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L838) | `tkr_mono.base`, `seq` |
| [`ktime_get_raw`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L945) | `tkr_raw.base`, `seq` |
| [`ktime_get_with_offset`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L881) | `tkr_mono.base`, `seq` |

Without any symbol table, the group is refused with `TIMEKEEPING_NO_SYMBOLS_WARNING`. A table
that does not name the getters gives no votes and no `offsets[]` candidates, so the group is
refused with `TIMEKEEPING_REFUSED_WARNING`.

**The check**
([`_recipe_base`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/timekeeping.py#L475)).
A getter abstains when BTF lacks one of its fields, the table does not name it, or its decode is
incomplete. For each field,
every load of exactly the field's BTF width gives a base candidate, load target minus field offset.
The candidates common to all fields must be exactly one `B`
([`_common_bases`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/timekeeping.py#L505)).
Then comes the veto
([`_veto`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/timekeeping.py#L524)):
any store into `[B, B + sizeof container)` drops the getter. So does a load there that does not
lie wholly inside one leaf (padding, or a load straddling two fields). Votes for two different
bases refuse the group (*"getters disagree: …"*).

**Why these getters, and why `seq` for the last three.** The first three are straight-line reads of
fixed fields. The last three run the
[`read_seqcount_begin`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L848)
retry loop. A linear decode that stops at the loop's jump still reports itself complete. A
truncated `ktime_get_with_offset` then shows only its `offsets[]` load, which alone can fit
`tkr_mono.base` at a wrong base. Requiring the sequence word makes such a body abstain.

**Why two votes.** [`_ROUTE_ONE_QUORUM`](../../reference/thresholds.md#timekeeping-route-one-quorum)
(2) is a heuristic, not calibrated. With 1, a single decoded body would decide the base alone; with
more, a kernel that inlines most getters would never publish.

**Worked example** (illustrative addresses; the offsets are those of v6.12 on x86_64 without
`CONFIG_LOCKDEP` or `CONFIG_PREEMPT_RT`). `ktime_get_real_seconds` loads 8 bytes from
`0xffffffff83a1c0b8`. BTF puts `xtime_sec` at `+0x78`, so its vote is `0xffffffff83a1c040`.
`getboottime64` loads 8 bytes from `0xffffffff83a1c0d8` and `0xffffffff83a1c0e0`; with `offs_real`
at `+0x98` and `offs_boot` at `+0xa0` both give the same `B`. Two votes.

**Pinned by.**
[`TestRecipeVeto`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_timekeeping.py#L614)
and the real x86_64 getters in
[`TestGoldenX86`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_timekeeping.py#L821).

### Route 2: the `offsets[]` triple

**What is read.** The bodies of
[`ktime_get_with_offset`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L881),
[`ktime_get_coarse_with_offset`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L902)
and [`ktime_mono_to_any`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L927),
which index the static array
[`offsets`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L875). Its
initialiser holds [`TK_OFFS_REAL`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L876)
→ `&tk_core.timekeeper.offs_real`,
[`TK_OFFS_BOOT`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L877) →
`offs_boot` and [`TK_OFFS_TAI`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L878)
→ `offs_tai`, indexed by
[`enum tk_offsets`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/timekeeping.h#L61).

**The check**
([`run_route_two`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/timekeeping.py#L564)).
BTF must give all three `tk_offsets` constants. Every address that the bodies load or build is a
candidate. x86 indexes the array with one load whose displacement is the array; arm64 builds the
address with `adrp`+`add`. For each candidate, Pakunoda reads the three pointers at its
`tk_offsets` indices. Each pointer minus its field offset must give one and the same base
([`_base_from_triple`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/timekeeping.py#L608)).
A candidate that lies inside the container at that base does not count. Exactly one candidate must
hold the triple
([`_check_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/timekeeping.py#L589)).

When no getter names any address at all, and Route 1 has a base, the needle stands in
([`_needle`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/timekeeping.py#L623)).
It packs the three pointers that Route 1's base predicts, in index order, and searches the
[data window](../../reference/glossary.md#data-window) for them at pointer alignment. Exactly one
hit confirms that base. A getter that names addresses none of which holds the triple is evidence
against, so the needle never runs then.

**Why this is independent.** `offsets[]` is written by the linker and relocated with KASLR, so it
depends on no instruction. The needle can only confirm Route 1's own base, never find a new one,
and its window is read only when the needle runs.

**Pinned by.**
[`TestRouteNegatives`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_timekeeping.py#L543)
(a wrong triple, offsets naming another base, offsets alone, the needle with one hit and with two)
and
[`test_route_two_offsets_triple_pins_the_same_base`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_timekeeping.py#L998).

### Route 3: identities at `B`

**What is read.** The whole container at the agreed `B`, once
([`run_route_three`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/timekeeping.py#L825)),
and for identity k the clocksource `tkr_mono.clock` points at. First the routes must agree
([`_agreed_base`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/timekeeping.py#L968)):
getters in conflict, or getters and `offsets[]` naming different bases, or no base at all, refuse.

**The check.** Each identity runs only when BTF has its fields; the first failure refuses with its
letter.

| | Identity | Kernel source |
|---|---|---|
| a | `seq` is even | a writer increments the count before and after an update ([`sequence`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/seqlock.h#L408)), so odd means a write in progress |
| b | `B` is a multiple of 64 | `tk_core` is [`____cacheline_aligned`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cache.h#L67); the x86_64 and arm64 cache line is 64 or 128 bytes, and 128 is a multiple of 64 |
| c | `offs_real == -(wtm.tv_sec × 10⁹ + wtm.tv_nsec)`, `0 ≤ wtm.tv_nsec < 10⁹` | [`tk_set_wall_to_mono`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L151) sets [`offs_real`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L164) |
| d | `offs_tai == offs_real + tai_offset × 10⁹` | [`offs_tai`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L165) |
| e | `tkr_mono.base == (xtime_sec + wtm.tv_sec) × 10⁹ + (u32)wtm.tv_nsec` | [`tk_update_ktime_data`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L723), [`base`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L737) |
| f | `ktime_sec` is those seconds plus the carry of `wtm.tv_nsec + (xtime_nsec >> shift)` | [`ktime_sec`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L747) |
| g | `tkr_mono` and `tkr_raw` share `clock`, `mask`, `shift`, `cycle_last` | both readers are set from one clocksource |
| h | `xtime_interval == cycle_interval × tkr_mono.mult` | [`xtime_interval`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L329) |
| i | `raw_interval == cycle_interval × tkr_raw.mult`, only when `raw_interval` is 8 bytes | [`raw_interval`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L331); before v4.12 [`raw_interval`](https://elixir.bootlin.com/linux/v4.11/source/include/linux/timekeeper_internal.h#L103) was a u32 holding the product shifted right by `shift` |
| j | `offs_boot ≥ 0` | [`offs_boot`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L170) only grows by suspend time |
| k | the clocksource has a printable `name` whose NUL falls within [64](../../reference/thresholds.md#clocksource-name-max) bytes, a `read` callback in the image or module space, and `mask == tkr_mono.mask` | [`clocksource.name`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/clocksource.h#L112), [`read`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/clocksource.h#L101) |

Pakunoda compares products modulo 2⁶⁴. It deliberately does not compare `mult` and `shift` with
the clocksource, because the kernel can update the clocksource's frequency after the timekeeper
copied them. `xtime_sec` as
a date is only a note: boards without an RTC boot in 1970.

**Why these values.** Each identity is an exact relation the kernel's own writers maintain, so no
tolerance is involved. The 64-byte floor
([`cacheline_alignment_floor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L334))
divides every cache-line size these architectures use. The 64-byte bound also caps the name: a
name with no NUL in its first 64 bytes fails k. Real names are short (`arch_sys_counter` is 16
characters).

**Pinned by.**
[`TestIdentities`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_timekeeping.py#L710)
(each identity flipped, odd `seq`, misalignment, the clocksource checks, the u32 `raw_interval`).

### Published or withheld, and which name

**The check**
([`_classify`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/timekeeping.py#L978)).
Pakunoda publishes the name only when Route 1 has at least two votes and Route 2 names the same
`B`. A base that passed every identity with only one route, or with one getter vote, is
[withheld](../../reference/glossary.md#withheld) with `TIMEKEEPING_WITHHELD_WARNING`: real
evidence, but not a recovery. The name is `tk_core` at `B`,
or from 6.17, when BTF has `enum timekeeper_ids`, `timekeeper_data` at
`B - TIMEKEEPER_CORE × sizeof(struct tk_data)`
([`symbol_address`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/timekeeping.py#L273)).

**Why the copies lose.** [`shadow_timekeeper`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L57)
is a byte copy of the timekeeper
([`memcpy`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L779)), and the
fast-path `tk_fast` objects repeat the reader layout. No getter loads them and `offsets[]` does not
point at them, so they never collect votes.

**Pinned by.**
[`TestPublication`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_timekeeping.py#L478)
and
[`TestDecoys`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_timekeeping.py#L522).

### The post-merge tier and the ISF alias

**The [post-merge tier](../../reference/glossary.md#post-merge-tier).** The tier needs BTF, or
the research table under `--research`. It runs when the merged table
still names neither `tk_core` nor `timekeeper_data` and the symbol synthesis did not run (no
[`synthesized_symbols`](../../reference/glossary.md#synthesized-symbols) record). It runs the
same three routes
([`recover_timekeeping_symbols`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/timekeeping.py#L177))
through a reader anchored at the table's `swapper_pg_dir`. The routes use the merged table's
getters and a data window built from that table. It decides exactly as the synthesis step does.

**The ISF alias.** On 6.17 and later Volatility's `linux.boottime` still looks up `tk_core`, which
is a macro there. `ISFGenerator._prove_tk_core_alias`
([`isf_generator.py#L699`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L699))
emits `tk_core` at `timekeeper_data + TIMEKEEPER_CORE × sizeof(struct tk_data)`, typed
`struct tk_data`. It does so only when the emitted profile itself holds three facts: the
`timekeeper_data` symbol, a positive `tk_data` size, and the `TIMEKEEPER_CORE` constant of
`enum timekeeper_ids`. A profile that already has `tk_core` is left alone.

**Pinned by.**
[`TestPostMergeTier`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_timekeeping_wiring.py#L380)
and
[`test_isf_symbol_aliases.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_isf_symbol_aliases.py#L150).

## Why the answer is unique

The copies of the layout look alike, but code and linker data point at only one of them. The
getters read `tk_core`, never `shadow_timekeeper`, and a getter votes only when every field it
reads lands at one base with the right width. `offsets[]` is written at link time and relocated
by KASLR, so it is independent of the instruction stream. Requiring both routes to name one base
means a decoder mistake and a lookalike in data would have to agree by accident. The identities
then test the values, not the shape. An odd `seq`, a broken relation between fields, or a
clocksource without a name or an executable `read` refuses the candidate.

### When it declines

- `TIMEKEEPING_NO_SYMBOLS_WARNING`: there is no symbol table, so no getter can be read.
- `TIMEKEEPING_NO_LAYOUT_WARNING`: BTF gives no layout, for example no `struct tk_data` and no
  single struct with exactly `{seq, timekeeper}`, or none of the fields the routes read.
- `TIMEKEEPING_REFUSED_WARNING`: the getters disagree, the getters and `offsets[]` name
  different bases, or neither route names a base. The container can also be unreadable, or an
  identity can fail; the reason names it, for example "a: seq ... is odd (write in progress)".
- `TIMEKEEPING_WITHHELD_WARNING`: a base passed every identity, but it has fewer than two getter
  votes or no `offsets[]` confirmation. The name is withheld, not merely absent.
- `TIMEKEEPING_NO_ANCHOR` (post-merge tier only): no `init_task` anchor could be computed. The
  tier records this as the `refusal` in its `timekeeping_objects_provenance` metadata.

See [Kernel regimes](../../how-it-works/regimes.md) and the [symbol index](index.md).

## Source and tests

- [`symbol_synthesis/timekeeping.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/timekeeping.py)
- [`recovery/timekeeping.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/timekeeping.py)
- [`generators/isf_generator.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py) (the `tk_core` alias)
- [`arch/decode_x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_x86_64.py),
  [`arch/decode_aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_aarch64.py)
- Tests: [`recovery/test_timekeeping.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_timekeeping.py),
  [`test_timekeeping_wiring.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_timekeeping_wiring.py),
  [`generators/test_isf_symbol_aliases.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_isf_symbol_aliases.py)
