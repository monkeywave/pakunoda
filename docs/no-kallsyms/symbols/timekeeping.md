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

Linux keeps the state used by its time getters in the core timekeeper, `tk_core`. Volatility's
`linux.boottime` looks up this name (`core/vol3_contract.py`). From v6.17, `tk_core` is a macro
that selects one element of the `timekeeper_data` array.

## At a glance

| | |
|---|---|
| Kernel object | In v6.12, [`tk_core`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L53) is a static object of an anonymous structure type with two members, `seqcount_raw_spinlock_t seq` and `struct timekeeper timekeeper`. |
| Used when | The symbol table contains neither `tk_core` nor `timekeeper_data`, as can occur with `KALLSYMS_ALL=n` or `KALLSYMS=n`. The kernel exports the getters, so their names can still be available. BTF supplies the layout. |
| Architectures | x86_64 and aarch64. The first two routes use instruction decoders, which Pakunoda provides for these architectures. |
| Kernel versions | Any kernel whose BTF describes `struct tk_data` (from v6.13) or a unique structure with just the members `seq` and `timekeeper`. Pakunoda also recognises `tkr` and `base_mono`, the names used before v4.1. |
| Pakunoda function | `recovery.timekeeping.recover_timekeeper`, run by `symbol_synthesis.timekeeping.TimekeepingStep` or, after the merge, by `recover_timekeeping_symbols` |

## What it is in the kernel

In v6.12,
[`tk_core`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L53) is a
file-local static object aligned to a cache line. Its anonymous structure contains a sequence
counter, `seq`, followed by a
[`struct timekeeper`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/timekeeper_internal.h#L92).
Linux v6.13 introduced
[`struct tk_data`](https://elixir.bootlin.com/linux/v6.13/source/kernel/time/timekeeping.c#L49)
and used it to declare
[`tk_core`](https://elixir.bootlin.com/linux/v6.13/source/kernel/time/timekeeping.c#L56). The
new type also contains
[`shadow_timekeeper`](https://elixir.bootlin.com/linux/v6.13/source/kernel/time/timekeeping.c#L52)
and a lock.

From v6.17, the kernel declares a static array,
[`timekeeper_data`](https://elixir.bootlin.com/linux/v6.17/source/kernel/time/timekeeping.c#L59),
and defines
[`tk_core`](https://elixir.bootlin.com/linux/v6.17/source/kernel/time/timekeeping.c#L62) as a
macro for the element at index
[`TIMEKEEPER_CORE`](https://elixir.bootlin.com/linux/v6.17/source/include/linux/timekeeper_internal.h#L22).
As a macro has no symbol of its own, a complete kallsyms table now lists `timekeeper_data`.

Within `struct timekeeper`, Pakunoda reads the seconds fields
[`xtime_sec`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/timekeeper_internal.h#L95)
and
[`ktime_sec`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/timekeeper_internal.h#L96),
the time offsets
[`wall_to_monotonic`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/timekeeper_internal.h#L97),
[`offs_real`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/timekeeper_internal.h#L98),
[`offs_boot`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/timekeeper_internal.h#L99),
[`offs_tai`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/timekeeper_internal.h#L100)
and
[`tai_offset`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/timekeeper_internal.h#L101),
and the two clock readers
[`tkr_mono`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/timekeeper_internal.h#L93)
and
[`tkr_raw`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/timekeeper_internal.h#L94).
Each reader is a
[`struct tk_read_base`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/timekeeper_internal.h#L34)
whose
[`clock`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/timekeeper_internal.h#L35)
member points to the clocksource.

Three properties of the kernel allow us to identify the core timekeeper.

- The exported getters access specific fields. For example,
  [`ktime_get_real_seconds`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L1022)
  reads `xtime_sec` and
  [`ktime_get_seconds`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L1003)
  reads `ktime_sec`. The function
  [`getboottime64`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L2375)
  uses both `offs_real` and `offs_boot`.
- The static array
  [`offsets`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L875)
  contains pointers to `tk_core.timekeeper.offs_real`, `offs_boot` and `offs_tai` at the indices
  given by
  [`enum tk_offsets`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/timekeeping.h#L61).
  The linker writes these pointers independently of the instructions that use them.
- Updates preserve exact relationships between the fields. The function
  [`tk_set_wall_to_mono`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L151)
  sets `offs_real` to the negative of `wall_to_monotonic`, while
  [`tk_update_ktime_data`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L723)
  derives `tkr_mono.base` and `ktime_sec` from `xtime_sec` and `wall_to_monotonic`.

The kernel maintains a copy of the timekeeper in
[`shadow_timekeeper`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L57).
From v6.17, `timekeeper_data` can also contain auxiliary timekeepers if
`CONFIG_POSIX_AUX_CLOCKS` is enabled
([`TIMEKEEPER_AUX_FIRST`](https://elixir.bootlin.com/linux/v6.17/source/include/linux/timekeeper_internal.h#L24)).
A scan for the structure alone cannot distinguish these objects.

## How Pakunoda finds it

!!! note "What decoding a function means here"
    Pakunoda reads the machine code from the image and decodes one instruction at a time without
    executing it. For each data reference, the decoder records the address, the kind of access
    and the width where known. An instruction can load a value, store one or simply compute an
    address. Examples of the last case are `lea` and `mov r64, imm32` on x86 and `adrp` followed
    by `add` on arm64. See
    [`arch/decode_x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_x86_64.py)
    and
    [`arch/decode_aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_aarch64.py).
    If the decoder cannot complete its analysis, the getter
    [nominates](../../reference/glossary.md#nomination) no address.

During synthesis, this step runs when both names are missing or when the user specifies
`--force-recovery synthesis`
([`_Gaps.timekeeping`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/phases.py#L207)).
The method `TimekeeperLayout.from_btf` obtains the offsets from BTF. All three routes use
addresses in the [live frame](../../reference/glossary.md#link-frame).

1. **Route 1. Derive a base from the getters.** Pakunoda decodes up to six exported getters
   (`GETTER_RECIPES`). For `ktime_get_real_seconds`, `ktime_get_seconds` and `getboottime64`,
   the required loads refer directly to time fields. For `ktime_get`, `ktime_get_raw` and
   `ktime_get_with_offset`, the decoder must also identify a load of `seq`. A getter votes for a
   base `B` only if all required loads have the field widths given by BTF and identify the same
   unique base. A store into the container or a load there that does not fit within one field
   invalidates the vote. One vote supplies a candidate. Conflicting votes rule out recovery.
2. **Route 2. Locate the `offsets[]` array.** The functions `ktime_get_with_offset`,
   `ktime_get_coarse_with_offset` and `ktime_mono_to_any` index this array. Each address that
   they load from or compute is a candidate. Exactly one candidate outside the container must
   hold three pointers at the `tk_offsets` indices that identify the same base. If the functions
   supply no address and Route 1 gives a base, Pakunoda searches the
   [data window](../../reference/glossary.md#data-window) for the three pointers expected at
   that base.
3. **Route 3. Check the values at `B`.** Pakunoda reads the container once. It checks for an
   even `seq` and cache-line alignment (a and b). Where BTF supplies the necessary fields, it
   then checks the offsets and time values (c to f), compares the two clock readers (g) and
   verifies the intervals (h and i). The final checks concern the suspend time (j) and the
   clocksource (k). The table for Route 3 gives the exact conditions.
4. **Publish the symbol.** At least two getters must agree on `B`, Route 2 must confirm it and
   all applicable checks in Route 3 must pass. For the array introduced in v6.17, Pakunoda
   publishes `timekeeper_data` at `B - TIMEKEEPER_CORE * sizeof(struct tk_data)`.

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

The ISF generator can add `tk_core` as an alias. If the profile supplies the address of
`timekeeper_data`, the size of `struct tk_data` and the index `TIMEKEEPER_CORE` from
`timekeeper_ids`, `ISFGenerator._prove_tk_core_alias` can derive the address as
`timekeeper_data + TIMEKEEPER_CORE * sizeof(struct tk_data)`. This gives `linux.boottime` the
name it expects. An existing `tk_core` entry remains unchanged.

## Details

The following sections use runtime addresses. When Pakunoda adopts a symbol, it
[de-shifts](../../reference/glossary.md#de-shift) the address. Each constant links to its entry
in [Thresholds](../../reference/thresholds.md).

![Getters load fields at known offsets from base B, with one vote per getter. The offsets array points to offs_real, offs_boot and offs_tai at the same base. Neither source selects shadow_timekeeper. Checks a to k and the number of votes determine whether Pakunoda publishes the symbol.](../../assets/diagrams/timekeeping-three-routes.svg)

### The layout from BTF

**What is read.** This step needs only BTF. From v6.13, the container is a
[`struct tk_data`](https://elixir.bootlin.com/linux/v6.13/source/kernel/time/timekeeping.c#L49).
In earlier releases, it is an anonymous structure containing only `seq` and `timekeeper` (see
[`seq`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L51) and
[`tk_core`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L53) in
v6.12).

From v5.9, `seq` has type `seqcount_raw_spinlock_t` and the sequence word is
`seq.seqcount.sequence`. With the earlier
[`seqcount_t`](https://elixir.bootlin.com/linux/v5.8/source/kernel/time/timekeeping.c#L47), the
path is `seq.sequence`. In `struct timekeeper`, the lookup accepts both current and earlier
names. Linux v4.1 renamed
[`tkr`](https://elixir.bootlin.com/linux/v4.0/source/include/linux/timekeeper_internal.h#L79) to
[`tkr_mono`](https://elixir.bootlin.com/linux/v4.1/source/include/linux/timekeeper_internal.h#L79)
and
[`base_mono`](https://elixir.bootlin.com/linux/v4.0/source/include/linux/timekeeper_internal.h#L38)
to
[`base`](https://elixir.bootlin.com/linux/v4.1/source/include/linux/timekeeper_internal.h#L38).

Pakunoda also looks up `name`, `read` and `mask` in `struct clocksource`, the indices in
`enum tk_offsets` and, from v6.17, `TIMEKEEPER_CORE` in `enum timekeeper_ids`.

**The check.** The method
[`TimekeeperLayout.from_btf`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/timekeeping.py#L278)
calls
[`_find_container`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/timekeeping.py#L318)
to find `tk_data`. If this type is absent, exactly one structure must contain just the two
members `seq` and `timekeeper`. The layout must also include the `timekeeper` member, a sequence
word and at least one of the timekeeper fields that the routes use. If any requirement fails,
Pakunoda reports `TIMEKEEPING_NO_LAYOUT_WARNING`.

For Route 1, Pakunoda records the offset and size of each scalar or pointer in the container. To
obtain these leaves, it descends through nested structures, unions and arrays to a depth of 16
([`_MAX_FLATTEN_DEPTH`](../../reference/thresholds.md#timekeeping-flatten-depth)).

**Why this value.** The depth limit of 16 is an uncalibrated heuristic for processing untrusted
BTF. A lower limit can omit fields in deeply nested structures and thus exclude a valid load. A
higher limit allows malicious input to cause deeper recursion.

**Pinned by.**
[`TestLayoutFromBtf`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_timekeeping.py#L390)
and
[`TestFlattenLeaves`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_timekeeping.py#L447).

### Route 1: getters vote for a base

**What is read.** Pakunoda looks up six exported getters in the symbol table and reads up to 512
bytes of each function
([`_FUNCTION_READ_LIMIT`](../../reference/thresholds.md#function-read-limit)). The table shows
the loads that
[`GETTER_RECIPES`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/timekeeping.py#L424)
requires.

| Getter (v6.12) | Fields it must load |
|---|---|
| [`ktime_get_real_seconds`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L1022) | `xtime_sec` |
| [`ktime_get_seconds`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L1003) | `ktime_sec` |
| [`getboottime64`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L2375) | `offs_real`, `offs_boot` |
| [`ktime_get`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L838) | `tkr_mono.base`, `seq` |
| [`ktime_get_raw`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L945) | `tkr_raw.base`, `seq` |
| [`ktime_get_with_offset`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L881) | `tkr_mono.base`, `seq` |

Without a symbol table, Pakunoda reports `TIMEKEEPING_NO_SYMBOLS_WARNING` for both names. A
table can also be present but lack all the relevant getters. In this case, neither a getter vote
nor a candidate for `offsets[]` is available, and recovery with a valid layout ends with
`TIMEKEEPING_REFUSED_WARNING`.

**The check.** A getter contributes no vote if BTF lacks a required field, the symbol table
omits the function or the decoder reports an incomplete body
([`_recipe_base`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/timekeeping.py#L475)).
For each required field, Pakunoda considers only loads of exactly the width specified by BTF.
Subtracting the field offset from each load address gives a set of possible bases. Exactly one
address `B` must be common to all these sets
([`_common_bases`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/timekeeping.py#L505)).

The final check,
[`_veto`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/timekeeping.py#L524),
examines accesses that start in `[B, B + sizeof container)`. Any store disqualifies the getter.
A load must have a known width and fit entirely within one leaf. Thus, a load from padding or
across two adjacent fields invalidates the vote. If two getters vote for different addresses,
Pakunoda rejects the result (*"getters disagree: …"*).

**Why these getters require different checks.** On the supported 64-bit architectures, the first
three getters read fixed fields directly. The other three use a retry loop with
[`read_seqcount_begin`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L848).
A linear decoder can stop at the loop's jump and still report a complete function.

For example, the only visible load in a truncated `ktime_get_with_offset` can be the one from
`offsets[]`. Its width alone would allow us to interpret it as a load of `tkr_mono.base` at an
incorrect base. Requiring a load of `seq` as well excludes this vote.

**Why two votes.** The minimum of two getters
([`_ROUTE_ONE_QUORUM`](../../reference/thresholds.md#timekeeping-route-one-quorum)) is an
uncalibrated heuristic. With one vote, a single decoded function could determine the base for
Route 1. A higher minimum could prevent publication if the compiler inlines most of the getters.

**Worked example** (illustrative addresses). Consider the v6.12 layout on x86_64 without
`CONFIG_LOCKDEP` or `CONFIG_PREEMPT_RT`. The function `ktime_get_real_seconds` loads 8 bytes at
`0xffffffff83a1c0b8`. Subtracting the BTF offset of `xtime_sec` (`+0x78`) gives
`0xffffffff83a1c040`.

The function `getboottime64` loads 8 bytes at each of `0xffffffff83a1c0d8` and
`0xffffffff83a1c0e0`. With `offs_real` at `+0x98` and `offs_boot` at `+0xa0`, both loads yield
the same `B`. Three loads from two getters thus give two votes.

**Pinned by.**
[`TestRecipeVeto`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_timekeeping.py#L614)
and the real x86_64 getters in
[`TestGoldenX86`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_timekeeping.py#L821).

### Route 2: the `offsets[]` triple

**What is read.** Pakunoda decodes
[`ktime_get_with_offset`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L881),
[`ktime_get_coarse_with_offset`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L902)
and
[`ktime_mono_to_any`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L927).
These functions index the static array
[`offsets`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L875). Its
initialiser places pointers to `tk_core.timekeeper.offs_real`, `offs_boot` and `offs_tai` at
[`TK_OFFS_REAL`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L876),
[`TK_OFFS_BOOT`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L877)
and
[`TK_OFFS_TAI`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L878),
respectively. Their indices come from
[`enum tk_offsets`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/timekeeping.h#L61).

**The check.** The function
[`run_route_two`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/timekeeping.py#L564)
requires all three `tk_offsets` constants in BTF. It considers each address that the decoded
functions load from or compute. On x86, a single indexed load can specify the array address as
its displacement. On arm64, `adrp` and `add` can compute the same address.

At each candidate address, Pakunoda reads three pointers at the indices from `tk_offsets`.
Subtracting the corresponding field offset from each pointer must give the same base
([`_base_from_triple`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/timekeeping.py#L608)).
The address of the array must lie outside the container at that base. Exactly one candidate must
pass
([`_check_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/timekeeping.py#L589)).

If the decoded functions supply no address and Route 1 identifies a base,
[`_needle`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/timekeeping.py#L623)
calculates the expected values of the three pointers. This search requires indices 0, 1 and 2.
Pakunoda packs the pointers in index order and searches for that byte sequence at
pointer-aligned offsets in the [data window](../../reference/glossary.md#data-window). A single
match confirms the base.

Any candidate address from a getter prevents this search. If none of the candidates passes the
pointer checks, Route 2 supplies no result.

**Why this is independent.** The linker writes `offsets[]` and KASLR relocates it. The contents
of the array are independent of the instructions that access it. Pakunoda reads the data window
only for the fallback search, which can confirm the base from Route 1 but cannot supply another.

**Pinned by.** The cases in
[`TestRouteNegatives`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_timekeeping.py#L543)
include an incorrect triple, an array that identifies a different base, an array with no getter
votes and fallback searches with one or two matches. See also
[`test_route_two_offsets_triple_pins_the_same_base`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_timekeeping.py#L998).

### Route 3: identities at `B`

**What is read.** The function
[`_agreed_base`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/timekeeping.py#L968)
requires one unambiguous base. Either route can supply it. Conflicting getter votes, different
bases from the two routes or the absence of a base prevent any further checks.

Given `B`,
[`run_route_three`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/timekeeping.py#L825)
reads the complete container once. For check k, it also follows `tkr_mono.clock` to the
clocksource.

**The check.** Pakunoda always checks a and b. For the other identities, BTF must supply the
required fields and, for i, the correct field width. The first failure stops recovery, and its
letter identifies the check. In the table, `wtm` denotes `wall_to_monotonic`.

| | Identity | Kernel source |
|---|---|---|
| a | `seq` is even. | A writer increments the counter before and after each update ([`sequence`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/seqlock.h#L408)). An odd value indicates a write in progress. |
| b | `B` is a multiple of 64. | The kernel declares `tk_core` with [`____cacheline_aligned`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cache.h#L67). Both 64-byte and 128-byte cache lines on x86_64 and arm64 satisfy this alignment. |
| c | `offs_real == -(wtm.tv_sec × 10⁹ + wtm.tv_nsec)`, `0 ≤ wtm.tv_nsec < 10⁹` | [`tk_set_wall_to_mono`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L151) sets [`offs_real`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L164) |
| d | `offs_tai == offs_real + tai_offset × 10⁹` | [`offs_tai`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L165) |
| e | `tkr_mono.base == (xtime_sec + wtm.tv_sec) × 10⁹ + (u32)wtm.tv_nsec` | [`tk_update_ktime_data`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L723), [`base`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L737) |
| f | `ktime_sec` equals `xtime_sec + wtm.tv_sec` plus one second if the `u32` sum `wtm.tv_nsec + (tkr_mono.xtime_nsec >> tkr_mono.shift)` reaches 10⁹. | [`ktime_sec`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L747) |
| g | `tkr_mono` and `tkr_raw` agree on `clock`, `mask`, `shift` and `cycle_last`. | Both readers use the same clocksource. |
| h | `xtime_interval == cycle_interval × tkr_mono.mult` | [`xtime_interval`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L329) |
| i | `raw_interval == cycle_interval × tkr_raw.mult` if `raw_interval` is 8 bytes wide. | The kernel stores the product in [`raw_interval`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L331). Before v4.12, [`raw_interval`](https://elixir.bootlin.com/linux/v4.11/source/include/linux/timekeeper_internal.h#L103) was a `u32` and held the product shifted right by `shift`. |
| j | `offs_boot ≥ 0` | Time in suspend increases [`offs_boot`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L170). |
| k | The clocksource has a non-empty, printable ASCII `name` with a terminating NUL in the first [64](../../reference/thresholds.md#clocksource-name-max) bytes. Its `read` callback lies in the image or vmalloc space, and `mask == tkr_mono.mask`. | [`clocksource.name`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/clocksource.h#L112) and [`read`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/clocksource.h#L101) |

Pakunoda compares the products modulo 2⁶⁴. For f, it compares the result at the width of
`ktime_sec`. The clocksource frequency can change after the timekeeper copies `mult` and
`shift`, so the checks omit comparisons of these fields with the clocksource.

The date derived from `xtime_sec` is informational. A board without a real-time clock can start
in 1970.

**Why these values.** The checks use exact relationships that the kernel maintains when it
updates the timekeeper. No tolerance is necessary. The value of 64 bytes
([`cacheline_alignment_floor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L334))
divides the cache-line sizes used on both architectures.

Check k also requires a complete 64-byte read for the name. The NUL must occur within those
bytes. In practice, names are short. For example, `arch_sys_counter` has 16 characters. The
address of `read` must be in a range that can contain code, including module space. This check
does not inspect page permissions.

**Pinned by.** The cases in
[`TestIdentities`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_timekeeping.py#L710)
vary the identities individually. They cover an odd `seq`, a misaligned base, the clocksource
checks and the `u32` version of `raw_interval`.

### When Pakunoda publishes a symbol {#published-or-withheld-and-which-name}

**The check.** Once all applicable identities hold,
[`_classify`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/timekeeping.py#L978)
requires at least two votes from Route 1 and confirmation of the same `B` from Route 2. If only
one route identifies the base or only one getter votes, the name is
[withheld](../../reference/glossary.md#withheld) and Pakunoda reports
`TIMEKEEPING_WITHHELD_WARNING`.

The symbol is normally `tk_core` at `B`. When BTF supplies `TIMEKEEPER_CORE` in
`enum timekeeper_ids`, as it does from v6.17,
[`symbol_address`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/timekeeping.py#L273)
returns the address of the array `timekeeper_data`. Its value is
`B - TIMEKEEPER_CORE × sizeof(struct tk_data)`.

**Why the copies fail.** The kernel copies the timekeeper into
[`shadow_timekeeper`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L57)
with [`memcpy`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L779).
In addition, the `tk_fast` objects repeat the layout of the clock readers. However, the getters
used here read the core timekeeper, and the pointers in `offsets[]` refer to its fields. Neither
source identifies a copy.

**Pinned by.**
[`TestPublication`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_timekeeping.py#L478)
and
[`TestDecoys`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_timekeeping.py#L522).

### The post-merge tier and the ISF alias

**The [post-merge tier](../../reference/glossary.md#post-merge-tier).** After the merge,
Pakunoda needs BTF or the research table provided by `--research`. It checks that the merged
table still lacks both `tk_core` and `timekeeper_data` and that symbol synthesis has left no
[`synthesized_symbols`](../../reference/glossary.md#synthesized-symbols) record.

The function
[`recover_timekeeping_symbols`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/timekeeping.py#L177)
applies the same three routes and publication rules as the synthesis step. It uses the getter
addresses and the data window from the merged table. If `swapper_pg_dir` is available, it
anchors the page-table walk.

**The ISF alias.** From v6.17, `linux.boottime` still looks for `tk_core` even though the kernel
defines it as a macro. To supply this name, `ISFGenerator._prove_tk_core_alias`
([`isf_generator.py#L699`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L699))
derives the address `timekeeper_data + TIMEKEEPER_CORE × sizeof(struct tk_data)`. The generator
assigns the alias the type `struct tk_data`.

All three inputs must come from the emitted profile. The address of `timekeeper_data` and the
index `TIMEKEEPER_CORE` from `enum timekeeper_ids` must be non-negative integers. The size of
`tk_data` must be a positive integer. If `tk_core` is already present, the generator leaves it
unchanged.

**Pinned by.**
[`TestPostMergeTier`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_timekeeping_wiring.py#L380)
and
[`test_isf_symbol_aliases.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_isf_symbol_aliases.py#L150).

## Why the answer is unique

A copy of `struct timekeeper` can satisfy the same field checks as the original. To distinguish
them, Pakunoda uses two sources that identify the object by its address. The getters access the
fields of `tk_core`, and a getter votes only if all required loads have the expected widths and
identify a single base. Independently, the linker writes the three pointers in `offsets[]`,
which KASLR relocates.

A decoding error could therefore lead to publication only if the resulting base also matched the
evidence in memory. The final checks examine the values at this address. An odd `seq` or an
inconsistent field value rules out the candidate. Where check k applies, an invalid name or
`read` address also suffices to reject it.

### When it declines

- `TIMEKEEPING_NO_SYMBOLS_WARNING` means that no symbol table is available to locate the
  getters.
- `TIMEKEEPING_NO_LAYOUT_WARNING` indicates that BTF cannot supply the layout. For example,
  `struct tk_data` can be absent with no unique structure containing just `{seq, timekeeper}`,
  or the timekeeper can lack all the fields that the routes use.
- `TIMEKEEPING_REFUSED_WARNING` identifies a conflict among getters, a disagreement with
  `offsets[]` or the absence of a base. The same warning covers an unreadable container and a
  failed identity. In the latter case, the reason identifies the check, for example "a: seq ...
  is odd (write in progress)".
- `TIMEKEEPING_WITHHELD_WARNING` means that the base passed all applicable identities but lacked
  either two getter votes or confirmation from `offsets[]`. Pakunoda explicitly withholds the
  symbol.
- `TIMEKEEPING_NO_ANCHOR` applies only after the merge. If Pakunoda cannot determine the
  `init_task` anchor, it stores the reason in the `refusal` field of
  `timekeeping_objects_provenance`.

See [Kernel regimes](../../how-it-works/regimes.md) for the conditions under which recovery
runs. The [symbol index](index.md) lists the other symbols.

## Source and tests

- [`symbol_synthesis/timekeeping.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/timekeeping.py)
- [`recovery/timekeeping.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/timekeeping.py)
- [`generators/isf_generator.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py) (the `tk_core` alias)
- [`arch/decode_x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_x86_64.py),
  [`arch/decode_aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_aarch64.py)
- Tests: [`recovery/test_timekeeping.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_timekeeping.py),
  [`test_timekeeping_wiring.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_timekeeping_wiring.py),
  [`generators/test_isf_symbol_aliases.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_isf_symbol_aliases.py)
