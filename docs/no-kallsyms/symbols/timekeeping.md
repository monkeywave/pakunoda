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
| Used when | the symbol table names neither `tk_core` nor `timekeeper_data`: `KALLSYMS_ALL=n`, or `KALLSYMS=n` (the getters are exported, so they still have names). BTF is required for the layout. |
| Architectures | x86_64 and aarch64. Two of the three routes decode code, and only these two architectures have a decoder. |
| Kernel versions | Any kernel whose BTF has the container: `struct tk_data` (6.13 and later) or the one anonymous struct with exactly the members `seq` and `timekeeper`. Older field spellings are accepted: `tkr` (before v4.0) and `base_mono` (before v4.10). |
| Pakunoda function | `recovery.timekeeping.recover_timekeeper`, run by `symbol_synthesis.timekeeping.TimekeepingStep` or, after the merge, by `recover_timekeeping_symbols` |

## What it is in the kernel

At v6.12, [`tk_core`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/timekeeping.c#L53)
is a cache-line-aligned, file-static object. Its type has no name: a sequence counter `seq`
followed by a
[`struct timekeeper`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/timekeeper_internal.h#L92).
The kernel names the type in 6.13, as
[`struct tk_data`](https://elixir.bootlin.com/linux/v6.13/source/kernel/time/timekeeping.c#L49),
and declares [`tk_core`](https://elixir.bootlin.com/linux/v6.13/source/kernel/time/timekeeping.c#L56)
with it. From 6.17 the static is the array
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
and [`tkr_raw`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/timekeeper_internal.h#L94),
each a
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
is a copy of the timekeeper, and later kernels add auxiliary timekeepers. A structure scan alone
cannot tell the copies apart.

## How Pakunoda finds it

!!! note "What decoding a function means here"
    Pakunoda reads a function's machine code out of the image and walks it one instruction at a
    time. It does not run the code. For each instruction it records the data address the
    instruction touches and how: a load, a store, or an address that is only built (x86 `lea`,
    arm64 `adrp`+`add`), with the access width. The decoders are
    [`arch/decode_x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_x86_64.py)
    and
    [`arch/decode_aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_aarch64.py).
    A decode that does not reach the function's end nominates nothing.

The step runs only when the table holds neither name. Every offset comes from BTF
(`TimekeeperLayout.from_btf`). All three routes work in the runtime frame.

1. **Route 1, field-semantic getters.** Six exported getters are decoded
   (`GETTER_RECIPES`): `ktime_get_real_seconds`, `ktime_get_seconds` and `getboottime64`, plus
   `ktime_get`, `ktime_get_raw` and `ktime_get_with_offset`, which must also load `seq`. A getter
   votes for a base `B` only when every field it should read is a load of exactly that field's BTF
   width at `B`. It is vetoed if it stores into the container, or loads anything that is not
   inside one field. Two or more votes for one base answer; votes for two bases refuse.
2. **Route 2, the `offsets[]` relocation.** `ktime_get_with_offset`,
   `ktime_get_coarse_with_offset` and `ktime_mono_to_any` index `offsets[]`. Every address they
   load or build is a candidate. Exactly one candidate may hold three pointers, at the
   `tk_offsets` indices, that agree on one base. Only when no getter names any address does a
   search of the data window for the expected three pointers stand in.
3. **Route 3, exact identities.** Pakunoda reads the container once at the agreed base and checks
   every identity BTF has the fields for: an even `seq` (a), cache-line alignment (b),
   `offs_real == -wall_to_monotonic` (c), `offs_tai == offs_real + tai_offset` (d), `tkr_mono.base`
   (e) and `ktime_sec` (f) from `xtime_sec` and `wall_to_monotonic`, shared clock, mask, shift and
   `cycle_last` in both readers (g), `xtime_interval` (h) and `raw_interval` (i) as
   `cycle_interval` times `mult`, a non-negative `offs_boot` (j), and `tkr_mono.clock` naming a
   clocksource with a printable name, a `read` callback in text and the same mask (k).
4. **Publish.** The name is published only when Route 1 has at least two votes, Route 2 names the
   same base, and Route 3 holds there. On 6.17 and later the published name is
   `timekeeper_data`, at `B - TIMEKEEPER_CORE * sizeof(struct tk_data)`.

```mermaid
flowchart TD
    A{table names tk_core or timekeeper_data?} -->|yes| S[step skipped]
    A -->|no| L{BTF gives the layout?}
    L -->|no| X[refused]
    L -->|yes| R1[Route 1: getters vote for B]
    L --> R2[Route 2: offsets triple pins B]
    R1 --> G{one B, no conflict?}
    R2 --> G
    G -->|no| X
    G -->|yes| R3{Route 3 identities hold at B?}
    R3 -->|no| X
    R3 -->|yes| Q{2+ votes and offsets agree?}
    Q -->|yes| P[published]
    Q -->|no| W[withheld]
```

The ISF generator adds one more name. When the emitted profile has `timekeeper_data`,
`struct tk_data` and the `timekeeper_ids` enum, `ISFGenerator._prove_tk_core_alias` emits a
`tk_core` symbol at `timekeeper_data + TIMEKEEPER_CORE * sizeof(struct tk_data)`, so
`linux.boottime` finds the name it tests for. The alias reads only facts the profile itself
states, and it is skipped when `tk_core` is already present.

## Why the answer is unique

The copies of the layout look alike, but code and linker data point at only one of them. The
getters read `tk_core`, never `shadow_timekeeper`, and a getter votes only when every field it
reads lands at one base with the right width. `offsets[]` is written at link time and relocated
by KASLR, so it is independent of the instruction stream. Requiring both routes to name one base
means a decoder mistake and a lookalike in data would have to agree by accident. The identities
then test the values, not the shape: an odd `seq`, a broken relation between fields, or a
clocksource without a name or a text `read` refuses the candidate.

### When it declines

- `TIMEKEEPING_NO_SYMBOLS_WARNING`: no symbol table names the getters.
- `TIMEKEEPING_NO_LAYOUT_WARNING`: BTF gives no layout, for example no `struct tk_data` and no
  single struct with exactly `{seq, timekeeper}`, or none of the fields the routes read.
- `TIMEKEEPING_REFUSED_WARNING`: the getters disagree, the getters and `offsets[]` name
  different bases, neither route names a base, the container is unreadable, or an identity fails
  (the reason names it, for example "a: seq ... is odd (write in progress)").
- `TIMEKEEPING_WITHHELD_WARNING`: a base passed every identity but only one route named it,
  either fewer than two getter votes or no `offsets[]` confirmation. The name is withheld, not
  merely absent.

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
