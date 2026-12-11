# kallsyms

How Pakunoda locates and decodes the kernel's compressed symbol table.

kallsyms is the kernel's own name-to-address table. It is what `/proc/kallsyms`
prints and what an oops uses to name a function. A Volatility profile needs
addresses for a few globals ([`init_task`](../reference/glossary.md#init-task),
[`linux_banner`](../reference/glossary.md#banner-linux-banner), `init_mm` and others).
Inside the image, kallsyms is the one place that names them all. The
table is built at link time by
`scripts/kallsyms.c`
([`write_src`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L352)) and read at run time by
`kernel/kallsyms.c`
([`kallsyms_expand_symbol`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kallsyms.c#L42)). Like [BTF](../reference/glossary.md#btf) it lives in read-only data, close to the banner.

## The tables

kallsyms is not one array but several, written one after another. In a v6.12 build
`write_src` emits them in this order:

| Table | Type | Content |
|---|---|---|
| [`kallsyms_num_syms`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L370) | `unsigned int` | number of symbols |
| [`kallsyms_names`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L379) | `u8[]` | one compressed entry per symbol: a length, then that many token bytes |
| [`kallsyms_markers`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L425) | `unsigned int[]` | byte offset into `kallsyms_names` of every 256th symbol |
| [`kallsyms_token_table`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L432) | `char[]` | 256 NUL-terminated tokens, back to back |
| [`kallsyms_token_index`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L442) | `u16[256]` | where each token starts in `kallsyms_token_table` |
| [`kallsyms_offsets`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L447) | `int[]` | one 32-bit address entry per symbol |
| [`kallsyms_relative_base`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L481) | `unsigned long` | the base the offsets are added to |
| [`kallsyms_seqs_of_names`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L490) | 3-byte entries | symbol indices sorted by name, for fast lookup |

The kernel declares the same set in
`kallsyms_internal.h` (from
[`kallsyms_offsets`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kallsyms_internal.h#L7) on).
Kernels up to 6.3 write the address table *first*, before `kallsyms_num_syms`
([v4.18 `kallsyms_addresses`](https://elixir.bootlin.com/linux/v4.18/source/scripts/kallsyms.c#L361)).
Kernels before 6.2 have no `kallsyms_seqs_of_names`
([v6.2 `kallsyms_seqs_of_names`](https://elixir.bootlin.com/linux/v6.2/source/scripts/kallsyms.c#L602)
is the first). A decoder therefore cannot assume where the
addresses are relative to the names; Pakunoda looks on both sides.

![kallsyms tables in v6.12 memory order, one symbol decoded through the token index and token table, and the rules that turn its address-table entry into an address, including the KALLSYMS_ABSOLUTE_PERCPU rule](../assets/diagrams/kallsyms-tables.svg)

## How one name is decoded

Names are compressed with a 256-entry dictionary. `scripts/kallsyms.c` finds the most
frequent byte pairs in all symbol names and assigns them to unused byte values. It repeats
this until every value stands for a token of one or more characters or no pair is left
([`token_profit`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L617)). Each
`kallsyms_names` entry is then a list of token numbers.

[`kallsyms_expand_symbol`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kallsyms.c#L42)
does the reverse:

1. Read the length byte. If its top bit is set, the entry is a long one and the
   length continues in the next byte (`(len & 0x7F) | (next << 7)`).
2. For each of the next `len` bytes, look the byte up in `kallsyms_token_index` to
   get an offset. Then copy the NUL-terminated token at that offset in
   `kallsyms_token_table`.
3. The first character of the result is the symbol's type letter, not part of the
   name ([`kallsyms_get_symbol_type`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kallsyms.c#L102)).

Symbol *i*'s address is entry *i* of the address table. The names are only readable
in sequence, which is why `kallsyms_markers` exists:
[`get_symbol_offset`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kallsyms.c#L116)
jumps to the marker for `i >> 8` and walks the rest.

## Three ways to store an address

The address table has changed form twice. Pakunoda supports all three forms. It names the
container of each table it decodes with one of six `ContainerShape` values in
[`scanners/kallsyms_scanner.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L124).
Each value gives the form, the table's side of `kallsyms_num_syms` and the word size.

**Absolute.** Kernels without `CONFIG_KALLSYMS_BASE_RELATIVE` store full pointers in
`kallsyms_addresses`
([v4.18 `kallsyms_addresses`](https://elixir.bootlin.com/linux/v4.18/source/kernel/kallsyms.c#L147)). That is every kernel
before v4.6
([v4.5 `kallsyms_addresses`](https://elixir.bootlin.com/linux/v4.5/source/scripts/kallsyms.c#L356)); from v4.6 only IA64
and 64-bit TILE builds lack the option
([`KALLSYMS_BASE_RELATIVE`](https://elixir.bootlin.com/linux/v4.6/source/init/Kconfig#L1428)).
Each entry is 8 bytes on a 64-bit kernel and 4 on a 32-bit one.

Pakunoda also reads a forward array of whole u32 addresses after the token index
(`forward_absolute_u32`). Its code attributes that layout to Linux 7.0 on 32-bit kernels
built without `CONFIG_RELOCATABLE`, as the kernel does
([`addr`](https://elixir.bootlin.com/linux/v7.0/source/scripts/kallsyms.c#L441)). Only synthetic fixtures exercise it.

**Base-relative.** Each entry is a 32-bit offset from `kallsyms_relative_base`
([v6.12 `kallsyms_sym_address`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kallsyms.c#L149)).
Under
[`KALLSYMS_ABSOLUTE_PERCPU`](https://elixir.bootlin.com/linux/v6.12/source/init/Kconfig#L1849)
the sign matters: a non-negative entry is an absolute value (a per-CPU offset), and
a negative one means `relative_base - 1 - entry`. Only x86_64 SMP kernels from v4.6 to v6.14
declare absolute per-CPU symbols; v6.15 removed the option
([`KALLSYMS_ABSOLUTE_PERCPU`](https://elixir.bootlin.com/linux/v6.14/source/init/Kconfig#L1872) in v6.14). Pakunoda
applies that rule on x86_64 when one of the table's first
[500](../reference/thresholds.md#kallsyms-percpu-sample) entries is negative. Otherwise it
adds the unsigned entry to the base.

**Self-relative.** From v7.0 the kernel drops `kallsyms_relative_base` altogether; v6.19 still
writes it ([`kallsyms_relative_base`](https://elixir.bootlin.com/linux/v6.19/source/scripts/kallsyms.c#L457)). A 64-bit
or `CONFIG_RELOCATABLE` build
([`CONFIG_RELOCATABLE`](https://elixir.bootlin.com/linux/v7.0/source/scripts/link-vmlinux.sh#L118)) writes each entry
as `_text - . + offset`
(v7.0 `scripts/kallsyms.c`, under
[`pc_relative`](https://elixir.bootlin.com/linux/v7.0/source/scripts/kallsyms.c#L428)). The address is therefore the entry's own address plus its value
([v7.0 `offset_to_ptr`](https://elixir.bootlin.com/linux/v7.0/source/kernel/kallsyms.c#L157)).
There is no base word to find.

Pakunoda tests this form by computing `4*j + offsets[j]` for every slot *j*, the symbol's
distance from the table's start. In a self-relative table that sequence is sorted, because
symbols are sorted by address. The raw entries are that distance minus `4*j`, so they fall
wherever two neighbouring symbols lie less than 4 bytes apart. Sortedness alone does not
identify the form, so the table must also pass further gates. It needs at least 10,000
symbols and no acceptable base word in the slot after it. `kallsyms_seqs_of_names` must be a
full permutation, the span must be 1 MiB to 1 GiB, and the table must agree with known
physical anchors.

Pakunoda then pins the frame on `_text`, which sits at the architecture's
[link base](../reference/glossary.md#link-base), or else on `_stext`. On x86_64 the two share
one address. On arm64 `_stext` starts the 64 KiB-aligned
`.text` after `_text`
([`_stext`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L174)), and the architecture
code accounts for that gap. The whole table must then lie in the kernel-text range. The result is in the
[*link* frame](../reference/glossary.md#link-frame), so kallsyms alone cannot measure the KASLR
[slide](../reference/glossary.md#slide); see [KASLR](kaslr.md) and
[Address frames](address-frames.md).

## Finding the tables in a raw dump

`KallsymsScanner` has no section table to go on. It searches for the most distinctive
table first and derives the rest from it.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    N{note names tables?} -->|yes| D(read the token tables where the note says)
    N -->|no| T(find token_index and token_table)
    T --> M(markers, num_syms, names)
    D --> M
    M --> A(read the address table)
    A --> V{gates pass?}
    V -->|yes| K[decoded kallsyms table]
    V -->|no| X[declined: the search goes on]
```

The search for `token_index` runs around the banner and BTF hints first (4, 16 and 64 MiB),
fast path only. The search goes on when no hint gives a table of at least
[10,000](../reference/thresholds.md#kallsyms-min-kernel-num-symbols) symbols that the running
kernel's note does not contradict. It then runs over the architecture's regions and then the
rest of mapped memory. Each region tries the fast path and then the slow path.
[Details](#details) walks each box.

**Directed path.** From v6.0 the kernel publishes the table addresses in the
[VMCOREINFO](vmcoreinfo.md) note
([v6.0 `kallsyms_names`](https://elixir.bootlin.com/linux/v6.0/source/kernel/crash_core.c#L496)), from
[`kallsyms_names`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L215)
to
[`kallsyms_relative_base`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L220), or from v7.0 to
[`kallsyms_offsets`](https://elixir.bootlin.com/linux/v7.0/source/kernel/vmcore_info.c#L246).
When the note names the token table and the token index and states the
[image delta](../reference/glossary.md#image-delta), Pakunoda reads both there (`locate_tables_from_note` in
[`scanners/kallsyms_directed.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_directed.py)).
Only x86_64 (`phys_base`) and AArch64 (`kimage_voffset`) read that delta from the note, so
every other architecture takes the search path. From the two tables on, the search path's
own decode runs.

Pakunoda then checks that every table the decode found sits exactly where
the note says, and that the decoded `_stext` equals the note's. The table must also be
decisive by the search's own test. Pakunoda records a
[refusal](../reference/glossary.md#decline-refusal) with its reason, for example
"note-located table is not decisive", and the search path runs instead.

**Token index first.** `kallsyms_token_index` is 256 strictly increasing `u16` values
starting at 0. The difference between neighbours is the length of a token plus
its NUL, so it is never less than 1. That is a strong shape. The fast path sweeps for it with a
pattern. It then rebuilds the token table *backwards* from it and requires at least 90 % of the steps
to agree with the token lengths.

**Slow path.** The search around the hints never runs the slow path. If the fast path finds nothing in an
architecture or fallback region, the scanner reads that region in 4 MiB chunks. The chunks
overlap by 8 KiB. A NUL-density pre-filter skips tiles that cannot hold the
NUL-separated token table. A candidate token table must have 256 printable tokens with
a symbol-name alphabet; the token index is then searched *forward* from it.

**Markers and count.** The markers sit below the token table. On 6.2 and 6.3,
`kallsyms_seqs_of_names` sits in between, so the search window widens if the first
one finds nothing. The number of markers bounds `kallsyms_num_syms`, which is read just
before the names. If that fails, a backward sweep looks for a count. It looks first in the
range the markers allow, then anywhere from 1,000 to 1,000,000.

**Addresses last.** The address table is read either before `kallsyms_num_syms`
(older layout) or after the token index (newer layout). On the newer layout Pakunoda
first tests whether the word after the offsets is a plausible base. If not, it tests
the absolute u32 form (32-bit kernels only), then the self-relative form.

**Acceptance.** A decoded table is dropped when a sample from the middle of its address
table is not mostly kernel addresses, or when it emits nothing. A table from the backward
sweep is also dropped when its `_stext` is not a kernel address. In the first count range
that sweep tries, it is also dropped when it names none of `init_task`, `_stext` and
`_text`. The second marker must equal the byte span of the first 256 names, or the markers
are [withheld](../reference/glossary.md#withheld).

## Type letters and what gets emitted

The type letter is the letter `nm` prints for the symbol: `T`/`t` for text,
`D`/`d` for data, `B`/`b` for BSS, `R`/`r` for read-only data, `W`/`w` for weak, `V`/`v`
for weak objects, `A` for absolute. For most letters upper case is global and lower case is
file-local. For `W` and `V`, upper case marks a defined weak symbol and lower case an
undefined one.
[`read_symbol`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L121)
stores it as the first character of each name.

Pakunoda emits symbols of the types `T`, `D`, `B`, `R`, `A` and `W` (either case). It
always keeps the names Volatility requires and drops compiler noise such as `.L`,
`__pfx_` and `__cfi_` labels. When a name appears twice, a copy typed upper-case `T`, `D`, `B`
or `R` wins over one that is not. Otherwise the higher address wins (see
[What is emitted](#what-is-emitted)).

## When kallsyms holds only text

By default kallsyms keeps only text symbols.
[`symbol_valid`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L204)
drops every symbol outside the text and init-text ranges unless
[`all_symbols`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L64)
is set, and it is set only by
[`KALLSYMS_ALL`](https://elixir.bootlin.com/linux/v6.12/source/init/Kconfig#L1831).
From v6.10, section markers named `__start_*` and `__stop_*` survive as well
([`__start_`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L215)), so even a
text-only table can hold a stray data letter. Up to v6.9 they are dropped like any other symbol
outside those ranges
([`all_symbols`](https://elixir.bootlin.com/linux/v6.9/source/scripts/kallsyms.c#L213)).

The consequence for forensics is direct: with `CONFIG_KALLSYMS_ALL=n`, `init_task`,
`init_mm` and every other data symbol except those markers are absent from the table. The table still
decodes and still pins text addresses, but it no longer answers the questions a
profile needs. Pakunoda measures this rather than guessing: a non-empty table whose
share of data-type letters (`d D b B r R v V`) is below 1 % is classed as text-only
(`measured_regime_from_census` in
[`pipeline_stages/layout_leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py)).
The missing data symbols then come from other sources: the [VMCOREINFO](vmcoreinfo.md)
note, the [`__ksymtab`](../reference/glossary.md#ksymtab) export table, and words read out of
[`init_task`](init-task.md) itself. See [Regimes](regimes.md) and
[Without kallsyms](../no-kallsyms/index.md).

## Details

The subsections follow the chart: the note, the token tables, the markers and count, the
address table, the gates. Two more cover what is emitted and how the regime is measured. Each
says what is read, the exact check, where every number comes from, and which test pins it.
Constants link to their rows in [Thresholds](../reference/thresholds.md).

### The note-directed path

**What is read.** The [vmcoreinfo](../reference/glossary.md#vmcoreinfo) note's `SYMBOL()` lines
for the tables, from
[`kallsyms_names`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L215)
to [`kallsyms_relative_base`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L220)
(to `kallsyms_offsets` from v7.0).
Also read are `SYMBOL(_stext)`, the image delta (from `NUMBER(phys_base)` on x86_64,
`NUMBER(kimage_voffset)` on AArch64), and `KERNELOFFSET` for a table in the link frame.

**The check.** The note must name both `kallsyms_token_table` and `kallsyms_token_index` and
state the image delta. The index found there must pass the token-index predicate below. The
token table must lie at most `values[255] + 63` bytes below it. Its tokens must pass the same
token and 90 % step tests
([`_read_directed_tokens`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L1117)).

The search path's decode then runs from those two tables, and it never infers a base. The
decode is accepted only when every table it located sits where the note says and its `_stext`
equals the note's. It must also be decisive by the test under *When the search stops*. Any
other outcome is a refusal with its reason, and the search below runs instead
([`_scan`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L990)).

**Why.** No threshold decides where to look: the note is the running kernel's own statement of
where its tables are. What is read there must still pass the search's own thresholds. A kernel
without the note lines (before they were added, or with `CONFIG_KALLSYMS=n`) simply takes the
search path.

**Pinned by.** [`test_kallsyms_vmcoreinfo_directed.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_kallsyms_vmcoreinfo_directed.py#L175)
(`TestDirectedPathAccepted`, `TestFallsBackToTheSearch`).

### Finding `kallsyms_token_index` and the token table

**What is read.** `write_src` emits the 256 tokens as back-to-back
[`asciz`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L437) strings and records
each one's start in [`best_idx`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L435),
advancing by `strlen + 1`. It then writes those starts as
[`kallsyms_token_index`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L442),
256 `.short` values, 512 bytes. The layout is the same in
[v4.18 `kallsyms_token_index`](https://elixir.bootlin.com/linux/v4.18/source/scripts/kallsyms.c#L452).
The tokens come from [`optimize_result`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L603),
which fills each unused byte value with the most profitable pair of existing tokens. A token
can therefore be long, and a slot can stay empty.

**The check.** The fast path has two stages.

1. A regex sweep ([`token_index_sweep_pattern`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/orientation.py#L139))
   at 4-byte alignment. It requires two zero bytes (entry 0) and fixes entries 1 to 5. Their
   high byte is 0. Entry 1's low byte is 1 to 31, and entry *k*'s low byte lies in *k* to
   48·*k*. Five entries is `255 // 48`, the last entry whose high byte must be 0. At most
   [`_TOKEN_INDEX_SWEEP_CAP`](../reference/thresholds.md#kallsyms-token-index-sweep-cap) = 131,072
   matches are kept per region ([`_token_index_sweep`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L1480)).
2. Each match goes to the full predicate
   ([`_has_token_index_shape`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/orientation.py#L281)):
   `values[0] == 0`; `1 <= values[1] <= 31`; `200 <= values[255] <= 4000`; and every step
   `values[i] - values[i-1]` lies in 1 to [48](../reference/thresholds.md#kallsyms-token-step-max).

A hit is then turned into a token table
([`_reconstruct_token_table_backward`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L1723)).
The table must end just below the index, so its start is `index - values[255] - s` for every
`s` from 1 to 63. This range covers the last token and its NUL (1 to 48 bytes) plus 0 to
[15](../reference/thresholds.md#kallsyms-token-table-gap) bytes of padding.

From v5.0 to v6.19 the kernel aligns each table with `.balign`. As a result, it pads at most
7 bytes on a 64-bit build and 3 on a 32-bit build
([`ALGN`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L362),
[`ALGN`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L365)). From v7.0 every table gets
[`.balign 4`](https://elixir.bootlin.com/linux/v7.0/source/scripts/kallsyms.c#L283), so at most 3 bytes. 15 is a
margin above both. Up to v4.20 the kernel used `.align 8`
([`ALGN`](https://elixir.bootlin.com/linux/v4.20/source/scripts/kallsyms.c#L337)), which GNU as
reads as a power of two on arm64. There each table starts on a 256-byte boundary, and the
padding can be wider than 15 bytes.

At each candidate start,
[`_read_tokens_at`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L1774)
reads the 256 tokens the index points at. Each must be printable ASCII with a NUL within 48
bytes, and the set must contain `_` and a lowercase letter. Then
[`_token_steps_agree`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L1801)
counts the steps that equal `len(token) + 1`. At least 90 % of the 255 steps, that is 230, must
agree. The start with the most agreeing steps wins, then the one with the most token content.

**Why these values.**

- *Step 1 to 48.* A step is a token's length plus its NUL, so it is at least 1 (an empty token).
  The upper end is [`KALLSYMS_MAX_TOKEN_LEN`](../reference/thresholds.md#kallsyms-max-token-len)
  plus one. The kernel sets no cap on a token's length. 47 is the longest token the constant's
  docstring records, on a `CONFIG_RUST` 6.14 kernel; `measurements.json` holds no token lengths.
- *`values[1]` from 1 to 31* ([min](../reference/thresholds.md#token-index-first-min),
  [max](../reference/thresholds.md#token-index-first-max)). `values[1]` is token 0's length plus
  one. A heuristic bound, not calibrated. It is tighter than the step bound: a table whose token
  0 is longer than 30 bytes is refused. A wider bound lets more random arrays through the
  sweep.
- *`values[255]` from 200 to 4000* ([min](../reference/thresholds.md#token-index-last-min),
  [max](../reference/thresholds.md#token-index-last-max)). A heuristic bound, not calibrated.
  The floor never binds: 255 steps of at least 1 already put `values[255]` at 255 or more. The
  ceiling caps the average step of tokens 0 to 254 at about 15.7 bytes, a token of about 14.7
  bytes plus its NUL. A table of longer tokens is refused; a higher ceiling admits
  more random arrays.
- *90 % agreement* ([`_MIN_TOKEN_STEP_AGREEMENT`](../reference/thresholds.md#kallsyms-token-step-agreement)).
  A real table explains all 255 steps, because the tokens are written back to back with no
  shared suffixes. The slack tolerates a damaged captured byte. It is a heuristic, not
  calibrated. At 100 % one flipped byte loses the table, and at a much lower share a start a few
  bytes off can pass by coincidence.
- *Sweep cap.* The cap bounds a prefilter, not an answer: every match still goes through the
  predicate. The code sizes it above the largest whole-image match count it has seen, on a
  non-Linux image, so it does not truncate a real sweep. That count is not in
  `measurements.json`.

![kallsyms_token_index as 256 increasing u16 offsets into kallsyms_token_table, with the checked bounds marked on entries 0, 1, the steps and entry 255](../assets/diagrams/kallsyms-token-index-shape.svg)

**Worked example** (illustrative values, as in the figure). The sweep hits at physical
`0x02b4c710`. The 256 values are `0, 3, 6, 7, 12, …, 1820`. Entry 1 is 3, inside 1 to 31; the
last is 1820, inside 200 to 4000; every step is 1 to 48.

The last token is `_ops`, 5 bytes with its NUL, so the tokens end 1,825 bytes after the table's
start. On a 64-bit kernel from v5.0 to v6.19
every kallsyms table starts at an 8-byte boundary
([`ALGN`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L362)), so 7 bytes of
padding follow. Then `s = 12`, and the table starts at `0x02b4c710 - 1820 - 12 = 0x02b4bfe8`.
There the index points at `_d`, `et`, an empty token, `init`, …, `_ops`, and all 255 steps equal
the token lengths plus one.

**The slow path.** It runs only in the sweep over the architecture's regions and the rest of
mapped memory, never in the search around the hints. In each region it runs only after the fast
path found nothing there
([`_search_region`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L1387)).
That sweep covers every readable byte, so it also covers the bytes of the hint windows.
It reads [4 MiB](../reference/thresholds.md#kallsyms-slow-path-chunk) chunks that overlap by
[8 KiB](../reference/thresholds.md#kallsyms-slow-path-overlap), so a table and its index are
never split.

A NUL-density prefilter
([`_candidate_spans`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L1932))
cuts each chunk into [4 KiB](../reference/thresholds.md#kallsyms-candidate-tile) tiles. The slow
path walks a tile only if the tile and the next tile hold at least 256 NUL bytes between them.
The tile must also hold a printable byte.

Both are necessary conditions. A
table is 256 NUL-terminated tokens of at most 12 bytes each
([`KALLSYMS_SLOW_PATH_TOKEN_LEN`](../reference/thresholds.md#kallsyms-slow-path-token-len)), at
most 3,328 bytes, so it fits inside two tiles. Its first token is also printable. Zero pages fail
the printable test and prose fails the NUL count. The chunk's last tile needs only the printable
byte; the next chunk's overlap catches a table that crosses the chunk's end.

Inside a surviving span,
[`_try_parse_token_table`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L2024)
parses 256 printable tokens with the same alphabet test. Then
[`_token_index_after`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L1919)
looks for the index at the next 4- or 8-byte boundary. Its entry 0 is 0, its values never
decrease, and its entry 1 equals token 0's length plus one. The slow path's 12-byte token bound is a cost
decision, not a kernel fact. Tables with longer tokens are found by the fast path, which uses
the full 47.

**When the search stops.** A result ends the search when the running kernel's note does not
contradict it and its confidence is at least [0.6](../reference/thresholds.md#kallsyms-early-exit-confidence).
It must also emit at least [`_MIN_KERNEL_NUM_SYMBOLS`](../reference/thresholds.md#kallsyms-min-kernel-num-symbols)
= 10,000 symbols ([`_is_decisive`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L1365)).
Confidence is [0.5](../reference/thresholds.md#kallsyms-confidence-base) plus 0.05 per
Volatility-required symbol found, at most 0.9, so 0.6 means at least two of them.

The 10,000 floor sits below the smallest text-symbol count measured, 13,682 `T/t/W/w` entries
in a 2.6.26 [x86_32](../reference/glossary.md#x86-32) System.map (`text_symbol_count`, nine
maps). Even a text-only table of the smallest kernel measured can therefore end the search. A
partial decode of a page-cache fragment cannot.

A table of at least 10,000 symbols that the note does not contradict ends the search one step
later, at any confidence. The search around the hints stops widening after the current radius,
and the sweep over the regions is skipped. The whole search runs at most twice: first refusing to infer a missing
`kallsyms_relative_base`, then allowing it. The second pass is skipped when the first found such
a table. It is also skipped when the first pass reached no decode at all, or never reached a
base decision
([`_first_pass_is_final`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L1170)).
A second pass would then repeat the same work.

**Pinned by.** [`test_kallsyms_token_index_fast.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_kallsyms_token_index_fast.py#L591)
(out-of-range first and last entries) and
[`TestTokenIndexValidator`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_kallsyms_scanner.py#L63)
(a step of 49 and a falling step refused).
[`test_orientation.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_orientation.py#L424)
covers `values[1]` (1 and 31 accepted, 32 refused) and a step of 60 refused.
[Its depth test](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_orientation.py#L595)
checks that the sweep's depth follows the step.
[`test_kallsyms_long_tokens.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_kallsyms_long_tokens.py#L78)
covers the 47-byte bound, backward reconstruction and step agreement.
[`test_kallsyms_candidate_spans.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_kallsyms_candidate_spans.py#L70)
covers the prefilter and the skipped second pass. No test isolates the 4000 ceiling: every case
above it also breaks the step bound.

### Markers, `kallsyms_num_syms` and the names

**What is read.** `write_src` records the running byte offset into `kallsyms_names` once every
256 symbols ([`markers`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L383)).
The array therefore holds [`markers_cnt`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L376)
= `ceil(num_syms / 256)` entries, written as
[`kallsyms_markers`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L425)
right before the token table. The kernel reads
[`kallsyms_markers`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kallsyms.c#L125)`[pos >> 8]`
to jump into the names. Entries are `.long` (u32) from 4.20
([v4.20 `kallsyms_markers`](https://elixir.bootlin.com/linux/v4.20/source/scripts/kallsyms.c#L433));
up to 4.19 they are pointer-sized
([v4.18 `kallsyms_markers`](https://elixir.bootlin.com/linux/v4.18/source/scripts/kallsyms.c#L435), written with `PTR`).

The count
[`kallsyms_num_syms`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L370) sits
right before the names. Like the markers, it is `.long` from 4.20 and pointer-sized up to 4.19
([v4.19 `kallsyms_num_syms`](https://elixir.bootlin.com/linux/v4.19/source/scripts/kallsyms.c#L407)).
Each name opens with its length. The length is one byte, or from 6.1 two
bytes when the top bit is set ([`len`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kallsyms.c#L57);
[v4.18 `len`](https://elixir.bootlin.com/linux/v4.18/source/scripts/kallsyms.c#L426) is always one
byte).

**The check.**

1. *Markers* ([`_count_markers`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L2079)).
   The walk reads [256 KiB](../reference/thresholds.md#kallsyms-markers-window) below the token
   table, and [2 MiB](../reference/thresholds.md#kallsyms-markers-window-wide) if that finds
   nothing. It first walks down from 0 to 63 bytes below the table, then searches the whole
   window for an aligned zero and walks up. A run counts from 50 entries and must start at 0.
   Each step must lie in [256](../reference/thresholds.md#kallsyms-marker-min-step) to
   [1 MiB](../reference/thresholds.md#kallsyms-marker-max-step) with every value below
   [100,000,000](../reference/thresholds.md#kallsyms-marker-max-value). Element sizes 4 and, on
   64-bit, 8 are both tried.
2. *Count, direct* ([`_num_syms_values_near`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L2436)).
   The last marker, plus one more block estimated from the last two, gives the start of the
   names. The last marker must be non-zero and at most 16 MiB. Around that start, every aligned
   u32 in `[count·256 − 255, count·256]`, floored at 1,000, is a candidate.
3. *Names start* ([`_choose_names_start`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L2560)).
   The names begin 8 or 4 bytes after the count. When `markers[1]` exists, the start whose first
   256 names span exactly `markers[1]` bytes wins. Otherwise the start whose first 1,000 decoded
   names hold the most known kernel symbols wins. A name whose length is 0 or above
   [512](../reference/thresholds.md#kallsyms-max-name-len) ends the decode. A direct candidate
   must decode at least two known kernel symbols or one Volatility-required one.
4. *Count, backward sweep* ([`_decode_backward`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L2886)).
   If no direct candidate yields a table, the sweep tries every in-range u32 in the 8 MiB below
   the token table, nearest first. The range is first `count·256 ± max(10 %, 512)`,
   then the configured [1,000](../reference/thresholds.md#config-num-syms-min) to
   [1,000,000](../reference/thresholds.md#config-num-syms-max). Candidates whose preceding word
   is a plausible `kallsyms_relative_base` go first; the rest are capped at
   [256](../reference/thresholds.md#kallsyms-implausible-base-candidates). The names start needs
   [2](../reference/thresholds.md#kallsyms-names-min-known-first) known symbols in the first range,
   [3](../reference/thresholds.md#kallsyms-names-min-known-retry) in the second, or one
   Volatility-required name. With no markers, the configured range is the first, so it needs 2.
   The table must decode at least
   [90 %](../reference/thresholds.md#kallsyms-decode-fraction) of the claimed count
   ([`_backward_names`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L3127)).
5. *Publishing the markers* ([`_validated_markers_phys`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L2339)).
   The array's address is published only if the array lies above the start of `kallsyms_names`
   and all `ceil(num_syms / 256)` entries are readable. The entries must start at 0, never
   decrease, and stay below the distance from the names to the array. `markers[1]` must lie in
   1 byte to 1 MiB and equal the byte span of the first 256 names. Otherwise the address is
   [withheld](../reference/glossary.md#withheld), because Volatility cannot tell a wrong markers
   array from a right one. Here the reason goes to a log warning only, not to the run metadata.

**Why these values.**

- *256 per block* ([`_MARKER_BLOCK`](../reference/thresholds.md#kallsyms-marker-block)) is the
  kernel's `i >> 8`. That is also why `num_syms` lies in `[count·256 − 255, count·256]`: the last
  block holds 1 to 256 symbols.
- *Markers below the token table.* In v6.12 `kallsyms_markers` is written immediately before
  `kallsyms_token_table`. On 6.2 and 6.3, `kallsyms_seqs_of_names` (3 bytes per symbol) sits
  between them, which is why the wide window exists. A comment on `_MARKERS_WINDOW_WIDE` works
  out that the narrow window stops reaching the markers at about 86,900 symbols. The wide one
  reaches about 695,000 (2 MiB at 3.016 bytes per symbol); the comment states a lower 650,000.
- *Count from 1,000 to 1,000,000* is not derived. The largest System.map measured has 181,424
  distinct names (`system_map_symbol_count`, nine maps from 2.6.26 to 6.12). The ceiling
  therefore has more than fivefold headroom. The floor is a heuristic. Too high a floor refuses a
  tiny kernel; too low a floor lets more stray u32 values in the backward sweep become candidates.
- *Name length 512* is [`KSYM_NAME_LEN`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/kallsyms.h#L18)
  from 6.1, 128 before ([v4.18 `KSYM_NAME_LEN`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/kallsyms.h#L17)).
  A compressed entry is never longer than its decoded name plus the type letter.
- *Marker steps, 50-entry run, 16 MiB and the 2/3 known symbols* are heuristics, not
  calibrated. A step below 256 bytes means fewer than one byte per symbol. Too wide a step
  window, or too short a run, lets ordinary ascending arrays pass as markers. The 90 % decode
  share tolerates a damaged tail; at 100 % a single bad entry loses the table.

**Worked example** (illustrative values). The walk finds 412 markers ending 0 bytes below the
token table; the last is `0x1a2b40`. So `num_syms` lies in 105,217 to 105,472. A u32 of 105,301
sits 8 bytes before a names start whose first 256 names span exactly `markers[1]` = `0x1004`
bytes. Pakunoda therefore takes that start and decodes all 105,301 names.

**Pinned by.** [`test_kallsyms_markers.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_kallsyms_markers.py#L139)
(the forward search across a `seqs_of_names` gap, anomalous sequences, the 16 MiB guard, the
wide retry). [`test_kallsyms_markers_validation.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_kallsyms_markers_validation.py#L110)
covers name spans, ULEB128 lengths and every withholding reason.

### The address table

**What is read.** One 32-bit entry per symbol, on whichever side of the names the build put it.
Up to 6.3 the table comes first: in v6.1 `write_src` emits
[`kallsyms_relative_base`](https://elixir.bootlin.com/linux/v6.1/source/scripts/kallsyms.c#L475)
just before [`kallsyms_num_syms`](https://elixir.bootlin.com/linux/v6.1/source/scripts/kallsyms.c#L480).
From 6.4 it follows the token index: in v6.12,
[`kallsyms_offsets`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L447) then
[`kallsyms_relative_base`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L481).
Kernels built without
[`CONFIG_KALLSYMS_BASE_RELATIVE`](https://elixir.bootlin.com/linux/v4.18/source/kernel/kallsyms.c#L146),
which includes every kernel before v4.6, store full pointers instead
([v4.18 `kallsyms_addresses`](https://elixir.bootlin.com/linux/v4.18/source/kernel/kallsyms.c#L147)).
The kernel resolves an offset in
[`kallsyms_sym_address`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kallsyms.c#L149).

**The check.** After the token index
([`_classify_forward_container`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L3580)),
an acceptable base word at `align(num_syms·4, pointer size)` means base-relative. Otherwise the
array is tested as absolute u32 (32-bit kernels only), then as self-relative. If none fits, the
base-relative reader still searches for a base word. The older layout is read only when no
`kallsyms_seqs_of_names` permutation or anchor agreement identified the forward array. Before
`kallsyms_num_syms`
([`_read_address_table`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L3339)),
the word just below the count is read as `kallsyms_relative_base`, then absolute u64 (64-bit),
then absolute u32 are tried.

A base-relative table needs an acceptable base word and must pass two tests:

- on the older layout, at least three quarters of its first 32 offsets have magnitude at most
  [`_MAX_RELATIVE_OFFSET`](../reference/thresholds.md#kallsyms-max-relative-offset) = 256 MiB
  ([`_relative_offsets_plausible`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L3457)).
  On the newer layout, the count that the base word's position implies must be within 1 of
  `num_syms` ([`_forward_count_agrees`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L3878));
- resolved against the base, at least three quarters of a 32-entry sample from the *middle* of
  the table are kernel addresses
  ([`_mostly_in_kernel`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L4433)).

The offsets are resolved before that sample is tested
([`_resolve_offsets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L4379)).
On x86_64, one negative entry among the first [500](../reference/thresholds.md#kallsyms-percpu-sample)
selects the `KALLSYMS_ABSOLUTE_PERCPU` rule. Under it, a non-negative entry is taken as is and a
negative one as `base - 1 - entry`.

A self-relative table must have `4·j + offsets[j]` sorted, with a span between
[`_MIN_IMAGE_SPAN`](../reference/thresholds.md#kallsyms-min-image-span) = 1 MiB and
[`_MAX_IMAGE_SPAN`](../reference/thresholds.md#kallsyms-max-image-span) = 1 GiB
([`_sorted_self_relative`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L4190)).
It must also pass the further gates listed under [Three ways to store an address](#three-ways-to-store-an-address).

**Why these values.** None of the three bounds is derived in the code; each is checked against
`image_span` (`_end - _text`). Across 32 kernels it ranges from 3.1 MiB (3,274,112 bytes, a
2.6.26 x86_32 kernel) to 60.2 MiB (63,111,168 bytes, x86_64). A real offset is a distance
inside the image, so 256 MiB leaves about fourfold headroom.

The span bounds bracket the measured
range: 1 MiB is a third of the smallest image, and 1 GiB equals x86_64's
[`KERNEL_IMAGE_SIZE`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64_types.h#L96)
with KASLR. A smaller bound refuses a large kernel; a larger one lets an array of
unrelated integers pass.

The mid-table sample matters on x86_64 with `ABSOLUTE_PERCPU`. There the first
few hundred entries are per-CPU offsets with small values, which would fail a kernel-address test
at the head. The three-quarters share is a heuristic, not calibrated.

![kallsyms tables in v6.12 memory order, one symbol decoded through the token index and token table, and the rules that turn its address-table entry into an address, including the KALLSYMS_ABSOLUTE_PERCPU rule](../assets/diagrams/kallsyms-tables.svg)

**Worked example** (illustrative values). A 6.12 x86_64 table holds 105,301 entries, so the base
word sits at `align(105,301 × 4, 8) = 421,208` bytes past the index's end. It reads
`0xffffffff81000000`, an acceptable base. The table's head holds negative entries, so the per-CPU
rule applies. Entry 52,650 reads `0xff3c5edf`, which is −`0xc3a121`, so that symbol is at
`base − 1 − entry` = `0xffffffff81c3a120`. That is a kernel address, as are the other 31 sampled
entries.

**Pinned by.** [`test_kallsyms_backward_address_table.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_kallsyms_backward_address_table.py#L59)
(absolute u64 and u32, the per-CPU encoding) and
[`test_kallsyms_self_relative_table.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_kallsyms_self_relative_table.py#L603)
(sortedness, span, and [the two containers kept disjoint](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_kallsyms_self_relative_table.py#L220)).
[`test_kallsyms_forward_address_table.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_kallsyms_forward_address_table.py)
covers the mid-array sample.
[`TestBackwardTableBaseGate`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_kallsyms_scanner.py#L1144)
checks that the older layout's reader refuses a stored base that is not an acceptable one.

### The acceptance gates

**What is read.** The decoded names and their resolved addresses.

**The check.** A table from the backward sweep is dropped when `_stext` resolves outside the
architecture's kernel virtual addresses
([`_stext_outside_kernel`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L3192)),
or when it emits nothing. In the first count range the sweep tries, a table whose emitted
symbols include none of `init_task`, `_stext` and `_text` is also dropped
([`_lacks_essential_symbols`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L3216)).
The sweep then tries the next candidate of that range, and the configured range only after it.
That first range is the markers' range, or the configured range when no markers were counted.

A backward-sweep table without `init_task` is kept with a warning, because a
[`KALLSYMS_ALL=n`](../reference/glossary.md#kallsyms-all) build never names it. A table from
the direct, markers-derived decode is not held to these two gates.

**Why.** No threshold is involved. `_stext` is the start of kernel text, so a table that places
it outside kernel space has the wrong base or the wrong count. A miscounted marker array can
produce a table that decodes cleanly yet misses every anchor. Requiring one of three names that
every table holds catches that without refusing a text-only table.

**Pinned by.** No unit test isolates `_stext_outside_kernel` or `_lacks_essential_symbols`.

### What is emitted

**What is read.** Each decoded `(type letter, name)` pair and its address.

**The check** ([`_should_emit_symbol`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L835)).
A name with address 0, or with no entry in the address table, is skipped first, even a required
one. Otherwise a name Volatility requires is always kept. Any other name needs a letter from
`T D B R A W` in either case.

The name also must not match
[`_JUNK_SYMBOL_RE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L824).
That pattern matches `.L…`, `.E_…`, `__pfx_…` and `__cfi_…` names, all-digit names, and names
of at most one character. It also matches a name of `$` and one lower-case letter, such as the
ARM mapping symbols `$a $d $t $x`.

When a name occurs twice
([`_replaces_duplicate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L854)),
a copy typed `T D B R` (upper case only) beats one that is not. Between two of the same kind the
higher address wins.

**Why.** `__pfx_` names are not objects. With call padding, objtool adds one before each
function ([`elf_create_prefix_symbol`](https://elixir.bootlin.com/linux/v6.12/source/tools/objtool/elf.c#L820))
to label the padding bytes in front of it. Publishing them would therefore only double the
function count. `A` and `W` are emitted but never count as global: an `A` symbol can hold a per-CPU offset
and says nothing about linkage. kallsyms emits no lowercase `w`: in v6.12 its input drops every
`w` symbol ([`w`](https://elixir.bootlin.com/linux/v6.12/source/scripts/mksysmap#L21)). Two file-statics of one name
cannot be told apart, so the higher address is a convention; a dwarf2json [ISF](../reference/glossary.md#isf) also keeps one
address per name.

**Worked example** (illustrative values). The table holds `t ext4_init` at `0xffffffff8155a0c0`
and `T ext4_init` at `0xffffffff81401000`. The `T` copy wins although its address is lower.
`t __pfx_start_kernel` is dropped.

**Pinned by.** [`TestEmitDecodedSymbols`, `TestDuplicateNamePolicy`, `TestGlobalTypeLetterSet`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_kallsyms_scanner.py#L875).

### Measuring the regime

**What is read.** The emitted symbols' type letters.

**The check.** [`kallsyms_table_census`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_regime.py#L71)
counts the symbols and the data-type letters among them, `d D b B r R v V`.
[`measured_regime_from_census`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L119)
calls a non-empty table text-only when that share is below
[`TEXT_ONLY_DATA_SHARE`](../reference/thresholds.md#text-only-data-share) = 0.01. An empty census
answers `full`, so a missing census never misclassifies.

**Why this value.** [`symbol_valid`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L204)
drops every symbol outside the text ranges, except the section markers kept from v6.10, unless
[`all_symbols`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L64) is set. A
text-only table therefore holds almost no data letters.

A full table holds many. In the nine System.map
files measured, `T/t/W/w` entries number 13,682 to 128,752 against 28,297 to 181,424 distinct
names (`text_symbol_count`, `system_map_symbol_count`). Map by map, 24.5 % to 56.7 % of the
names are not text, roughly a quarter to over a half. The figures
are approximate, because one count is of entries and the other of distinct names. One percent
sits far below that and still tolerates the few data letters a text-only table holds. These
come from a data symbol inside a text range, or from a section marker kept from v6.10.

**Worked example** (illustrative values). A table emits 36,069 symbols, one of them with a data
letter: a share of 0.003 %, so text-only. A table of 98,000 symbols with 47,000 data letters
(48 %) is full.

**Pinned by.** [`test_pipeline_layout_leg.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_layout_leg.py#L414)
(`test_measured_text_only_census_names_kallsyms_all_n` and its neighbours).

!!! note "Not supported"
    Every path needs a 256-entry token table and token index. A kernel whose kallsyms
    table lacks them is not decoded.
