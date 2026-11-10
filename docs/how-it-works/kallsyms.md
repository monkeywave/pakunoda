# kallsyms

How Pakunoda locates and decodes the kernel's compressed symbol table.

kallsyms is the kernel's own name-to-address table. It is what `/proc/kallsyms`
prints and what an oops uses to name a function. A Volatility profile needs
addresses for a handful of globals (`init_task`, `linux_banner`, `init_mm` and
others), and kallsyms is the one place inside the image that names them all. The
table is built at link time by
`scripts/kallsyms.c`
([`write_src`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L352)) and read at run time by
`kernel/kallsyms.c`
([`kallsyms_expand_symbol`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kallsyms.c#L42)). Like BTF it lives in read-only data, close to the banner.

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
Older kernels write the address table *first*, before `kallsyms_num_syms`
([v4.18 `kallsyms_addresses`](https://elixir.bootlin.com/linux/v4.18/source/scripts/kallsyms.c#L361)),
and have no `kallsyms_seqs_of_names`. A decoder therefore cannot assume where the
addresses are relative to the names; Pakunoda looks on both sides.

![kallsyms tables in memory order, with one symbol decoded through the token index and token table](../assets/diagrams/kallsyms-tables.svg)

## How one name is decoded

Names are compressed with a 256-entry dictionary. `scripts/kallsyms.c` finds the most
frequent byte pairs in all symbol names and assigns them to unused byte values, until
every one of the 256 values stands for a token of one or more characters. Each
`kallsyms_names` entry is then a list of token numbers.

[`kallsyms_expand_symbol`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kallsyms.c#L42)
does the reverse:

1. Read the length byte. If its top bit is set, the entry is a long one and the
   length continues in the next byte (`(len & 0x7F) | (next << 7)`).
2. For each of the next `len` bytes, look the byte up in `kallsyms_token_index` to
   get an offset, and copy the NUL-terminated token at that offset in
   `kallsyms_token_table`.
3. The first character of the result is the symbol's type letter, not part of the
   name ([`kallsyms_get_symbol_type`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kallsyms.c#L102)).

Symbol *i*'s address is entry *i* of the address table. The names are only readable
in sequence, which is why `kallsyms_markers` exists:
[`get_symbol_offset`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kallsyms.c#L116)
jumps to the marker for `i >> 8` and walks the rest.

## Three ways to store an address

The address table has changed form twice. Pakunoda supports all three forms and
names each one it decodes (the `ContainerShape` values in
[`scanners/kallsyms_scanner.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py)).

**Absolute.** Older kernels without `CONFIG_KALLSYMS_BASE_RELATIVE` store full
pointers in `kallsyms_addresses`
([v4.18 `kallsyms_addresses`](https://elixir.bootlin.com/linux/v4.18/source/kernel/kallsyms.c#L147)).
Each entry is 8 bytes on a 64-bit kernel and 4 on a 32-bit one.

**Base-relative.** Each entry is a 32-bit offset from `kallsyms_relative_base`
([v6.12 `kallsyms_sym_address`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kallsyms.c#L149)).
Under
[`KALLSYMS_ABSOLUTE_PERCPU`](https://elixir.bootlin.com/linux/v6.12/source/init/Kconfig#L1849)
the sign matters: a non-negative entry is an absolute value (a per-CPU offset), and
a negative one means `relative_base - 1 - entry`. Pakunoda applies that rule when the
architecture allows absolute per-CPU symbols and the table actually holds negative
entries; otherwise it adds the unsigned entry to the base.

**Self-relative.** Newer kernels drop `kallsyms_relative_base` altogether. Each entry
is written as `_text - . + offset`
(v7.0 `scripts/kallsyms.c`, under
[`pc_relative`](https://elixir.bootlin.com/linux/v7.0/source/scripts/kallsyms.c#L428)), so the address is the entry's own address plus its value
([v7.0 `offset_to_ptr`](https://elixir.bootlin.com/linux/v7.0/source/kernel/kallsyms.c#L157)).
There is no base word to find. Pakunoda recognises this form by computing
`4*j + offsets[j]` for every slot *j*: in a self-relative table that sequence is
sorted, because symbols are sorted by address, while the raw entries fall by about 4
per slot. The form must also pass further gates before it is accepted: no base word in
the slot after the table, a full permutation in `kallsyms_seqs_of_names`, a plausible
span, and agreement with known physical anchors. Pakunoda then pins the frame on the
text symbol `_text` (or `_stext`) at the architecture's link base. The result is in
the *link* frame, so kallsyms alone cannot measure the KASLR slide; see
[KASLR](kaslr.md) and [Address frames](address-frames.md).

## Finding the tables in a raw dump

`KallsymsScanner` has no section table to go on. It searches for the most distinctive
table first and derives the rest from it.

```mermaid
flowchart TD
    N{vmcoreinfo names<br/>the token tables?} -- yes --> D[Read tables where the note says]
    N -- no --> H[Search near banner and BTF hints:<br/>4, 16, 64 MB]
    H --> TI[Find token_index candidates]
    TI --> TT[Rebuild token_table backwards<br/>from the index]
    TT --> M[Count markers below the token table]
    M --> NS[num_syms from the markers]
    NS --> NM[Decode kallsyms_names]
    NM --> A[Classify and read the address table]
    A --> V{Validated?}
    V -- no --> F[Fallback regions, then slow path]
    D --> A
```

**Directed path.** Recent kernels publish the table addresses in the
[VMCOREINFO](vmcoreinfo.md) note, from
[`kallsyms_names`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L215)
to
[`kallsyms_relative_base`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L220).
When the note names both the token table and the token index, Pakunoda reads them
there (`locate_tables_from_note` in
[`scanners/kallsyms_directed.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_directed.py)).
It then checks that every table the decode found sits exactly where the note says,
and that the decoded `_stext` equals the note's. A refusal is recorded with its reason,
for example "note-located table is not decisive", and the search path runs instead.

**Token index first.** `kallsyms_token_index` is 256 non-decreasing `u16` values
starting at 0, and the difference between neighbours is the length of a token plus
its NUL. That is a strong shape. The fast path sweeps for it with a pattern, then
rebuilds the token table *backwards* from it and requires at least 90 % of the steps
to agree with the token lengths.

**Slow path.** If the fast path finds nothing, the scanner reads regions in 4 MB
chunks with an 8 KB overlap. A NUL-density pre-filter skips tiles that cannot hold the
NUL-separated token table. A candidate token table must have 256 printable tokens with
a symbol-name alphabet; the token index is then searched *forward* from it.

**Markers and count.** The markers sit below the token table. On 6.2 and 6.3,
`kallsyms_seqs_of_names` sits in between, so the search window widens if the first
one finds nothing. The number of markers bounds `kallsyms_num_syms`, which is read just
before the names. If that fails, a backward sweep looks for a count the markers allow.

**Addresses last.** The address table is read either before `kallsyms_num_syms`
(older layout) or after the token index (newer layout). On the newer layout Pakunoda
first tests whether the word after the offsets is a plausible base. If not, it tests
the self-relative form.

**Acceptance.** A decoded table is dropped when its `_stext` is not a kernel address,
when a sample from the middle of the table is not mostly kernel addresses, or when a
markers-constrained table names none of `init_task`, `_stext` and `_text`. The second
marker must equal the byte span of the first 256 names, or the markers are withheld.

## Type letters and what gets emitted

The type letter is the `nm` letter the linker gave the symbol: `T`/`t` for text,
`D`/`d` for data, `B`/`b` for BSS, `R`/`r` for read-only data, `W`/`w` for weak, `V`/`v`
for weak objects, `A` for absolute. Upper case is global, lower case is file-local.
[`read_symbol`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L121)
stores it as the first character of each name.

Pakunoda emits symbols of the types `T`, `D`, `B`, `R`, `A` and `W` (either case),
always keeps the names Volatility requires, and drops compiler noise such as `.L`,
`__pfx_` and `__cfi_` labels. When a name appears twice, the global copy wins over a
file-local one.

## When kallsyms holds only text

By default kallsyms keeps only functions.
[`symbol_valid`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L204)
drops every symbol outside the text and init-text ranges unless
[`all_symbols`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L64)
is set, and it is set only by
[`KALLSYMS_ALL`](https://elixir.bootlin.com/linux/v6.12/source/init/Kconfig#L1831).
Section markers named `__start_*` and `__stop_*` survive, so even a text-only table
can hold a stray data letter.

The consequence for forensics is direct: with `CONFIG_KALLSYMS_ALL=n`, `init_task`,
`init_mm` and every other data symbol are absent from the table. The table still
decodes and still pins text addresses, but it no longer answers the questions a
profile needs. Pakunoda measures this rather than guessing: a non-empty table whose
share of data-type letters (`d D b B r R v V`) is below 1 % is classed as text-only
(`measured_regime_from_census` in
[`pipeline_stages/layout_leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py)).
The missing data symbols then come from other sources: the [VMCOREINFO](vmcoreinfo.md)
note, the `__ksymtab` export table, and words read out of
[`init_task`](init-task.md) itself. See [Regimes](regimes.md) and
[Without kallsyms](../no-kallsyms/index.md).

!!! note "Not supported"
    Every path needs a 256-entry token table and token index. A kernel whose kallsyms
    table lacks them is not decoded.
