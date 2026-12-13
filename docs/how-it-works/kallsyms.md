# kallsyms

How does Pakunoda locate and decode the compressed symbol table in a memory dump?

The Linux kernel uses kallsyms to associate symbol names with addresses. The entries appear in
`/proc/kallsyms` and allow the kernel to identify a function in an oops report. A Volatility
profile requires the addresses of several global objects, including
[`init_task`](../reference/glossary.md#init-task),
[`linux_banner`](../reference/glossary.md#banner-linux-banner) and `init_mm`. A full kallsyms
table can supply all of them from the image.

At link time, `scripts/kallsyms.c` generates the table
([`write_src`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L352)). At
runtime, `kernel/kallsyms.c` reads it
([`kallsyms_expand_symbol`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kallsyms.c#L42)).
Like [BTF](../reference/glossary.md#btf), kallsyms resides in the read-only data near the
banner.

The figure shows what a decoded table provides and how its entries become ISF symbols.

![Four decoded kallsyms entries with runtime address, type letter and name: two text symbols that every table holds and two data symbols that only a CONFIG_KALLSYMS_ALL=y table holds, and the ISF symbols entries with link-time addresses after the KASLR slide is removed](../assets/diagrams/kallsyms-symbols-to-isf.svg)

## The tables

The kernel stores kallsyms in a sequence of arrays and individual values. For v6.12, `write_src`
produces the following order.

| Table | Type | Content |
|---|---|---|
| [`kallsyms_num_syms`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L370) | `unsigned int` | Number of symbols |
| [`kallsyms_names`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L379) | `u8[]` | One compressed entry per symbol. The length gives the number of token bytes that follow. |
| [`kallsyms_markers`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L425) | `unsigned int[]` | Byte offset of every 256th symbol in `kallsyms_names` |
| [`kallsyms_token_table`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L432) | `char[]` | 256 consecutive NUL-terminated tokens |
| [`kallsyms_token_index`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L442) | `u16[256]` | Start offset of each token in `kallsyms_token_table` |
| [`kallsyms_offsets`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L447) | `int[]` | One 32-bit address entry per symbol |
| [`kallsyms_relative_base`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L481) | `unsigned long` | Base address for the offsets |
| [`kallsyms_seqs_of_names`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L490) | 3-byte entries | Symbol indices in name order for fast lookup |

The declarations in `kallsyms_internal.h` begin with
[`kallsyms_offsets`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kallsyms_internal.h#L7).
Through v6.3, the kernel placed the address table *before* `kallsyms_num_syms` (see
[v4.18 `kallsyms_addresses`](https://elixir.bootlin.com/linux/v4.18/source/scripts/kallsyms.c#L361)).
The array `kallsyms_seqs_of_names` first appeared in v6.2
([v6.2 `kallsyms_seqs_of_names`](https://elixir.bootlin.com/linux/v6.2/source/scripts/kallsyms.c#L602)).
Since the position of the address table depends on the kernel version, Pakunoda examines both
sides of the names.

![kallsyms tables in v6.12 memory order, one symbol decoded through the token index and token table, and the rules that turn its address-table entry into an address, including the KALLSYMS_ABSOLUTE_PERCPU rule](../assets/diagrams/kallsyms-tables.svg)

## How one name is decoded

To compress the names, `scripts/kallsyms.c` builds a dictionary with 256 entries. It finds the
most frequent byte pairs across all names and replaces them with unused byte values. The
procedure continues until every value represents a token of one or more characters or no pair
remains
([`token_profit`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L617)). Each
entry in `kallsyms_names` then consists of a length and a sequence of token numbers.

The function
[`kallsyms_expand_symbol`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kallsyms.c#L42)
reconstructs the name in three steps.

1. Read the length byte. If its most significant bit is set, include the next byte and calculate
   `(len & 0x7F) | (next << 7)`.
2. Use each of the next `len` bytes as an index into `kallsyms_token_index`. The entry gives the
   offset of a NUL-terminated token in `kallsyms_token_table`. Append the characters of this
   token to the result.
3. Separate the first character, which identifies the symbol type
   ([`kallsyms_get_symbol_type`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kallsyms.c#L102)),
   from the name.

Entry *i* of the address table gives the address of symbol *i*. The names have variable lengths,
so locating an individual name requires a starting offset. With `kallsyms_markers`,
[`get_symbol_offset`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kallsyms.c#L116) can
jump to the block at `i >> 8` and read the remaining entries in sequence.

## Three ways to store an address

Pakunoda supports three address encodings. In
[`scanners/kallsyms_scanner.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L124),
six `ContainerShape` values distinguish the encoding, the position of the table relative to
`kallsyms_num_syms` and the word size.

**Absolute.** Before v7.0, kernels without `CONFIG_KALLSYMS_BASE_RELATIVE` stored full pointers
in `kallsyms_addresses`
([v4.18 `kallsyms_addresses`](https://elixir.bootlin.com/linux/v4.18/source/kernel/kallsyms.c#L147)).
Before v4.6, all kernels used this representation
([v4.5 `kallsyms_addresses`](https://elixir.bootlin.com/linux/v4.5/source/scripts/kallsyms.c#L356)).
When v4.6 introduced
[`KALLSYMS_BASE_RELATIVE`](https://elixir.bootlin.com/linux/v4.6/source/init/Kconfig#L1428),
only IA64 and 64-bit TILE builds lacked the option. Each pointer occupies 8 bytes on a 64-bit
kernel and 4 bytes on a 32-bit kernel.

Pakunoda also reads an array of absolute 32-bit addresses after the token index
(`forward_absolute_u32`). The code associates this layout with 32-bit Linux 7.0 kernels built
without `CONFIG_RELOCATABLE` (see
[`addr`](https://elixir.bootlin.com/linux/v7.0/source/scripts/kallsyms.c#L441)). Only synthetic
test data exercise this case.

**Base-relative.** Each entry occupies 32 bits and normally gives an offset from
`kallsyms_relative_base`
([v6.12 `kallsyms_sym_address`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kallsyms.c#L149)).
With
[`KALLSYMS_ABSOLUTE_PERCPU`](https://elixir.bootlin.com/linux/v6.12/source/init/Kconfig#L1849),
the sign determines how to interpret it. A non-negative entry already gives the absolute value,
i.e. a per-CPU offset. For a negative entry, the address is `relative_base - 1 - entry`.

Only x86_64 SMP kernels from v4.6 through v6.14 use this configuration option. Version 6.15
removed the option (see
[`KALLSYMS_ABSOLUTE_PERCPU`](https://elixir.bootlin.com/linux/v6.14/source/init/Kconfig#L1872)
in v6.14). On x86_64, Pakunoda applies this rule if any of the first
[500](../reference/thresholds.md#kallsyms-percpu-sample) entries is negative. Otherwise, it adds
each unsigned offset to the base.

**Self-relative.** Version 6.19 still includes
[`kallsyms_relative_base`](https://elixir.bootlin.com/linux/v6.19/source/scripts/kallsyms.c#L457).
From v7.0 onwards, the kernel omits `kallsyms_relative_base`. On a 64-bit build or one with
`CONFIG_RELOCATABLE`
([`CONFIG_RELOCATABLE`](https://elixir.bootlin.com/linux/v7.0/source/scripts/link-vmlinux.sh#L118)),
`scripts/kallsyms.c` writes `_text - . + offset` for each entry (see
[`pc_relative`](https://elixir.bootlin.com/linux/v7.0/source/scripts/kallsyms.c#L428) in v7.0).
Adding the stored value to the address of the entry gives the symbol address
([v7.0 `offset_to_ptr`](https://elixir.bootlin.com/linux/v7.0/source/kernel/kallsyms.c#L157)).
This encoding requires no separate base word.

For each slot *j*, Pakunoda calculates `4*j + offsets[j]`, the distance of the symbol from the
start of the table. The kernel orders the symbols by address, so these distances cannot
decrease. The raw offsets can decrease when adjacent symbols lie less than 4 bytes apart, since
each entry subtracts `4*j` from the distance.

The order alone cannot identify the encoding. The table must contain at least 10,000 symbols and
have no acceptable base word in the slot after the offsets. In addition,
`kallsyms_seqs_of_names` must be a complete permutation, the address span must lie between 1 MiB
and 1 GiB and each anchor common to the table and the physical readings must agree with its
known location.

To obtain absolute addresses, Pakunoda uses `_text` at the architecture's
[link base](../reference/glossary.md#link-base) or, if necessary, `_stext`. On x86_64 the
addresses coincide. On arm64, `_stext` marks the start of the 64 KiB-aligned `.text` section
after `_text`
([`_stext`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L174)).
The architecture-specific code accounts for this distance.

All resolved addresses must lie in the kernel-text range. As the result is in the
[*link* frame](../reference/glossary.md#link-frame), this table alone cannot establish the KASLR
[slide](../reference/glossary.md#slide). See [KASLR](kaslr.md) and
[Address frames](address-frames.md).

## Finding the tables in a raw dump

The scanner `KallsymsScanner` has no section table. When a note gives the locations of the
tables, it first tries the directed path. Otherwise, or if this attempt fails, the search starts
with the characteristic pattern of the token index.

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

On the search path, the scanner looks for `token_index` within 4, 16 and 64 MiB of the banner
and BTF hints. Only the fast path runs in these windows. The search can stop here if a table
contains at least [10,000](../reference/thresholds.md#kallsyms-min-kernel-num-symbols) emitted
symbols and the running kernel's note does not contradict it. Otherwise, the scanner examines
the architecture's regions and then the rest of mapped memory. In each region, it tries the fast
path before the slow path. See [Details](#details) for the individual checks.

**Directed path.** Since v6.0, the kernel can publish the table addresses in the
[VMCOREINFO](vmcoreinfo.md) note
([v6.0 `kallsyms_names`](https://elixir.bootlin.com/linux/v6.0/source/kernel/crash_core.c#L496)).
The entries extend from
[`kallsyms_names`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L215) to
[`kallsyms_relative_base`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L220),
or to
[`kallsyms_offsets`](https://elixir.bootlin.com/linux/v7.0/source/kernel/vmcore_info.c#L246)
from v7.0 onwards. When the note identifies both the token table and its index and supplies the
[image delta](../reference/glossary.md#image-delta), `locate_tables_from_note` in
[`scanners/kallsyms_directed.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_directed.py)
determines their physical addresses.

Only x86_64 and AArch64 obtain this delta from the note, using `phys_base` and `kimage_voffset`,
respectively. Other architectures use the search. Once Pakunoda reads the two tables, both paths
use the same decoder.

For each table that both sources identify, the decoded location must agree exactly with the
note. Both sources must also supply `_stext` and agree on its runtime address. The result must
also meet the criteria for ending the search. If a check fails, Pakunoda records a
[refusal](../reference/glossary.md#decline-refusal) and its reason, e.g. "note-located table is
not decisive", and starts the regular search.

**Token index first.** The array `kallsyms_token_index` contains 256 strictly increasing `u16`
values starting at 0. The distance between successive offsets equals the token length plus one
byte for the NUL. Even an empty token therefore gives a step of 1. The fast path searches for
this pattern and reconstructs the token table *backwards* from the index. At least 90 % of the
steps must agree with the token lengths including their terminators.

**Slow path.** If the fast path finds nothing in an architecture or fallback region, the scanner
reads it in 4 MiB chunks with an overlap of 8 KiB. It uses the density of NUL bytes to exclude
areas that cannot contain the token table. For each candidate with 256 printable tokens and the
expected symbol characters, the scanner searches *forward* for the index. This method does not
run in the initial hint windows.

**Markers and count.** The markers precede the token table. In v6.2 and v6.3,
`kallsyms_seqs_of_names` lies between them. The scanner therefore widens the window if the first
search fails. The number of markers limits the possible values of `kallsyms_num_syms`, which
precedes the names. If a direct read fails, Pakunoda searches backwards for the count, first
within the range derived from the markers and then from 1,000 to 1,000,000.

**Addresses last.** In older layouts, the address table precedes `kallsyms_num_syms`. In newer
layouts, it follows the token index. For the latter, Pakunoda checks whether the word after the
offsets is a plausible base. If this check fails, the next alternatives are absolute u32
addresses on 32-bit kernels and then self-relative offsets.

**Acceptance.** Pakunoda discards an empty result or a table whose central address sample fails
the kernel-address check. The backward search also rejects a table that places `_stext` outside
kernel space. In its first count range, at least one of `init_task`, `_stext` and `_text` must
be present. The markers undergo a separate check. If the second marker differs from the byte
span of the first 256 names, the address of the marker array is
[withheld](../reference/glossary.md#withheld).

## Type letters and what gets emitted

For each symbol,
[`read_symbol`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L121) stores
the type letter printed by `nm` as the first character of the encoded name. These letters
identify text (`T`/`t`), data (`D`/`d`), BSS (`B`/`b`), read-only data (`R`/`r`), weak symbols
(`W`/`w`), weak objects (`V`/`v`) and absolute values (`A`).

In most cases, uppercase indicates a global symbol and lowercase a file-local symbol. For `W`
and `V`, uppercase indicates a defined weak symbol and lowercase an undefined one.

For a non-zero address, Pakunoda retains names that Volatility requires. For other names it
accepts the types `T`, `D`, `B`, `R`, `A` and `W` in either case and excludes compiler-generated
labels such as `.L`, `__pfx_` and `__cfi_`. If a name occurs twice, an uppercase `T`, `D`, `B`
or `R` takes precedence over a letter outside this group. For entries of equal priority,
Pakunoda keeps the higher address (see [What is emitted](#what-is-emitted)).

## When kallsyms holds only text

By default, kallsyms retains text symbols. Unless
[`all_symbols`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L64) is set
through [`KALLSYMS_ALL`](https://elixir.bootlin.com/linux/v6.12/source/init/Kconfig#L1831),
[`symbol_valid`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L204) excludes
symbols outside the text and init-text ranges. Since v6.10, the kernel has also retained the
section markers `__start_*` and `__stop_*`
([`__start_`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L215)). A
text-only table can therefore contain a few data symbols. Through v6.9, the same range check
applied to these markers as to other symbols
([`all_symbols`](https://elixir.bootlin.com/linux/v6.9/source/scripts/kallsyms.c#L213)).

With `CONFIG_KALLSYMS_ALL=n`, the table can still provide text addresses, but data symbols such
as `init_task` and `init_mm` are missing. Pakunoda classifies the table from the symbols it
emits. For a non-empty table, `measured_regime_from_census` in
[`pipeline_stages/layout_leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py)
reports a text-only table if fewer than 1 % of the entries have a data-type letter
(`d D b B r R v V`).

The [VMCOREINFO](vmcoreinfo.md) note, the [`__ksymtab`](../reference/glossary.md#ksymtab) export
table and the contents of [`init_task`](init-task.md) can supply missing data symbols. See
[Regimes](regimes.md) and [Without kallsyms](../no-kallsyms/index.md).

## Details

The following steps cover the note, tokens, markers, symbol count, addresses and acceptance
checks in the diagram. The last two sections explain which symbols Pakunoda retains and how it
classifies the table. Each step identifies the input, the check, the basis for the limits and
the tests. The constants link to their entries in [Thresholds](../reference/thresholds.md).

### The note-directed path

**What is read.** Pakunoda reads the `SYMBOL()` entries in the
[vmcoreinfo](../reference/glossary.md#vmcoreinfo) note, from
[`kallsyms_names`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L215)
through
[`kallsyms_relative_base`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L220)
or, since v7.0, through `kallsyms_offsets`. It also reads `SYMBOL(_stext)` and derives the image
delta from `NUMBER(phys_base)` on x86_64 or `NUMBER(kimage_voffset)` on AArch64. A table in the
link frame also requires `KERNELOFFSET` for comparison.

**The check.** The note must identify both `kallsyms_token_table` and `kallsyms_token_index` and
provide the image delta. At the resulting physical address, Pakunoda checks the full index
directly, skipping the initial regular expression search. The token table must precede the index
by at most `values[255] + 63` bytes. The function
[`_read_directed_tokens`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L1117)
applies the same token checks and requires at least 90 % agreement between the index steps and
the token lengths including their terminators.

The regular decoder then reads the remaining tables without inferring a missing base. Each
location that the decoder and the note have in common must match exactly. Both sources must
identify `_stext`. Pakunoda compares the runtime addresses directly. For a table in the link
frame, it adds the note's offset before checking for equality. The table must also satisfy the
criteria under *When the search stops*. If any check fails, Pakunoda records the reason for
refusal and starts the search
([`_scan`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L990)).

**Why.** The kernel specifies the table locations in the note. No numerical threshold determines
where to read, although the data at these addresses must still pass the regular checks. If the
note lacks the entries, e.g. on older kernels or with `CONFIG_KALLSYMS=n`, Pakunoda proceeds to
the search.

**Pinned by.** [`test_kallsyms_vmcoreinfo_directed.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_kallsyms_vmcoreinfo_directed.py#L175)
(`TestDirectedPathAccepted`, `TestFallsBackToTheSearch`).

### Finding `kallsyms_token_index` and the token table

**What is read.** The function `write_src` places 256
[`asciz`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L437) strings in
sequence. For each token, it saves the starting offset in
[`best_idx`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L435) and advances
the offset by `strlen + 1`. The resulting
[`kallsyms_token_index`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L442)
consists of 256 `.short` values and occupies 512 bytes. The same layout occurs in
[v4.18 `kallsyms_token_index`](https://elixir.bootlin.com/linux/v4.18/source/scripts/kallsyms.c#L452).

To build the dictionary,
[`optimize_result`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L603)
assigns the most profitable pair of existing tokens to an unused byte value. This procedure can
produce long tokens and leave some entries empty.

**The check.** The fast path examines the index in two stages.

1. Search at 4-byte boundaries with the regular expression from
   [`token_index_sweep_pattern`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/orientation.py#L139).
   Entry 0 must contain two zero bytes. For entries 1 through 5, the high byte must be 0. The
   low byte of entry 1 must lie between 1 and 31. For entry *k*, the general range is *k* to
   48·*k*. The last entry whose high byte must be zero is entry `255 // 48`, i.e. 5. The sweep
   keeps up to 131,072 matches per region
   ([`_TOKEN_INDEX_SWEEP_CAP`](../reference/thresholds.md#kallsyms-token-index-sweep-cap),
   [`_token_index_sweep`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L1480)).
2. Check the complete index with
   [`_has_token_index_shape`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/orientation.py#L281).
   The first three conditions are `values[0] == 0`, `1 <= values[1] <= 31` and
   `200 <= values[255] <= 4000`. Each step `values[i] - values[i-1]` must also lie between 1 and
   [48](../reference/thresholds.md#kallsyms-token-step-max).

For each qualifying index,
[`_reconstruct_token_table_backward`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L1723)
searches backwards for the token table. Its possible starting addresses are
`index - values[255] - s` for `s` from 1 through 63. This interval covers the last token
including its NUL (1 to 48 bytes) and 0 to
[15](../reference/thresholds.md#kallsyms-token-table-gap) bytes of padding.

From v5.0 through v6.19, the kernel used `.balign` for each table. This adds at most 7 bytes on
a 64-bit build and 3 bytes on a 32-bit build
([`ALGN`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L362),
[`ALGN`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L365)). Since v7.0,
[`.balign 4`](https://elixir.bootlin.com/linux/v7.0/source/scripts/kallsyms.c#L283) has limited
the padding to 3 bytes on both. The allowance of 15 bytes exceeds both limits.

Older kernels require special consideration. Through v4.20, the kernel used `.align 8`
([`ALGN`](https://elixir.bootlin.com/linux/v4.20/source/scripts/kallsyms.c#L337)). On arm64, GNU
as interprets 8 as an exponent, which places each table on a 256-byte boundary. The padding can
then exceed 15 bytes.

At each proposed start,
[`_read_tokens_at`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L1774)
uses the index to read 256 tokens. Each token must contain only printable ASCII characters and
terminate with a NUL within 48 bytes. Together, the tokens must include `_` and a lowercase
letter.

The function
[`_token_steps_agree`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L1801)
counts the steps that equal `len(token) + 1`. At least 90 % of the 255 steps, i.e. 230, must
agree. Pakunoda selects the start with the most agreements. If several starts tie, it prefers
the one with the greatest total token length.

**Why these values.**

- *Steps of 1 to 48 bytes.* An empty token still occupies one byte for the NUL. Pakunoda sets
  the upper limit to
  [`KALLSYMS_MAX_TOKEN_LEN`](../reference/thresholds.md#kallsyms-max-token-len) plus one. Linux
  imposes no such limit. For a v6.14 kernel with `CONFIG_RUST`, the docstring records a maximum
  observed length of 47 bytes. The file `measurements.json` contains no token lengths.
- *`values[1]` from 1 to 31* ([min](../reference/thresholds.md#token-index-first-min),
  [max](../reference/thresholds.md#token-index-first-max)). This value gives the length of token
  0 plus one. The upper limit is a heuristic bound, not calibrated. It is stricter than the
  general step limit and excludes tables whose first token exceeds 30 bytes. A higher limit
  would admit more random arrays.
- *`values[255]` from 200 to 4000* ([min](../reference/thresholds.md#token-index-last-min),
  [max](../reference/thresholds.md#token-index-last-max)). The interval is a heuristic bound,
  not calibrated. Since all 255 steps are at least 1, the last offset is already at least 255.
  The upper limit restricts the average step for tokens 0 through 254 to approximately 15.7
  bytes, including one NUL per token. This leaves 14.7 bytes on average for the token itself. A
  larger average excludes the table, whereas raising the limit would admit more random arrays.
- *90 % agreement*
  ([`_MIN_TOKEN_STEP_AGREEMENT`](../reference/thresholds.md#kallsyms-token-step-agreement)). A
  complete table accounts for all 255 steps because the kernel stores the tokens consecutively
  without sharing suffixes. The 90 % requirement is heuristic and has no empirical calibration.
  It tolerates a damaged byte. Requiring 100 % agreement could exclude a table after a single
  change, while a much lower threshold could admit a starting address a few bytes away from the
  correct one.
- *Sweep limit.* Every match still has to pass the full index check. The code sets the limit
  above the largest number of matches observed in a whole-image scan, which occurred on a
  non-Linux image. This leaves room for a complete sweep. The count is absent from
  `measurements.json`.

![kallsyms_token_index as 256 increasing u16 offsets into kallsyms_token_table, with the checked bounds marked on entries 0, 1, the steps and entry 255](../assets/diagrams/kallsyms-token-index-shape.svg)

**Worked example** (illustrative values as in the figure). At physical address `0x02b4c710`, the
sweep finds the 256 values `0, 3, 6, 7, 12, …, 1820`. Entry 1 lies between 1 and 31, the last
entry lies between 200 and 4000 and each step is between 1 and 48.

The last token, `_ops`, occupies 5 bytes including the NUL. The tokens therefore occupy 1,825
bytes. On a 64-bit kernel from v5.0 through v6.19, each table starts on an 8-byte boundary
([`ALGN`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L362)). The 7 padding
bytes give `s = 12`.

Subtracting the last offset and this span gives `0x02b4c710 - 1820 - 12 = 0x02b4bfe8`. At this
address, the index identifies `_d`, `et`, an empty token, `init`, …, `_ops`. All 255 steps agree
with the token lengths including the NULs.

**The slow path.** During the search of the architecture's regions and the remaining mapped
memory,
[`_search_region`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L1387)
starts the slow path only if the fast path failed in the same region. The initial search near
the hints omits this step. The subsequent sweep also covers the readable bytes of the hint
windows. It reads chunks of [4 MiB](../reference/thresholds.md#kallsyms-slow-path-chunk) with an
overlap of [8 KiB](../reference/thresholds.md#kallsyms-slow-path-overlap) so that a table and
its index can be read together across a chunk boundary.

By default,
[`_candidate_spans`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L1932)
divides each chunk into tiles of [4 KiB](../reference/thresholds.md#kallsyms-candidate-tile). A
tile must contain a printable byte. Except for the last tile, the scanner also requires at least
256 NUL bytes in the tile and its immediate successor combined.

These conditions follow from the layout that the slow path accepts. With the default settings,
each of the 256 tokens can contain up to 12 characters
([`KALLSYMS_SLOW_PATH_TOKEN_LEN`](../reference/thresholds.md#kallsyms-slow-path-token-len)) and
a terminating NUL. The entire table occupies at most 3,328 bytes and fits within two adjacent
tiles even when it starts near a boundary. The first token starts with a printable character.

A page of zeros fails the character check. Ordinary text usually fails the NUL count. For the
last tile in a chunk, the character check suffices because the overlap covers tables that extend
into the next chunk.

For each remaining span,
[`_try_parse_token_table`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L2024)
parses 256 printable tokens and applies the same alphabet check. The function
[`_token_index_after`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L1919)
then looks for the index at the next 4- or 8-byte boundary. Entry 0 must be 0, the offsets must
never decrease and entry 1 must equal the first token's length plus one.

The default 12-byte limit controls the cost of the slow path. It is independent of the kernel's
encoding. The fast path can recognise longer tokens of up to 47 bytes.

**When the search stops.** A table can end the search immediately if the running kernel's note
does not contradict it, the confidence is at least
[0.6](../reference/thresholds.md#kallsyms-early-exit-confidence) and the decoder emits at least
10,000 symbols
([`_MIN_KERNEL_NUM_SYMBOLS`](../reference/thresholds.md#kallsyms-min-kernel-num-symbols),
[`_is_decisive`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L1365)).
The score starts at [0.5](../reference/thresholds.md#kallsyms-confidence-base) and increases by
0.05 for each required Volatility symbol, up to 0.9. Two required symbols therefore suffice for
a score of 0.6.

Among nine System.map files, the smallest measured text count was 13,682 `T/t/W/w` entries on a
2.6.26 [x86_32](../reference/glossary.md#x86-32) kernel (`text_symbol_count`). The limit of
10,000 allows even this kernel's text-only table to end the search while excluding smaller
fragments in the page cache.

A table with at least 10,000 symbols that the note does not contradict can also stop the search
at the end of the current hint radius, regardless of confidence. Pakunoda then stops widening
the window and skips the regional sweep.

The scan runs at most twice. On the first pass, the decoder requires a stored base for a
base-relative table. The second pass permits an inferred `kallsyms_relative_base`. The function
[`_first_pass_is_final`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L1170)
skips this pass if the first one found a sufficiently large table without a contradiction. It
also skips the second pass if no candidate reached the decoder or if no decode reached a
decision about the base. In either case, allowing an inferred base would make no difference.

**Pinned by.** The tests in
[`test_kallsyms_token_index_fast.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_kallsyms_token_index_fast.py#L591)
cover the first and last entries. In
[`TestTokenIndexValidator`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_kallsyms_scanner.py#L63),
both a step of 49 and a decrease must fail. For `values[1]`, the cases in
[`test_orientation.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_orientation.py#L424)
accept 1 and 31 and reject 32. They also reject a step of 60.
[Its depth test](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_orientation.py#L595)
checks how the sweep depth depends on the step. The tests in
[`test_kallsyms_long_tokens.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_kallsyms_long_tokens.py#L78)
cover the 47-byte limit, backward reconstruction and step agreement. For the prefilter and
omission of the second pass, see
[`test_kallsyms_candidate_spans.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_kallsyms_candidate_spans.py#L70).
No test isolates the upper limit of 4000. Every case above this limit also violates the step
limit.

### Markers, `kallsyms_num_syms` and the names

**What is read.** For every 256th symbol, `write_src` stores the current byte offset in
`kallsyms_names`
([`markers`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L383)).
Consequently, the array contains
[`markers_cnt`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L376) =
`ceil(num_syms / 256)` entries. In v6.12, the kernel writes
[`kallsyms_markers`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L425)
immediately before the token table and uses
[`kallsyms_markers`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kallsyms.c#L125)`[pos >> 8]`
to find the block that contains a given name.

Since v4.20, each marker occupies one `.long` (u32, see
[v4.20 `kallsyms_markers`](https://elixir.bootlin.com/linux/v4.20/source/scripts/kallsyms.c#L433)).
Through v4.19, the kernel used `PTR`, so the entry size depended on the pointer width
([v4.18 `kallsyms_markers`](https://elixir.bootlin.com/linux/v4.18/source/scripts/kallsyms.c#L435)).

The symbol count
[`kallsyms_num_syms`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L370)
precedes the names. As with the markers, the kernel uses `.long` from v4.20 onwards and a
pointer-sized value through v4.19
([v4.19 `kallsyms_num_syms`](https://elixir.bootlin.com/linux/v4.19/source/scripts/kallsyms.c#L407)).
The first byte of each name entry encodes its length. Since v6.1, a set high bit indicates a
second length byte
([`len`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kallsyms.c#L57)). In
[v4.18 `len`](https://elixir.bootlin.com/linux/v4.18/source/scripts/kallsyms.c#L426), the length
always occupies one byte.

**The check.**

1. *Find the markers*
   ([`_count_markers`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L2079)).
   Examine the [256 KiB](../reference/thresholds.md#kallsyms-markers-window) before the token
   table. If necessary, increase the window to
   [2 MiB](../reference/thresholds.md#kallsyms-markers-window-wide). First try gaps of 0 through
   63 bytes and read backwards. If this fails, search the entire window for an aligned zero and
   read forwards. A valid sequence starts at 0 and contains at least 50 entries. Each step must
   lie between [256](../reference/thresholds.md#kallsyms-marker-min-step) bytes and
   [1 MiB](../reference/thresholds.md#kallsyms-marker-max-step), and each value must be below
   [100,000,000](../reference/thresholds.md#kallsyms-marker-max-value). The scanner tries 4-byte
   entries and, on 64-bit kernels, also 8-byte entries.
2. *Read the count directly*
   ([`_num_syms_values_near`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L2436)).
   The last marker and the size of one additional block, estimated from the last two markers,
   indicate where the names begin. The last marker must be non-zero and at most 16 MiB. Near the
   estimated start, the scanner considers each aligned u32 in `[count·256 − 255, count·256]`,
   with a lower limit of 1,000. Here, `count` denotes the number of markers.
3. *Locate the first name*
   ([`_choose_names_start`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L2560)).
   The names start 8 or 4 bytes after the count. If `markers[1]` is available, prefer the start
   at which the first 256 names occupy exactly `markers[1]` bytes. If the marker is absent or
   neither start matches, select the start that yields the most known kernel symbols among the
   first 1,000 names. Stop decoding if the length is 0 or exceeds
   [512](../reference/thresholds.md#kallsyms-max-name-len) bytes. A direct candidate must yield
   at least two known kernel symbols or one symbol that Volatility requires.
4. *Search backwards for the count*
   ([`_decode_backward`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L2886)).
   If no direct candidate yields a table, examine u32 values up to 8 MiB before the token table,
   starting with the nearest. With markers, use `count·256 ± max((count·256) // 10, 512)` first,
   restricted to the configured limits. Then try the full configured range from
   [1,000](../reference/thresholds.md#config-num-syms-min) to
   [1,000,000](../reference/thresholds.md#config-num-syms-max). Try candidates preceded by a
   plausible `kallsyms_relative_base` first, then at most
   [256](../reference/thresholds.md#kallsyms-implausible-base-candidates) of the others. Require
   [2](../reference/thresholds.md#kallsyms-names-min-known-first) known names in the first range
   or [3](../reference/thresholds.md#kallsyms-names-min-known-retry) in the second. One name
   required by Volatility suffices in either case. Without markers, the configured range comes
   first and requires only 2 known names. The decoder must recover at least
   [90 %](../reference/thresholds.md#kallsyms-decode-fraction) of the stated count
   ([`_backward_names`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L3127)).
5. *Publish the markers*
   ([`_validated_markers_phys`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L2339)).
   The array must follow the start of `kallsyms_names`. All `ceil(num_syms / 256)` entries must
   be readable. The offsets must start at 0, never decrease and remain below the distance from
   the names to the array. The second marker, `markers[1]`, must lie between 1 byte and 1 MiB
   and equal the size of the first 256 names. If a check fails, the address is
   [withheld](../reference/glossary.md#withheld) because Volatility cannot distinguish an
   incorrect array from a valid one. Only the warning log records the reason. The run metadata
   omits it.

**Why these values.**

- *256 symbols per block* ([`_MARKER_BLOCK`](../reference/thresholds.md#kallsyms-marker-block)).
  The kernel obtains the block number with `i >> 8`. The last block can contain 1 to 256
  symbols, which places `num_syms` in `[count·256 − 255, count·256]`.
- *Marker position.* In v6.12, `kallsyms_markers` immediately precedes `kallsyms_token_table`.
  In v6.2 and v6.3, the intervening `kallsyms_seqs_of_names` occupies 3 bytes per symbol. As the
  comment on `_MARKERS_WINDOW_WIDE` explains, the narrow window reaches the markers for up to
  about 86,900 symbols. At 3.016 bytes per symbol, the wider 2 MiB window covers about 695,000
  symbols. The comment gives a more conservative estimate of 650,000.
- *Symbol count from 1,000 to 1,000,000.* The code gives no derivation for this interval. Among
  nine System.map files from v2.6.26 through v6.12, the largest contained 181,424 distinct names
  (`system_map_symbol_count`). The upper limit exceeds this measurement by a factor of more than
  five. The lower limit is heuristic. Raising it could exclude a small kernel, while lowering it
  would admit more unrelated u32 values during the backward search.
- *Maximum name length of 512.* The kernel sets
  [`KSYM_NAME_LEN`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/kallsyms.h#L18)
  to 512 from v6.1 onwards. Earlier kernels used 128
  ([v4.18 `KSYM_NAME_LEN`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/kallsyms.h#L17)).
  The compressed entry cannot exceed the length of the decoded name and its type letter.
- *Marker steps, the 50-entry minimum, the 16 MiB limit and the requirement for 2 or 3 known
  symbols.* These are heuristics without empirical calibration. A step below 256 bytes would
  allow less than one byte per symbol. A wider step range or a shorter sequence could admit
  unrelated arrays in ascending order. Requiring 90 % of the names allows for damage at the end
  of the array. At 100 %, a single damaged entry could exclude the entire table.

**Worked example** (illustrative values). We find 412 markers with a gap of 0 bytes before the
token table. The last marker is `0x1a2b40`. From the number of markers, we know that `num_syms`
lies between 105,217 and 105,472. A u32 with the value 105,301 lies 8 bytes before a possible
start of the names. From this position, the first 256 names occupy exactly `markers[1]` =
`0x1004` bytes. Pakunoda selects this start and decodes all 105,301 names.

**Pinned by.** The tests in
[`test_kallsyms_markers.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_kallsyms_markers.py#L139)
cover the forward search across a `seqs_of_names` gap, irregular sequences, the 16 MiB limit and
the wider window. The tests in
[`test_kallsyms_markers_validation.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_kallsyms_markers_validation.py#L110)
check name spans, ULEB128 lengths and each reason for withholding the address.

### The address table

**What is read.** Each offset occupies 32 bits. Through v6.3, the address table preceded the
symbol count. For example, in v6.1, `write_src` places
[`kallsyms_relative_base`](https://elixir.bootlin.com/linux/v6.1/source/scripts/kallsyms.c#L475)
immediately before
[`kallsyms_num_syms`](https://elixir.bootlin.com/linux/v6.1/source/scripts/kallsyms.c#L480).
Since v6.4, the table has followed the token index. In v6.12, the kernel writes
[`kallsyms_offsets`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L447) and
then
[`kallsyms_relative_base`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L481).

Before v7.0, a table built without
[`CONFIG_KALLSYMS_BASE_RELATIVE`](https://elixir.bootlin.com/linux/v4.18/source/kernel/kallsyms.c#L146)
contains full pointers
([v4.18 `kallsyms_addresses`](https://elixir.bootlin.com/linux/v4.18/source/kernel/kallsyms.c#L147)).
This applies to all kernels before v4.6. For tables that contain offsets, the kernel resolves
each address in
[`kallsyms_sym_address`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kallsyms.c#L149).

**The check.** After the token index,
[`_classify_forward_container`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L3580)
looks for an acceptable base word at byte offset `align(num_syms·4, pointer size)` from the
start of the array. A match indicates the base-relative layout. Otherwise, Pakunoda tries
absolute u32 addresses on 32-bit kernels and then self-relative offsets. If neither format fits,
the base-relative reader still searches for a base word.

A complete `kallsyms_seqs_of_names` permutation or agreement with the physical anchors can
establish the forward layout. Only if neither does so can the decoder try the older layout. In
this case,
[`_read_address_table`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L3339)
first interprets the word below `kallsyms_num_syms` as `kallsyms_relative_base`. The
alternatives are absolute u64 addresses on 64-bit kernels and then absolute u32 addresses.

In addition to an acceptable base, a base-relative table must pass two checks.

- For the older layout, at least three quarters of the first 32 offsets must have a magnitude of
  at most 256 MiB
  ([`_MAX_RELATIVE_OFFSET`](../reference/thresholds.md#kallsyms-max-relative-offset),
  [`_relative_offsets_plausible`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L3457)).
  For the newer layout, the count implied by the position of the base word must differ from
  `num_syms` by at most 1
  ([`_forward_count_agrees`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L3878)).
- After resolution, at least three quarters of a sample of 32 entries from the *middle* of the
  table must be kernel addresses
  ([`_mostly_in_kernel`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L4433)).

Before checking the sample,
[`_resolve_offsets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L4379)
resolves the offsets. On x86_64, a single negative entry among the first
[500](../reference/thresholds.md#kallsyms-percpu-sample) activates the
`KALLSYMS_ABSOLUTE_PERCPU` rule. This rule retains a non-negative entry as given and converts a
negative one to `base - 1 - entry`.

For a self-relative table, the values `4·j + offsets[j]` must be in ascending order, allowing
equal values. The difference between the last and first must be at least 1 MiB
([`_MIN_IMAGE_SPAN`](../reference/thresholds.md#kallsyms-min-image-span)) and at most 1 GiB
([`_MAX_IMAGE_SPAN`](../reference/thresholds.md#kallsyms-max-image-span),
[`_sorted_self_relative`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L4190)).
The additional checks in [Three ways to store an address](#three-ways-to-store-an-address) also
apply.

**Why these values.** The code gives no derivation for the three limits. For comparison, the
measured `image_span` (`_end - _text`) across 32 kernels ranged from 3.1 MiB (3,274,112 bytes on
a 2.6.26 x86_32 kernel) to 60.2 MiB (63,111,168 bytes on x86_64). An offset describes a distance
within the image. The 256 MiB limit is approximately four times the largest measured span.

The lower span limit of 1 MiB is approximately one third of the smallest image. The upper limit
of 1 GiB equals
[`KERNEL_IMAGE_SIZE`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64_types.h#L96)
on x86_64 with KASLR. Reducing the upper limit could exclude a large kernel. Increasing it could
admit an unrelated array of integers.

On x86_64 with `ABSOLUTE_PERCPU`, the first few hundred entries can contain small per-CPU
offsets. Checking the beginning of the table for kernel addresses could therefore exclude a
valid table. Pakunoda samples the middle instead. The three-quarters requirement is a heuristic
without empirical calibration.

![kallsyms tables in v6.12 memory order, one symbol decoded through the token index and token table, and the rules that turn its address-table entry into an address, including the KALLSYMS_ABSOLUTE_PERCPU rule](../assets/diagrams/kallsyms-tables.svg)

**Worked example** (illustrative values). An x86_64 table from v6.12 contains 105,301 entries.
The base word therefore lies `align(105,301 × 4, 8) = 421,208` bytes after the end of the index.
Its value, `0xffffffff81000000`, is an acceptable base.

Negative entries near the start of the table select the per-CPU rule. Entry 52,650 contains
`0xff3c5edf`, i.e. −`0xc3a121`. Applying `base − 1 − entry` gives `0xffffffff81c3a120`. This
address and the other 31 entries in the sample are kernel addresses.

**Pinned by.** The cases in
[`test_kallsyms_backward_address_table.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_kallsyms_backward_address_table.py#L59)
cover absolute u64 and u32 addresses and the per-CPU encoding. For the self-relative layout,
[`test_kallsyms_self_relative_table.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_kallsyms_self_relative_table.py#L603)
checks ordering, span and
[the two containers kept disjoint](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_kallsyms_self_relative_table.py#L220).
The tests in
[`test_kallsyms_forward_address_table.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_kallsyms_forward_address_table.py)
cover the central sample. In the older layout,
[`TestBackwardTableBaseGate`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_kallsyms_scanner.py#L1144)
verifies that Pakunoda rejects an invalid stored base.

### The acceptance gates

**What is read.** Pakunoda examines the decoded names and the addresses obtained for them.

**The check.** The backward search rejects a table that yields no symbols or resolves `_stext`
to an address outside the architecture's kernel address space
([`_stext_outside_kernel`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L3192)).
In the first count range, the emitted symbols must also include at least one of `init_task`,
`_stext` and `_text`
([`_lacks_essential_symbols`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L3216)).

The search tries the remaining candidates in this range before proceeding to the configured
range. The first range comes from the marker count. If no markers are available, the configured
range is the first and only range.

A table can pass the backward search without `init_task`. Pakunoda logs a warning in this case
because a build with [`KALLSYMS_ALL=n`](../reference/glossary.md#kallsyms-all) can legitimately
omit the symbol. A direct decode based on the markers skips the `_stext` and essential-symbol
checks.

**Why.** No numerical threshold applies. The symbol `_stext` identifies the start of kernel
text. An address outside kernel space indicates an incorrect base or count. Even with an
incorrect marker count, the names may decode without error. Requiring one of the three known
symbols detects a result that lacks all anchors while allowing a text-only table.

**Pinned by.** No unit test checks `_stext_outside_kernel` or `_lacks_essential_symbols` in
isolation.

### What is emitted

**What is read.** For each decoded pair `(type letter, name)`, Pakunoda looks up the
corresponding address.

**The check**
([`_should_emit_symbol`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L835)).
Pakunoda skips a name if the address is zero or its slot is missing. This also applies to
required names. After this check, the decoder retains each name that Volatility requires. Any
other symbol must have one of the type letters `T D B R A W` in either case.

For these other symbols,
[`_JUNK_SYMBOL_RE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L824)
excludes names that start with `.L…`, `.E_…`, `__pfx_…` or `__cfi_…`. It also excludes all-digit
names, names of at most one character and a `$` followed by a single lowercase letter. Examples
of the last case are the ARM mapping symbols `$a $d $t $x`.

For a duplicate name,
[`_replaces_duplicate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L854)
prefers an uppercase `T D B R` entry over one outside this group. If both entries have the same
priority, the one at the higher address takes precedence.

**Why.** With call padding enabled, objtool inserts a `__pfx_` label for the padding before each
function
([`elf_create_prefix_symbol`](https://elixir.bootlin.com/linux/v6.12/source/tools/objtool/elf.c#L820)).
These labels would double the function count without identifying additional objects.

Pakunoda retains `A` and `W` but gives neither letter global priority. For example, an `A` entry
can denote a per-CPU offset and conveys no information about linkage. The v6.12 kernel also
discards lowercase `w` symbols from the kallsyms input
([`w`](https://elixir.bootlin.com/linux/v6.12/source/scripts/mksysmap#L21)). When two file-local
objects have the same name, the address alone cannot distinguish their roles. Choosing the
higher address is a convention. A dwarf2json [ISF](../reference/glossary.md#isf) also stores
only one address per name.

**Worked example** (illustrative values). The table contains `t ext4_init` at
`0xffffffff8155a0c0` and `T ext4_init` at `0xffffffff81401000`. Despite its lower address, the
entry with uppercase `T` takes precedence. The decoder discards `t __pfx_start_kernel`.

**Pinned by.** [`TestEmitDecodedSymbols`, `TestDuplicateNamePolicy`, `TestGlobalTypeLetterSet`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_kallsyms_scanner.py#L875).

### Measuring the regime

**What is read.** The classification uses the type letters of the emitted symbols.

**The check.** The function
[`kallsyms_table_census`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_regime.py#L71)
counts the emitted symbols and those with a data-type letter (`d D b B r R v V`). For a
non-empty table,
[`measured_regime_from_census`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L119)
reports a text-only table if the fraction of data symbols is below 0.01
([`TEXT_ONLY_DATA_SHARE`](../reference/thresholds.md#text-only-data-share)). An empty census
gives `full`, so missing observations alone cannot trigger the text-only classification.

**Why this value.** Unless
[`all_symbols`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L64) is set,
[`symbol_valid`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L204) excludes
symbols outside the text ranges, with an exception for section markers from v6.10 onwards. As a
result, a text-only table contains very few data-type letters.

The nine measured System.map files contained 13,682 to 128,752 `T/t/W/w` entries and 28,297 to
181,424 distinct names (`text_symbol_count` and `system_map_symbol_count`). For the individual
maps, the estimated proportion of non-text names ranged from 24.5 % to 56.7 %. This estimate
compares a count of entries with a count of distinct names.

The 1 % threshold lies well below this range. It still accommodates the occasional data symbol
in a text range and the section markers retained since v6.10.

**Worked example** (illustrative values). Of 36,069 symbols, only one has a data-type letter.
The resulting fraction of about 0.003 % identifies a text-only table. A table with 47,000 data
symbols among 98,000 entries (approximately 48 %) is full.

**Pinned by.** See `test_measured_text_only_census_names_kallsyms_all_n` and the related cases
in
[`test_pipeline_layout_leg.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_layout_leg.py#L414).

!!! note "Not supported"
    All decoding paths require a token table and a token index with 256 entries each. Pakunoda
    cannot decode kallsyms if either table is missing.
