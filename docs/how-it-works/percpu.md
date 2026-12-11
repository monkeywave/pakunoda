# Per-CPU symbols

How Pakunoda names the kernel's [per-CPU variables](../reference/glossary.md#per-cpu-variable),
such as `runqueues`, and which address it writes into the [ISF](../reference/glossary.md#isf) for
each one.

On an SMP kernel, a per-CPU variable has one template in the kernel image and one live copy per
CPU. The ISF stores one address per symbol, and that address must be the one the build's own
symbol table gives. On some kernels that is a small section offset. On others it is a link-time virtual
address. Pakunoda has to tell the two apart, and it must never write both kinds into one profile.

## What per-CPU variables are in the kernel

On an SMP kernel, a variable declared with
[`DEFINE_PER_CPU`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/percpu-defs.h#L114)
goes into the section
[`PER_CPU_BASE_SECTION`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/percpu.h#L55),
`.data..percpu`. Without `CONFIG_SMP` the macro names `.data` instead
([`PER_CPU_BASE_SECTION`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/percpu.h#L57)),
so the variable is an ordinary global with one copy. The scheduler's
[`runqueues`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L120) uses
[`DEFINE_PER_CPU_SHARED_ALIGNED`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/percpu-defs.h#L142),
so its input section is `.data..percpu..shared_aligned`. The linker macro
[`PERCPU_INPUT`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L1035)
gathers that input and the others into `.data..percpu`, between
[`__per_cpu_start`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L1036)
and [`__per_cpu_end`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L1046).

The section is only a template. At boot, `setup_per_cpu_areas` allocates one unit per CPU,
copies the template into each, and records each unit's distance from the template:
[`__per_cpu_offset`](https://elixir.bootlin.com/linux/v6.12/source/mm/percpu.c#L3339)`[cpu]`
is [`pcpu_base_addr`](https://elixir.bootlin.com/linux/v6.12/source/mm/percpu.c#L3337) minus
`__per_cpu_start`, plus the unit's own offset (x86 does the same in its own
[`per_cpu_offset`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup_percpu.c#L170)
loop).

Code reaches CPU `n`'s copy through
[`per_cpu_ptr`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/percpu-defs.h#L233),
which adds [`per_cpu_offset`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/percpu.h#L21)
to the variable's address with
[`SHIFT_PERCPU_PTR`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/percpu-defs.h#L230).
[`this_cpu_ptr`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/percpu-defs.h#L246)
does the same for the running CPU. So on an SMP kernel, the address of a per-CPU variable is
never a copy. It is the template address, and every copy is that address plus a run-time
displacement.

Where the template sits depends on the architecture:

- **Inside the image.** The generic
  [`PERCPU_SECTION`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L1091)
  aligns to [`PAGE_SIZE`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L1092)
  and places the section at its ordinary link address. The arm64 linker script uses it
  ([`PERCPU_SECTION`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L269)),
  and so does x86 whenever it is not a 64-bit SMP build
  ([`PERCPU_SECTION`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L357)).
  Here `runqueues` is a kernel virtual address like any other global.
- **At virtual zero.** An x86_64 SMP kernel at v6.12 links the section with
  [`PERCPU_VADDR`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L231)
  at address 0; the comment above it says "percpu offsets are zero-based on SMP". The bytes still
  load inside the image, at
  [`__per_cpu_load`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L1073),
  but `runqueues` is now its offset into the section. The
  [kallsyms](../reference/glossary.md#kallsyms) table stores such symbols as offsets too, through
  `--absolute-percpu` from v3.15 and
  [`KALLSYMS_ABSOLUTE_PERCPU`](https://elixir.bootlin.com/linux/v6.12/source/init/Kconfig#L1849)
  from v4.6. Before v3.15 they are
  [`_text`](https://elixir.bootlin.com/linux/v3.14/source/scripts/kallsyms.c#L329)-relative,
  which still yields the offset; only [KASLR](../reference/glossary.md#kaslr) in v3.14 shifts
  them, and Pakunoda does not undo that.
  The zero base starts at v2.6.30
  ([`PERCPU_VADDR`](https://elixir.bootlin.com/linux/v2.6.30/source/arch/x86/kernel/vmlinux_64.lds.S#L228))
  and ends at v6.14
  ([`PERCPU_VADDR`](https://elixir.bootlin.com/linux/v6.14/source/arch/x86/kernel/vmlinux.lds.S#L225));
  from v6.15, x86_64 uses
  [`PERCPU_SECTION`](https://elixir.bootlin.com/linux/v6.15/source/arch/x86/kernel/vmlinux.lds.S#L333)
  like the other architectures.

![LINK: the .data..percpu section inside the image, where two variables the table already holds imply a page-aligned __per_cpu_start and runqueues gets that base plus its offset; ZERO: the section linked at virtual zero on x86_64 SMP from v2.6.30 to v6.14, where the offset is the ISF value; and the per-CPU copies at template plus __per_cpu_offset; the ISF takes the template address](../assets/diagrams/percpu-frames.svg)

## What BTF says about them

A kernel built with `CONFIG_DEBUG_INFO_BTF=y` describes `.data..percpu` as a
[`BTF_KIND_DATASEC`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L75)
record when its build encodes per-CPU variables. Each variable in it is one
[`btf_var_secinfo`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L173)
triple: the variable's type id, its
[`offset`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L175) from the
start of the section, and its size. Default builds emit at most this one DATASEC
([`datasec_globals.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/datasec_globals.py#L7)).
A build has none without `CONFIG_SMP` or with pahole older than 1.18. It also has none with
pahole 1.18 to 1.21 on v5.14 to v6.19, because the build then passes
[`--skip_encoding_btf_vars`](https://elixir.bootlin.com/linux/v6.12/source/scripts/Makefile.btf#L10),
as v5.14 first did
([`--skip_encoding_btf_vars`](https://elixir.bootlin.com/linux/v5.14/source/scripts/link-vmlinux.sh#L238)).

That makes the DATASEC the one symbol source for a variable such as `runqueues` that kallsyms
does not name and the kernel does not export. It survives both `CONFIG_KALLSYMS=n` and a kernel
that exports nothing ([`BTF_PERCPU_PROVENANCE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/keys.py#L151)).
But [BTF](../reference/glossary.md#btf) gives offsets only. It does not say whether the section
was linked at zero or inside the image, and it does not carry `__per_cpu_start`. Without the
DATASEC, the BTF tier adopts nothing.

The [`__ksymtab`](../reference/glossary.md#ksymtab) carve is the second per-CPU source. On a
zero-based kernel, a per-CPU export's value fails the carve's address test.
[`_PercpuDecode`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ksymtab.py#L1717)
then reads it back as a section offset. The offset must lie below the DATASEC's size (the end of
its last variable) and match BTF where BTF names the variable. Without the DATASEC there is no
size, so [`_percpu_decode`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ksymtab.py#L1750)
builds no decoder and the carve leaves such an export unnamed. Where the section sits inside the
image, the export is an ordinary kernel address.

## What Volatility 3 expects

Volatility 3 reads a per-CPU symbol's address from the ISF as it reads any other. It is one
number, in the frame the build's own symbol table uses. On a zero-based x86_64 kernel that number
is the section offset. Everywhere else it is the link-time address, `__per_cpu_start` plus the
offset. A reader that wants CPU `n`'s copy adds `__per_cpu_offset[n]` itself, as `per_cpu_ptr`
does. Before v2.6.30, x86_64 has no such array; each CPU's own data area, the PDA, holds its
offset ([`__per_cpu_offset`](https://elixir.bootlin.com/linux/v2.6.29/source/arch/x86/include/asm/percpu.h#L15)).

Pakunoda types `__per_cpu_offset` as an array of `unsigned long`, so such a reader can index it.
With BTF the length is the size of `struct cpumask` in bits. That is `NR_CPUS` rounded up to
whole `unsigned long`s, an upper bound
([`_derive_nr_cpus_from_btf`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L747)).
Without a usable `cpumask` the length is 1
([`CPU_COUNT_SENTINEL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vol3_contract.py#L685)).
The [donor](../reference/glossary.md#donor) leg keeps the donor's own type
([`_donor_leg_symbol_type`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L1447)).

What must never happen is a profile in which some per-CPU symbols are offsets and others are
addresses. A reader cannot tell which is which, and every offset read as an address points into
the first pages of the address space.

## How Pakunoda decides

Every per-CPU step asks one question first, and gets one of three answers, the
[per-CPU convention](../reference/glossary.md#per-cpu-convention)
([`_percpu_convention`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/percpu.py#L123)):

| Convention | When | What is published |
|---|---|---|
| ZERO | the architecture is x86_64 (zero-based on SMP kernels from v2.6.30 to v6.14) and the table holds no `__per_cpu_start` at a kernel address | each DATASEC offset, unchanged |
| LINK | the architecture addresses them by link address (arm64, x86_32) | `__per_cpu_start + offset`, once a base is established; otherwise nothing |
| DECLINE | x86_64, but the table states `__per_cpu_start` at a kernel address | nothing from the BTF tier |

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(read the .data..percpu DATASEC) --> B{convention?}
    B -->|ZERO| C[publish the offsets]
    B -->|LINK| D(collect witnesses)
    D --> E{one aligned base?}
    E -->|yes, 2+ pieces| F[publish base + offset]
    B -->|DECLINE| X[declined or dropped]
    E -->|no| X
```

The BTF leg runs the `__ksymtab` carve, then the DATASEC tier, then the frame step
([`pipeline.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline.py#L271)).
The no-BTF leg has no DATASEC, so it runs the frame step right after the carve
([`no_btf.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/no_btf.py#L72)).
Every tier fills [gaps only](../reference/glossary.md#gap-only): a name kallsyms already holds
keeps its value.

## Why `__per_cpu_offset` is never used

No code in Pakunoda reads `__per_cpu_offset` to place a symbol. The name appears only in the list
of symbols Volatility requires, in the names the `__ksymtab` carve can supply
([`constants.py#L181`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py#L181))
and in the type table. The frame step reads no memory. Its base computation is pure: it takes
the symbol table, the address classes and the offsets
([`percpu_frame.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/percpu_frame.py#L22)).

There are three reasons, each from the material above. First, the ISF value is the template
address, a link-time fact. `__per_cpu_offset[n]` is a run-time value that `setup_per_cpu_areas`
computes from where the boot allocator put the units. Adding it gives one CPU's copy, not the
template.

Second, the array lives in the image's ordinary data, so reading it needs its own address first.
That address is one of the symbols being placed. Third, the build already fixes the template's
base, `__per_cpu_start`, which the table can state or imply. Pakunoda establishes that base, not
a copy's.

## Details

The four steps below follow the chart. Each says what is read, the exact check, where every
number comes from, and which test pins it.

### Reading the `.data..percpu` DATASEC

**What is read.** The parsed BTF's
[`btf_var_secinfo`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L173)
triples for the DATASEC named `.data..percpu`, and the DATASEC's own size.

**The check.** [`_decode_datasec`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/parser.py#L667)
stores each `(type id, offset, size)` triple.
[`_build_datasecs`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/parser.py#L149)
then resolves each type id to its `VAR`'s name, after the walk, because a secinfo can point
forward. An entry with no usable name is dropped, and the first definition of a repeated name
wins.

[`_percpu_datasec`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/percpu.py#L54)
picks the section by name. It answers nothing for a BTF without that section, such as a build
listed [above](#what-btf-says-about-them) or a module that defines no per-CPU variable. A section with no variables
adopts nothing.

**Why this value.** No threshold is involved. The offsets are the build's own statement about
the section, as the `btf_var_secinfo` comment says: "it's in-section offset as well as size".

**Illustration.** In the [figure](#what-per-cpu-variables-are-in-the-kernel), the dashed span on
the top line is the offset this step reads.

**Worked example** (illustrative; arm64 up to v6.10). The DATASEC lists `runqueues` at offset
`0x12000` and `cpu_number` at `0x18`, and its size (the end of its last variable) is `0x2d000`.
The step yields `{"runqueues": 0x12000, "cpu_number": 0x18}`.

**Pinned by.** [`TestDataSecMembers`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/parsers/btf/test_btf_parser.py#L966),
[`TestSelectingTheSection`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_percpu_datasec.py#L88)
and [`TestAdoption`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_percpu_datasec.py#L115).

### Choosing the convention

**What is read.** The architecture's `percpu_symbols_zero_based` property, and the table's
`__per_cpu_start`, if it holds one.

**The check.** [`_percpu_convention`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/percpu.py#L123)
answers LINK when the property is false. The base class default is false
([`percpu_symbols_zero_based`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L534)),
and only x86_64 overrides it to true
([`percpu_symbols_zero_based`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L324)),
so arm64 and x86_32 get LINK.

On x86_64 it answers ZERO unless
[`declared_percpu_start`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/percpu_frame.py#L87)
finds `__per_cpu_start` in the table at a kernel virtual address. This check passes no class
map, so no address class exempts the name. Then it answers DECLINE. A `__per_cpu_start` of 0,
or none at all (a [`CONFIG_KALLSYMS_ALL=n`](../reference/glossary.md#kallsyms-all) table),
contradicts nothing and stays ZERO. The property ignores the kernel version, so a table from
v6.15 or later without `__per_cpu_start` also stays ZERO. The BTF tier then publishes its
offsets, although that kernel links the section inside the image.

Under ZERO, [`_adopt_percpu_datasec`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/percpu.py#L137)
adopts every DATASEC name the table lacks and classes it `PERCPU_OFFSET`. The later layout check
then reads it as an offset, not an address. The frame step that follows is a no-op. Under
DECLINE, [`_decline_percpu_datasec`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/percpu.py#L184)
adopts nothing and logs *"BTF .data..percpu not adopted: __per_cpu_start=… is a kernel VA, so
this kernel does not link the section at zero and section-relative offsets would contradict the
table's own frame"*. Such an x86_64 kernel wants LINK, as arm64 gets; the code marks that as an
open TODO rather than guessing.

**Why this value.** The property is a kernel fact: v6.12 links the section at
[`PERCPU_VADDR`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L231)
address 0 on x86_64 SMP, and with
[`PERCPU_SECTION`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L269)
inside the image on arm64. The x86_64 property's docstring states it holds for builds from 3.10
through 6.8. In the kernel source the zero base runs from v2.6.30 to v6.14, as shown
[above](#what-per-cpu-variables-are-in-the-kernel).

On a zero-based kernel other than v3.14 with KASLR, kallsyms stores per-CPU symbols as offsets
as well. [De-shifting](../reference/glossary.md#de-shift) leaves a value that is not a kernel
address unchanged ([`deshift_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L830)).
So a ZERO table and the DATASEC share one frame. A kernel-address `__per_cpu_start` is the one
thing in the table that says the section is not at zero, so it alone flips the answer.

**Illustration.** The [figure](#what-per-cpu-variables-are-in-the-kernel): the middle line is
ZERO, the top line is the frame a DECLINE kernel actually uses.

**Worked example** (illustrative). x86_64, table without `__per_cpu_start`: `runqueues` is
published as `0x12000`. x86_64, table with `__per_cpu_start = 0xffffffff83a00000`: DECLINE,
`runqueues` stays unnamed by this tier. arm64: LINK, and the next step decides.

**Pinned by.** [`TestFrameGuard`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_percpu_datasec.py#L166)
(a kernel-address `__per_cpu_start` on arm64, under LINK),
[`TestTheDeclinedTierStillRecords`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_percpu_datasec.py#L274)
(the x86_64 DECLINE),
[`TestX8664Unchanged`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_percpu_frame_convention.py#L95),
[`TestArchConvention`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_percpu_frame.py#L28)
and [`TestDeclaredStart`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_percpu_frame_declared_start.py#L22).

### Collecting witnesses

**What is read.** Under LINK only: every per-CPU name either tier knows, with its section offset
([`_percpu_offset_evidence`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/percpu.py#L270)).
These are the DATASEC's variables, the carve's per-CPU exports, and every offset already adopted
and still waiting for its frame. For each name, the value the symbol table holds for it, if any.

**The check.** A [*witness*](../reference/glossary.md#per-cpu-witness) is a per-CPU name that the table already holds at a kernel virtual
address, from a source other than the per-CPU tiers themselves.
[`percpu_witness_bases`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/percpu_frame.py#L101)
turns each one into the base it implies, `VA − offset`.
[`_placed_at_kernel_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/percpu_frame.py#L72)
skips a value that is not a kernel address, and a name classed `PERCPU_OFFSET`, which is the
tiers' own pending output. `__per_cpu_start` itself is not a witness: when the table holds it at
a kernel address it counts separately as the *declared* start.

**Why this value.** The witnesses must come from outside the tiers; otherwise the tiers vouch for
themselves. They exist in two common cases. A full kallsyms table on arm64 names the per-CPU
variables at their link addresses. Under `CONFIG_KALLSYMS_ALL=n`, the `__ksymtab` carve still
supplies the exported ones, because
[`EXPORT_PER_CPU_SYMBOL`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/percpu-defs.h#L194)
is a plain `EXPORT_SYMBOL` and the export holds an ordinary kernel address there.

That is why the DATASEC's names count as evidence whether or not this tier adopts them. A name
kallsyms already placed is a witness precisely because the tier left it alone.

**Illustration.** In the [figure](#what-per-cpu-variables-are-in-the-kernel), a witness is a
named box on the top line whose address the table already holds. Subtracting its dashed offset
lands on `__per_cpu_start`.

**Worked example** (illustrative; arm64 up to v6.10). An arm64 table holds
`cpu_number = 0xffff800082a40018` and `irq_stat = 0xffff800082a41040` from the carve. BTF gives
offsets `0x18` and `0x1040`. Both imply `0xffff800082a40000`. `runqueues` (offset `0x12000`) is
pending and is not a witness.

**Pinned by.** [`TestWitnesses`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_percpu_frame.py#L36)
and `test_a_tier_output_never_witnesses_the_base` in
[`test_pipeline_percpu_frame_step.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_percpu_frame_step.py#L151).

### Settling one base and publishing

**What is read.** The declared start, if any, and the witnesses' implied bases.

**The check.** [`_settle_base`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/percpu_frame.py#L118)
accepts a base only when all three hold:

1. every piece of evidence names the same base (otherwise *"evidence names N different bases:
   …"*, listing at most four);
2. there are at least [`MIN_EVIDENCE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/percpu_frame.py#L43)
   = [2](../reference/thresholds.md#percpu-frame-min-evidence) pieces, counting the declared start as one (otherwise *"only N piece of evidence; 2
   required"*);
3. the base is a multiple of the architecture's
   [`page_size`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/aarch64.py#L360),
   a fixed 4096 on arm64 and x86_32 (otherwise *"base … is not 0x1000-aligned"*).

With no evidence at all the refusal is *"no __per_cpu_start and no per-CPU variable placed at a
kernel VA to derive one from"*. On success,
[`_rebase_pending_percpu`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/percpu.py#L283)
moves every pending offset to `base + offset` and removes its `PERCPU_OFFSET` class, so the
layout check reads it as an image address. On refusal,
[`_drop_unplaced_percpu`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/percpu.py#L303)
removes every pending name under one warning, *"N per-CPU symbols dropped: no __per_cpu_start
established (…)"*. It never publishes them as offsets.

Either way, the run records the outcome under the `percpu_symbol_frame` metadata key. The record
holds the convention (`link-va`), the base, the declared start, the number of witnesses and the
refusal. The key is written only under LINK, and only
when some per-CPU name gave evidence to weigh
([`_resolve_percpu_frame`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/percpu.py#L216)).

**Why these values.** Page alignment is a kernel fact:
[`PERCPU_SECTION`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L1091)
opens with `ALIGN(PAGE_SIZE)`, and the allocator refuses to start otherwise
([`__per_cpu_start`](https://elixir.bootlin.com/linux/v6.12/source/mm/percpu.c#L2581) must not
have an in-page offset). An arm64 kernel can also use 16 KiB or 64 KiB pages
([`ARM64_16K_PAGES`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/Kconfig#L1320),
[`ARM64_64K_PAGES`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/Kconfig#L1328)).
On such a kernel the fixed 4 KiB test is still necessary, but weaker than the kernel's own
alignment.

The minimum of two is the code's own argument, not a calibrated figure. One witness can always
be a name collision between a BTF variable and an unrelated kernel symbol. Two independent
pieces agreeing to the byte are the smallest coincidence that means something. If one piece is
enough, such a collision moves every per-CPU symbol to a wrong base. If more than two are
required, a table that states `__per_cpu_start` and holds one exported per-CPU variable loses
them all, although both agree. Unanimity matters for the same reason as the drop rule: one wrong
base mislabels every variable in the section.

**Illustration.** The [figure](#what-per-cpu-variables-are-in-the-kernel), top line: the arrow
from `runqueues` up to "ISF: base + offset" is what this step writes.

**Worked example** (illustrative, continuing the previous one). Two witnesses agree on
`0xffff800082a40000`, which is page-aligned. `runqueues` is published as
`0xffff800082a40000 + 0x12000 = 0xffff800082a52000`. If `irq_stat` reads `0xffff800082a41048`
instead, the evidence names two bases, and `runqueues` is dropped with *"evidence names 2
different bases: 0xffff800082a40000, 0xffff800082a40008"*.

**Pinned by.** [`TestEstablishing`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_percpu_frame.py#L55),
[`TestSettleBase`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_percpu_frame_settle.py#L21),
[`TestAarch64LinkVaConvention`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_percpu_frame_convention.py#L49),
[`TestMixedFrameRefusal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_percpu_frame_convention.py#L72)
and [`TestNoBaseDropsEveryOffset`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_percpu_frame_step.py#L113).

## Related pages

- [Address frames](address-frames.md): the link, runtime and physical frames.
- [KASLR](kaslr.md): de-shifting, and why a per-CPU offset is left alone.
- [BTF](btf.md): where the DATASEC comes from.
- [Symbols without kallsyms](../no-kallsyms/index.md): the other symbol tiers.
