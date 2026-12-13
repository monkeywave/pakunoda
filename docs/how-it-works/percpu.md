# Per-CPU symbols

For [per-CPU variables](../reference/glossary.md#per-cpu-variable) such as `runqueues`, the
address that belongs in the [ISF](../reference/glossary.md#isf) depends on how the linker placed
the section.

On an SMP kernel, each per-CPU variable has a template in the kernel image and a live copy for
each CPU. The ISF stores a single value for the symbol. This value must agree with the kernel's
own symbol table. Some builds use a small section offset, while others use a link-time virtual
address. Mixing these two conventions in one profile would make the addresses ambiguous.

## What per-CPU variables are in the kernel

On SMP kernels, the macro
[`DEFINE_PER_CPU`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/percpu-defs.h#L114)
places a variable in
[`PER_CPU_BASE_SECTION`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/percpu.h#L55)
(`.data..percpu`). Without `CONFIG_SMP`, the same macro selects `.data`
([`PER_CPU_BASE_SECTION`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/percpu.h#L57)),
so the kernel has one copy of an ordinary global.

On SMP kernels, the scheduler declares
[`runqueues`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L120) with
[`DEFINE_PER_CPU_SHARED_ALIGNED`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/percpu-defs.h#L142),
which places it in `.data..percpu..shared_aligned`. The linker macro
[`PERCPU_INPUT`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L1035)
combines this and the other per-CPU input sections in `.data..percpu`, between
[`__per_cpu_start`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L1036)
and
[`__per_cpu_end`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L1046).

When an SMP kernel boots, `setup_per_cpu_areas` allocates a unit for each CPU and copies the
template into it. The entry
[`__per_cpu_offset`](https://elixir.bootlin.com/linux/v6.12/source/mm/percpu.c#L3339)`[cpu]`
records the distance from the template to the unit. To calculate this distance, the kernel
subtracts `__per_cpu_start` from
[`pcpu_base_addr`](https://elixir.bootlin.com/linux/v6.12/source/mm/percpu.c#L3337) and adds the
offset of the individual unit. On x86, the
[`per_cpu_offset`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup_percpu.c#L170)
loop performs the same calculation.

To access the copy for CPU `n`,
[`per_cpu_ptr`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/percpu-defs.h#L233)
uses
[`SHIFT_PERCPU_PTR`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/percpu-defs.h#L230)
to add
[`per_cpu_offset`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/percpu.h#L21)
to the address of the variable. The macro
[`this_cpu_ptr`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/percpu-defs.h#L246)
performs the same operation for the current CPU. The symbol thus identifies the template. Adding
the runtime displacement gives the address of a particular copy.

The linker can place the template in two ways, depending on the architecture and kernel version.

- **Inside the image.** The generic
  [`PERCPU_SECTION`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L1091)
  aligns the section to
  [`PAGE_SIZE`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L1092)
  and assigns it a link address in the image. The arm64 linker script uses this macro
  ([`PERCPU_SECTION`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L269)),
  as does x86 outside 64-bit SMP builds
  ([`PERCPU_SECTION`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L357)).
  For these kernels, `runqueues` has a kernel virtual address like other globals.
- **At virtual address zero.** On x86_64 SMP in v6.12, the linker uses
  [`PERCPU_VADDR`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L231)
  with address 0. The associated comment states "percpu offsets are zero-based on SMP". Although
  the bytes still load inside the image at
  [`__per_cpu_load`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L1073),
  the symbol `runqueues` now gives its offset within the section. The
  [kallsyms](../reference/glossary.md#kallsyms) table also stores these offsets, using
  `--absolute-percpu` from v3.15 and
  [`KALLSYMS_ABSOLUTE_PERCPU`](https://elixir.bootlin.com/linux/v6.12/source/init/Kconfig#L1849)
  from v4.6. Before v3.15, the kernel used values relative to
  [`_text`](https://elixir.bootlin.com/linux/v3.14/source/scripts/kallsyms.c#L329), which still
  yielded the offset. An exception is v3.14 with [KASLR](../reference/glossary.md#kaslr), which
  also shifts these values. Pakunoda does not reverse that shift. The zero base applies from
  v2.6.30
  ([`PERCPU_VADDR`](https://elixir.bootlin.com/linux/v2.6.30/source/arch/x86/kernel/vmlinux_64.lds.S#L228))
  through v6.14
  ([`PERCPU_VADDR`](https://elixir.bootlin.com/linux/v6.14/source/arch/x86/kernel/vmlinux.lds.S#L225)).
  From v6.15 onwards, x86_64 uses
  [`PERCPU_SECTION`](https://elixir.bootlin.com/linux/v6.15/source/arch/x86/kernel/vmlinux.lds.S#L333).

![With LINK, two known variables identify a page-aligned __per_cpu_start within the image. Add the offset of runqueues to this base. With ZERO on x86_64 SMP from v2.6.30 through v6.14, the offset alone identifies the template in .data..percpu. The ISF records the template address. Each CPU's copy lies at that address plus its __per_cpu_offset.](../assets/diagrams/percpu-frames.svg)

## What BTF says about them

If a kernel built with `CONFIG_DEBUG_INFO_BTF=y` encodes per-CPU variables, a
[`BTF_KIND_DATASEC`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L75)
record describes `.data..percpu`. For each variable, a
[`btf_var_secinfo`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L173)
entry gives the type ID, the
[`offset`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L175) from the
start of the section and the size.

With the default options, builds emit at most this one DATASEC
([`datasec_globals.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/datasec_globals.py#L7)).
They omit it if `CONFIG_SMP` is disabled or pahole predates 1.18. Kernels from v5.14 through
v6.19 also omit it with pahole 1.18–1.21 because the build passes
[`--skip_encoding_btf_vars`](https://elixir.bootlin.com/linux/v6.12/source/scripts/Makefile.btf#L10).
Version 5.14 introduced this option in the build
([`--skip_encoding_btf_vars`](https://elixir.bootlin.com/linux/v5.14/source/scripts/link-vmlinux.sh#L238)).

For a variable such as `runqueues` that kallsyms omits and the kernel does not export, the
DATASEC can be the only source of the symbol. It remains available even with `CONFIG_KALLSYMS=n`
or without exports
([`BTF_PERCPU_PROVENANCE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/keys.py#L151)).

However, [BTF](../reference/glossary.md#btf) supplies section offsets only. It gives neither the
link address of `__per_cpu_start` nor an indication of whether the section starts at zero.
Without the DATASEC, the BTF step adds no per-CPU symbols.

The [`__ksymtab`](../reference/glossary.md#ksymtab) carve provides a second source. If the
section starts at zero, a per-CPU export can fail the test for a kernel address. In this case,
[`_PercpuDecode`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ksymtab.py#L1717)
interprets the value as a section offset. It must lie below the DATASEC size (the end of the
last variable) and agree with any offset that BTF gives for this name.

Without the DATASEC, the size is unknown. The function
[`_percpu_decode`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ksymtab.py#L1750)
then supplies no decoder, and the carve cannot name this offset-based export. If the section
lies inside the image, the exported value is an ordinary kernel address.

## What Volatility 3 expects

Volatility 3 reads one address for each per-CPU symbol in the ISF. On an x86_64 kernel with a
zero-based section, the value is the section offset. For a section linked inside the image, it
is the link address, i.e. `__per_cpu_start` plus the offset.

To read the copy for CPU `n`, add `__per_cpu_offset[n]` as `per_cpu_ptr` does. Before v2.6.30,
x86_64 stored each CPU's offset in its per-CPU data area (PDA) and had no such array
([`__per_cpu_offset`](https://elixir.bootlin.com/linux/v2.6.29/source/arch/x86/include/asm/percpu.h#L15)).

Pakunoda assigns `__per_cpu_offset` the type of an array of `unsigned long` so that a reader can
index it. With BTF, the array length equals the size of `struct cpumask` in bits. This is an
upper bound on `NR_CPUS` because the mask occupies a whole number of `unsigned long` values
([`_derive_nr_cpus_from_btf`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L747)).
Without a usable `cpumask`, the length is 1
([`CPU_COUNT_SENTINEL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vol3_contract.py#L685)).
If the [donor](../reference/glossary.md#donor) specifies a type other than `void` for this
array, Pakunoda retains that type
([`_donor_leg_symbol_type`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L1447)).

All per-CPU symbols in a profile must use the same convention. A reader cannot tell which
entries are offsets if they appear alongside link addresses. Interpreting a small offset as an
address would direct the read to the first pages of the address space.

## How Pakunoda decides

All per-CPU recovery steps use the same
[per-CPU convention](../reference/glossary.md#per-cpu-convention). The function
[`_percpu_convention`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/percpu.py#L123)
selects one of three values.

| Convention | When | What is published |
|---|---|---|
| ZERO | On x86_64, the table has no `__per_cpu_start` at a kernel address. SMP kernels from v2.6.30 through v6.14 link the section at zero. | Retain each newly added DATASEC offset unchanged. |
| LINK | The architecture uses link addresses, e.g. arm64 and x86_32. | Publish `__per_cpu_start + offset` only after establishing the base. |
| DECLINE | On x86_64, the table places `__per_cpu_start` at a kernel address. | Add no symbols from the BTF per-CPU step. |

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

With BTF, the pipeline first examines `__ksymtab`, then reads the DATASEC and finally determines
the address frame
([`pipeline.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline.py#L271)).
Without BTF, there is no DATASEC, so the frame check follows the carve immediately
([`no_btf.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/no_btf.py#L72)).
Both sources fill [gaps only](../reference/glossary.md#gap-only). Symbols already present in
kallsyms retain their values.

## Why `__per_cpu_offset` is never used

Pakunoda never reads `__per_cpu_offset` to determine the location of a symbol. It lists the name
among the symbols required by Volatility and those that the `__ksymtab` carve can supply
([`constants.py#L181`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py#L181)).
The type table also describes it. To determine the base, Pakunoda needs only the symbol table,
address classes and section offsets
([`percpu_frame.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/percpu_frame.py#L22)).
This step reads no memory.

Three properties explain this choice. First, the ISF records the link-time address of the
template. The displacement `__per_cpu_offset[n]` depends on where the boot allocator placed the
units. Adding the value calculated by `setup_per_cpu_areas` would give the address of a
particular CPU's copy.

Second, the array lies in the ordinary data of the kernel image. To read it, Pakunoda would
first have to locate the array itself, one of the symbols under investigation. Third, the linker
has already determined the template base, `__per_cpu_start`. The symbol table can specify this
address directly or provide enough information to derive it.

## Details

The following four steps correspond to the diagram. Each describes the input, the criteria for
accepting a result and the tests that verify the behaviour.

### Reading the `.data..percpu` DATASEC

**What is read.** Pakunoda reads the size of the `.data..percpu` DATASEC and the
[`btf_var_secinfo`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L173)
entries in the parsed BTF.

**The check.** The function
[`_decode_datasec`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/parser.py#L667)
stores each `(type id, offset, size)` triple. An entry can refer to a `VAR` record that occurs
later in the type section. Consequently,
[`_build_datasecs`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/parser.py#L149)
resolves the IDs to variable names only after parsing all records. It skips entries without a
usable name and retains the first definition of a repeated name.

The function
[`_percpu_datasec`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/percpu.py#L54)
selects the section by name. It returns no section for a build that omits the DATASEC (see
[above](#what-btf-says-about-them)) or for a module without per-CPU variables. An empty section
supplies no symbols.

**Why this value.** The build supplies the offsets directly. As the comment on `btf_var_secinfo`
states, the record gives "it's in-section offset as well as size". No numerical threshold
applies.

**Illustration.** The dashed span in the top row of the
[figure](#what-per-cpu-variables-are-in-the-kernel) shows the offset obtained from the DATASEC.

**Worked example** (illustrative, arm64 through v6.10). The DATASEC places `runqueues` at offset
`0x12000` and `cpu_number` at `0x18`. In this example, the last variable ends at `0x2d000`,
which gives the size of the section. The resulting entries are
`{"runqueues": 0x12000, "cpu_number": 0x18}`.

**Pinned by.** [`TestDataSecMembers`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/parsers/btf/test_btf_parser.py#L966),
[`TestSelectingTheSection`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_percpu_datasec.py#L88)
and [`TestAdoption`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_percpu_datasec.py#L115).

### Choosing the convention

**What is read.** The decision depends on `percpu_symbols_zero_based` in the architecture
definition and the value of `__per_cpu_start` in the symbol table, if available.

**The check.** When the property is false,
[`_percpu_convention`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/percpu.py#L123)
selects LINK. This is the default in the base class
([`percpu_symbols_zero_based`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L534))
and applies to arm64 and x86_32. Only x86_64 sets the property to true
([`percpu_symbols_zero_based`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L324)).

On x86_64, Pakunoda selects ZERO unless
[`declared_percpu_start`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/percpu_frame.py#L87)
finds a kernel virtual address for `__per_cpu_start`. Such an address selects DECLINE. The check
receives no map of address classes, so the class of this symbol cannot exclude it from
consideration.

If `__per_cpu_start` is 0 or absent, e.g. with
[`CONFIG_KALLSYMS_ALL=n`](../reference/glossary.md#kallsyms-all), the convention remains ZERO.
This decision is independent of the kernel version. Consequently, on v6.15 and later, a table
without `__per_cpu_start` still causes the BTF step to publish offsets even though the linker
placed the section inside the image.

Under ZERO,
[`_adopt_percpu_datasec`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/percpu.py#L137)
adds missing names from the DATASEC and marks them as `PERCPU_OFFSET`. The layout check then
interprets each value as an offset, and the subsequent frame step leaves it unchanged.

Under DECLINE,
[`_decline_percpu_datasec`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/percpu.py#L184)
adds no entries and logs *"BTF .data..percpu not adopted: __per_cpu_start=… is a kernel VA, so
this kernel does not link the section at zero and section-relative offsets would contradict the
table's own frame"*. These x86_64 kernels require the LINK convention used on arm64. The
implementation lists this case as an open TODO.

**Why this value.** In v6.12, an x86_64 SMP kernel uses
[`PERCPU_VADDR`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L231)
to place the section at address 0. On arm64, the linker places it within the image using
[`PERCPU_SECTION`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L269).
The x86_64 property documents the zero base for builds from 3.10 through 6.8. From the kernel
sources linked [above](#what-per-cpu-variables-are-in-the-kernel), we can trace this layout from
v2.6.30 through v6.14.

Except on v3.14 with KASLR, kallsyms also stores offsets for zero-based per-CPU symbols.
[De-shifting](../reference/glossary.md#de-shift) leaves values outside the kernel address range
unchanged
([`deshift_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L830)).
Thus, when the linker places the section at zero, the table and DATASEC use the same frame,
subject to the v3.14 exception. Only a kernel address for `__per_cpu_start` directly contradicts
the zero-base assumption and changes the decision.

**Illustration.** The middle row of the [figure](#what-per-cpu-variables-are-in-the-kernel)
shows ZERO. The top row shows the frame that a kernel classified as DECLINE actually requires.

**Worked example** (illustrative). On x86_64 without `__per_cpu_start`, Pakunoda publishes
`runqueues` as `0x12000`. If the table instead gives `__per_cpu_start = 0xffffffff83a00000`, the
decision is DECLINE and this step supplies no address for `runqueues`. On arm64, LINK applies
and the next step determines the address.

**Pinned by.** [`TestFrameGuard`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_percpu_datasec.py#L166)
(a kernel-address `__per_cpu_start` on arm64, under LINK),
[`TestTheDeclinedTierStillRecords`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_percpu_datasec.py#L274)
(the x86_64 DECLINE),
[`TestX8664Unchanged`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_percpu_frame_convention.py#L95),
[`TestArchConvention`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_percpu_frame.py#L28)
and [`TestDeclaredStart`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_percpu_frame_declared_start.py#L22).

### Collecting witnesses

**What is read.** Under LINK,
[`_percpu_offset_evidence`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/percpu.py#L270)
collects the section offsets of all per-CPU names available from either source. These include
the DATASEC variables, the per-CPU exports from the carve and any offsets already adopted but
still awaiting conversion. For each name, Pakunoda also checks the value already in the symbol
table.

**The check.** A [*witness*](../reference/glossary.md#per-cpu-witness) is a per-CPU variable for
which an independent source has already supplied a kernel virtual address. The function
[`percpu_witness_bases`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/percpu_frame.py#L101)
calculates the implied base as `VA − offset`. To keep this evidence independent,
[`_placed_at_kernel_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/percpu_frame.py#L72)
excludes both values outside the kernel address range and entries marked `PERCPU_OFFSET` by the
per-CPU steps themselves.

Pakunoda counts `__per_cpu_start` separately as the *declared* start if it has a kernel address
and the entry has no `PERCPU_OFFSET` marker. It never counts the same entry again as a witness.

**Why this value.** A newly added offset cannot verify its own base. On arm64, a full kallsyms
table supplies independent link addresses for per-CPU variables. Even with
`CONFIG_KALLSYMS_ALL=n`, the `__ksymtab` carve can still supply addresses for exported
variables. On this architecture,
[`EXPORT_PER_CPU_SYMBOL`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/percpu-defs.h#L194)
uses an ordinary `EXPORT_SYMBOL` and records a kernel address.

The DATASEC can therefore contribute evidence even for names that the BTF step leaves unchanged.
A variable already located by kallsyms provides exactly the independent address needed for the
comparison.

**Illustration.** Each named box with a known address in the top row of the
[figure](#what-per-cpu-variables-are-in-the-kernel) can serve as a witness. Subtracting the
dashed offset gives `__per_cpu_start`.

**Worked example** (illustrative, arm64 through v6.10). The carve gives
`cpu_number = 0xffff800082a40018` and `irq_stat = 0xffff800082a41040`. Subtracting the BTF
offsets `0x18` and `0x1040` from the respective addresses gives the same base,
`0xffff800082a40000`. The pending offset `0x12000` for `runqueues` supplies no independent
evidence.

**Pinned by.** [`TestWitnesses`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_percpu_frame.py#L36)
and `test_a_tier_output_never_witnesses_the_base` in
[`test_pipeline_percpu_frame_step.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_percpu_frame_step.py#L151).

### Settling one base and publishing

**What is read.** Pakunoda combines the declared start, if available, with the bases derived
from the witnesses.

**The check.** The function
[`_settle_base`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/percpu_frame.py#L118)
requires all three conditions to hold.

1. Every source must identify the same base. Otherwise, the refusal *"evidence names N different
   bases: …"* lists up to four addresses.
2. At least [2](../reference/thresholds.md#percpu-frame-min-evidence) pieces of evidence are
   required
   ([`MIN_EVIDENCE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/percpu_frame.py#L43)).
   A declared start counts as one. If the count is insufficient, the reason is *"only N piece of
   evidence; 2 required"*.
3. The base must be a multiple of the architecture's
   [`page_size`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/aarch64.py#L360).
   On arm64 and x86_32, Pakunoda uses 4096 bytes. A misaligned base produces *"base … is not
   0x1000-aligned"*.

If no evidence is available, the reason is *"no __per_cpu_start and no per-CPU variable placed
at a kernel VA to derive one from"*. On success,
[`_rebase_pending_percpu`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/percpu.py#L283)
replaces every pending offset with `base + offset` and removes the `PERCPU_OFFSET` class. The
layout check now treats the result as an image address.

If the check fails and names are pending,
[`_drop_unplaced_percpu`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/percpu.py#L303)
discards them all and issues one warning, *"N per-CPU symbols dropped: no __per_cpu_start
established (…)"*. No pending offset enters the profile.

Under LINK, Pakunoda records the result in `percpu_symbol_frame` whenever a per-CPU name
provides offset evidence for the check
([`_resolve_percpu_frame`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/percpu.py#L216)).
The metadata includes the convention (`link-va`), base, declared start, number of witnesses and
reason for refusal, if any. Other conventions omit this key.

**Why these values.** The linker macro
[`PERCPU_SECTION`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L1091)
starts with `ALIGN(PAGE_SIZE)`. The allocator also requires
[`__per_cpu_start`](https://elixir.bootlin.com/linux/v6.12/source/mm/percpu.c#L2581) to have no
offset within a page. An arm64 kernel can use 16 KiB or 64 KiB pages
([`ARM64_16K_PAGES`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/Kconfig#L1320),
[`ARM64_64K_PAGES`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/Kconfig#L1328)).
For these kernels, 4 KiB alignment remains necessary but cannot establish full page alignment.

The minimum of two follows from the possibility of a name collision. It has no empirical
calibration. One BTF variable can share its name with an unrelated kernel symbol. Using that
symbol alone could assign the wrong base to every per-CPU variable. Two independent observations
allow Pakunoda to check for agreement down to the byte.

With a higher minimum, Pakunoda would withhold pending symbols even if the declared
`__per_cpu_start` and one exported per-CPU variable agreed on the base. Since the entire section
depends on the decision, any disagreement rules out the proposed base.

**Illustration.** In the top row of the [figure](#what-per-cpu-variables-are-in-the-kernel), the
arrow from `runqueues` to "ISF: base + offset" shows the value written to the profile.

**Worked example** (illustrative). In the preceding example, both witnesses give the
page-aligned base `0xffff800082a40000`. The address of `runqueues` in the ISF is therefore
`0xffff800082a40000 + 0x12000 = 0xffff800082a52000`.

If the address of `irq_stat` were `0xffff800082a41048`, the two bases would differ by 8 bytes.
Pakunoda would withhold `runqueues` and report *"evidence names 2 different bases:
0xffff800082a40000, 0xffff800082a40008"*.

**Pinned by.** [`TestEstablishing`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_percpu_frame.py#L55),
[`TestSettleBase`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_percpu_frame_settle.py#L21),
[`TestAarch64LinkVaConvention`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_percpu_frame_convention.py#L49),
[`TestMixedFrameRefusal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_percpu_frame_convention.py#L72)
and [`TestNoBaseDropsEveryOffset`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_percpu_frame_step.py#L113).

## Related pages

- [Address frames](address-frames.md) distinguishes link addresses, runtime addresses and
  physical addresses.
- [KASLR](kaslr.md) explains why removing the slide leaves a per-CPU offset unchanged.
- [BTF](btf.md) describes the DATASEC records.
- [Symbols without kallsyms](../no-kallsyms/index.md) covers the other sources of symbols.
