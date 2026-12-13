---
kernel_ref: v6.12
regimes: [BTF, KALLSYMS_ALL=n, KALLSYMS=n, no-BTF]
arch: [x86_64, aarch64, x86_32]
technique: [pointer chain]
source:
  - src/pakunoda/symbol_synthesis/pointer_chains.py
  - src/pakunoda/symbol_synthesis/sources.py
  - src/pakunoda/recovery/layout/derived.py
  - src/pakunoda/pipeline_stages/layout_leg.py
tests:
  - tests/unit/test_data_symbols_namespace_family.py
  - tests/unit/recovery/layout/test_derived.py
---

# `init_cred`

The idle task has root's user IDs, full capabilities and the initial user namespace. Volatility
3 assigns the type `struct cred` to its credentials, `init_cred` (see `core/vol3_contract.py`).
Pakunoda uses this object to recover `init_user_ns`. The layout leg also reads `cred.uid` from
it.

## At a glance

| | |
|---|---|
| Kernel object | `struct cred init_cred` defined in [`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44) |
| Used when | Kallsyms omits `init_cred`. With `CONFIG_KALLSYMS_ALL=n`, the table contains only text symbols and, from v6.10, the section markers `__start_` and `__stop_`. With `CONFIG_KALLSYMS=n`, there is no table. |
| Architectures | The BTF method applies to any supported architecture with the required type information. Rule C applies to all architectures that support the layout leg, i.e. x86_64, aarch64 and x86_32. |
| Kernel versions | Linux 2.6.29 introduced [`struct cred`](https://elixir.bootlin.com/linux/v2.6.29/source/include/linux/cred.h#L114). Rule C does not check the release. If it finds no candidate pair, the refusal includes the hint *"pre-cred kernel (< 2.6.29)?"*. |
| Pakunoda function | `symbol_synthesis.pointer_chains.adopt_one_hop_globals`, `recovery.layout.derived.derive_init_cred` |

## What it is in the kernel

The kernel defines
[`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44) as a static
instance of [`cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L111).
Its first member,
[`cred.usage`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L112), counts
references. The initialiser sets
[`usage`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L45) to 4 and stores
pointers to [`init_user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L60)
and [`init_groups`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L61).

In [`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65), both
[`real_cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L121) and
[`cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L122) point to
`init_cred`. The kernel declares
[`task_struct.real_cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1111)
and
[`task_struct.cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1114)
side by side before
[`task_struct.comm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1128).
In v6.12, only
[`cached_requested_key`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1118)
can occur between `cred` and `comm`, and only if `CONFIG_KEYS` is set.

Before 2.6.29, `task_struct` contained the IDs themselves (see
[`uid`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/sched.h#L1140)). The
initialiser set
[`user`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L156)
directly.

![init_task's words matched against named symbol addresses or the idle comm string, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

Pakunoda can derive `init_cred` in two ways. Both are
[gap-only](../../reference/glossary.md#gap-only).

1. **BTF** (`adopt_one_hop_globals`). Read the word at the offset that BTF specifies for
   `task_struct.cred` in `init_task`. The
   [residency gate](../../reference/glossary.md#residency-gate) (`_only_if_image_resident`)
   requires the address of a static global to lie within the
   [kernel-image window](../../reference/glossary.md#kernel-image-window) that
   `ArchDefinition.runtime_kernel_image_va_range` returns for this
   [slide](../../reference/glossary.md#slide). If the address passes this check, Pakunoda
   publishes its [de-shifted](../../reference/glossary.md#de-shift) value.
2. **Rule C of the layout leg** (`derive_init_cred`). If the image lacks BTF and kallsyms
   contains only text symbols, the layout leg first
   [pins `comm`](../../reference/glossary.md#comm-pinning). It requires a single occurrence of a
   NUL-terminated idle task name in `init_task`. Below this offset, the rule looks for two
   adjacent words that contain the same non-zero,
   [image-placed](../../reference/glossary.md#image-placed) address outside the
   [instance window](../../reference/glossary.md#instance-window) of `init_task`. Exactly one
   pair must point to an object whose first word is readable and is not a kernel virtual
   address. The rule interprets this word as a
   [counter](../../reference/glossary.md#counter-word). The function `_adopt_layout_derivations`
   subtracts the slide and records the symbol and its evidence under
   [`synthesised_symbols`](../../reference/glossary.md#synthesized-symbols).

If the image lacks BTF, a [donor](../../reference/glossary.md#donor) can also supply the
address. Pakunoda tries this approach only if the preceding legs do not complete the run (see
[`_no_btf_type_legs`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/no_btf.py#L185)).
When the two banners match exactly,
[`carry_donor_symbols`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_data_symbols.py#L947)
can supply the missing `init_cred` at the donor's link address. See
[Symbol carry](../../no-btf/donor-ladder.md#gate-symbol-carry) for the remaining checks. The
chart and the following sections describe the two derivations.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A{BTF parsed?} -->|yes| B(read init_task.cred)
    B --> C(residency gate)
    C -->|inside| D[init_cred, de-shifted]
    A -->|no: layout leg| E(pin comm)
    E -->|one hit| F(pairs below comm)
    F --> G{one counter pair?}
    G -->|yes| D
    B -->|no member or no pointer| X[withheld or declined]
    C -->|outside, or no window| X
    E -->|0 or 2+ hits| X
    G -->|no| X
```

## Details

We examine the four steps in the chart, the values each step reads and the tests that verify the
checks. The links to [Thresholds](../../reference/thresholds.md) give the origin of each
constant.

### BTF gives the offset of `task_struct.cred`

**What is read.** In `.BTF`, each type has a
[`btf_type`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L31) record.
For a structure, the
[`info`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L41) word gives
the kind
([`BTF_KIND_STRUCT`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L64)),
the number of members `vlen` in bits 0–15 and `kind_flag` in bit 31. The next `vlen` records
each describe one
[`btf_member`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L122).
Their three 32-bit words give the name offset, type ID and
[`offset`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L131) in
**bits**.

If `kind_flag` is set, bits 24–31 of the last word give the bitfield size
([`BTF_MEMBER_BITFIELD_SIZE`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L138))
and bits 0–23 give the bit offset
([`BTF_MEMBER_BIT_OFFSET`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L139)).
The structure `task_struct` contains bitfields, so its record sets this flag.

**The check.** The parser separates the two fields once, in
[`_decode_members`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/parser.py#L606).
The function
[`btf_member_offset`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L458)
uses the first definition of `task_struct` that contains members. It searches for `cred`, first
in the structure itself and then one level down in anonymous structures. Only a member with
bitfield size 0 qualifies. Dividing the bit offset from the start of `task_struct` by 8 gives
the byte offset.

At this offset in `init_task`,
[`_init_task_pointer`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L153)
reads one pointer-sized word. After masking the tag bits, the value must be a non-NULL kernel
pointer. Otherwise, the source reports *"the field at +N did not read as a kernel pointer"*. If
the member is missing, the reason is *"BTF does not describe 'task_struct.cred'"*.

**Why this value.** The offset describes the layout of this particular build, even with
[`CONFIG_RANDSTRUCT`](../../reference/glossary.md#randstruct). No threshold is necessary.
Although the member's type ID leads through `PTR` and `CONST` to `STRUCT cred`, Pakunoda can
locate the word without following this chain.

![The task_struct record in .BTF, with the cred member's offset word split by kind_flag into bitfield size and bit offset. The bit offset divided by eight is the byte offset, and the word at init_task plus that offset is read](../../assets/diagrams/btf-member-resolution.svg)

**Worked example** (illustrative values). Suppose the offset word for `cred` is `0x00003ec0` and
`kind_flag` is 1. The bitfield size is `0x00003ec0 >> 24 = 0`. Extracting the low 24 bits gives
`0x00003ec0 & 0xffffff = 0x3ec0`, i.e. a byte offset of `0x3ec0 / 8 = 0x7d8`. The word at
`&init_task + 0x7d8` contains `0xffffffff82a5d260`. This is the candidate address for
`&init_cred`.

### The residency gate

**What is read.** The check compares the address from the preceding step with the
[kernel-image window](../../reference/glossary.md#kernel-image-window) for the architecture. It
requires no further memory read.

**The check.** The function
[`_only_if_image_resident`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py#L110)
accepts an address if `low <= va <= high`. Both endpoints are valid. For an address outside this
range, Pakunoda [withholds](../../reference/glossary.md#withheld) the symbol and reports
*"'init_cred' was withheld, not merely absent: init_task.cred -- …"*. If the architecture
provides no window for this address width, every reading fails. The check can reject a reading.
It cannot establish that a single reading is correct or select one of two addresses.

**Why these bounds.** The method
[`runtime_kernel_image_va_range`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L731)
starts with the link-time window. It adds the measured slide only if the architecture specifies
a KASLR limit and the slide is positive, correctly aligned and below this limit. The following
table gives the bounds for each architecture.

| Architecture | Window | Where the bound comes from |
|---|---|---|
| x86_64 | `0xffffffff80000000`–`0xffffffffbfffffff` (1 GiB) | The window starts at [`__START_KERNEL_map`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64_types.h#L50). With `CONFIG_RANDOMIZE_BASE`, [`KERNEL_IMAGE_SIZE`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64_types.h#L96) is 1 GiB. Without this option, [`KERNEL_IMAGE_SIZE`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64_types.h#L98) is 512 MiB. KASLR moves the image within the range, so the window itself stays in place (see [`kernel_text_vaddr_range`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L242)). |
| arm64 | [128 MiB](../../reference/thresholds.md#arm64-image-reach) starting at [`KIMAGE_VADDR`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L46), adjusted for the slide | The base equals [`MODULES_END`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L47). Module space lies below the image and vmalloc above it. No kernel constant specifies the end of the image. In the ground-truth corpus, the largest arm64 image spans 59.4 MiB (`image_span`), whereas the lowest observed module allocation lies about 385 MiB above the base (see [`_AARCH64_IMAGE_REACH`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/aarch64.py#L71)). The 128 MiB bound lies between these values. KASLR moves the image in steps of 64 KiB ([`SEGMENT_ALIGN`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L163)). See [`kernel_image_va_range`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/aarch64.py#L439). |
| x86_32 | `0xc0100000` plus 32 MiB for the image and 160 MiB for KASLR. The gate supplies no image base. The Tier A reader starts a 32 MiB window at the lowest available `_text` or `_stext` address. If both are missing, it uses the default window. | The image lies in the direct map above `PAGE_OFFSET`. Across three x86_32 kernels, the largest measured `_end - _text` was 17.2 MiB (`image_span`). The [32 MiB](../../reference/thresholds.md#x86-32-image-reach) bound is about 1.9 times this size. The additional [160 MiB](../../reference/thresholds.md#x86-32-kaslr-reach) covers the largest observed slide (128 MiB) and two 16 MiB alignment intervals. The window ends below the lowest observed vmalloc base, `0xd0800000` (see [`_X86_32_KASLR_REACH`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_32.py#L86) and [`kernel_image_va_range`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_32.py#L290)). |

The same check applies to `init_fs` and `init_nsproxy`. Why check a word at a known offset? A
wrong offset or an incorrect read can yield the
[direct-map](../../reference/glossary.md#direct-map) address of a slab object. If Pakunoda
published this address under a static name, every Volatility plugin that used the symbol would
read the wrong object. A statically linked global must lie within the image window.

![The kernel-image window on three schematic address lines: x86_64 from __START_KERNEL_map (1 GiB), arm64 from KIMAGE_VADDR (128 MiB), and x86_32 inside the direct map. One candidate inside the window is published. The slab address outside it is withheld](../../assets/diagrams/kernel-image-window.svg)

**De-shifting.** The pointer gives a runtime address. Since the ISF stores
[link-frame](../../reference/glossary.md#link-frame) addresses, Pakunoda subtracts the slide
before publication (see [de-shift](../../reference/glossary.md#de-shift)). Without KASLR, the
slide is 0 and the address stays the same.

**Pinned by.** See
[`TestImageResidency`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L333)
and the window table test in
[`test_arch.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_arch.py#L346)
for x86_64 and arm64. The tests in
[`TestTheKernelImageWindow`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_x86_32.py#L675)
cover x86_32.

### Pinning `comm` without BTF

**What is read.** Without BTF, the layout of `task_struct` is unknown. The layout leg reads a
single window from the start of `init_task` to the next symbol in the table. The length is at
most 16 KiB ([`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap), see
[`window_length`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py#L74)).

Besides the kallsyms entries, the table contains names that earlier steps supplied, e.g. exports
from [`__ksymtab`](../../reference/glossary.md#ksymtab). Before v6.10,
[`symbol_in_range`](https://elixir.bootlin.com/linux/v6.9/source/scripts/kallsyms.c#L214) alone
determined which symbols a text-only table retained. From v6.10 onwards, the table also includes
the [`__start_`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L215) and
`__stop_` section markers. Unless a marker or another recovered symbol follows `init_task`
within 16 KiB, the read reaches its limit.

**The check.** At each byte offset,
[`_comm_pinned`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L206)
looks for `"swapper/0\0"` or `"swapper\0"` (see
[`IDLE_TASK_COMMS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/layout_claims.py#L40)).
A single match gives the offset of `comm`. With no match or more than one, the rule reports
*"init_task's comm is not pinned (found N idle comm hit(s): …)"*.

**Why these strings.** The initialiser sets the name to
[`INIT_TASK_COMM`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/init_task.h#L38)
(`"swapper"`). On SMP kernels from v3.2 onwards, `init_idle` appends the CPU number using
[`"%s/%d", INIT_TASK_COMM`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7742)
(see [`CONFIG_SMP`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7741) in
v6.12 and [`CONFIG_SMP`](https://elixir.bootlin.com/linux/v3.2/source/kernel/sched.c#L6116) in
v3.2). The idle task of the boot CPU therefore has the name `"swapper/0"` after the rename.
Kernels built with `CONFIG_SMP=n` and releases before v3.2, e.g. 2.6.26, retain `"swapper"`.
Both names fit in the 16 bytes of
[`TASK_COMM_LEN`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L306),
including the terminating NUL.

Since the search includes the NUL, `"swapper"` cannot match the prefix of `"swapper/0"`. A
second occurrence elsewhere in the window could belong to a different object. With two matches,
the rule cannot determine where to stop the following search.

**Why 16 KiB.** To locate members near the end of `task_struct`, the layout leg needs a window
large enough for the entire structure. We measured `task_struct` on 27 kernels from 3.10 to 6.14
(see `task_struct_size` in `docs/_tools/measurements.json`). The largest instance, on a 6.14
x86_64 build, occupies 14,016 bytes (13.69 KiB). At 16 KiB, the cap is about 1.17 times this
size. The registry classifies it as a heuristic because the code gives no derivation.

A larger window would include more of the static objects after `init_task`. For this reason, the
next step stops at `comm`.

### Rule C: the one pair below `comm` whose pointee opens with a counter

**What is read.** Rule C examines the pointer-sized words before `comm`. For each candidate
pair, it also reads the first word of the object to which the pair points.

**The check.** The function
[`derive_init_cred`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L265)
uses
[`_in_image_words`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L222)
to find possible first words. A pair must meet all six conditions.

1. The first word is non-zero.
2. After masking the tag bits, the value is a kernel virtual address
   (`ArchDefinition.is_kernel_va`).
3. The address is [image-placed](../../reference/glossary.md#image-placed). The
   [Tier A](../../reference/glossary.md#tier-a-and-tier-b-reads) reader must be able to
   translate it with the [image delta](../../reference/glossary.md#image-delta). On x86_64 and
   arm64, this excludes slab pointers in the direct map. On x86_32, the image window lies within
   the direct map, so a slab pointer inside this window passes the check.
4. The value points neither to `init_task` itself nor into its window. This excludes
   [self-pointing](../../reference/glossary.md#detached-list-head) list heads.
5. The next word contains the same value.
6. The offset of the first word is less than that of `comm`.

The first word at the common address must be readable and must **not** be a kernel virtual
address (see
[`_counter_word`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L248)).
Exactly one pair must pass. Otherwise, the rule reports *"expected 1 adjacent equal in-image
pointer pair in init_task below comm at +… whose pointee opens with a counter, found …"*. If no
pair met the six conditions, the message ends with *"; pre-cred kernel (< 2.6.29)?"*.

**Why it works.** The kernel declares
[`task_struct.real_cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1111)
and
[`task_struct.cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1114)
next to each other before
[`task_struct.comm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1128).
In `init_task`, both contain
[`&init_cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L122). The first
member of the referenced object is
[`cred.usage`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L112), a
reference count with an initial value of 4 (see
[`usage`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L45)).

Before v6.7, `usage` occupies 4 bytes
([`atomic_t`](https://elixir.bootlin.com/linux/v6.6/source/include/linux/cred.h#L111)). On a
64-bit kernel, the first word then includes the next member as well. This is either `uid` (0)
or, with `CONFIG_DEBUG_CREDENTIALS`,
[`subscribers`](https://elixir.bootlin.com/linux/v6.6/source/kernel/cred.c#L47) (2). In either
case, the word cannot be a kernel address.

A second pair within the structure can meet the six conditions. Linux v3.14 introduced
[`task_struct.thread_node`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1056)
(see
[`thread_node`](https://elixir.bootlin.com/linux/v3.14/source/include/linux/sched.h#L1286)). The
initialiser of
[`thread_node`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L144) sets both
pointers to `&init_signals.thread_head`. The first word of
[`thread_head`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L22) points back
into `init_task`. It is a kernel address, so the counter check rejects this pair. Beyond
`task_struct`, the 16 KiB window can contain further pairs in other static objects. The bound at
`comm` excludes them.

The rule needs only to distinguish a counter from a list pointer. It accepts any readable word
that is not a kernel address. A separate limit, e.g. a value below 2^32, is unnecessary because
the rule already requires a single matching pair.

![init_task's words around the pinned comm. A slab pointer and a self pointer are not candidates. The thread_node pair is rejected, because its pointee opens with a pointer. The real_cred and cred pair survives, because init_cred opens with the counter usage. A pair past comm is ignored](../../assets/diagrams/init-task-comm-pin.svg)

**Publication.** The function
[`_adopt_layout_derivations`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L459)
subtracts the slide from the runtime address. If no earlier source supplied `init_cred`,
Pakunoda adds it to the table and records the evidence under `layout_types.synthesised_symbols`.
The following line uses illustrative values.

```text
init_task+0x7d0/+0x7d8 == 0xffffffff82a5d260 (adjacent equal in-image pointers below comm at +0x7e8; pointee word 0 = 4, a counter)
```

**Pinned by.** In
[`test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L259),
`test_comm_pinned_*` checks the search for `comm` and
`test_equal_in_image_pairs_are_cred_and_thread_node` verifies which two pairs pass the initial
checks. Further tests identify the counter, reject a second matching pair before `comm`, ignore
one after `comm` and check the hint for older kernels.

## Why the answer is unique

BTF specifies a single offset. The residency check can exclude an address outside the image
window, such as a pointer to a slab object in the direct map on x86_64. It cannot supply an
alternative address.

Rule C uses the declaration order. Although `real_parent` and `parent` also form an equal pair
before `comm`, both point to `init_task` itself. This excludes them. Of the two remaining pairs
described in the module docstring, `thread_node` points to `init_signals.thread_head`, which
starts with a pointer back into `init_task`. Only `real_cred` and `cred` point to an object that
starts with a counter, `cred.usage`.

The position of `comm` limits the search to this part of `task_struct`. This restriction matters
when kallsyms contains only text symbols and the 16 KiB window extends into other static
objects.

### When it declines

- **BTF.** The message *"'init_cred' was withheld, not merely absent: init_task.cred -- …"*
  gives the reason. A missing member yields *"BTF does not describe 'task_struct.cred'"*. An
  invalid read yields *"the field at +N did not read as a kernel pointer"*. The residency check
  also rejects an address *"outside the kernel-image window"* or a reading for which the
  architecture supplies no window.
- **Rule C.** If the table lacks `init_task`, the rule reports *"init_cred: not in kallsyms and
  init_task is not in kallsyms to derive it from"*.
- Without a unique offset for `comm`, the reason is *"init_cred: not in kallsyms and init_task's
  comm is not pinned (found N idle comm hit(s): …)"*.
- If zero or several pairs pass the counter check, the message reads *"init_cred: not in
  kallsyms and expected 1 adjacent equal in-image pointer pair in init_task below comm at +…
  whose pointee opens with a counter, found …"*. If the initial search found no candidate pair,
  the rule appends *"; pre-cred kernel (< 2.6.29)?"*.

See [regimes](../../how-it-works/regimes.md), [leg A anchors](../../no-btf/leg-a-anchors.md) and
the [symbol index](index.md).

## Source and tests

- [`symbol_synthesis/pointer_chains.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py)
- [`symbol_synthesis/sources.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py)
- [`recovery/layout/derived.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py)
- [`pipeline_stages/layout_leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py)
- [`test_data_symbols_namespace_family.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py)
- [`recovery/layout/test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py)
