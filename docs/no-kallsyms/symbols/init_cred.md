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

The credentials of the idle task: root's uids, full capabilities and the initial user
namespace. Volatility 3 types it as `struct cred` (`core/vol3_contract.py`). Inside Pakunoda it
seeds `init_user_ns`, and the layout leg reads `cred.uid` through it.

## At a glance

| | |
|---|---|
| Kernel object | `struct cred init_cred` defined in [`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44) |
| Used when | kallsyms does not name it: a `CONFIG_KALLSYMS_ALL=n` table holds only text symbols and, from v6.10, `__start_`/`__stop_` section markers, and a `CONFIG_KALLSYMS=n` kernel has no table |
| Architectures | x86_64 and aarch64 through BTF; any architecture the layout leg runs on (x86_64, aarch64, x86_32) through rule C |
| Kernel versions | from 2.6.29, the first release with [`struct cred`](https://elixir.bootlin.com/linux/v2.6.29/source/include/linux/cred.h#L114). Rule C has no version test: with no candidate pair, its refusal adds the hint *"pre-cred kernel (< 2.6.29)?"* |
| Pakunoda function | `symbol_synthesis.pointer_chains.adopt_one_hop_globals`, `recovery.layout.derived.derive_init_cred` |

## What it is in the kernel

[`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44) is a static
[`cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L111). Its first
member, [`cred.usage`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L112),
is a reference count, initialised to 4
([`usage`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L45)). It also points at
[`init_user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L60) and
[`init_groups`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L61).

[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) points at it
twice, through [`real_cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L121)
and [`cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L122). In the struct
the two members
[`task_struct.real_cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1111)
and [`task_struct.cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1114)
are adjacent and declared before
[`task_struct.comm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1128).
At v6.12 only
[`cached_requested_key`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1118),
under `CONFIG_KEYS`, sits between `cred` and `comm`. Before 2.6.29 the ids lived in `task_struct`
itself ([`uid`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/sched.h#L1140)), and
the old initialiser set
[`user`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L156) directly.

![init_task's words matched against named symbol addresses or the idle comm string, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

Two routes derive it, each [gap-only](../../reference/glossary.md#gap-only).

1. **BTF route** (`adopt_one_hop_globals`). BTF gives the offset of `task_struct.cred`, and
   Pakunoda reads the word at that offset in `init_task`. The word must pass the
   [residency gate](../../reference/glossary.md#residency-gate)
   (`_only_if_image_resident`): a statically linked global must lie inside the
   [kernel-image window](../../reference/glossary.md#kernel-image-window) that
   `ArchDefinition.runtime_kernel_image_va_range` gives for the run's
   [slide](../../reference/glossary.md#slide). A resident answer is
   [de-shifted](../../reference/glossary.md#de-shift) and published.
2. **Layout-leg route, rule C** (`derive_init_cred`). With no BTF and a text-only kallsyms, the
   leg first [pins `comm`](../../reference/glossary.md#comm-pinning) as the one NUL-terminated idle comm in `init_task`.
   Below it, it collects every pair of adjacent equal, non-zero, [image-placed](../../reference/glossary.md#image-placed)
   words that do not point into the [instance window](../../reference/glossary.md#instance-window)
   it read at `init_task`. Exactly one pair must survive: the one whose pointee's first word is
   not a kernel virtual address, that is, a
   [counter](../../reference/glossary.md#counter-word).
   `_adopt_layout_derivations` de-shifts it and records it under
   [`synthesised_symbols`](../../reference/glossary.md#synthesized-symbols) with its evidence line.

On a no-BTF image a [donor](../../reference/glossary.md#donor) can also supply it. The donor leg
runs only when the legs before it did not complete the run
([`_no_btf_type_legs`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/no_btf.py#L185)).
When the donor's banner equals the image's exactly,
[`carry_donor_symbols`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_data_symbols.py#L947)
can gap-fill the donor's `init_cred` at the donor's link address. Its other gates are in
[Symbol carry](../../no-btf/donor-ladder.md#gate-symbol-carry). The chart and the Details cover
the two routes only.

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

The four steps below follow the chart. Each says what is read, the exact check, where every
number comes from, and which test pins it. The constants link to their rows in
[Thresholds](../../reference/thresholds.md).

### BTF gives the offset of `task_struct.cred`

**What is read.** The `.BTF` section describes every type as a
[`btf_type`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L31) record. For a struct, the record's
[`info`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L41) word holds the kind
([`BTF_KIND_STRUCT`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L64)), the member count `vlen` in bits 0–15 and
the `kind_flag` in bit 31. `vlen`
[`btf_member`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L122) records of three 32-bit words follow the record: the member's
name, its type id, and its position as an
[`offset`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L131) in **bits**. When `kind_flag` is set, that word
packs two fields: [`BTF_MEMBER_BITFIELD_SIZE`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L138) in bits 24–31
and [`BTF_MEMBER_BIT_OFFSET`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/btf.h#L139) in bits 0–23. `task_struct` has
bitfield members, so its record sets `kind_flag`.

**The check.** [`btf_member_offset`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L458) takes the first
`task_struct` definition that has members and finds the member named `cred` whose bitfield size
is 0. It returns that member's bit offset divided by 8. It also looks one level into anonymous
inner structs. A bitfield is never matched, because a bitfield has no byte offset. The kind_flag
split happens once, when the blob is parsed
([`_decode_members`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/parser.py#L606)).

Then [`_init_task_pointer`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L153) reads one
pointer-sized word at `init_task` plus that offset. The word must decode as a kernel pointer:
tag bits are masked first, and NULL counts as no pointer. Otherwise the route stays silent with
*"the field at +N did not read as a kernel pointer"*. If BTF has no such member, the silence is
*"BTF does not describe 'task_struct.cred'"*.

**Why this value.** No threshold is involved. The offset is the build's own statement about its
layout, so it holds under [`CONFIG_RANDSTRUCT`](../../reference/glossary.md#randstruct) as well. The member's type id leads through `PTR`
and `CONST` to `STRUCT cred`. That chain says the word is a pointer, but it is not needed to find
the word.

![The task_struct record in .BTF, with the cred member's offset word split by kind_flag into bitfield size and bit offset. The bit offset divided by eight is the byte offset, and the word at init_task plus that offset is read](../../assets/diagrams/btf-member-resolution.svg)

**Worked example** (illustrative values). The `cred` member's offset word reads `0x00003ec0`.
`kind_flag` is 1, so the bitfield size is `0x00003ec0 >> 24 = 0` and the bit offset is
`0x00003ec0 & 0xffffff = 0x3ec0`. The byte offset is `0x3ec0 / 8 = 0x7d8`. The word at
`&init_task + 0x7d8` reads `0xffffffff82a5d260`, which is the candidate for `&init_cred`.

### The residency gate

**What is read.** Only the candidate address from the previous step, compared with the
architecture's [kernel-image window](../../reference/glossary.md#kernel-image-window).

**The check.** [`_only_if_image_resident`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py#L110)
keeps the answer when `low <= va <= high`, both bounds inclusive. An address outside the window
[withholds](../../reference/glossary.md#withheld) the symbol with *"'init_cred' was withheld, not merely absent: init_task.cred -- …"*.
An architecture or width with no modelled window withholds every answer. The gate is a
rejection gate, never a selector. It cannot promote a lone reading or choose between two.

**Why these bounds.** The window comes from
[`runtime_kernel_image_va_range`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L731). That method takes the
link-time window and moves it by the measured slide. It moves the window only when the
architecture declares a KASLR ceiling and the slide is positive, aligned and below that ceiling.
Its bounds are architecture data, not tuning:

| Architecture | Window | Where the bound comes from |
|---|---|---|
| x86_64 | `0xffffffff80000000`–`0xffffffffbfffffff` (1 GiB) | The base is [`__START_KERNEL_map`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64_types.h#L50). The size is [`KERNEL_IMAGE_SIZE`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64_types.h#L96): 1 GiB under `CONFIG_RANDOMIZE_BASE` and 512 MiB without it (the second [`KERNEL_IMAGE_SIZE`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/page_64_types.h#L98)). KASLR moves the image inside this range, so the window does not move. ([`kernel_text_vaddr_range`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L242)) |
| arm64 | [`KIMAGE_VADDR`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L46) up to [128 MiB](../../reference/thresholds.md#arm64-image-reach) above it, moved by the slide | `KIMAGE_VADDR` equals [`MODULES_END`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L47), so module space lies below the image and vmalloc above it. No kernel constant marks where the image ends. Two measurements bracket the 128 MiB reach. The largest image in the ground-truth corpus spans 59.4 MiB (`image_span`, arm64). The lowest module allocation seen sits about 385 MiB up (the comment on [`_AARCH64_IMAGE_REACH`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/aarch64.py#L71)). KASLR moves the image in [`SEGMENT_ALIGN`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L163) steps of 64 KiB. ([`kernel_image_va_range`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/aarch64.py#L439)) |
| x86_32 | `0xc0100000` plus 32 MiB of image and 160 MiB of KASLR reach. The gate passes no base. The layout leg's Tier A reads anchor their window at a named `_text` or `_stext` instead: that base plus 32 MiB. | The image lives inside the direct map above `PAGE_OFFSET`. The [32 MiB](../../reference/thresholds.md#x86-32-image-reach) is about 1.9 times the largest `_end - _text` in the ground-truth corpus: 17.2 MiB across three x86_32 kernels (`image_span`). The [160 MiB](../../reference/thresholds.md#x86-32-kaslr-reach) covers the largest slide seen (128 MiB) plus two 16 MiB alignment slots. It ends below the lowest vmalloc base seen, `0xd0800000` (both figures are in the comment on [`_X86_32_KASLR_REACH`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_32.py#L86)). ([`kernel_image_va_range`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_32.py#L290)) |

The gate guards every one-hop global the same way (`init_fs` and `init_nsproxy` go through it as
well). A word read at a fixed offset is only as good as the offset and the read. If it holds an
object allocated from slab, that is a [direct-map](../../reference/glossary.md#direct-map) address. Publishing it under a static name would
send every Volatility plugin that reads the symbol to the wrong object. A statically linked global
is an image address by construction, so an address outside the image window cannot be the
answer.

![The kernel-image window on three schematic address lines: x86_64 from __START_KERNEL_map (1 GiB), arm64 from KIMAGE_VADDR (128 MiB), and x86_32 inside the direct map. One candidate inside the window is published; one slab address outside it is withheld](../../assets/diagrams/kernel-image-window.svg)

**De-shifting.** A resident answer is a live-frame address. The ISF stores
[link-frame](../../reference/glossary.md#link-frame) addresses, so the slide is subtracted before publication
([de-shift](../../reference/glossary.md#de-shift)). On a kernel without KASLR the slide is 0 and the address is unchanged.

**Pinned by.** [`TestImageResidency`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L333)
and the window table test in [`test_arch.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_arch.py#L346)
for x86_64 and arm64. [`TestTheKernelImageWindow`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_x86_32.py#L675)
pins the x86_32 window.

### Pinning `comm` without BTF

**What is read.** Without BTF the leg does not know `task_struct`'s layout. It reads `init_task`'s
bytes once, from its base up to the next symbol in the run's symbol table. The read never exceeds
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap), 16 KiB
([`window_length`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py#L74)).

That table holds the kallsyms names and the names that earlier steps added, such as the
[`__ksymtab`](../../reference/glossary.md#ksymtab) exports. A text-only kallsyms table keeps text symbols only, except that from v6.10 it also keeps every
[`__start_`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L215) and `__stop_`
section marker. Before v6.10 the
[`symbol_in_range`](https://elixir.bootlin.com/linux/v6.9/source/scripts/kallsyms.c#L214) test
alone decided. The window therefore reaches the 16 KiB cap unless such a marker or an added name
lies inside it.

**The check.** [`_comm_pinned`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L206) searches the
window's bytes, at every byte offset, for each idle-task name followed by a NUL:
`"swapper/0\0"` and `"swapper\0"` ([`IDLE_TASK_COMMS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/layout_claims.py#L40)).
Exactly one hit must be found, and its offset is `comm`. Any other count refuses with
*"init_task's comm is not pinned (found N idle comm hit(s): …)"*.

**Why these strings.** The static initialiser names the boot task
[`INIT_TASK_COMM`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/init_task.h#L38), `"swapper"`. On an SMP kernel from v3.2,
`init_idle` renames each idle task with
[`"%s/%d", INIT_TASK_COMM`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7742)
and its CPU number
([`CONFIG_SMP`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7741);
[`CONFIG_SMP`](https://elixir.bootlin.com/linux/v3.2/source/kernel/sched.c#L6116) at v3.2).
`init_task`, the boot CPU's idle task, therefore reads `"swapper/0"` on a running SMP kernel. A
`CONFIG_SMP=n` build and a kernel before v3.2, such as 2.6.26, keep the bare name. The field is
[`TASK_COMM_LEN`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L306) = 16 bytes, so both names fit with their NUL.

The NUL is part of the search string, so `"swapper"` cannot match the start of `"swapper/0"`:
at most one spelling can hit at any offset. Exactly one hit is required because any other count
leaves the upper bound of the next step undefined. A second copy of the name inside the window
can belong to another object, and the leg does not guess which one is `init_task`'s.

**Why 16 KiB.** The window must hold a whole `task_struct`. Otherwise the members near its end
fall outside it, and the leg cannot find their offsets. The largest `task_struct` in the ground-truth
corpus is 13.69 KiB (14,016 bytes, a 6.14 x86_64 build). The corpus holds 27 kernels from 3.10
to 6.14 (`task_struct_size` in `docs/_tools/measurements.json`). That leaves headroom of about
1.17×. The code does not derive the cap, so the registry lists it as a heuristic.

A larger cap would take in more of the statics that follow `init_task`. That is why the next step
bounds its search at `comm`.

### Rule C: the one pair below `comm` whose pointee opens with a counter

**What is read.** The window's pointer-sized words below `comm`, and for each candidate the first
word of the object it points at.

**The check** ([`derive_init_cred`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L265)). A word is a
candidate when every one of these holds
([`_in_image_words`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L222)):

1. it is non-zero;
2. it is a kernel virtual address once tag bits are masked (`ArchDefinition.is_kernel_va`);
3. it is [image-placed](../../reference/glossary.md#image-placed): the
   [Tier A](../../reference/glossary.md#tier-a-and-tier-b-reads) reader can translate it through
   the [image delta](../../reference/glossary.md#image-delta). On x86_64 and arm64 this excludes a
   direct-map slab pointer. The x86_32 window lies inside the direct map, so there a slab pointer
   inside the window passes this test;
4. it is neither `&init_task` nor an address inside the window, which removes the
   [self-pointing](../../reference/glossary.md#detached-list-head) list heads;
5. the next word holds the same value;
6. its offset is below `comm`.

A candidate pair survives when the first word of its pointee reads and is **not** a kernel
virtual address ([`_counter_word`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L248)). Exactly one
pair must survive. Otherwise the leg refuses with *"expected 1 adjacent equal in-image pointer pair
in init_task below comm at +… whose pointee opens with a counter, found …"*. With no candidate
pair at all it adds *"; pre-cred kernel (< 2.6.29)?"*.

**Why it works.** In the kernel source,
[`task_struct.real_cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1111) and
[`task_struct.cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1114) are declared before
[`task_struct.comm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1128), and `init_task` initialises both to
[`&init_cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L122). That makes an adjacent equal pair below `comm`.
`init_cred` opens with [`cred.usage`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L112), a reference count initialised
to 4 ([`usage`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L45)): a small number, never an address. Before v6.7, `usage` is a
4-byte [`atomic_t`](https://elixir.bootlin.com/linux/v6.6/source/include/linux/cred.h#L111). On a
64-bit kernel the first word then also holds the next member: `uid` (0), or
[`subscribers`](https://elixir.bootlin.com/linux/v6.6/source/kernel/cred.c#L47) (2) under
`CONFIG_DEBUG_CREDENTIALS`. Neither value makes the word an address.

The one other pair that survives the shape tests inside the struct is
[`task_struct.thread_node`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1056),
which v3.14 added ([`thread_node`](https://elixir.bootlin.com/linux/v3.14/source/include/linux/sched.h#L1286)). Its
initialiser ([`thread_node`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L144)) points both words at
`init_signals.thread_head`, whose first word points back into `init_task`
([`thread_head`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L22)): a kernel address, so the counter test rejects it. The bound at `comm` matters, because the 16 KiB window reaches past the
struct into statics that can hold equal pairs of their own.

The counter test has no numeric range. Any readable word that is not a kernel address passes.
That is enough because the test only has to separate a counter from a list pointer among the few
pairs that pass the shape tests. A bound such as "below 2^32" would add nothing that the
exactly-one rule does not already enforce.

![init_task's words around the pinned comm. A slab pointer and a self pointer are not candidates. The thread_node pair is rejected, because its pointee opens with a pointer. The real_cred and cred pair survives, because init_cred opens with the counter usage. A pair past comm is ignored](../../assets/diagrams/init-task-comm-pin.svg)

**Publication.** [`_adopt_layout_derivations`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L459)
de-shifts the runtime address, fills it only if no earlier source named `init_cred`, and records it
under `layout_types.synthesised_symbols` with the evidence line. The line has this shape
(illustrative values):

```text
init_task+0x7d0/+0x7d8 == 0xffffffff82a5d260 (adjacent equal in-image pointers below comm at +0x7e8; pointee word 0 = 4, a counter)
```

**Pinned by.** [`test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L259): the
comm pin (`test_comm_pinned_*`) and the two shape survivors (`test_equal_in_image_pairs_are_cred_and_thread_node`).
The same file pins the counter pair, a refused second cred-like pair, an ignored pair past `comm`,
and the pre-cred hint.

## Why the answer is unique

The BTF route is one read at a stated offset. The residency gate can only remove an answer,
never promote one, so a borrowed slab pointer cannot be published under a static name.

Rule C rests on the declaration order: `real_cred` and `cred` are an adjacent equal pair below
`comm`. `real_parent` and `parent` also form one there, but both hold `&init_task`, which the shape
tests drop. The module docstring names the one other pair
that survives the shape test inside the struct: `thread_node`, whose two words both hold
`&init_signals.thread_head`. Its pointee opens with a pointer back into `init_task`, while
`cred.usage` is a counter. The `comm` bound matters too: on a text-only table the window can run
to its 16 KiB cap and take in statics beyond the struct.

### When it declines

- BTF route: *"'init_cred' was withheld, not merely absent: init_task.cred -- …"*, followed by the
  cause. The cause is *"BTF does not describe 'task_struct.cred'"* or *"the field at +N did not
  read as a kernel pointer"*. The gate adds two more: an address *"outside the kernel-image
  window"*, and an image window the architecture cannot place.
- Rule C, `init_task` unnamed: *"init_cred: not in kallsyms and init_task is not in kallsyms to
  derive it from"*.
- Rule C, `comm` not unique: *"init_cred: not in kallsyms and init_task's comm is not pinned
  (found N idle comm hit(s): …)"*.
- Rule C, not exactly one survivor: *"init_cred: not in kallsyms and expected 1 adjacent equal
  in-image pointer pair in init_task below comm at +… whose pointee opens with a counter, found
  …"*. With no pair at all it adds *"; pre-cred kernel (< 2.6.29)?"*.

See [regimes](../../how-it-works/regimes.md), [leg A anchors](../../no-btf/leg-a-anchors.md)
and the [symbol index](index.md).

## Source and tests

- [`symbol_synthesis/pointer_chains.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py)
- [`symbol_synthesis/sources.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py)
- [`recovery/layout/derived.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py)
- [`pipeline_stages/layout_leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py)
- [`test_data_symbols_namespace_family.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py)
- [`recovery/layout/test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py)
