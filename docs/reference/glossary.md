# Glossary

The terms these pages use, defined once.

**Anchor.** A fact the image states about itself that pins one answer: a named static such as `init_task`, or a word in it whose value equals the address of another named static, such as `&init_fs`. Leg A reads `task_struct` member offsets off these words. See [Leg A: static anchors](../no-btf/leg-a-anchors.md).

**Banner (`linux_banner`).** The `Linux version ...` string the kernel prints first at boot, stored in `.rodata`. Pakunoda carves it to identify the kernel and writes it into the ISF as `constant_data` so Volatility can match the profile to the image. See [Linux banner](../how-it-works/banner.md).

**BTF.** BPF Type Format, the deduplicated type graph a kernel built with `DEBUG_INFO_BTF` embeds in its own `.BTF` section. When Pakunoda finds it in memory, every struct layout comes from it directly. See [BTF](../how-it-works/btf.md).

<a id="comm-pinning"></a>**Comm pinning.** Locating `task_struct.comm` inside `init_task` without BTF: the one offset where the bytes read the idle task's name, `"swapper/0"` or the older bare `"swapper"`, each followed by its terminating NUL. Exactly one hit pins the member; none or several is a refusal. The NUL in the search string stops `"swapper"` from matching as the start of `"swapper/0"`. See [`init_cred`](../no-kallsyms/symbols/init_cred.md#details).

<a id="counter-word"></a>**Counter word.** The first word of a pointee that is not a kernel virtual address, such as the reference count `cred.usage`. The layout leg uses it to tell a pointer to `init_cred` from a list pointer, whose first word is itself an address. See [`init_cred`](../no-kallsyms/symbols/init_cred.md#details).

**Decline (refusal).** What Pakunoda does instead of guessing: a step that cannot reach a unique, checked answer refuses, records the reason in the run metadata, and leaves the gap to the next rung. Every reason is named as the code names it. See [Troubleshooting](../usage/troubleshooting.md) and [Symbols without kallsyms](../no-kallsyms/index.md).

<a id="demand-gate"></a>**Demand gate.** The check that runs a recovery only while a symbol Volatility 3 needs is still unnamed. A family of resolvers marked as demanded opens it; `--force-recovery` runs a tier whether or not it is open. See [Symbols without kallsyms](../no-kallsyms/index.md).

<a id="de-shift"></a>**De-shift.** Subtracting the KASLR slide from a runtime address to get the link-time address the ISF stores (`ArchDefinition.deshift_va`). Re-shifting adds the slide back. A value that is not a kernel virtual address, such as a per-CPU section offset, is returned unchanged. See [KASLR](../how-it-works/kaslr.md).

**Direct map.** The kernel's mapping of all physical memory at one constant offset, also called the linear map. Slab objects such as most `task_struct`s live there, outside the kernel image. See [Address frames](../how-it-works/address-frames.md).

**Donor.** A Volatility 3 ISF built for some other image of a kernel, ideally the same build, often a neighbour. Pakunoda borrows its struct layouts when the image carries no BTF and replaces its symbols with the image's own. See [Donor ladder](../no-btf/donor-ladder.md) and [Donor profiles](../usage/donors.md).

**ELF core.** A dump container that describes memory with `PT_LOAD` program headers, as `/proc/kcore`, `/proc/vmcore` and many hypervisors write it. Some carry no physical addresses, which Pakunoda handles explicitly. See [Address frames](../how-it-works/address-frames.md) and [Raw dumps and containers](../usage/raw-dumps.md).

<a id="gap-only"></a>**Gap-only.** A recovery that names a symbol only when every earlier source left it unnamed. It never overwrites a name that kallsyms, vmcoreinfo or an earlier rung gave; when it finds a different address it reports the disagreement instead. See [Symbols without kallsyms](../no-kallsyms/index.md).

**Image delta.** The distance between a kernel-image virtual address and its physical address at run time, so that `PA = VA - delta`. It is a different number from the KASLR slide. See [KASLR](../how-it-works/kaslr.md).

<a id="image-placed"></a>**Image-placed.** A value the layout leg's Tier A reader can turn into a physical address through the image delta alone: an address inside the kernel image whose bytes the dump holds. A slab pointer in the direct map is not image-placed. See [Layouts without BTF](../no-btf/index.md).

**`init_task`.** The statically allocated task of PID 0, the swapper, and the head of the task ring. Volatility 3 lists processes by walking from it, so Pakunoda must place it correctly and reject decoy copies. See [init_task](../how-it-works/init-task.md).

**ISF.** The Intermediate Symbol Format, the JSON profile Volatility 3 loads for a kernel. It holds the layout of the kernel's types and the link-time addresses of its symbols, and Pakunoda emits format `6.2.0`. See [ISF output](../how-it-works/isf-output.md).

**kallsyms.** The compressed symbol table built into the kernel image by `CONFIG_KALLSYMS`. Pakunoda finds and decodes it in raw memory to name symbol addresses. See [kallsyms](../how-it-works/kallsyms.md).

**`KALLSYMS_ALL`.** The build option that keeps data symbols in kallsyms as well as text symbols. Without it, the table names functions but not `init_task`, `init_mm` or `linux_banner`. See [Kernel regimes](../how-it-works/regimes.md).

**KASLR.** Kernel address space layout randomisation: the kernel image, and on x86_64 the large memory regions, are moved to random addresses at boot. Pakunoda measures the slide and the image delta before it trusts any address read from memory. See [KASLR](../how-it-works/kaslr.md).

<a id="kernel-image-window"></a>**Kernel-image window.** The virtual address range the kernel image occupies (text, read-only data, data and bss), as `ArchDefinition.kernel_image_va_range` states it for each architecture and moved by the slide where the architecture declares a KASLR ceiling. A statically linked global must lie inside it. The bounds and where they come from are in [`init_cred`](../no-kallsyms/symbols/init_cred.md#the-residency-gate) and [Thresholds](thresholds.md).

**`__ksymtab`.** The kernel's table of exported symbols. It depends on `CONFIG_MODULES`, not on `CONFIG_KALLSYMS`, so it survives a kernel with no kallsyms, and Pakunoda carves it to name symbols that kallsyms leaves unnamed. See [Symbols without kallsyms](../no-kallsyms/index.md).

**LA57.** Five-level paging on x86_64, which adds the P4D level and widens virtual addresses to 57 bits. Pakunoda models it and warns when it finds an LA57 image. See [Page tables](../how-it-works/page-tables.md).

**Layout tier.** How a recovered struct fact was established, from strongest to weakest: `EXACT`, `ORDINAL`, `POPULATION`, `CODE`, `CRC_CERTIFIED`, `UPSTREAM_CONSTANT` and `BOUND`. Every recovered claim carries one. See [Layouts without BTF](../no-btf/index.md).

- `EXACT`: a value pinned to one possibility by a unique anchor, an interior pointer, or a ring-consistency check. See [Leg A: static anchors](../no-btf/leg-a-anchors.md).
- `ORDINAL`: a claim whose candidate set is exact but whose names are assigned within it by declaration order, such as the two words equal to `&init_cred` being `real_cred`, then `cred`. See [Layouts without BTF](../no-btf/index.md).
- `POPULATION`: a typed-slot invariant that held over many tasks on the task ring with exactly one slot surviving, such as the `pid`/`tgid` pair. See [Leg A: population](../no-btf/leg-a-population.md).
- `CODE`: a displacement immediate read from a named kernel function that accesses the member. See [Leg B: code-derived offsets](../no-btf/leg-b-code-offsets.md).
- `CRC_CERTIFIED`: a donor struct whose modversions CRC equals the target's, which implies an identical expanded definition. See [Leg C: CRC-certified donors](../no-btf/leg-c-crc-donors.md).
- `UPSTREAM_CONSTANT`: a layout upstream fixed from a known version on, such as `TASK_COMM_LEN`. See [Layouts without BTF](../no-btf/index.md).
- `BOUND`: a size upper bound from kallsyms adjacency. It is never an offset and never an exact size. See [Layouts without BTF](../no-btf/index.md).

**Leg A, leg B, leg C.** The three independent evidence legs that recover struct layouts without BTF. Leg A reads static anchors and population invariants, leg B reads displacements out of kernel code, and leg C certifies donor structs by modversions CRC. See [Layouts without BTF](../no-btf/index.md).

**LiME.** A dump container written by the LiME acquisition module: a sequence of segments, each with a 32-byte header that places it at a physical address range. See [Address frames](../how-it-works/address-frames.md).

<a id="link-frame"></a>**Link frame and live frame.** The same symbol at two addresses. The link frame is where the linker placed it, as `System.map` and the ISF record it. The live frame is where the running kernel uses it after KASLR. The two differ by the slide. See [Address frames](../how-it-works/address-frames.md).

**`list_head`.** The kernel's embedded doubly linked list node. Its `next` and `prev` point at the neighbour's embedded node, not at the neighbouring struct, so walking a list needs the member's offset. See [init_task](../how-it-works/init-task.md).

**Modversions CRC.** The CRC32 that a `CONFIG_MODVERSIONS` build computes for every exported symbol over its fully expanded type and stores in `__kcrctab`. Equal CRCs prove equal struct definitions, which is what leg C relies on. See [Leg C: CRC-certified donors](../no-btf/leg-c-crc-donors.md).

<a id="nomination"></a>**Nomination.** An address that a decoded instruction in a kernel function refers to, offered as a candidate for a symbol. A nomination is never an answer on its own: it is published only after the structural check of that symbol confirms it. See [`modules`](../no-kallsyms/symbols/modules.md).

**PAE.** Physical Address Extension on x86_32, which keeps 32-bit virtual addresses but splits them 2/9/9/12 with 8-byte descriptors. Pakunoda cannot express that split and declines the page-table walk visibly instead of approximating it. See [Page tables](../how-it-works/page-tables.md).

**`PAGE_OFFSET`.** The virtual base of the direct map. On x86_32 the kernel image lives inside the direct map, normally at `0xc0000000`, so its image delta is that constant. See [KASLR](../how-it-works/kaslr.md).

**RANDSTRUCT.** The build option that shuffles the members of randomised structs, including most of `task_struct`, per build. No rule that assumes upstream order can hold, so Pakunoda gates on it and checks declaration order. See [Layouts without BTF](../no-btf/index.md).

<a id="residency-gate"></a>**Residency gate.** The check that an answer for a statically linked global lies inside the kernel-image window (`_only_if_image_resident`). It can only reject: an answer outside is withheld, never moved and never replaced by another candidate. See [`init_cred`](../no-kallsyms/symbols/init_cred.md#the-residency-gate).

**Slide.** How far KASLR moved the kernel image in virtual space: runtime image address minus link-time image address. Pakunoda subtracts it to write symbols in the link-time frame the ISF needs. See [KASLR](../how-it-works/kaslr.md).

<a id="synthesized-symbols"></a>**`synthesized_symbols`, `synthesised_symbols`.** The run-metadata records of every symbol Pakunoda derived instead of reading it from kallsyms, each with the evidence line that found it. The symbol-synthesis tier writes the top-level `synthesized_symbols`; the layout leg writes `layout_types.synthesised_symbols`. See [Symbols without kallsyms](../no-kallsyms/index.md).

**Task ring.** The circular list of every task, linked through the `tasks` `list_head` embedded in each `task_struct` and headed by `init_task`. See [init_task](../how-it-works/init-task.md).

**Tier A and Tier B reads.** The two memory readers the layout leg uses. Tier A serves kernel-image addresses through the image delta alone; Tier B walks the page tables and serves any kernel address, but only after it has reproduced `init_task`'s mapping. See [Layouts without BTF](../no-btf/index.md).

**vmcoreinfo.** A short text note the kernel writes about itself at boot for crash-dump tools. It names the release, some symbol addresses, struct sizes and member offsets, and on x86_64 the KASLR offset. See [vmcoreinfo](../how-it-works/vmcoreinfo.md).

<a id="withheld"></a>**Withheld, absent.** Two ways a symbol can end up unnamed. Absent: no route produced an answer. Withheld: a route produced one but a gate rejected it, and the run metadata says `'<symbol>' was withheld, not merely absent`, followed by the reason. See [Troubleshooting](../usage/troubleshooting.md).

**x86_32.** The 32-bit x86 architecture, as Pakunoda labels it. Without PAE it pages in two levels split 10/10/12, and its kernel image sits inside the direct map, so the image delta is `PAGE_OFFSET`. See [Page tables](../how-it-works/page-tables.md) and [KASLR](../how-it-works/kaslr.md).
