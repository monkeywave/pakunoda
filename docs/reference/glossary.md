# Glossary

The terms these pages use, defined once.

<a id="accessor-model"></a>**Accessor model.** A table mined offline from BTF kernels that names, for each kernel function, the `struct.member` behind each field access it makes, keyed by base register, width, kind and order. Leg B matches an image's function bodies against it. See [Leg B: code offsets](../no-btf/leg-b-code-offsets.md#details).

<a id="allocation-stride"></a>**Allocation stride.** The least address gap between sampled tasks on the task ring. Leg A claims it as `sizeof(task_struct)` because every task is an object of one slab cache. See [Leg A: population](../no-btf/leg-a-population.md#size-stride).

<a id="anchor"></a>**Anchor.** A fact the image states about itself that pins one answer: a named static such as `init_task`, or a word in it whose value equals the address of another named static, such as `&init_fs`. Leg A reads `task_struct` member offsets off these words. See [Leg A: static anchors](../no-btf/leg-a-anchors.md).

<a id="assumed-zero"></a>**Assumed zero.** A KASLR shift of 0 that comes from a table decoded against the link-time base, so it measured nothing; Pakunoda records it as assumed, not measured. See [KASLR](../how-it-works/kaslr.md#details).

<a id="banner-linux-banner"></a>**Banner (`linux_banner`).** The `Linux version ...` string the kernel prints first at boot, stored in `.rodata`. Pakunoda carves it to identify the kernel and writes it into the ISF as `constant_data` so Volatility can match the profile to the image. See [Linux banner](../how-it-works/banner.md).

<a id="btf"></a>**BTF.** BPF Type Format, the deduplicated type graph a kernel built with `DEBUG_INFO_BTF` embeds in its own `.BTF` section. When Pakunoda finds it in memory, every struct layout comes from it directly. See [BTF](../how-it-works/btf.md).

<a id="build-flavour"></a>**Build flavour.** Builds of one kernel version that cannot stand in for each other, such as i386 PAE and non-PAE. The donor ladder refuses a donor of the wrong flavour. See [Donor ladder](../no-btf/donor-ladder.md#gate-flavour).

<a id="byte-order"></a>**Byte order (endianness).** The order of bytes within a multi-byte value, little or big; fixed once by the bound architecture and used by every later reader. See [Architecture](../how-it-works/architecture.md#details).

<a id="claim-strength"></a>**Claim strength.** The rank, from WEAK to EXPLICIT, a rung's answer carries; the highest rank that names an architecture wins, and a tie at the top is a refusal. See [Architecture](../how-it-works/architecture.md#details).

<a id="code-anchored"></a>**Code-anchored.** Recovering a data symbol's address from the address operand of an instruction in a kernel function that refers to it (RIP-relative on x86_64, `adrp`-based on aarch64). The address is a [nomination](#nomination) until the symbol's structural check accepts it. See [`tty_drivers`](../no-kallsyms/symbols/tty_drivers.md#code-anchored-step).

<a id="comm-pinning"></a>**Comm pinning.** Locating `task_struct.comm` inside `init_task` without BTF: the one offset where the bytes read the idle task's name, `"swapper/0"` or the older bare `"swapper"`, each followed by its terminating NUL. Exactly one hit pins the member; none or several is a refusal. The NUL in the search string stops `"swapper"` from matching as the start of `"swapper/0"`. See [`init_cred`](../no-kallsyms/symbols/init_cred.md#details).

<a id="config-witness"></a>**Config witness.** The BTF type whose absence shows that the kernel was built without the option that defines an object, so the object's name is reported as not applicable rather than refused. See [`tty_drivers`](../no-kallsyms/symbols/tty_drivers.md#config-witness).

<a id="corroboration"></a>**Corroboration.** Accepting a static symbol's address only when at least two independent readings answer and every answering reading agrees (`symbol_synthesis/sources.py`, `_corroborate`). See [`init_pid_ns`](../no-kallsyms/symbols/init_pid_ns.md#details).

<a id="counter-word"></a>**Counter word.** The first word of a pointee that is not a kernel virtual address, such as the reference count `cred.usage`. The layout leg uses it to tell a pointer to `init_cred` from a list pointer, whose first word is itself an address. See [`init_cred`](../no-kallsyms/symbols/init_cred.md#details).

<a id="crc-class"></a>**CRC class.** One (architecture, anchor symbol, export CRC) triple in the donor CRC index. Every donor row inside it must agree on member offsets, or the class certifies nothing. See [Leg C: CRC-certified donors](../no-btf/leg-c-crc-donors.md#crc-index).

<a id="cross-check"></a>**Cross-check.** A comparison of one source's reading against another's, such as the vmcoreinfo note's release against the banner's; it ends in a refusal, a warning, a switch to another copy, or only a ranking. See [How it works](../how-it-works/index.md#cross-checks).

<a id="data-window"></a>**Data window.** The runtime virtual-address range the data scans of the symbol synthesis read, end exclusive: `[_etext, _etext + 32 MiB)` when the table names `_etext`, otherwise `[init_task − 8 MiB, init_task + 20 MiB)`, and only when both ends translate a fixed distance apart (`symbol_synthesis/windows.py`). When neither span translates as one block, the scans that need it are not run. See [`modules`](../no-kallsyms/symbols/modules.md#details).

<a id="decline-refusal"></a>**Decline (refusal).** What Pakunoda does instead of guessing: a step that cannot reach a unique, checked answer refuses, records the reason in the run metadata, and leaves the gap to the next rung. Every reason is named as the code names it. See [Troubleshooting](../usage/troubleshooting.md) and [Symbols without kallsyms](../no-kallsyms/index.md).

<a id="demand-gate"></a>**Demand gate.** The check that runs a recovery tier only while something it can supply is still unnamed. For the symbol synthesis, a family with no optional set (a demanded family) opens it; the table carves open on an unnamed `VOL3_REQUIRED_SYMBOLS` name they can supply, and the tracepoints carve therefore never opens on its own. `--force-recovery` runs a tier whether or not it is open. See [Symbols without kallsyms](../no-kallsyms/index.md#demand-gate).

<a id="de-shift"></a>**De-shift.** Subtracting the KASLR slide from a runtime address to get the link-time address the ISF stores (`ArchDefinition.deshift_va`). Re-shifting adds the slide back. A value that is not a kernel virtual address, such as a per-CPU section offset, is returned unchanged. See [KASLR](../how-it-works/kaslr.md).

<a id="detached-list-head"></a>**Detached list head.** A `list_head` whose `next` and `prev` both point at itself, as `INIT_LIST_HEAD` or `list_del_init` leave it: an empty list, or a node taken off its list. See [`super_blocks`](../no-kallsyms/symbols/super_blocks.md#details).

<a id="direct-map"></a>**Direct map.** The kernel's mapping of all physical memory at one constant offset, also called the linear map. Slab objects such as most `task_struct`s live there, outside the kernel image. See [Address frames](../how-it-works/address-frames.md).

<a id="donor"></a>**Donor.** A Volatility 3 ISF built for some other image of a kernel, ideally the same build, often a neighbour. Pakunoda borrows its struct layouts when the image carries no BTF and replaces its symbols with the image's own. See [Donor ladder](../no-btf/donor-ladder.md) and [Donor profiles](../usage/donors.md).

<a id="elf-core"></a>**ELF core.** A dump container that describes memory with `PT_LOAD` program headers, as `/proc/kcore`, `/proc/vmcore` and many hypervisors write it. Some carry no physical addresses, which Pakunoda handles explicitly. See [Address frames](../how-it-works/address-frames.md) and [Raw dumps and containers](../usage/raw-dumps.md).

<a id="evidence-cascade"></a>**Evidence cascade.** The cheap tier, then the escalation tier, of rungs combined into one recorded architecture verdict. See [Architecture](../how-it-works/architecture.md).

<a id="exclusivity-rule"></a>**Exclusivity rule.** A byte order is established only when it counts at least one self-consistent structure and the other order counts zero. See [Architecture](../how-it-works/architecture.md#details).

<a id="fingerprint"></a>**Fingerprint.** Recognising a static table of function pointers by the known function addresses, or NULLs, its slots hold: a candidate is accepted when enough slots agree with the expected row. See [`sys_call_table`](../no-kallsyms/symbols/sys_call_table.md#details) and [`sockfs_ops`](../no-kallsyms/symbols/sockfs_ops.md#details).

<a id="gap-only"></a>**Gap-only.** A recovery that names a symbol only when every earlier source left it unnamed. It never overwrites a name that kallsyms, vmcoreinfo or an earlier rung gave; when it finds a different address it reports the disagreement instead. See [Symbols without kallsyms](../no-kallsyms/index.md).

<a id="hardware-anchor"></a>**Hardware anchor.** A text address read from a structure the CPU itself uses, such as the x86_64 IDT's first gate handler. It bounds where kernel text lies but is never used as a KASLR slide source. See [KASLR](../how-it-works/kaslr.md#details).

<a id="image-delta"></a>**Image delta.** The distance between a kernel-image virtual address and its physical address at run time, so that `PA = VA - delta`. It is a different number from the KASLR slide. See [KASLR](../how-it-works/kaslr.md).

<a id="image-placed"></a>**Image-placed.** A value the layout leg's Tier A reader can turn into a physical address through the image delta alone: an address inside the kernel image whose bytes the dump holds. A slab pointer in the direct map is not image-placed. See [Layouts without BTF](../no-btf/index.md).

<a id="init-task"></a>**`init_task`.** The statically allocated task of PID 0, the swapper, and the head of the task ring. Volatility 3 lists processes by walking from it, so Pakunoda must place it correctly and reject decoy copies. See [init_task](../how-it-works/init-task.md).

<a id="instance-window"></a>**Instance window.** The bytes leg A scans in a static instance such as `init_task`: from its base to the next named symbol, and never more than 16 KiB. See [Leg A: static anchors](../no-btf/leg-a-anchors.md#anchor-window).

<a id="interior-pointer"></a>**Interior pointer.** A word of a static instance whose value points strictly inside that same instance, between its base and the end of its window, not counting the two words of a self-pointing list head. Leg A places `files_struct.fdt` from the one interior pointer whose target is followed by another. See [Leg A: static anchors](../no-btf/leg-a-anchors.md#kind-interior).

<a id="isf"></a>**ISF.** The Intermediate Symbol Format, the JSON profile Volatility 3 loads for a kernel. It holds the layout of the kernel's types and the link-time addresses of its symbols, and Pakunoda emits format `6.2.0`. See [ISF output](../how-it-works/isf-output.md).

<a id="kabi-family"></a>**kABI family.** A distribution that keeps export CRCs stable across struct edits, such as RHEL, CentOS, Rocky, Alma or SUSE. There, equal CRCs do not prove equal layouts, so the CRC route caps what it claims. See [Leg C: CRC-certified donors](../no-btf/leg-c-crc-donors.md#crc-route).

<a id="kallsyms"></a>**kallsyms.** The compressed symbol table built into the kernel image by `CONFIG_KALLSYMS`. Pakunoda finds and decodes it in raw memory to name symbol addresses. See [kallsyms](../how-it-works/kallsyms.md).

<a id="kallsyms-all"></a>**`KALLSYMS_ALL`.** The build option that keeps data symbols in kallsyms as well as text symbols. Without it, the table names functions but not `init_task`, `init_mm` or `linux_banner`. See [Kernel regimes](../how-it-works/regimes.md).

<a id="kaslr"></a>**KASLR.** Kernel address space layout randomisation: the kernel image, and on x86_64 the large memory regions, are moved to random addresses at boot. Pakunoda measures the slide and the image delta before it trusts any address read from memory. See [KASLR](../how-it-works/kaslr.md).

<a id="kernel-image-window"></a>**Kernel-image window.** The virtual address range the kernel image occupies (text, read-only data, data and bss), as `ArchDefinition.kernel_image_va_range` states it for each architecture and moved by the slide where the architecture declares a KASLR ceiling. A statically linked global must lie inside it. The bounds and where they come from are in [`init_cred`](../no-kallsyms/symbols/init_cred.md#the-residency-gate) and [Thresholds](thresholds.md).

<a id="kernel-sized-btf"></a>**Kernel-sized BTF.** A BTF blob of at least 256 KiB, which Pakunoda treats as the vmlinux BTF rather than an eBPF program's; finding one stops the BTF search widening. See [BTF](../how-it-works/btf.md#details).

<a id="ksymtab"></a>**`__ksymtab`.** The kernel's table of exported symbols. It depends on `CONFIG_MODULES`, not on `CONFIG_KALLSYMS`, so it survives a kernel with no kallsyms, and Pakunoda carves it to name symbols that kallsyms leaves unnamed. See [Symbols without kallsyms](../no-kallsyms/index.md).

<a id="la57"></a>**LA57.** Five-level paging on x86_64, which adds the P4D level and widens virtual addresses to 57 bits. Pakunoda models it and warns when it finds an LA57 image. See [Page tables](../how-it-works/page-tables.md).

<a id="layout-tier"></a>**Layout tier.** How a recovered struct fact was established, from strongest to weakest: `EXACT`, `ORDINAL`, `POPULATION`, `CODE`, `CRC_CERTIFIED`, `UPSTREAM_CONSTANT` and `BOUND`. Every recovered claim carries one. See [Layouts without BTF](../no-btf/index.md).

- `EXACT`: a value pinned to one possibility by a unique anchor, an interior pointer, or a ring-consistency check. See [Leg A: static anchors](../no-btf/leg-a-anchors.md).
- `ORDINAL`: a claim whose candidate set is exact but whose names are assigned within it by declaration order, such as the two words equal to `&init_cred` being `real_cred`, then `cred`. See [Layouts without BTF](../no-btf/index.md).
- `POPULATION`: a typed-slot invariant that held over many tasks on the task ring with exactly one slot surviving, such as the `pid`/`tgid` pair. See [Leg A: population](../no-btf/leg-a-population.md).
- `CODE`: a displacement immediate read from a named kernel function that accesses the member. See [Leg B: code-derived offsets](../no-btf/leg-b-code-offsets.md).
- `CRC_CERTIFIED`: a donor struct whose modversions CRC equals the target's, which implies an identical expanded definition. See [Leg C: CRC-certified donors](../no-btf/leg-c-crc-donors.md).
- `UPSTREAM_CONSTANT`: a layout upstream fixed from a known version on, such as `TASK_COMM_LEN`. See [Layouts without BTF](../no-btf/index.md).
- `BOUND`: a size upper bound from kallsyms adjacency. It is never an offset and never an exact size. See [Layouts without BTF](../no-btf/index.md).

<a id="leg-a-leg-b-leg-c"></a>**Leg A, leg B, leg C.** The three independent evidence legs that recover struct layouts without BTF. Leg A reads static anchors and population invariants, leg B reads displacements out of kernel code, and leg C certifies donor structs by modversions CRC. See [Layouts without BTF](../no-btf/index.md).

<a id="live-list-head"></a>**Live `list_head`.** A `list_head` whose `next` and `prev` both point at other nodes rather than back at itself, so the list it heads is not empty. An initialised but empty head points at itself (a [detached list head](#detached-list-head)). See [`kthreadd`](../no-kallsyms/symbols/kthreadd.md#details).

<a id="lime"></a>**LiME.** A dump container written by the LiME acquisition module: a sequence of segments, each with a 32-byte header that places it at a physical address range. See [Address frames](../how-it-works/address-frames.md).

<a id="linear-window"></a>**Linear window.** A virtual address range whose first and last byte both translate and lie exactly the range's length minus one apart physically, which proves it is one contiguous piece of the kernel image rather than pages a walk stitched together (`recovery/_reads.linear_window`). See [Data window](#data-window).

<a id="link-base"></a>**Link base.** The link-time virtual address of `_text` (or `_stext`) that a slide is measured from; x86_32 has two, `0xc0100000` and `0xc1000000`. See [KASLR](../how-it-works/kaslr.md#details).

<a id="link-frame"></a>**Link frame and live frame.** The same symbol at two addresses. The link frame is where the linker placed it, as `System.map` and the ISF record it. The live frame is where the running kernel uses it after KASLR. The two differ by the slide. See [Address frames](../how-it-works/address-frames.md).

<a id="list-head"></a>**`list_head`.** The kernel's embedded doubly linked list node. Its `next` and `prev` point at the neighbour's embedded node, not at the neighbouring struct, so walking a list needs the member's offset. See [init_task](../how-it-works/init-task.md).

<a id="map-regime"></a>**Map regime.** How the translator classifies a kernel virtual address before reading it: `LINEAR` (direct map, base arithmetic), `IMAGE` (kernel image, the image delta) or `VMALLOC` (anything else, a page-table walk only). See [Address frames](../how-it-works/address-frames.md#details).

<a id="modversions-crc"></a>**Modversions CRC.** The CRC32 that a `CONFIG_MODVERSIONS` build computes for every exported symbol over its fully expanded type and stores in `__kcrctab`. Equal CRCs prove equal struct definitions, which is what leg C relies on. See [Leg C: CRC-certified donors](../no-btf/leg-c-crc-donors.md).

<a id="never-assigned-slot"></a>**Never-assigned slot.** A system-call number that has no handler. Its `sys_call_table` slot holds the shared not-implemented stub, which ends in `sys_ni_syscall` and returns `-ENOSYS`. See [`sys_call_table`](../no-kallsyms/symbols/sys_call_table.md).

<a id="nomination"></a>**Nomination.** An address that a decoded instruction in a kernel function refers to, offered as a candidate for a symbol. A nomination is never an answer on its own: it is published only after the structural check of that symbol confirms it. See [`modules`](../no-kallsyms/symbols/modules.md).

<a id="order-witness"></a>**Order witness.** The check that the `task_struct` members leg A pinned EXACT increase in declaration order. When they do not, the build is not in upstream order and every ORDINAL claim is withheld. See [The no-BTF layout leg](../no-btf/index.md#derive-and-anchors).

<a id="ordinal-set"></a>**Ordinal set.** Members that one rule finds together but can tell apart only by declaration order, such as `real_cred` and `cred`. Each member is claimed ORDINAL, never EXACT. See [Leg A: static anchors](../no-btf/leg-a-anchors.md#ordinal-sets).

<a id="pae"></a>**PAE.** Physical Address Extension on x86_32, which keeps 32-bit virtual addresses but splits them 2/9/9/12 with 8-byte descriptors. Pakunoda cannot express that split and declines the page-table walk visibly instead of approximating it. See [Page tables](../how-it-works/page-tables.md).

<a id="page-offset"></a>**`PAGE_OFFSET`.** The virtual base of the direct map. On x86_32 the kernel image lives inside the direct map, normally at `0xc0000000`, so its image delta is that constant. See [KASLR](../how-it-works/kaslr.md).

<a id="per-cpu-convention"></a>**Per-CPU convention (ZERO, LINK, DECLINE).** Pakunoda's per-run answer to how per-CPU symbols are written: as section offsets (ZERO), as link addresses rebased on `__per_cpu_start` (LINK), or not at all (DECLINE). See [Per-CPU symbols](../how-it-works/percpu.md#details).

<a id="per-cpu-variable"></a>**Per-CPU variable.** A `DEFINE_PER_CPU` object in `.data..percpu`, with one template address and one copy per CPU at the template plus `__per_cpu_offset[cpu]`. See [Per-CPU symbols](../how-it-works/percpu.md).

<a id="per-cpu-witness"></a>**Witness (per-CPU).** A per-CPU name the symbol table already holds at a kernel address, from a source other than the per-CPU tiers; it implies `__per_cpu_start = VA - offset`. Two must agree before a base is settled. See [Per-CPU symbols](../how-it-works/percpu.md#details).

<a id="population-invariant"></a>**Population invariant.** A predicate over every sampled task on the task ring that only one candidate slot satisfies, such as `PF_KTHREAD` being set exactly where `mm` is NULL. See [Leg A: population](../no-btf/leg-a-population.md#details).

<a id="post-merge-tier"></a>**Post-merge tier.** A recovery step that runs after every source has filled the merged symbol table and fills only names still missing from it. See [Symbols without kallsyms](../no-kallsyms/index.md) and [`_text`](../no-kallsyms/symbols/_text.md#details).

<a id="prel32"></a>**PREL32.** A table element stored as a signed 32-bit offset from the element's own address to its target instead of an absolute pointer (`CONFIG_HAVE_ARCH_PREL32_RELOCATIONS`, 4.19 and later). See [`tracepoints_ptrs`](../no-kallsyms/symbols/tracepoints_ptrs.md#details) and [the `__ksymtab` carve](../no-kallsyms/index.md#ksymtab-carve).

<a id="profile-manifest"></a>**Profile manifest.** The index of donor rows in the donor cache that the profile selector ranks. The shipped CRC catalogue is consulted only when it holds no compatible row. See [Donor ladder](../no-btf/donor-ladder.md#donor-rows).

<a id="randstruct"></a>**RANDSTRUCT.** The build option that shuffles the members of randomised structs, including most of `task_struct`, per build. No rule that assumes upstream order can hold, so Pakunoda gates on it and checks declaration order. See [Layouts without BTF](../no-btf/index.md).

<a id="regime"></a>**Regime.** A name for what a kernel kept of its own metadata: whether a vmlinux BTF parses, and whether kallsyms holds data symbols, text symbols only or nothing. Pakunoda never computes a regime; each stage tests for the names it needs. See [Kernel regimes](../how-it-works/regimes.md).

<a id="residency-gate"></a>**Residency gate.** The check that an answer for a statically linked global lies inside the kernel-image window (`_only_if_image_resident`). It can only reject: an answer outside is withheld, never moved and never replaced by another candidate. See [`init_cred`](../no-kallsyms/symbols/init_cred.md#the-residency-gate).

<a id="rung"></a>**Rung.** One source of architecture evidence, such as the ELF header or the banner, that either reports a claim or says why it abstains. See [Architecture](../how-it-works/architecture.md#details).

<a id="self-pointer"></a>**Self-pointer.** A word inside a candidate `init_task` that holds the candidate's own runtime address, as `real_parent`, `parent` and `group_leader` do for the idle task. See [init_task](../how-it-works/init-task.md#details).

<a id="self-test"></a>**Self-test (page-table walk).** Walking a virtual address whose physical address is already known by other means, normally `init_task`'s, and accepting a root, depth and granule only if the walk lands exactly there. See [Page tables](../how-it-works/page-tables.md#details).

<a id="sentinel"></a>**Sentinel (list).** The static `list_head` that heads a circular kernel list and is embedded in no member struct; walking the ring from any member returns to it. It is usually the only image-placed node of the ring. See [`net_namespace_list`](../no-kallsyms/symbols/net_namespace_list.md#details).

<a id="slide"></a>**Slide.** How far KASLR moved the kernel image in virtual space: runtime image address minus link-time image address. Pakunoda subtracts it to write symbols in the link-time frame the ISF needs. See [KASLR](../how-it-works/kaslr.md).

<a id="smear"></a>**Smear (live-capture smear).** A back-pointer mismatch in a kernel list left by a list operation that ran between two page reads of a live capture. The ring walks tolerate a small number of them (`recovery/list_sentinels.py`). See [`super_blocks`](../no-kallsyms/symbols/super_blocks.md#details).

<a id="split-btf"></a>**Split BTF.** A module's BTF whose type ids and string offsets continue those of a base vmlinux BTF, so it cannot be resolved on its own. See [BTF](../how-it-works/btf.md#details).

<a id="synthesized-symbols"></a>**`synthesized_symbols`, `synthesised_symbols`.** The run-metadata records of every symbol Pakunoda derived instead of reading it from kallsyms, each with the evidence line that found it. The symbol-synthesis tier writes the top-level `synthesized_symbols`; the layout leg writes `layout_types.synthesised_symbols`. See [Symbols without kallsyms](../no-kallsyms/index.md).

<a id="task-ring"></a>**Task ring.** The circular list of every task, linked through the `tasks` `list_head` embedded in each `task_struct` and headed by `init_task`. See [init_task](../how-it-works/init-task.md).

<a id="text-extent"></a>**Text extent.** The end of kernel `.text` as the kernel's own page tables map it: the walk steps up from `_stext` until the first page the kernel may not execute. It is a page bound, not `_etext` itself, so it is never published as a symbol; it places the data that follows text when no table names `_etext` (`recovery/text_extent.py`). See [`vdso_mapping`](../no-kallsyms/symbols/vdso_mapping.md#details).

<a id="tier-a-and-tier-b-reads"></a>**Tier A and Tier B reads.** The two memory readers the layout leg uses. Tier A serves kernel-image addresses through the image delta alone; Tier B walks the page tables and serves any kernel address, but only after it has reproduced `init_task`'s mapping. See [Layouts without BTF](../no-btf/index.md).

<a id="vmcoreinfo"></a>**vmcoreinfo.** A short text note the kernel writes about itself at boot for crash-dump tools. It names the release, some symbol addresses, struct sizes and member offsets, and on x86_64 and arm64 the KASLR offset (`KERNELOFFSET`). See [vmcoreinfo](../how-it-works/vmcoreinfo.md).

<a id="withheld"></a>**Withheld, absent.** Two ways a symbol can end up unnamed. Absent: no route produced an answer. Withheld: a route produced one but a gate rejected it, and the run metadata says `'<symbol>' was withheld, not merely absent`, followed by the reason. See [Troubleshooting](../usage/troubleshooting.md).

<a id="x86-32"></a>**x86_32.** The 32-bit x86 architecture, as Pakunoda labels it. Without PAE it pages in two levels split 10/10/12, and its kernel image sits inside the direct map, so the image delta is `PAGE_OFFSET`. See [Page tables](../how-it-works/page-tables.md) and [KASLR](../how-it-works/kaslr.md).
