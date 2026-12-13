# Glossary

This glossary defines the terms used throughout the Pakunoda documentation.

<a id="accessor-model"></a>**Accessor model.** A table derived offline from kernels with BTF.
For each kernel function, the model associates a field access with a `struct.member` using the
base register, access width, kind and order. Leg B compares the function bodies in the memory
image with these entries. See [Leg B: code offsets](../no-btf/leg-b-code-offsets.md#details).

<a id="allocation-stride"></a>**Allocation stride.** The smallest difference between the
addresses of two tasks sampled from the task ring. Dynamically allocated task structures come
from the same slab cache. If no bound is available, leg A uses this distance as an estimate of
the size allocated for a `task_struct`. See
[Leg A: population](../no-btf/leg-a-population.md#size-stride).

<a id="anchor"></a>**Anchor.** A fact in the image that identifies a single answer. An anchor
can be a named static object such as `init_task` or a word in that object containing the address
of another known static object, e.g. `&init_fs`. Leg A uses the positions of these words to
recover member offsets in `task_struct`. See
[Leg A: static anchors](../no-btf/leg-a-anchors.md).

<a id="assumed-zero"></a>**Assumed zero.** A KASLR shift of 0 obtained by decoding a table
relative to the link-time base. This calculation provides no independent measurement of the
shift, so Pakunoda records zero as an assumption. See [KASLR](../how-it-works/kaslr.md#details).

<a id="banner-linux-banner"></a>**Banner (`linux_banner`).** The kernel stores the
`Linux version ...` string in `.rodata` and prints it first at boot. Pakunoda recovers the
string from memory to identify the kernel. It then writes the banner to the ISF as
`constant_data` so that Volatility can match the profile to the image. See
[Linux banner](../how-it-works/banner.md).

<a id="btf"></a>**BTF.** BPF Type Format. A kernel built with `DEBUG_INFO_BTF` stores a
deduplicated graph of its types in the `.BTF` section. If Pakunoda can read this graph from
memory, it obtains the structure layouts directly from it. See [BTF](../how-it-works/btf.md).

<a id="build-flavour"></a>**Build flavour.** A variant of a kernel release that cannot be used
interchangeably with another variant of the same release. For example, i386 builds with and
without PAE require different profiles. The donor ladder rejects a donor of the wrong flavour.
See [Donor ladder](../no-btf/donor-ladder.md#gate-flavour).

<a id="byte-order"></a>**Byte order (endianness).** The order of the bytes in a multi-byte
value. Once Pakunoda selects an architecture, all subsequent reads use its byte order, either
little-endian or big-endian. See [Architecture](../how-it-works/architecture.md#details).

<a id="claim-strength"></a>**Claim strength.** The rank assigned to an architecture claim,
ranging from WEAK to EXPLICIT. Pakunoda selects the architecture with the strongest claim. If
different architectures tie for the highest rank, it declines to choose. See
[Architecture](../how-it-works/architecture.md#details).

<a id="code-anchored"></a>**Code-anchored.** A method that recovers a data symbol's address by
decoding an instruction in a kernel function that references the symbol. The address operand is
RIP-relative on x86_64 and uses `adrp` on aarch64. The address remains a
[nomination](#nomination) until it passes the structural check for that symbol. See
[`tty_drivers`](../no-kallsyms/symbols/tty_drivers.md#code-anchored-step).

<a id="comm-pinning"></a>**Comm pinning.** A method for locating `task_struct.comm` in
`init_task` without BTF. Pakunoda searches for the idle task's name, `"swapper/0"` or the older
`"swapper"`, including the terminating NUL. The NUL prevents the shorter string from matching
the start of `"swapper/0"`. Exactly one match establishes the offset. If the search finds no
match or several matches, Pakunoda declines. See
[`init_cred`](../no-kallsyms/symbols/init_cred.md#details).

<a id="config-witness"></a>**Config witness.** A BTF structure or member that indicates whether
a kernel option was enabled at build time. If this evidence is missing, Pakunoda considers the
associated object inapplicable. For optional names, it records no refusal. See
[`tty_drivers`](../no-kallsyms/symbols/tty_drivers.md#config-witness).

<a id="corroboration"></a>**Corroboration.** A requirement for accepting the address of a static
symbol. At least two independent methods must return an address, and all methods that return one
must agree (`symbol_synthesis/sources.py`, `_corroborate`). See
[`init_pid_ns`](../no-kallsyms/symbols/init_pid_ns.md#details).

<a id="counter-word"></a>**Counter word.** The first word of an object reached through a pointer
when that word contains a value other than a kernel virtual address, e.g. the reference count
`cred.usage`. This check helps the layout leg distinguish a pointer to `init_cred` from a list
pointer, which leads to another address. See
[`init_cred`](../no-kallsyms/symbols/init_cred.md#details).

<a id="crc-class"></a>**CRC class.** A group of donors with the same architecture, anchor symbol
and export CRC in the donor CRC index. The class can certify a layout only if all its rows agree
on the member offsets. See
[Leg C: CRC-certified donors](../no-btf/leg-c-crc-donors.md#crc-index).

<a id="cross-check"></a>**Cross-check.** A comparison of results from two sources, e.g. the
release in the vmcoreinfo note and the release in the banner. A cross-check can cause a refusal,
trigger a warning, select another copy or simply affect the ranking. See
[How it works](../how-it-works/index.md#cross-checks).

<a id="data-window"></a>**Data window.** The range of runtime virtual addresses that symbol
synthesis scans for data. If the table contains `_etext`, Pakunoda first tries
`[_etext, _etext + 32 MiB)`. The alternative is `[init_task − 8 MiB, init_task + 20 MiB)`. Both
ranges exclude the upper bound. The endpoints must translate to physical addresses the same
distance apart (`symbol_synthesis/windows.py`). If neither range translates as one contiguous
block, Pakunoda skips the scans that require it. See
[`modules`](../no-kallsyms/symbols/modules.md#details).

<a id="decline-refusal"></a>**Decline (refusal).** If a step cannot establish a unique, verified
result, it records the reason in the run metadata and leaves the missing information for the
next step. The reason has the same name as in the code. See
[Troubleshooting](../usage/troubleshooting.md) and
[Symbols without kallsyms](../no-kallsyms/index.md).

<a id="demand-gate"></a>**Demand gate.** A check for missing names that determines whether a
recovery tier runs. Symbol synthesis requires a missing name from a demanded family (one without
an optional set). For `__ksymtab`, a missing name from `VOL3_REQUIRED_SYMBOLS` suffices on the
no-BTF path. With BTF, at least one missing name must also be an export that the table can
supply. The tracepoints carve cannot open its own gate. The `--force-recovery` option bypasses
this check. See [Symbols without kallsyms](../no-kallsyms/index.md#demand-gate).

<a id="de-shift"></a>**De-shift.** To obtain the link-time address stored in the ISF,
`ArchDefinition.deshift_va` subtracts the KASLR slide from the runtime address. Re-shifting adds
the slide back. Values outside kernel virtual address space, including per-CPU section offsets,
remain unchanged. See [KASLR](../how-it-works/kaslr.md).

<a id="detached-list-head"></a>**Detached list head.** A `list_head` whose `next` and `prev`
pointers both refer to the head itself. This is the state after `INIT_LIST_HEAD` or
`list_del_init`. It represents an empty list or a node removed from its list. See
[`super_blocks`](../no-kallsyms/symbols/super_blocks.md#details).

<a id="direct-map"></a>**Direct map.** The kernel maps physical memory at a constant offset.
This mapping is also called the linear map. Slab objects, including most `task_struct`
instances, reside in this region outside the kernel image. See
[Address frames](../how-it-works/address-frames.md).

<a id="donor"></a>**Donor.** A Volatility 3 ISF for another memory image, ideally from the same
kernel build or from a closely matching one. If the target image lacks BTF, Pakunoda can reuse
the donor's structure layouts and replace donor symbols with those recovered from the image. See
[Donor ladder](../no-btf/donor-ladder.md) and [Donor profiles](../usage/donors.md).

<a id="elf-core"></a>**ELF core.** A memory image format that uses `PT_LOAD` program headers to
describe the segments. Examples include `/proc/kcore`, `/proc/vmcore` and captures from many
hypervisors. Pakunoda also handles ELF cores that omit physical addresses. See
[Address frames](../how-it-works/address-frames.md) and
[Raw dumps and containers](../usage/raw-dumps.md).

<a id="evidence-cascade"></a>**Evidence cascade.** A sequence of checks that produces a single
recorded architecture verdict. Pakunoda evaluates the inexpensive sources first and consults the
escalation tier if necessary. See [Architecture](../how-it-works/architecture.md).

<a id="exclusivity-rule"></a>**Exclusivity rule.** Pakunoda accepts a byte order only if at
least one structure is internally consistent in that order and none is consistent in the other.
See [Architecture](../how-it-works/architecture.md#details).

<a id="fingerprint"></a>**Fingerprint.** A pattern of known function addresses and NULL entries
in a static table of function pointers. Pakunoda accepts a candidate when enough slots match the
expected row. See [`sys_call_table`](../no-kallsyms/symbols/sys_call_table.md#details) and
[`sockfs_ops`](../no-kallsyms/symbols/sockfs_ops.md#details).

<a id="gap-only"></a>**Gap-only.** A recovery step fills a missing symbol only if every earlier
source left it unnamed. If the new address differs from one supplied by kallsyms, vmcoreinfo or
an earlier step, Pakunoda reports the discrepancy and preserves the existing entry. See
[Symbols without kallsyms](../no-kallsyms/index.md).

<a id="hardware-anchor"></a>**Hardware anchor.** A text address obtained from a structure used
by the CPU, e.g. the first gate handler in the x86_64 IDT. This address constrains the location
of kernel text. Pakunoda never uses it to determine the KASLR slide. See
[KASLR](../how-it-works/kaslr.md#details).

<a id="image-delta"></a>**Image delta.** The difference between the runtime virtual address of a
location in the kernel image and its physical address. Pakunoda translates the address using
`PA = VA - delta`. The KASLR slide measures a different displacement. See
[KASLR](../how-it-works/kaslr.md).

<a id="image-placed"></a>**Image-placed.** An address within the kernel image for which the dump
contains the corresponding bytes. The Tier A reader can translate it to a physical address using
only the image delta. A pointer to a slab object in the direct map does not meet this condition.
See [Layouts without BTF](../no-btf/index.md).

<a id="init-task"></a>**`init_task`.** The statically allocated task for PID 0 (the swapper) and
the head of the task ring. Volatility 3 starts its process list walk here. Pakunoda must
therefore locate the running kernel's copy and exclude decoys. See
[init_task](../how-it-works/init-task.md).

<a id="instance-window"></a>**Instance window.** The range of bytes that leg A examines in a
static instance such as `init_task`. It starts at the base of the object and ends at the next
named symbol or after 16 KiB, whichever comes first. See
[Leg A: static anchors](../no-btf/leg-a-anchors.md#anchor-window).

<a id="interior-pointer"></a>**Interior pointer.** A word in a static instance that points
strictly between the base of that instance and the end of its window. The two words of a
self-referencing list head do not count. Leg A locates `files_struct.fdt` by identifying the
only interior pointer whose target is followed by another interior pointer. See
[Leg A: static anchors](../no-btf/leg-a-anchors.md#kind-interior).

<a id="isf"></a>**ISF.** Intermediate Symbol Format. Volatility 3 loads this JSON profile to
obtain the kernel's type layouts and the link-time addresses of its symbols. Pakunoda writes
format `6.2.0`. See [ISF output](../how-it-works/isf-output.md).

<a id="kabi-family"></a>**kABI family.** A distribution that preserves export CRCs across
changes to structure definitions. Examples include RHEL, CentOS, Rocky, Alma and SUSE. Since
matching CRCs cannot establish identical layouts on these kernels, Pakunoda limits the claims it
accepts from CRCs. See [Leg C: CRC-certified donors](../no-btf/leg-c-crc-donors.md#crc-route).

<a id="kallsyms"></a>**kallsyms.** The compressed symbol table that the kernel includes in its
image when `CONFIG_KALLSYMS` is enabled. Pakunoda locates and decodes this table in raw memory
to associate symbol names with addresses. See [kallsyms](../how-it-works/kallsyms.md).

<a id="kallsyms-all"></a>**`KALLSYMS_ALL`.** A build option that adds data symbols to the text
symbols in kallsyms. With this option disabled, the table lists functions but omits `init_task`,
`init_mm` and `linux_banner`. See [Kernel regimes](../how-it-works/regimes.md).

<a id="kaslr"></a>**KASLR.** Kernel address space layout randomisation. At boot, the kernel
randomises the location of its image and, on x86_64, the large memory regions. Pakunoda
determines the slide and the image delta before relying on addresses read from memory. See
[KASLR](../how-it-works/kaslr.md).

<a id="kernel-image-window"></a>**Kernel-image window.** The virtual address range occupied by
kernel text, read-only data, data and bss. Each architecture defines this range in
`ArchDefinition.kernel_image_va_range`. Where the architecture specifies a KASLR ceiling,
Pakunoda adjusts the range by the slide. A statically linked global must fall within this
window. For the bounds and their derivation, see
[`init_cred`](../no-kallsyms/symbols/init_cred.md#the-residency-gate) and
[Thresholds](thresholds.md).

<a id="kernel-sized-btf"></a>**Kernel-sized BTF.** A BTF blob of at least 256 KiB. Pakunoda uses
this threshold to distinguish potential vmlinux BTF from the BTF of an eBPF program. In a normal
scan, the search stops expanding to a larger radius as soon as Pakunoda finds a readable blob of
this size. See [BTF](../how-it-works/btf.md#details).

<a id="ksymtab"></a>**`__ksymtab`.** The kernel's table of exported symbols. Since it depends on
`CONFIG_MODULES` and is independent of `CONFIG_KALLSYMS`, this table can be present even when
kallsyms is absent. Pakunoda carves it to recover missing names. See
[Symbols without kallsyms](../no-kallsyms/index.md).

<a id="la57"></a>**LA57.** Five-level paging on x86_64. The additional P4D level extends virtual
addresses to 57 bits. Pakunoda models this format and issues a warning when it detects LA57 in
an image. See [Page tables](../how-it-works/page-tables.md).

<a id="layout-tier"></a>**Layout tier.** The evidence supporting a recovered structure layout.
Each claim has a tier. In decreasing order of strength, the tiers are `EXACT`, `ORDINAL`,
`POPULATION`, `CODE`, `CRC_CERTIFIED`, `UPSTREAM_CONSTANT` and `BOUND`. See
[Layouts without BTF](../no-btf/index.md).

- `EXACT` identifies a single possible value using a unique anchor, an interior pointer or a
  ring consistency check. See [Leg A: static anchors](../no-btf/leg-a-anchors.md).
- `ORDINAL` identifies the exact set of candidates and assigns names by declaration order. For
  example, the two words equal to `&init_cred` correspond to `real_cred` and then `cred`. See
  [Layouts without BTF](../no-btf/index.md).
- `POPULATION` identifies the only slot that satisfies a typed invariant across many tasks in
  the ring. The `pid`/`tgid` pair is one example. See
  [Leg A: population](../no-btf/leg-a-population.md).
- `CODE` uses the displacement encoded as an immediate in a named kernel function that accesses
  the member. See [Leg B: code-derived offsets](../no-btf/leg-b-code-offsets.md).
- `CRC_CERTIFIED` uses a donor structure whose modversions CRC matches the target's, indicating
  the same expanded definition where CRC certification applies. See
  [Leg C: CRC-certified donors](../no-btf/leg-c-crc-donors.md).
- `UPSTREAM_CONSTANT` uses a layout that upstream Linux has fixed since a known version, e.g.
  `TASK_COMM_LEN`. See [Layouts without BTF](../no-btf/index.md).
- `BOUND` gives an upper limit on the size based on adjacent kallsyms entries. It never
  specifies a member offset or an exact size. See [Layouts without BTF](../no-btf/index.md).

<a id="leg-a-leg-b-leg-c"></a>**Leg A, leg B, leg C.** Three independent ways to recover
structure layouts without BTF. Leg A uses static anchors and invariants across a population of
tasks. Leg B reads displacements from kernel code, while leg C uses modversions CRCs to certify
donor structures. See [Layouts without BTF](../no-btf/index.md).

<a id="live-list-head"></a>**Live `list_head`.** A non-empty list head. Both `next` and `prev`
point to other nodes. An initialised but empty head points back to itself (a
[detached list head](#detached-list-head)). See
[`kthreadd`](../no-kallsyms/symbols/kthreadd.md#details).

<a id="lime"></a>**LiME.** The memory image format that the LiME acquisition module writes. Each
segment begins with a 32-byte header that identifies its physical address range. See
[Address frames](../how-it-works/address-frames.md).

<a id="linear-window"></a>**Linear window.** A virtual address range whose first and last bytes
translate to physical addresses separated by exactly the length of the range minus one. The
check in `recovery/_reads.linear_window` uses this property to identify a contiguous region of
the kernel image and exclude pages joined only by a page-table walk. See
[Data window](#data-window).

<a id="link-base"></a>**Link base.** The link-time virtual address of `_text` (or `_stext`) used
as the reference for measuring a slide. On x86_32, the two possible bases are `0xc0100000` and
`0xc1000000`. See [KASLR](../how-it-works/kaslr.md#details).

<a id="link-frame"></a>**Link frame and live frame.** Two address frames for the same symbol.
The linker assigns the address in the link frame, which `System.map` and the ISF record. The
running kernel uses the address in the live frame after KASLR. The slide is the difference
between the two addresses. See [Address frames](../how-it-works/address-frames.md).

<a id="list-head"></a>**`list_head`.** A node embedded in a kernel structure to form a doubly
linked list. Its `next` and `prev` pointers refer to the nodes embedded in the neighbouring
structures. To obtain the base address of each structure during a walk, you therefore need the
member offset. See [init_task](../how-it-works/init-task.md).

<a id="map-regime"></a>**Map regime.** The classification that determines how Pakunoda reads a
kernel virtual address. `LINEAR` uses the base of the direct map, `IMAGE` uses the image delta
for the kernel image and `VMALLOC` requires a page-table walk for all other addresses. See
[Address frames](../how-it-works/address-frames.md#details).

<a id="modversions-crc"></a>**Modversions CRC.** A kernel built with `CONFIG_MODVERSIONS`
computes a CRC32 over the fully expanded type of each exported symbol and stores it in
`__kcrctab`. Leg C uses matching CRCs to establish that structure definitions agree, subject to
the restrictions on kABI families. See
[Leg C: CRC-certified donors](../no-btf/leg-c-crc-donors.md).

<a id="never-assigned-slot"></a>**Never-assigned slot.** A system call number with no assigned
handler. The corresponding `sys_call_table` entry points to the shared stub for unimplemented
calls, which ends in `sys_ni_syscall` and returns `-ENOSYS`. See
[`sys_call_table`](../no-kallsyms/symbols/sys_call_table.md).

<a id="nomination"></a>**Nomination.** A candidate symbol address obtained from a reference in a
decoded kernel instruction. Pakunoda publishes this address only after it passes the structural
check for the symbol. See [`modules`](../no-kallsyms/symbols/modules.md).

<a id="order-witness"></a>**Order witness.** A check that the offsets of the `task_struct`
members identified as EXACT by leg A increase in declaration order. If they do not, the build
differs from the upstream order and Pakunoda withholds every ORDINAL claim. See
[The no-BTF layout leg](../no-btf/index.md#derive-and-anchors).

<a id="ordinal-set"></a>**Ordinal set.** A group of members identified by one rule and
distinguishable only by declaration order, e.g. `real_cred` and `cred`. Each member receives the
ORDINAL tier. None qualifies as EXACT. See
[Leg A: static anchors](../no-btf/leg-a-anchors.md#ordinal-sets).

<a id="pae"></a>**PAE.** Physical Address Extension on x86_32. Virtual addresses remain 32 bits
wide, but the page tables use a 2/9/9/12 split and 8-byte descriptors. Pakunoda cannot represent
this split. It explicitly declines the page-table walk without attempting an approximation. See
[Page tables](../how-it-works/page-tables.md).

<a id="page-offset"></a>**`PAGE_OFFSET`.** The virtual base of the direct map, typically
`0xc0000000` on x86_32. Since the x86_32 kernel image lies within this mapping, its image delta
equals the base. See [KASLR](../how-it-works/kaslr.md).

<a id="per-cpu-convention"></a>**Per-CPU convention (ZERO, LINK, DECLINE).** For each run,
Pakunoda determines how to record per-CPU symbols. ZERO preserves section offsets. LINK rebases
them to link addresses using `__per_cpu_start`. With DECLINE, Pakunoda skips new entries from
the BTF DATASEC and retains the existing symbols. See
[Per-CPU symbols](../how-it-works/percpu.md#details).

<a id="per-cpu-variable"></a>**Per-CPU variable.** An object declared with `DEFINE_PER_CPU` in
`.data..percpu`. Each CPU has its own copy at the template address plus `__per_cpu_offset[cpu]`.
See [Per-CPU symbols](../how-it-works/percpu.md).

<a id="per-cpu-witness"></a>**Witness (per-CPU).** A per-CPU symbol for which a source outside
the per-CPU tiers has already supplied a kernel address. Its address implies
`__per_cpu_start = VA - offset`. Pakunoda also checks the declared value of `__per_cpu_start`,
if available. It requires at least two pieces of evidence, which can include this declaration.
Any disagreement rules out the base. See [Per-CPU symbols](../how-it-works/percpu.md#details).

<a id="population-invariant"></a>**Population invariant.** A condition evaluated across the
sampled tasks in the ring. Only one candidate slot may satisfy it. For example, `PF_KTHREAD`
must be set exactly on tasks for which `mm` is NULL. See
[Leg A: population](../no-btf/leg-a-population.md#details).

<a id="post-merge-tier"></a>**Post-merge tier.** A recovery step that runs after Pakunoda
combines the symbol tables from all sources. It supplies only names that are still missing. See
[Symbols without kallsyms](../no-kallsyms/index.md) and
[`_text`](../no-kallsyms/symbols/_text.md#details).

<a id="prel32"></a>**PREL32.** A signed 32-bit displacement from the address of a table element
to its target. Kernels with `CONFIG_HAVE_ARCH_PREL32_RELOCATIONS` (4.19 and later) can store
this displacement in place of an absolute pointer. See
[`tracepoints_ptrs`](../no-kallsyms/symbols/tracepoints_ptrs.md#details) and
[the `__ksymtab` carve](../no-kallsyms/index.md#ksymtab-carve).

<a id="profile-manifest"></a>**Profile manifest.** An index of the donors registered in the
local cache. The selector ranks these entries and consults the supplied CRC catalogue only if
the manifest contains no compatible row. See
[Donor ladder](../no-btf/donor-ladder.md#donor-rows).

<a id="randstruct"></a>**RANDSTRUCT.** A build option that randomises the order of members in
selected structures, including most of `task_struct`. Since rules based on the upstream order
become unreliable, Pakunoda checks for RANDSTRUCT and verifies the declaration order. See
[Layouts without BTF](../no-btf/index.md).

<a id="regime"></a>**Regime.** A description of the metadata available in the image. It depends
on whether Pakunoda can parse vmlinux BTF and whether kallsyms provides data symbols, only text
symbols or no usable table. The documentation uses these regimes to describe the possible cases.
Pakunoda never computes an overall regime. Each stage checks for the names it needs. See
[Kernel regimes](../how-it-works/regimes.md).

<a id="residency-gate"></a>**Residency gate.** The check in `_only_if_image_resident` verifies
that a statically linked global lies within the kernel-image window. If the address falls
outside the window, the gate withholds it. It cannot adjust the address or select a replacement.
See [`init_cred`](../no-kallsyms/symbols/init_cred.md#the-residency-gate).

<a id="rung"></a>**Rung.** A source of evidence for the architecture, such as the ELF header or
the banner. Each source makes a claim or explains why it cannot do so. See
[Architecture](../how-it-works/architecture.md#details).

<a id="self-pointer"></a>**Self-pointer.** A word in a candidate `init_task` that contains the
candidate's own runtime address. The idle task's `real_parent`, `parent` and `group_leader`
fields have this property. See [init_task](../how-it-works/init-task.md#details).

<a id="self-test"></a>**Self-test (page-table walk).** A walk for a virtual address whose
physical address is known independently, usually the address of `init_task`. Pakunoda accepts
the root, depth and granule only if the walk reproduces the exact physical address. See
[Page tables](../how-it-works/page-tables.md#details).

<a id="sentinel"></a>**Sentinel (list).** The static `list_head` that heads a circular kernel
list. It is separate from the member structures, and a walk from any member returns to it. The
sentinel is usually the only image-placed node in the ring. See
[`net_namespace_list`](../no-kallsyms/symbols/net_namespace_list.md#details).

<a id="slide"></a>**Slide.** The displacement of the kernel image in virtual memory due to
KASLR. Subtract the link-time image address from the runtime address to obtain the slide.
Pakunoda subtracts this slide from runtime addresses when writing symbols to the ISF. See
[KASLR](../how-it-works/kaslr.md).

<a id="smear"></a>**Smear (live-capture smear).** A mismatch between list pointers that occurs
when a list operation runs between two page reads during live acquisition. The ring walks in
`recovery/list_sentinels.py` tolerate a small number of these back-pointer mismatches. See
[`super_blocks`](../no-kallsyms/symbols/super_blocks.md#details).

<a id="split-btf"></a>**Split BTF.** BTF for a module whose type IDs and string offsets continue
those of the base vmlinux BTF. Resolving the module's types therefore requires the base. See
[BTF](../how-it-works/btf.md#details).

<a id="synthesized-symbols"></a>**`synthesized_symbols`, `synthesised_symbols`.** Records in the
run metadata that identify symbols derived by Pakunoda and the evidence for each derivation.
They exclude symbols read directly from kallsyms. The symbol synthesis tier writes the top-level
`synthesized_symbols` record, while the layout leg writes `layout_types.synthesised_symbols`.
See [Symbols without kallsyms](../no-kallsyms/index.md).

<a id="task-ring"></a>**Task ring.** The circular list of tasks headed by `init_task`. Each
`task_struct` contains a `tasks` member of type `list_head` that links it to the other tasks.
See [init_task](../how-it-works/init-task.md).

<a id="text-extent"></a>**Text extent.** The end of kernel `.text` as mapped by the page tables.
Starting at `_stext`, Pakunoda walks to the first page that the kernel cannot execute. This page
boundary can differ from `_etext`, so Pakunoda never publishes it as a symbol. If no table
identifies `_etext`, the boundary locates the data following the text
(`recovery/text_extent.py`). See
[`vdso_mapping`](../no-kallsyms/symbols/vdso_mapping.md#details).

<a id="tier-a-and-tier-b-reads"></a>**Tier A and Tier B reads.** The layout leg uses two memory
readers. Tier A translates addresses within the kernel image using the image delta alone. Tier B
can read any kernel address through the page tables once it has reproduced the mapping of
`init_task`. See [Layouts without BTF](../no-btf/index.md).

<a id="vmcoreinfo"></a>**vmcoreinfo.** A short text note that the kernel prepares at boot for
crash dump tools. It contains the release, selected symbol addresses, structure sizes and member
offsets. On x86_64 and arm64, it also records the KASLR offset (`KERNELOFFSET`). See
[vmcoreinfo](../how-it-works/vmcoreinfo.md).

<a id="withheld"></a>**Withheld, absent.** An absent symbol has no candidate address from any
recovery method. A withheld symbol has a candidate that failed a check. In the latter case, the
run metadata contains `'<symbol>' was withheld, not merely absent` followed by the reason. See
[Troubleshooting](../usage/troubleshooting.md).

<a id="x86-32"></a>**x86_32.** Pakunoda's name for the 32-bit x86 architecture. Without PAE, it
uses two paging levels with a 10/10/12 split. Since the kernel image lies within the direct map,
the image delta equals `PAGE_OFFSET`. See [Page tables](../how-it-works/page-tables.md) and
[KASLR](../how-it-works/kaslr.md).
