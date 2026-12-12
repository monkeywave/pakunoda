---
kernel_ref: v6.12
regimes: [KALLSYMS_ALL=n, KALLSYMS=n]
arch: [x86_64, aarch64]
technique: [data scan, code-anchored]
source:
  - src/pakunoda/recovery/prog_idr.py
  - src/pakunoda/symbol_synthesis/static_objects.py
  - src/pakunoda/recovery/xarray.py
  - src/pakunoda/recovery/swept_bodies.py
  - src/pakunoda/arch/decode_x86_64.py
  - src/pakunoda/arch/decode_aarch64.py
tests:
  - tests/unit/recovery/test_prog_idr.py
  - tests/unit/recovery/test_xarray_prog_idr_r249.py
  - tests/unit/test_r242_wiring.py
---

# `prog_idr`

`prog_idr` is the ID table of every loaded eBPF program; `linux.ebpf` cannot start without it
(`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `static struct idr prog_idr` defined by [`prog_idr`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L54) |
| Used when | the symbol table does not name `prog_idr`: `KALLSYMS_ALL=n` or `KALLSYMS=n`. BTF, or the research table under `--research`, is required. |
| Architectures | The structural route needs no decoder: it takes its offsets from BTF, so it is architecture-neutral. The code route, which alone can name an empty table, needs the x86_64 or aarch64 decoder. |
| Kernel versions | From 4.13, when `DEFINE_IDR(prog_idr)` was added (noted in `core/vol3_contract.py`). Pakunoda reads the XArray root of 4.20 and later ([`radix_tree_root`](https://elixir.bootlin.com/linux/v4.20/source/include/linux/radix-tree.h#L34)). Before 4.20 the root has no `xa_flags`, and the BTF check refuses. The name is sought only when BTF defines `struct bpf_prog_aux` (`config_gate._CONFIG_WITNESSES`). |
| Pakunoda function | `recovery.prog_idr.recover_prog_idr`, run by `symbol_synthesis.static_objects.StaticObjectsStep` |

## What it is in the kernel

[`prog_idr`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L54) is a
file-static
[`DEFINE_IDR`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/idr.h#L56).
A [`struct idr`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/idr.h#L19) is an
[`idr_rt`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/idr.h#L20) root plus
[`idr_base`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/idr.h#L21). The root is a
[`struct xarray`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/xarray.h#L300) with
[`xa_lock`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/xarray.h#L301),
[`xa_flags`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/xarray.h#L303) and
[`xa_head`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/xarray.h#L304). A static
IDR's flags are
[`IDR_RT_MARKER`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/idr.h#L32):
[`ROOT_IS_IDR`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/radix-tree.h#L75)
(4) plus one mark bit whose position follows `__GFP_BITS_SHIFT` and so moves between releases.

Each entry is a
[`struct bpf_prog`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/bpf.h#L1560). Its
[`aux`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/bpf.h#L1586) points at a
[`struct bpf_prog_aux`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/bpf.h#L1461)
whose [`prog`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/bpf.h#L1513) points
back and whose [`id`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/bpf.h#L1469) is
the entry's index.
[`idr_alloc_cyclic`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L2161)
adds a program, and
[`bpf_prog_free_id`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L2174)
removes it.

BPF uses the same shape three more times, for
[`map_idr`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L56),
[`link_idr`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L58) and
[`btf_idr`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L204). Every other
`DEFINE_IDR` in the kernel has it too, such as
[`cgroup_hierarchy_idr`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cgroup/cgroup.c#L190). Two functions
look programs up in `prog_idr` by ID:
[`bpf_prog_by_id`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L4340) and
[`bpf_prog_get_curr_or_next`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L4319).
Neither is exported. The exported
[`bpf_prog_put`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L2251)
reaches `bpf_prog_free_id`, and its `idr_remove(&prog_idr, ...)`, through direct calls.

## How Pakunoda finds it

!!! note "What decoding a function means here"
    Pakunoda reads a function's machine code out of the image and walks it one instruction at a
    time. It does not run the code. For each instruction it records the data address the
    instruction touches or builds, and the targets of direct calls. Here the whole body is
    decoded, past early returns, and calls can be followed. The decoders are
    [`arch/decode_x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_x86_64.py)
    and
    [`arch/decode_aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_aarch64.py).

Every offset comes from BTF, or from the research table under `--research`. Two routes run, and
both are optional.

1. **Shape.** A candidate is unlocked (`xa_lock` reads 0), and its `xa_flags` is 4 plus one bit
   from 20 to 31. Its `idr_base` is 0, and `xa_head` is NULL, a node pointer or a direct leaf.
2. **Structural route.** Scan the image's [data window](../../reference/glossary.md#data-window)
   for aligned addresses whose `xa_flags` bytes match, and keep those with the shape. Then test
   the closure: the IDR must hold at least one entry, and every entry `P` at index `i` must have
   `P->aux->prog == P` and `P->aux->id == i`. A root node must also name the IDR as its `array`.
   Exactly one closed candidate must remain.
3. **Code route.** Decode `bpf_prog_by_id` and `bpf_prog_get_curr_or_next` when the dump names
   them. Otherwise (`KALLSYMS=n`) decode the exported `bpf_prog_put` and the bodies it reaches by
   direct calls, at most 3 deep and 32 bodies besides the root. Every address the bodies build is a candidate if it
   has the shape and is either empty or closes. `prog_idr_lock`, a bare spinlock, fails the shape.
   If several survive and exactly one is populated, that one wins.
4. **Decision.** A refusal from either route wins. When both routes answer, they must agree. An
   empty IDR can be named only by the code route.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(BTF offsets) --> S(structural: shaped slots that close)
    A --> C(code: anchors or bpf_prog_put walk)
    S --> D{routes agree?}
    C --> D
    D -->|yes, one answer| P[prog_idr named]
    A -->|a member missing| X[not recovered or withheld]
    D -->|no, ambiguous, or empty| X
```

## Details

The five subsections follow the chart
([`recover_prog_idr`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/prog_idr.py#L170)). They cover the gate and the
BTF layout, the shape both routes share, the structural route with its closure, the code route
and the decision. The code route reuses the shared
decode step that [`modules`](modules.md#details) explains. Constants link to their rows in
[Thresholds](../../reference/thresholds.md).

![A candidate struct idr with the static IDR's shape, its xa_node whose array names the idr, and the bpf_prog in slot 1, whose aux has a prog pointer back to it and the slot index as id](../../assets/diagrams/prog-idr-closure.svg)

### The gate and the layout from BTF

**What is read.** BTF only. The step runs inside `StaticObjectsStep`, and only while
`prog_idr` is unnamed and BTF defines `struct bpf_prog_aux`
([`static_objects_missing`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/config_gate.py#L68),
[config witness](../../reference/glossary.md#config-witness) in
[`families.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/families.py#L195)). `prog_idr` lives in
`kernel/bpf/syscall.c`, which is built only with
[`BPF_SYSCALL`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/Kconfig#L27)
([`syscall.o`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/Makefile#L9)). Pakunoda takes a BTF without `bpf_prog_aux` to come
from a build without `BPF_SYSCALL`, and does not seek the name there. Then
[`_idr_layout`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/prog_idr.py#L192) resolves the offsets of
[`idr.idr_rt`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/idr.h#L20)`.xa_lock`/`.xa_flags`/`.xa_head`,
[`idr.idr_base`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/idr.h#L21), [`bpf_prog.aux`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/bpf.h#L1586),
[`bpf_prog_aux.prog`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/bpf.h#L1513) and
[`bpf_prog_aux.id`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/bpf.h#L1469). It also resolves the
[`xa_node`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/xarray.h#L1162) layout: `shift`, `array`, `slots`, the slot count
and the slot width ([`XaNodeLayout.from_btf`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/xarray.py#L86)).

**The check.** Every one of those must resolve, or the name is refused with
`PROG_IDR_NO_BTF_WARNING`. The slot count must be a power of two of at least 2. The slot width
is the BTF `unsigned long`, under either spelling that GCC or Clang gives it. Without it, the
width is half of `list_head`, because BTF records no size for a pointer.
[`idr.idr_next`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/idr.h#L22) is not read.

**Why.** The shape and the closure below are tests on member values, so the members' offsets
must be the build's own. The slot count is
[`XA_CHUNK_SIZE`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/xarray.h#L1150), 64 normally and 16 with
`CONFIG_BASE_SMALL`, and it comes from BTF rather than being assumed.

**Pinned by.** `test_missing_btf_is_refused` in [`test_prog_idr.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_prog_idr.py#L253);
`test_word_size_resolves_under_either_spelling` and `test_prog_idr_is_found_on_clang_btf` in
[`test_xarray_prog_idr_r249.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_xarray_prog_idr_r249.py#L82).

### The shape of a static IDR

**What is read.** Four values at a candidate address: the `u32`s `xa_lock`, `xa_flags` and
`idr_base`, and the pointer `xa_head`.

**The check** ([`_has_shape`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/prog_idr.py#L313)). `xa_lock` must read 0, and
`xa_flags` must be 4 plus exactly one bit from 20 to 31
([`_IDR_FLAGS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/prog_idr.py#L66)). `idr_base` must read 0. `xa_head` must
be readable and be NULL, a node entry or a leaf entry
([`is_node_entry`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/xarray.py#L136), [`is_leaf_entry`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/xarray.py#L141)). A node entry has
low two bits `2` and lies above 4096; a leaf entry is non-NULL with low two bits `0`.

**Why these values.** [`DEFINE_IDR`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/idr.h#L56) initialises the root with
[`IDR_RT_MARKER`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/idr.h#L32), which is
[`ROOT_IS_IDR`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/radix-tree.h#L75) (4) plus
[`XA_FLAGS_MARK`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/xarray.h#L277)`(IDR_FREE)`, that is
`1 << __GFP_BITS_SHIFT`. That shift moves between releases. Without lockdep it is 27 on 6.1
([`__GFP_BITS_SHIFT`](https://elixir.bootlin.com/linux/v6.1/source/include/linux/gfp_types.h#L259))
and 26 on 6.8
([`__GFP_BITS_SHIFT`](https://elixir.bootlin.com/linux/v6.8/source/include/linux/gfp_types.h#L252)).
On 6.12 it is the number of GFP flag bits
([`__GFP_BITS_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/gfp_types.h#L303)),
from 24 to 28 by configuration. The range 20 to 31
([`_FREE_MARK_BITS`](../../reference/thresholds.md#prog-idr-free-mark-low-bit)) is a heuristic
margin around those values, not calibrated. A narrower range would miss a future release; a
wider one admits more data words to the shape test, which only costs closure checks.

`idr_base` is 0 because
[`IDR_INIT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/idr.h#L47) passes base 0. A static lock that was never taken
reads 0. The node test is the kernel's own [`xa_is_node`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/xarray.h#L1262):
an internal entry above 4096. The shape matches `map_idr`, `link_idr`, `btf_idr` and every other
`DEFINE_IDR`, so it never decides on its own. It does reject `prog_idr_lock`, a bare spinlock
declared next to it.

**Worked example** (illustrative). On a 6.1 kernel without lockdep, `xa_flags` reads
`0x08000004` = 4 + `1 << 27`. A word reading `0x08000005` fails (bit 0 is set as well), and a root
whose `idr_base` reads 1 fails.

**Pinned by.** The parametrised `test_shape_rejects_locked_unflagged_or_based` and
`test_lock_alone_in_code_refs_names_nothing` in [`test_prog_idr.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_prog_idr.py#L210).

### The structural route: shaped slots whose entries close

**What is read.** The [data window](../../reference/glossary.md#data-window), in chunks of
[`WINDOW_CHUNK`](../../reference/thresholds.md#window-chunk) (1 MiB), each read one `sizeof(struct idr)`
further than the step
([`iter_window_chunks`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/_scan.py#L81)).
A chunk is read up to its first unreadable page, and the rest of that chunk is not scanned. A
chunk whose first page does not read is skipped whole. The
scan looks for the `xa_flags` values as four-byte strings in both byte orders, at 4-aligned
offsets. From each hit it steps back by the offset of `xa_flags` to the candidate's start
([`_flag_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/prog_idr.py#L365)). A candidate must start at or above the window start, be
pointer-aligned and pass the shape test ([`_shaped_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/prog_idr.py#L351)).

For each shaped candidate, Pakunoda walks the xarray under `xa_head`
([`walk_xarray`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/xarray.py#L205)). From each node it reads every slot. It
descends into a node entry and records a leaf entry with its index, the sum over its path of
`slot << node.shift`. Then, for each entry `P`, it reads the pointer at `P + aux` and, behind it,
the `prog` pointer and the `id`.

**The check.** The closure ([`_closure`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/prog_idr.py#L325)): the IDR holds at
least one entry, and every entry `P` at index `i` has `P->aux->prog == P` and
`P->aux->id == i` ([`_is_prog_at`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/prog_idr.py#L343)). When `xa_head` is a node,
that node's `array` must name the candidate
([`_node_names_owner`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/prog_idr.py#L336)). The walk refuses the whole candidate
on an unreadable node or slot, on a node seen twice, or on a node below a leaf level. It also
refuses a candidate with more than
[`_MAX_PROGS`](../../reference/thresholds.md#prog-idr-max-progs) (65,536) entries. A node's
`shift` must be a multiple of the chunk bits, below the word width in bits, and the one its
depth implies
([`xarray.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/xarray.py#L166-L195)). Two or more
closing candidates give `PROG_IDR_AMBIGUOUS_WARNING`.

**Why it works.** [`bpf_prog_alloc_id`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L2155-L2161) stores the program
under the id it allocates and writes that id into the program's `aux`. So the index and
`aux->id` agree, and `aux->prog` points back, for every entry of `prog_idr` and of no other
IDR. A `map_idr` entry is a `bpf_map`, and its words at the `aux` offset do not lead back to
it. The `array` check holds for every populated xarray, so it validates the walk but does not
discriminate. 65,536 entries is a heuristic bound, not calibrated. Too few would refuse a host
with many programs; too many would walk a corrupt tree for longer.

**Worked example** (illustrative). `xa_head` reads `0xffff888004a3c002`: low bits `2`, so a node
at `0xffff888004a3c000`. Its `shift` is 0 and its `array` names the candidate. Slots 1 and 2
hold leaves. The program in slot 2 has `aux->id == 2` and `aux->prog` equal to itself, so it
closes. If its `id` read 3, the whole candidate would fail.

**Pinned by.** `test_structural_route_finds_prog_idr_among_decoys`, `test_two_closing_idrs_are_refused`,
`test_wrong_aux_id_fails_closure` and `test_node_array_not_naming_the_idr_fails_validation` in
[`test_prog_idr.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_prog_idr.py#L173); the walk's refusals in
[`test_xarray.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_xarray.py#L148).

### The code route: anchors, or the walk from `bpf_prog_put`

**What is read.** Whole function bodies, swept past early returns
([`swept_bodies.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/swept_bodies.py#L1)). Pakunoda reads a body through
`ArchDefinition.sweep_data_references`. The next known text symbol bounds the body where one is
known, and the decoder's own end detection bounds it otherwise. No body is read past
[`MAX_SWEEP_BYTES`](../../reference/thresholds.md#data-ref-sweep-bytes) (4 KiB). A plain decode would stop at the first
`return` of [`bpf_prog_by_id`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L4340) and miss the references after
it.

The bodies are the two non-exported anchors `bpf_prog_by_id` and
[`bpf_prog_get_curr_or_next`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L4319) when the dump names either
([`PROG_IDR_CODE_ANCHORS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/prog_idr.py#L81)). Otherwise, as under `KALLSYMS=n`,
they are the exported [`bpf_prog_put`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L2251) and every body it reaches
by direct calls, depth first
([`reachable_bodies`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/swept_bodies.py#L64)). The walk goes at most
[`_EXPORT_WALK_DEPTH`](../../reference/thresholds.md#prog-idr-walk-depth) (3) calls deep and decodes at most
[`_EXPORT_WALK_BUDGET`](../../reference/thresholds.md#prog-idr-walk-budget) (32) bodies besides
`bpf_prog_put` itself.

**The check** ([`_code_route`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/prog_idr.py#L240)). Every address a body
builds is a candidate. A candidate survives when it has the shape and its IDR is either
empty or closes ([`_code_candidate_ok`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/prog_idr.py#L303)). When several survive
and exactly one of them is populated, that one is kept
([`_populated_if_unique`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/prog_idr.py#L264)). Two or more left give
`PROG_IDR_CODE_AMBIGUOUS_WARNING` (anchors) or `PROG_IDR_EXPORT_AMBIGUOUS_WARNING` (the walk).

**Why these values.** The depth is the kernel's call chain.
[`bpf_prog_put`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L2251) calls [`__bpf_prog_put`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L2253), which calls
[`bpf_prog_put_deferred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L2246) directly when interrupts are on.
That function calls [`bpf_prog_free_id`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L2233), whose body holds
[`idr_remove(&prog_idr, …)`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L2187). That is three calls.

The budget of 32 bodies is a heuristic bound, not calibrated. Too small, and the referencing
body is not reached; too large, and more bodies are decoded per run. `map_idr` is not reached,
because the map release runs from deferred work through an indirect call, which a direct-call
walk does not follow. The empty `btf_idr` can be reached, and then the populated, closing
`prog_idr` is kept.

**Pinned by.** `test_code_route_agreeing_with_structure`, `test_empty_idr_named_by_code_route`,
`test_export_route_names_empty_prog_idr`, `test_export_route_reaching_map_idr_is_refused`,
`test_export_route_stops_at_its_depth` and `test_named_anchors_take_precedence_over_exports` in
[`test_prog_idr.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_prog_idr.py#L177);
`test_export_route_keeps_the_closing_idr_over_an_empty_btf_idr` in
[`test_xarray_prog_idr_r249.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_xarray_prog_idr_r249.py#L137).
`test_export_route_stops_at_its_depth` passes at any depth, because its call chain loops on itself
before `bpf_prog_free_id`. No test pins the depth of 3.

### The decision

**The check** ([`_select`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/prog_idr.py#L213)). A refusal from either route wins.
When both routes answer they must agree, or `PROG_IDR_DISAGREE_WARNING`. Otherwise the one
answer is published, [de-shifted](../../reference/glossary.md#de-shift). With no answer, shaped
candidates but no code route give `PROG_IDR_EMPTY_UNDECIDABLE_WARNING`, and anything else gives
`PROG_IDR_NOT_FOUND_WARNING`.

**Why.** An empty IDR shows nothing to close, and the data window can hold several empty
IDR-shaped slots. So only the code's word can name an empty `prog_idr`. A populated one is
named by its closure, with or without code.

**Pinned by.** `test_code_and_structure_disagreeing_are_refused`,
`test_empty_idr_without_code_route_is_undecidable` and `test_nothing_shaped_is_not_found` in
[`test_prog_idr.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_prog_idr.py#L193).

## Why the answer is unique

Every `DEFINE_IDR` shares the shape, so shape never decides. The closure does. Only `prog_idr`
holds `bpf_prog` objects whose `aux` points back at them with the entry's own index. The
`xa_node.array` check holds for every populated xarray, so it validates but never discriminates.

An empty IDR shows nothing to test, and the data window can hold several empty IDR-shaped slots.
So Pakunoda names an empty `prog_idr` only on the code's word. The module docstring explains why
the `bpf_prog_put` walk does not reach `map_idr`. The map release runs from deferred work through
an indirect call, which a direct-call walk does not follow. When that walk also names the empty
`btf_idr`, the populated `prog_idr` is the one that closes.

### When it declines

- `PROG_IDR_NO_BTF_WARNING`: BTF does not describe `struct idr`, `struct xa_node`,
  `bpf_prog.aux` and `bpf_prog_aux.prog`/`id`.
- `PROG_IDR_AMBIGUOUS_WARNING`: more than one populated IDR passes the closure.
- `PROG_IDR_CODE_AMBIGUOUS_WARNING`: `bpf_prog_by_id` or `bpf_prog_get_curr_or_next` names more
  than one IDR-shaped object.
- `PROG_IDR_EXPORT_AMBIGUOUS_WARNING`: the `bpf_prog_put` walk names more than one.
- `PROG_IDR_DISAGREE_WARNING`: the structural and code routes name different objects.
- `PROG_IDR_EMPTY_UNDECIDABLE_WARNING`: IDR-shaped objects exist but none holds programs, and no
  code route was available, so `prog_idr` cannot be told from the others.
- `PROG_IDR_NOT_FOUND_WARNING`: no IDR-shaped object in the window closes, and no code route
  named one.

See [Kernel regimes](../../how-it-works/regimes.md) and the [symbol index](index.md).

## Source and tests

- [`recovery/prog_idr.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/prog_idr.py)
- [`symbol_synthesis/static_objects.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/static_objects.py)
- [`recovery/xarray.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/xarray.py),
  [`recovery/swept_bodies.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/swept_bodies.py)
- [`arch/decode_x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_x86_64.py),
  [`arch/decode_aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_aarch64.py)
- Tests: [`recovery/test_prog_idr.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_prog_idr.py),
  [`recovery/test_xarray_prog_idr_r249.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_xarray_prog_idr_r249.py),
  [`test_r242_wiring.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r242_wiring.py)
