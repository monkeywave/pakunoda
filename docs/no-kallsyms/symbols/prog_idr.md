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

The kernel uses `prog_idr` to look up loaded eBPF programs by ID. Volatility's `linux.ebpf`
requires this symbol to start (see `core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `static struct idr prog_idr` defined by [`prog_idr`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L54) |
| Used when | The symbol table omits `prog_idr`, as with `KALLSYMS_ALL=n` or `KALLSYMS=n`. Pakunoda requires BTF or the research table that `--research` provides. |
| Architectures | The structural check obtains its offsets from BTF and has no architecture-specific steps. The code analysis requires the x86_64 or aarch64 decoder. Only this method can identify an empty table. |
| Kernel versions | The kernel introduced `DEFINE_IDR(prog_idr)` in v4.13 (see `core/vol3_contract.py`). Recovery requires the XArray root available from v4.20 onwards (see [`radix_tree_root`](https://elixir.bootlin.com/linux/v4.20/source/include/linux/radix-tree.h#L34)). Earlier roots lack `xa_flags` and fail the layout check. Pakunoda looks for the symbol only if BTF defines `struct bpf_prog_aux` (see `config_gate._CONFIG_WITNESSES`). |
| Pakunoda function | `symbol_synthesis.static_objects.StaticObjectsStep` calls `recovery.prog_idr.recover_prog_idr`. |

## What it is in the kernel

In `kernel/bpf/syscall.c`, the kernel declares
[`prog_idr`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L54) with the
macro [`DEFINE_IDR`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/idr.h#L56) and
file-local scope. The structure
[`struct idr`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/idr.h#L19) contains
the root [`idr_rt`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/idr.h#L20) and a
base value, [`idr_base`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/idr.h#L21).
The root is a
[`struct xarray`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/xarray.h#L300)
with the members
[`xa_lock`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/xarray.h#L301),
[`xa_flags`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/xarray.h#L303) and
[`xa_head`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/xarray.h#L304).

For a static IDR,
[`IDR_RT_MARKER`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/idr.h#L32)
combines
[`ROOT_IS_IDR`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/radix-tree.h#L75)
(4) with one mark bit. Its position depends on `__GFP_BITS_SHIFT` and can change between kernel
releases.

Each entry points to a
[`struct bpf_prog`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/bpf.h#L1560).
Its [`aux`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/bpf.h#L1586) field
refers to a
[`struct bpf_prog_aux`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/bpf.h#L1461).
The [`prog`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/bpf.h#L1513) member of
this structure points back to the program and
[`id`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/bpf.h#L1469) contains the
entry's index. The kernel adds a program with
[`idr_alloc_cyclic`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L2161)
and removes its ID with
[`bpf_prog_free_id`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L2174).

The BPF subsystem uses the same layout for
[`map_idr`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L56),
[`link_idr`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L58) and
[`btf_idr`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L204). Other
instances of `DEFINE_IDR`, e.g.
[`cgroup_hierarchy_idr`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cgroup/cgroup.c#L190),
also have this layout.

Two functions,
[`bpf_prog_by_id`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L4340) and
[`bpf_prog_get_curr_or_next`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L4319),
look up programs by ID in `prog_idr`. The kernel exports neither of them. However, a sequence of
direct calls from the exported function
[`bpf_prog_put`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L2251) can
reach `bpf_prog_free_id`, which calls `idr_remove(&prog_idr, ...)`.

## How Pakunoda finds it

!!! note "What decoding a function means here"
    Pakunoda reads the machine code from the image and decodes each instruction without
    executing it. The decoder records the data addresses that the instructions use or construct
    and the targets of direct calls. For this method, it continues past early returns. Pakunoda
    can also follow the direct calls. See
    [`arch/decode_x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_x86_64.py)
    and
    [`arch/decode_aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_aarch64.py).

Pakunoda can examine the data, the code or both. Each method uses the offsets from BTF or the
research table under `--research`.

1. **Check the layout in memory.** Both `xa_lock` and `idr_base` must be zero. The value of
   `xa_flags` must be 4 plus exactly one bit in positions 20 to 31. The `xa_head` member must be
   NULL, a node pointer or a direct leaf.
2. **Examine the entries.** Search the [data window](../../reference/glossary.md#data-window)
   for aligned candidates with the expected `xa_flags` and check their other fields. A populated
   IDR passes the closure check if every program `P` at index `i` satisfies `P->aux->prog == P`
   and `P->aux->id == i`. If the root points to a node, its `array` must also point back to the
   IDR. Exactly one candidate must pass for this method to identify the table.
3. **Examine the code.** If either `bpf_prog_by_id` or `bpf_prog_get_curr_or_next` is readable
   by name, decode the available functions. Otherwise, as with `KALLSYMS=n`, start at the
   exported `bpf_prog_put` and follow direct calls. Limit the walk to three levels and 32
   additional function bodies. Check the addresses that the functions construct. The IDR must
   have the expected fields and must be empty or pass the closure check. A spinlock such as
   `prog_idr_lock` fails the field checks. If several candidates remain and only one contains
   entries, select that one.
4. **Compare the results.** A refusal from either method rules out publication. If both methods
   supply an address, they must agree. Only the code analysis can identify an empty IDR.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(BTF offsets) --> S(scan populated IDRs and check entries)
    A --> C(check code references, including empty IDRs)
    S --> D{one valid result?}
    C --> D
    D -->|one answer or agreement, no refusal| P[prog_idr named]
    A -->|a member missing| X[not recovered or withheld]
    D -->|no answer, conflict or refusal| X
```

## Details

The function
[`recover_prog_idr`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/prog_idr.py#L170)
first checks the BTF layout. Both methods then use the same checks on the IDR fields. The
following sections describe these checks, the validation of the entries, the code analysis and
the final decision. For the shared decoder, see [`modules`](modules.md#details). The constants
link to their entries in [Thresholds](../../reference/thresholds.md).

![A candidate struct idr with the static IDR's shape, its xa_node whose array names the idr, and the bpf_prog in slot 1, whose aux has a prog pointer back to it and the slot index as id](../../assets/diagrams/prog-idr-closure.svg)

### The gate and the layout from BTF

**What is read.** Within `StaticObjectsStep`, Pakunoda first checks whether the symbol table
lacks `prog_idr` and BTF defines `struct bpf_prog_aux`. See
[`static_objects_missing`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/config_gate.py#L68)
and the [config witness](../../reference/glossary.md#config-witness) in
[`families.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/families.py#L195).

The kernel builds `kernel/bpf/syscall.c`, which contains `prog_idr`, only with
[`BPF_SYSCALL`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/Kconfig#L27) (see
[`syscall.o`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/Makefile#L9)). If the
type table lacks `bpf_prog_aux`, Pakunoda treats `BPF_SYSCALL` as disabled and skips the search.

The function
[`_idr_layout`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/prog_idr.py#L192)
resolves the offsets of `xa_lock`, `xa_flags` and `xa_head` within
[`idr.idr_rt`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/idr.h#L20). It also
needs [`idr.idr_base`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/idr.h#L21),
[`bpf_prog.aux`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/bpf.h#L1586),
[`bpf_prog_aux.prog`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/bpf.h#L1513)
and
[`bpf_prog_aux.id`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/bpf.h#L1469).
For [`xa_node`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/xarray.h#L1162), the
required information consists of the offsets of `shift`, `array` and `slots`, the number of
slots and their width (see
[`XaNodeLayout.from_btf`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/xarray.py#L86)).

**The check.** If any of these values is missing, the result is `PROG_IDR_NO_BTF_WARNING`. The
slot count must be a power of two and at least 2. As BTF records no size for a pointer, Pakunoda
derives the width of a pointer slot from `unsigned long`. It accepts both the GCC and Clang
spellings. If neither is available, half the size of `list_head` gives the pointer width. The
walk does not read
[`idr.idr_next`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/idr.h#L22).

**Why.** Both the field checks and the closure check depend on the layout of the build under
examination. For example,
[`XA_CHUNK_SIZE`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/xarray.h#L1150) is
normally 64, but with `CONFIG_BASE_SMALL` it is 16. BTF supplies the actual slot count.

**Pinned by.** See `test_missing_btf_is_refused` in
[`test_prog_idr.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_prog_idr.py#L253)
and `test_word_size_resolves_under_either_spelling` and `test_prog_idr_is_found_on_clang_btf` in
[`test_xarray_prog_idr_r249.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_xarray_prog_idr_r249.py#L82).

### The shape of a static IDR

**What is read.** At each candidate address, Pakunoda reads `xa_lock`, `xa_flags` and `idr_base`
as `u32` values and `xa_head` as a pointer.

**The check.** The function
[`_has_shape`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/prog_idr.py#L313)
requires zero in both `xa_lock` and `idr_base`. The value of `xa_flags` must be 4 plus exactly
one bit in positions 20 to 31
([`_IDR_FLAGS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/prog_idr.py#L66)).

The field `xa_head` must be readable. NULL, a node entry
([`is_node_entry`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/xarray.py#L136))
and a direct leaf
([`is_leaf_entry`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/xarray.py#L141))
are valid. A node entry has the value `2` in its two least significant bits and exceeds 4096. A
leaf entry is non-NULL and has both bits clear.

**Why these values.** The macro
[`DEFINE_IDR`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/idr.h#L56)
initialises the root with
[`IDR_RT_MARKER`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/idr.h#L32). This
value combines
[`ROOT_IS_IDR`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/radix-tree.h#L75)
(4) with
[`XA_FLAGS_MARK`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/xarray.h#L277)`(IDR_FREE)`,
i.e. `1 << __GFP_BITS_SHIFT`.

Without lockdep, the shift is 27 in v6.1 (see
[`__GFP_BITS_SHIFT`](https://elixir.bootlin.com/linux/v6.1/source/include/linux/gfp_types.h#L259))
and 26 in v6.8 (see
[`__GFP_BITS_SHIFT`](https://elixir.bootlin.com/linux/v6.8/source/include/linux/gfp_types.h#L252)).
In v6.12, it depends on the number of GFP flag bits
([`__GFP_BITS_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/gfp_types.h#L303)),
which ranges from 24 to 28 with the configuration. The range of 20 to 31
([`_FREE_MARK_BITS`](../../reference/thresholds.md#prog-idr-free-mark-low-bit)) leaves a margin
for other builds. It has no empirical calibration. A narrower range could exclude a future
release. A wider one could increase the number of candidates that require a closure check.

The macro [`IDR_INIT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/idr.h#L47)
sets `idr_base` to zero. A static lock that has never been acquired also reads as zero. The test
for a node corresponds to
[`xa_is_node`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/xarray.h#L1262) in
the kernel, which requires an internal entry above 4096.

The same fields occur in `map_idr`, `link_idr`, `btf_idr` and all other instances of
`DEFINE_IDR`. The check therefore cannot identify `prog_idr` on its own. It can exclude the
adjacent `prog_idr_lock`, which is a spinlock.

**Worked example.** On a v6.1 kernel without lockdep, we expect `xa_flags` to contain
`0x08000004`, i.e. `4 + (1 << 27)`. The value `0x08000005` fails because bit 0 is also set. A
root with `idr_base` equal to 1 also fails.

**Pinned by.** See the parametrised test `test_shape_rejects_locked_unflagged_or_based` and
`test_lock_alone_in_code_refs_names_nothing` in
[`test_prog_idr.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_prog_idr.py#L210).

### The structural route: shaped slots whose entries close

**What is read.** Pakunoda scans the [data window](../../reference/glossary.md#data-window) in
steps of 1 MiB ([`WINDOW_CHUNK`](../../reference/thresholds.md#window-chunk)). To cover an IDR
at a chunk boundary,
[`iter_window_chunks`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/_scan.py#L81)
extends each read by `sizeof(struct idr)` bytes, up to the end of the window. A read stops at
the first unreadable page. If no bytes are available at the start of a chunk, the scan skips
that chunk.

The function
[`_flag_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/prog_idr.py#L365)
looks for the four bytes of `xa_flags` in both byte orders at 4-byte boundaries. Subtracting the
offset of `xa_flags` from a hit gives the candidate address. This address must lie at or above
the start of the window, be pointer-aligned and pass the field checks
([`_shaped_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/prog_idr.py#L351)).

For each candidate,
[`walk_xarray`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/xarray.py#L205)
examines the XArray at `xa_head`. The walk reads every slot of each node. A node entry leads to
the next level. For a leaf, the sum of `slot << node.shift` along its path gives the index. A
leaf directly in `xa_head` has index 0.

For each program `P`, Pakunoda then reads the pointer at `P + aux` and follows it to the `prog`
and `id` fields.

**The check.** The function
[`_closure`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/prog_idr.py#L325)
requires at least one entry. For every program `P` at index `i`,
[`_is_prog_at`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/prog_idr.py#L343)
checks that `P->aux->prog == P` and `P->aux->id == i`. If `xa_head` points to a node,
[`_node_names_owner`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/prog_idr.py#L336)
also checks that the node's `array` points to the candidate IDR.

The walk rejects the candidate if a node or slot is unreadable, a node occurs twice or a further
node occurs below the leaf level. The maximum number of entries is 65,536
([`_MAX_PROGS`](../../reference/thresholds.md#prog-idr-max-progs)). A node's `shift` must be a
multiple of the number of bits in a slot index and less than the word width in bits. Each
descent reduces the shift by the number of slot index bits (see
[`xarray.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/xarray.py#L166-L195)).

If more than one candidate passes, Pakunoda reports `PROG_IDR_AMBIGUOUS_WARNING`.

**Why it works.** The function
[`bpf_prog_alloc_id`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L2155-L2161)
stores each program under its allocated ID and writes the same value to `aux->id`. The field
`aux->prog` points back to the program. These two relations distinguish `prog_idr` from other
IDRs. For example, `map_idr` contains `bpf_map` objects. Reading a word at the offset of `aux`
in such an object does not establish the required back-pointer.

Every XArray with a root node has the `array` back-pointer. This check validates the walk but
gives us no information about the kind of entry. The limit of 65,536 entries is a heuristic
without empirical calibration. A lower value could exclude a host with many programs. A higher
one could prolong the walk of a corrupt tree.

**Worked example.** Suppose `xa_head` contains `0xffff888004a3c002`. The tag is `2`, so the node
address is `0xffff888004a3c000`. Its `shift` is zero and `array` points to the candidate. Slots
1 and 2 contain leaves.

In slot 2, the program has `aux->id == 2` and `aux->prog` points back to it. This entry passes.
An ID of 3 would exclude the entire candidate.

**Pinned by.** In
[`test_prog_idr.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_prog_idr.py#L173),
see `test_structural_route_finds_prog_idr_among_decoys`, `test_two_closing_idrs_are_refused`,
`test_wrong_aux_id_fails_closure` and `test_node_array_not_naming_the_idr_fails_validation`. The
tests in
[`test_xarray.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_xarray.py#L148)
cover failures of the XArray walk.

### The code route: anchors, or the walk from `bpf_prog_put`

**What is read.** Pakunoda examines the function bodies with
`ArchDefinition.sweep_data_references` (see
[`swept_bodies.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/swept_bodies.py#L1)).
The sweep continues past early returns. The next known text symbol limits the read. Without one,
the decoder has to detect the end of the function. In either case, the read cannot exceed 4 KiB
([`MAX_SWEEP_BYTES`](../../reference/thresholds.md#data-ref-sweep-bytes)). Stopping at the first
`return` in
[`bpf_prog_by_id`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L4340)
would omit later references.

The two functions `bpf_prog_by_id` and
[`bpf_prog_get_curr_or_next`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L4319)
are the non-exported anchors
([`PROG_IDR_CODE_ANCHORS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/prog_idr.py#L81)).
If at least one body is readable by name, Pakunoda uses the available anchors. Otherwise, as
with `KALLSYMS=n`, it starts at the exported function
[`bpf_prog_put`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L2251).

The function
[`reachable_bodies`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/swept_bodies.py#L64)
follows direct calls in depth-first order. The walk extends at most three calls from the
starting function ([`_EXPORT_WALK_DEPTH`](../../reference/thresholds.md#prog-idr-walk-depth))
and collects at most 32 additional function bodies
([`_EXPORT_WALK_BUDGET`](../../reference/thresholds.md#prog-idr-walk-budget)).

**The check.** The function
[`_code_route`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/prog_idr.py#L240)
considers each distinct address that the decoded instructions construct. The function
[`_code_candidate_ok`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/prog_idr.py#L303)
checks the IDR fields. It accepts an empty IDR or a populated one that passes the closure check.

If several addresses qualify but only one IDR contains entries,
[`_populated_if_unique`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/prog_idr.py#L264)
retains the populated one. If the result is still ambiguous, the reason is
`PROG_IDR_CODE_AMBIGUOUS_WARNING` for the named anchors or `PROG_IDR_EXPORT_AMBIGUOUS_WARNING`
for the walk from the exported function.

**Why these values.** The kernel can reach the reference in three calls. The function
[`bpf_prog_put`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L2251) calls
[`__bpf_prog_put`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L2253).
When the reference count reaches zero outside interrupt context with interrupts enabled, the
latter can call
[`bpf_prog_put_deferred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L2246)
directly. This function calls
[`bpf_prog_free_id`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L2233),
which contains
[`idr_remove(&prog_idr, …)`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L2187).

The limit of 32 additional bodies is a heuristic without empirical calibration. A smaller limit
could stop the walk before it reaches the function that refers to the IDR. A higher one could
increase the amount of code to decode.

The map release runs as deferred work and requires an indirect call. The walk follows only
direct calls and therefore misses `map_idr` on this path. It can reach an empty `btf_idr`. If
`prog_idr` is the only populated candidate and passes the closure check, Pakunoda keeps it.

**Pinned by.** In
[`test_prog_idr.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_prog_idr.py#L177),
see `test_code_route_agreeing_with_structure`, `test_empty_idr_named_by_code_route`,
`test_export_route_names_empty_prog_idr`, `test_export_route_reaching_map_idr_is_refused`,
`test_export_route_stops_at_its_depth` and `test_named_anchors_take_precedence_over_exports`.
See also `test_export_route_keeps_the_closing_idr_over_an_empty_btf_idr` in
[`test_xarray_prog_idr_r249.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_xarray_prog_idr_r249.py#L137).

In `test_export_route_stops_at_its_depth`, the call chain loops back to the same function before
it reaches `bpf_prog_free_id`. Consequently, this test passes independently of the depth limit.
The tests do not establish the exact limit of three calls.

### The decision

**The check.** The function
[`_select`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/prog_idr.py#L213)
first checks for a refusal from either method. A refusal rules out publication. If the methods
return different addresses, the result is `PROG_IDR_DISAGREE_WARNING`. If both methods agree or
one supplies an address and the other gives no result, Pakunoda publishes that address,
[de-shifted](../../reference/glossary.md#de-shift) to the link-time value.

If neither method supplies an address, the reason depends on the scan and the availability of
code. Candidates with the expected fields but no usable function bodies give
`PROG_IDR_EMPTY_UNDECIDABLE_WARNING`. In all other cases without an answer or a prior refusal,
the reason is `PROG_IDR_NOT_FOUND_WARNING`.

**Why.** Several empty IDRs can occur within the same window. As there are no entries to check,
only the code can identify an empty `prog_idr`. For a populated table, the closure check can
suffice on its own.

**Pinned by.** See `test_code_and_structure_disagreeing_are_refused`,
`test_empty_idr_without_code_route_is_undecidable` and `test_nothing_shaped_is_not_found` in
[`test_prog_idr.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_prog_idr.py#L193).

## Why the answer is unique

The initial fields are common to all instances of `DEFINE_IDR`. Likewise, the `xa_node.array`
pointer identifies the owner of the root node for any XArray. To distinguish `prog_idr`, we use
the entries. Each `bpf_prog` must refer to an `aux` structure that points back to the program
and contains the same ID as the entry's index.

An empty table provides no such evidence. In this case, the reference in the code must identify
a single IDR. As the module docstring explains, the walk from `bpf_prog_put` cannot reach the
deferred release of `map_idr` through an indirect call. If the code refers to both an empty
`btf_idr` and a populated `prog_idr`, only the latter can pass the closure check.

### When it declines

- `PROG_IDR_NO_BTF_WARNING` indicates that BTF lacks part of the layout for `struct idr`,
  `struct xa_node`, `bpf_prog.aux`, `bpf_prog_aux.prog` or `bpf_prog_aux.id`.
- `PROG_IDR_AMBIGUOUS_WARNING` means that several populated IDRs passed the closure check.
- `PROG_IDR_CODE_AMBIGUOUS_WARNING` reports several remaining candidates from `bpf_prog_by_id`
  or `bpf_prog_get_curr_or_next`.
- `PROG_IDR_EXPORT_AMBIGUOUS_WARNING` reports the same ambiguity in the walk from
  `bpf_prog_put`.
- `PROG_IDR_DISAGREE_WARNING` indicates that the data and code checks identified different
  objects.
- `PROG_IDR_EMPTY_UNDECIDABLE_WARNING` means that the scan found candidates with the expected
  IDR fields, but none passed the closure check and no code was available to distinguish them.
- `PROG_IDR_NOT_FOUND_WARNING` indicates that neither the scan nor the code analysis identified
  the table and no more specific reason applies.

See [Kernel regimes](../../how-it-works/regimes.md) for the conditions under which the methods
run. The [symbol index](index.md) lists the other symbols.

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
