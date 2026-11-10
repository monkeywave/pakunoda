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
| Used when | the symbol table does not name `prog_idr`: `KALLSYMS_ALL=n` or `KALLSYMS=n`. BTF is required. |
| Architectures | The structural route reads BTF offsets only, so it is architecture-neutral. The code route, which alone can name an empty table, needs the x86_64 or aarch64 decoder. |
| Kernel versions | From 4.13, when `DEFINE_IDR(prog_idr)` was added (noted in `core/vol3_contract.py`). The name is sought only when BTF defines `struct bpf_prog_aux` (`config_gate._CONFIG_WITNESSES`). |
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

The same shape is used three more times:
[`map_idr`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L56),
[`link_idr`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/syscall.c#L58) and
[`btf_idr`](https://elixir.bootlin.com/linux/v6.12/source/kernel/bpf/btf.c#L204). Two functions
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

Every offset comes from BTF. Two routes run, and both are optional.

1. **Shape.** A candidate is unlocked (`xa_lock` reads 0), its `xa_flags` is 4 plus one bit from
   20 to 31, `idr_base` is 0, and `xa_head` is NULL, a node pointer or a direct leaf.
2. **Structural route.** Scan the image's data window for aligned addresses whose `xa_flags`
   bytes match, keep those with the shape, and test the closure: the IDR holds at least one
   entry, and every entry `P` at index `i` has `P->aux->prog == P` and `P->aux->id == i`. A root
   node must also name the IDR as its `array`. Exactly one closed candidate may remain.
3. **Code route.** Decode `bpf_prog_by_id` and `bpf_prog_get_curr_or_next` when the dump names
   them. Otherwise (`KALLSYMS=n`) decode the exported `bpf_prog_put` and the bodies it reaches by
   direct calls, at most 3 deep and 32 bodies. Every address the bodies build is a candidate if it
   has the shape and is either empty or closes. `prog_idr_lock`, a bare spinlock, fails the shape.
   If several survive and exactly one is populated, that one wins.
4. **Decision.** A refusal from either route wins. When both routes answer, they must agree. An
   empty IDR can be named only by the code route.

```mermaid
flowchart TD
    A{BTF has idr, xa_node, bpf_prog.aux, aux.prog/id?} -->|no| X[not recovered]
    A -->|yes| S[structural: shaped slots in the data window]
    A -->|yes| C[code: anchors or bpf_prog_put closure]
    S --> SC{one slot whose progs point back?}
    C --> CC{one shaped operand?}
    SC -->|several| W[withheld: ambiguous]
    CC -->|several| W
    SC --> D{routes agree?}
    CC --> D
    D -->|no| W2[withheld: disagree]
    D -->|yes, one answer| P[prog_idr named]
    D -->|no answer| E[empty IDRs only: withheld or not found]
```

## Why the answer is unique

The shape is shared by four IDRs, so shape never decides. The closure does. Only `prog_idr`
holds `bpf_prog` objects whose `aux` points back at them with the entry's own index. The
`xa_node.array` check holds for every populated xarray, so it validates but never discriminates.
An empty IDR shows nothing to test, and the data window can hold several empty IDR-shaped slots,
so an empty `prog_idr` is named only on the code's word. The module docstring explains why the
`bpf_prog_put` walk does not reach `map_idr`: the map release runs from deferred work through an
indirect call, which a direct-call walk does not follow. When that walk also names the empty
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
- `PROG_IDR_NOT_FOUND_WARNING`: neither route found a candidate.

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
