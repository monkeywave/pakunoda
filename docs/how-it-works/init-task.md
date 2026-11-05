# init_task

How Pakunoda identifies the idle task, the root of every process walk, and why so much else
hangs off it.

## What init_task is

[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) is the one
[`task_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L778) the
kernel does not allocate. It is a static object in the kernel image, filled in at compile time.
It is PID 0, the boot CPU's idle task. Every other task is created from it, directly or
indirectly: the boot path starts PID 1 with
[`user_mode_thread`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L712) and then
[`kthreadd`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L725), PID 2, the parent of
all kernel threads.

Three properties make it findable in raw memory:

- **Its name.** The initialiser sets
  [`comm`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L123) to
  [`INIT_TASK_COMM`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/init_task.h#L38),
  which is `"swapper"`. During boot,
  [`init_idle`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7675) renames
  each idle task to `swapper/<cpu>`
  ([`comm`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7742)), so a running
  modern kernel reads `swapper/0`. An image that never booted, or an old kernel that does not
  rename it (the code names 2.6.26), reads the bare, NUL-padded `swapper`. Pakunoda accepts both
  spellings.
- **Its pointers to other statics.** The initialiser points
  [`fs`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L125) at `init_fs`,
  [`files`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L126) at `init_files`,
  [`signal`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L130) at
  `init_signals`,
  [`nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L132) at
  `init_nsproxy`, and both
  [`real_cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L121) and
  [`cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L122) at `init_cred`.
- **Its list heads.** The process list starts here:
  [`tasks`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L96) is initialised to
  point at itself, and every task created later is linked into that ring.

## The task ring

Each `task_struct` embeds a
[`list_head`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/types.h#L193) called
[`tasks`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L915). Its `next` and
`prev` pointers do not point at the neighbouring task. They point at the neighbour's embedded
`list_head`. To get from a node back to its task, the kernel subtracts the member's offset,
which is what
[`container_of`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/container_of.h#L18)
does.

![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head, with next and prev pointing at embedded nodes](../assets/diagrams/task-ring.svg)

That is why `init_task` is the anchor of a process listing. A tool that knows where `init_task`
is, and the offset of `tasks` in `task_struct`, can walk every process on the system. Volatility 3
does exactly that with the `init_task` symbol from the ISF. It also explains why the offset
matters as much as the address: from a node, a wrong offset lands on the wrong bytes of every
task.

## Finding it without symbols

When kallsyms names `init_task`, Pakunoda uses that address (the `kallsyms` source). When the
symbol is missing, for example on a `CONFIG_KALLSYMS_ALL=n` kernel whose table holds only text
symbols, Pakunoda finds it in the dump. The code lives in
[`src/pakunoda/init_task.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py).

```mermaid
flowchart TD
    S[scan physical memory for swapper/0 and bare swapper] --> V[validate each hit: PID 0 and a live tasks list_head]
    V --> D[vote a VA-to-PA delta from self-pointing list heads]
    D --> B[score candidate bases below each comm hit]
    B --> C{several kernel copies pass?}
    C -->|one| R[init_task: VA and PA]
    C -->|several| E[keep the copy the rest of memory points at]
    E --> R
```

**Candidates.** `find_init_task_blind` scans all of physical memory for the two `comm` spellings,
`swapper/0\0` and `swapper\0\0`. Each spelling is capped at 256 hits.
Each hit is validated: when a donor layout gives the offset of `comm`, the base is
`comm − offset` and must read `pid == 0` with both `tasks.next` and `tasks.prev` holding kernel
virtual addresses. Without a layout, the validator searches backwards from `comm` for a zero
32-bit word followed by two pointer-aligned kernel addresses.

**Self-reference voting.** The validated hit gives a physical address. The virtual address needs
the image delta. `synthesize_init_task_va` reads it from the struct itself. PID 0 is
single-threaded and never ptraced, so list heads such as `thread_group`, `ptraced` and
`ptrace_entry` point at themselves: `next == prev ==` their own virtual address. Each such pair
votes for one VA-to-PA delta. The majority wins, but only with at least two votes, and only if
the delta is a whole number of pages (`is_page_mapping_delta`).

**Picking the base.** Below each `comm` hit, every pointer-aligned address from 4096 to 64 bytes
below is a candidate base. Pakunoda counts pointers to each candidate: `self_ptrs` from inside the
struct (`real_parent`, `parent` and `group_leader` all point at `init_task`) and `external_refs`
from the rest of memory. A base is trusted only when it is the unique leader on both counts, with
at least three self-pointers and at least one outside reference.

### Decoy copies

A memory image can hold more than one `init_task`. A host that runs virtual machines exposes its
own plus one per guest, and a kernel image that was never booted carries its own static copy. A
stale byte copy of the live struct is the hardest case, because its list heads still hold the
live struct's virtual addresses.

Pakunoda rejects them on two grounds. A byte copy sits at an unrelated physical address, so the
delta it votes is not a page-mapping delta of the image. And when several copies still pass, the
running one is the one the rest of memory points at: Pakunoda keeps the unique most externally
referenced candidate. The code puts it plainly: *"A copy of the kernel nobody points at is a
never-booted image, not the running one."* If no anchor separates several candidates, the lowest
physical address is taken and a *"Multiple init_task candidates detected"* warning says so.

The result is an `InitTaskResult` with `va`, `phys`, `va_to_pa_delta`, `source`, `verified`,
`checks` and `candidates`. `source` is one of `kallsyms`, `vmcoreinfo`, `btf_comm`,
`donor_layout`, `self_reference`, `heuristic` or `unspecified`.

## Reading the layout from its words

Because `init_task` is a static initialiser, its bytes are a code book. Every pointer in it names
another static whose address kallsyms knows. Leg A of the no-BTF layout recovery
([static anchors](../no-btf/leg-a-anchors.md)) walks the struct one pointer-aligned word at a
time and compares each word with the named addresses. A word equal to
[`init_fs`](https://elixir.bootlin.com/linux/v6.12/source/fs/fs_struct.c#L163) pins the offset of
`task_struct.fs`. A word equal to
[`init_files`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L454) pins `files`, and
likewise for [`init_nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L32),
[`init_signals`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L20) and
[`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44).

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../assets/diagrams/init-task-words.svg)

A rule pins a member only when its hit count is the count it expects. One hit is `EXACT`. The
expected several, assigned in declaration order, are `ORDINAL`: the two words equal to
`init_cred` become `real_cred` then `cred`. Any other count is a refusal that names the
candidates. The anchor module says it directly: *"Nothing here guesses, averages or prefers."*
The full rule table is in [anchor rules](../no-btf/reference/anchor-rules.md).

### The kthreadd witness

The list members need one hop beyond matching. `init_task.children.prev` points at `kthreadd`'s
`sibling` node, which fixes `sibling` and `children` together. `tasks` is then the one live list
head left in `init_task`.

On a text-only kallsyms the window around `init_task` is not bounded by a following symbol, so
list heads of unrelated objects can fall inside it, and more than one live list can remain. In
that case Pakunoda keeps only the list that `kthreadd` sits two hops along: the `prev` of
`kthreadd`'s node at that offset must equal `init_task`'s `next` at the same offset, because PID 1
sits between them. Exactly one list must survive. Otherwise the layout leg refuses with
*"task_struct.tasks: expected 1 live list_head besides children in ... with kthreadd two hops along
it"*, naming both the survivors and every live candidate.

When kallsyms does not name `kthreadd_task`, `init_cred` or `init_files` either, the layout leg
derives them from `init_task`'s own words first (`recovery/layout/derived.py`). `kthreadd` is
found by walking a live list two hops into slab and requiring the task there to read `kthreadd`
at `comm`. Every derivation fills a gap only, and every non-unique count is a refusal.

## Why everything else depends on it

`init_task` is the first fixed point of a run that lacks full symbols:

| Consumer | What it takes from `init_task` |
|---|---|
| ISF symbols | the `init_task` address itself, when kallsyms has none |
| Image delta | `va_to_pa_delta`, the first source tried ([KASLR](kaslr.md)) |
| Page-table proof | the known VA-to-PA mapping a root must reproduce ([page tables](page-tables.md)) |
| Layout leg | the window leg A reads; the leg declines with *"init_task could not be placed physically"* without it |
| Derived symbols | `kthreadd`, `init_cred` and `init_files` |
| `__ksymtab` delta vet | the `swapper/0` read-back that confirms a carve delta |
| Banner choice | the banner copy below `init_task`'s virtual address ([banner](banner.md)) |

`init_mm` is the one derived instance that does not come through `init_task`, because at capture
time `init_task.active_mm` is either NULL or a borrowed user `mm`.

## Related pages

- [Leg A: static anchors](../no-btf/leg-a-anchors.md)
- [Address frames](address-frames.md)
- [ISF output](isf-output.md)
