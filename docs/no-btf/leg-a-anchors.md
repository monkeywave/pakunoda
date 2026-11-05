# Leg A: static anchors

Fields pinned by the values the kernel's own static initialisers write.

A handful of kernel objects are not allocated at run time. They are static variables, filled in
by the compiler from a designated initialiser, and they point at other statics whose addresses
kallsyms names. [`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65)
sets [`fs`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L125) to `&init_fs`;
[`init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L32) sets
[`pgd`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L34) to `swapper_pg_dir`. Read
the instance's bytes one pointer-sized word at a time, compare each word with the addresses kallsyms
knows, and the word that equals `&init_fs` sits at the offset of `task_struct.fs`. The code is
`recover_static_anchors` in
[`recovery/layout/anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py);
the rules it applies are data, in
[`recovery/layout/rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py).

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../assets/diagrams/init-task-words.svg)

For how `init_task` itself is found, and why it is the anchor of everything else, see
[init_task](../how-it-works/init-task.md). The full rule table is generated from the code:
[anchor rules](reference/anchor-rules.md).

## The instances

`INSTANCE_STRUCTS` names six instances and the struct each one is:

| Instance | Struct | Initialised in |
|---|---|---|
| `init_task` | `task_struct` | [`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) |
| `init_mm` | `mm_struct` | [`init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L32), boundaries by [`setup_initial_init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L50) |
| `init_nsproxy` | `nsproxy` | [`init_nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L32) |
| `init_cred` | `cred` | [`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44) |
| `init_struct_pid` | `pid` | [`init_struct_pid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L49) |
| `init_files` | `files_struct` | [`init_files`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L454) |

An instance that the symbol table does not name is refused as *"<instance>: not in kallsyms"*.
On a text-only table (`CONFIG_KALLSYMS_ALL=n`), the layout leg first derives `init_cred`,
`init_files`, `init_mm` and the `kthreadd` task from `init_task`'s own words
([`recovery/layout/derived.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py)).
Kallsyms wins any clash, and the derived names are marked `(derived)` in every evidence string
that uses them. The symbol pages for [`init_cred`](../no-kallsyms/symbols/init_cred.md),
[`init_files`](../no-kallsyms/symbols/init_files.md) and
[`init_mm`](../no-kallsyms/symbols/init_mm.md) describe those derivations.

## Reading one instance

The window an instance can occupy runs from its base to the next kallsyms symbol at a higher
address, capped at `WINDOW_CAP` (16 KiB) when there is no closer neighbour. Clipping at the next
symbol keeps words of the neighbouring object from counting as hits. The same distance is an upper
bound on the struct's size, so each instance with a following symbol inside the cap also yields a
`BOUND` size claim (*"init_task+0x… == &… (next kallsyms symbol)"*). It is never an exact size:
the next symbol may sit after padding, or after an object kallsyms does not name.

Every word is read at a pointer-aligned offset and passed through the architecture's
`mask_pointer` before it is compared. On aarch64 the mask clears the top byte, where
`KASAN_SW_TAGS` and MTE store an allocation tag, and re-asserts the kernel sign extension, so a
tagged pointer still equals the kallsyms address it points at. NULL is kept as zero, because a
NULL word is a value the rules compare on. Only kernel virtual addresses are indexed: per-CPU
symbols sit at small offsets such as `0x4000` and could otherwise collide with a flags word.

The anchors read through Tier B when the page-table walk proved itself, and through Tier A, the
image-only reader, otherwise (see [two tiers of reads](index.md#two-tiers-of-reads)). The static
instances live in the image, so most rules need only Tier A. The live list checks below follow
pointers into slab and need Tier B.

## Rule kinds

Each `AnchorRule` names a struct, a member, the instance it scans and a kind:

| Kind | A word hits when | Example |
|---|---|---|
| `symbol` | it equals the address of one of the rule's target names, or of an alias the architecture declares for one | `task_struct.files == &init_files` |
| `boundary` | it equals one of the labels the architecture lists for a role (`start_code`, `brk`) | `mm_struct.start_code == _text` |
| `self` | it equals the instance's own address | `real_parent`, `parent`, `group_leader` all read `&init_task` |
| `self_list` | it is a `list_head` that points at itself, or a live one whose pointee links back | `mm_struct.mmlist` |
| `string` | the bytes there read one of the target strings plus its NUL | `task_struct.comm` reads `swapper/0` or `swapper` |
| `interior` | it points inside the instance (resolved by the `init_files` resolver) | `files_struct.fdt == &init_files.fdtab` |
| `deref_hop` | resolved by the `kthreadd` hop below; listed so the table is the complete inventory | `children`, `sibling`, `tasks`, `ptraced`, `ptrace_entry` |

Targets are names, not addresses, and a rule matches the union of the addresses those names
resolve to. Aliases at one address are common: `task_struct.stack` targets both `init_stack` and
`init_thread_union`. Spellings that only one port has are never written into the table. A `symbol`
rule's targets are widened by the architecture's `required_symbol_aliases`, which is how
`mm_struct.pgd` matches x86_64's
`init_top_pgt` or `init_level4_pgt` (`swapper_pg_dir` is a preprocessor alias there and has no
kallsyms entry). A `boundary` rule names a role and takes its labels from
`init_mm_boundary_aliases`: the generic `_text`/`_stext` for `start_code` and `_end` for `brk`, to
which x86_64 adds `startup_64` and `__brk_base` and x86_32 adds `__brk_base`, because
[`setup_initial_init_mm`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup.c#L843)
stores `_brk_end` there.

A `string` needle carries its own NUL, so `swapper` never matches as the prefix of `swapper/0`.
A window that holds both spellings at different offsets counts two hits and refuses.

## Hit counts and tiers

`expect` is the exact number of hits a rule needs. The outcome is mechanical:

- One expected, one found: an `EXACT` claim.
- Several expected, the same number found, and the rule's `ordinal` tuple names the members in
  declaration order: one `ORDINAL` claim per named member, assigned by ascending offset. The two
  words equal to `&init_cred` become
  [`real_cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L121) then
  [`cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L122). A `None` in the
  tuple is a hit that must exist but names nothing, such as the semaphore wait list ahead of
  `mmlist` in `init_mm`.
- Any other count: a refusal naming the rule and every hit, *"<rule>: expected <n> <kind> hit(s)
  in <instance>, found <m> (<offsets>)"*.

A `symbol` or `boundary` rule whose targets the table does not name at all is refused before any
counting, as *"<rule>: target(s) <names> not in kallsyms"*. That keeps a text-only table from
reading as a window that holds the wrong words.

`inner_words` handles a match that sits inside the member rather than at its start. Before 4.19,
`init_task` held an array of
[`pids`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/sched.h#L778) whose `pid`
pointer is two words into each entry, so the rule expects three hits on `init_struct_pid` and
moves the first back by two words. `pid.numbers` matches `init_pid_ns` one word in, at
[`ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L59).

## Versioned rules

A member that exists only on some kernels carries `since` (inclusive) or `until` (exclusive) as a
`(major, minor)` release:

| Rule | Range | Why |
|---|---|---|
| `task_struct.thread_pid` | from 4.19 | replaced the `pids` array |
| `task_struct.pids` | before 4.19 | three `init_struct_pid` hits, the first named |
| `nsproxy.pid_ns` | before 3.11 | renamed to [`pid_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L39) |
| `nsproxy.cgroup_ns` | from 4.6 | cgroup namespaces |
| `nsproxy.{time_ns,time_ns_for_children}` | from 5.6 | time namespaces, an ordinal pair |
| `mm_struct.user_ns` | from 4.10 | |
| `mm_struct.owner` | before 3.16 | the member stays, but v3.16 stopped `start_kernel` writing `&init_task` into it ([`dc6f6c97f1d3`](https://github.com/torvalds/linux/commit/dc6f6c97f1d3d58fef81f0f9db0c7d068b2cf392)) |

A bounded rule needs a kernel version. Without one it is not guessed: every bounded rule is
refused as *"<rule>: kernel version unknown"*.

## Resolving the list members

Self-pointing list heads are everywhere in a static task: every
[`LIST_HEAD_INIT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/list.h#L23)
member reads its own address twice. Matching alone cannot tell
[`children`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L118) from
[`sibling`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L119) or
[`ptraced`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L114). One hop to
kthreadd's task does. The hop starts from the task that
[`kthreadd_task`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kthread.c#L36) points at,
or from the kthreadd task the layout leg derived when the table does not name the pointer. If
neither is readable, all five list members are refused together (*"…: kthreadd_task unreadable or
not in kallsyms"*).

![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head, with next and prev pointing at embedded nodes](../assets/diagrams/task-ring.svg)

**`children` and `sibling`.** After boot, `init_task`'s children are PID 1 and kthreadd, linked
through their `sibling` nodes. So `init_task.children.prev` points at kthreadd's `sibling` node:
the word minus kthreadd's base is the offset of `sibling`, and `sibling` is itself a self-pointing
list in `init_task`. Exactly one word may land on a self-list offset that way. It fixes `children`
(one word before it) and `sibling` together, both `EXACT`.

**`ptraced` and `ptrace_entry`.** Declaration order puts `group_leader` two words after
`sibling`, then `ptraced` and `ptrace_entry`. The resolver requires the word at `sibling` + 2
words to be a self-pointer and the list heads at `sibling` + 3 and + 5 words to be self-lists,
then claims the two as `ORDINAL`. Otherwise it refuses with the offsets it checked.

**`tasks`.** [`tasks`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L96) is
the one live list head left besides `children`: both words point at slab, and the pointees link
back. When exactly one is live, it is pinned `EXACT`, and kthreadd sitting on its ring adds a
witness. When several are live, which happens when a text-only table bounds no window and list
heads of unrelated objects fall inside it, only the list that kthreadd sits two hops along
survives: the `prev` of kthreadd's node at that offset must equal `init_task`'s `next` there,
because PID 1 sits between them. Exactly one must survive, otherwise the refusal names the
survivors and every live candidate.

**The parent triple.**
[`real_parent`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L116),
[`parent`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L117) and
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L120) all read
`&init_task`. Once the hop has placed `children` and `sibling`, they are not counted over the
window. They are read off the members they are declared around: `real_parent` and `parent` are
the two words before `children`, `group_leader` the word two past `sibling`. Each must be a self-pointer in `init_task`. Each child the hop
reaches, kthreadd and the task `tasks.next` names (PID 1), must read itself in the leader slot and
`&init_task` in the two parent slots. `group_leader` is then `EXACT`, `real_parent` and `parent`
`ORDINAL`. A self-pointer anywhere else is named in the evidence and excluded, never counted: on
arm64 the saved `current` in the thread context reads `&init_task`, and reads itself in every
child too. Without `children` and `sibling`, the `self` rule counts the window instead: exactly
three self-pointers, named in declaration order, all three `ORDINAL`.

## Resolving `init_files`

[`init_files`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L454) embeds its first
file table:
[`fdt`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L456) points at the embedded
[`fdtab`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L457), whose
[`fd`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L459) points further in, at
`fd_array`. The resolver collects every word that points strictly inside the instance (self-list
words aside) and keeps the one whose pointee's first pointer word is interior too. Exactly one
must survive. It gives `files_struct.fdt` and `files_struct.fdtab` (`EXACT`), and `fdtable.fd`
and `files_struct.fd_array` (`ORDINAL`).

## Why the answers are unique

No rule picks between candidates. A count other than the expected one is a refusal; an `ORDINAL`
assignment needs the exact candidate set first; every list resolver needs exactly one survivor.
The [order witness](index.md#the-randstruct-check) then checks the `EXACT` `task_struct` pins
against declaration order, and on a contradiction withholds every `ORDINAL` claim. The
[merge](index.md#the-merge-rule) drops any member the population leg or leg B places elsewhere.
The anchor module states it plainly: *"Nothing here guesses, averages or prefers."*

## When it declines

| Refusal | Meaning |
|---|---|
| `<instance>: not in kallsyms` | the instance has no address, named or derived |
| `<rule>: target(s) … not in kallsyms` | the table names none of the rule's targets |
| `<rule>: expected <n> <kind> hit(s) in <instance>, found <m> (…)` | the hit count is wrong |
| `<rule>: kernel version unknown` | a `since`/`until` rule with no release to test |
| `task_struct.{children,sibling,tasks,ptraced,ptrace_entry}: kthreadd_task unreadable or not in kallsyms` | no kthreadd task to hop to |
| `task_struct.{children,sibling}: expected 1 word == *kthreadd_task + a self-list offset, …` | the hop does not land uniquely |
| `task_struct.{ptraced,ptrace_entry}: …` | the slots after `sibling` are not what declaration order puts there |
| `task_struct.tasks: expected 1 live list_head besides children in …` | no unique live list, with or without the kthreadd test |
| `task_struct.{real_parent,parent,group_leader}: declared around children/sibling at …` | a placed slot is not a self-pointer, or a child disagrees |
| `files_struct.{fdt,fdtab}: expected 1 interior pointer whose pointee holds an interior pointer, …` | no unique `fdt` |

Each refusal drops only its own members. Everything is recorded under `layout_types.refusals`.

## Related pages

- [Layouts without BTF](index.md)
- [Leg A: population](leg-a-population.md), which takes `tasks`, `comm` and the parent pointers
  from here
- [Anchor rules](reference/anchor-rules.md), the generated table
- [Recovered fields](fields/index.md)
- [init_task](../how-it-works/init-task.md) and [Kernel regimes](../how-it-works/regimes.md)
