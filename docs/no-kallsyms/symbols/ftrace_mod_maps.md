---
kernel_ref: v6.12
regimes: [KALLSYMS_ALL=n]
arch: [x86_64, aarch64]
technique: [code-anchored]
source:
  - src/pakunoda/recovery/ftrace_mod_maps.py
  - src/pakunoda/symbol_synthesis/static_objects.py
  - src/pakunoda/symbol_synthesis/config_gate.py
tests:
  - tests/unit/recovery/test_ftrace_mod_maps.py
  - tests/unit/test_r242_wiring.py
---

# `ftrace_mod_maps`

`ftrace_mod_maps` is the list of per-module ftrace maps. The kernel keeps them
so that it can name a module's init functions after it frees their text.
Volatility's `linux.kallsyms` reads it, unguarded except by a type check, when
the profile carries `struct ftrace_mod_map` and `struct ftrace_mod_func`. The
ftrace check lists it as optional (`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `static LIST_HEAD(ftrace_mod_maps)` in [`ftrace_mod_maps`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7189) |
| Used when | `KALLSYMS_ALL=n`: the table names the two walker functions but not the list head |
| Architectures | x86_64 and aarch64, the architectures with an instruction decoder |
| Kernel versions | Kernels whose BTF defines `struct ftrace_mod_map`. Pakunoda's Volatility contract scopes the symbol from 4.15. |
| Pakunoda function | `recovery.ftrace_mod_maps.recover_ftrace_mod_maps` |

## What it is in the kernel

[`ftrace_mod_maps`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7189)
is a static list head in `kernel/trace/ftrace.c`. When a module frees its init
text while a tracer is active,
[`ftrace_free_mem`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7651)
calls
[`allocate_ftrace_mod_map`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7466).
That function allocates a
[`struct ftrace_mod_map`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7122),
sets its [`mod`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7125)
and links its [`list`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7124)
member in with
[`list_add_rcu`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7482).

Two text functions read the list without changing it. Both walk it with
`list_for_each_entry_rcu(mod_map, &ftrace_mod_maps, list)`:
[`ftrace_mod_address_lookup`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7515)
and
[`ftrace_mod_get_kallsym`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7536).
Neither is exported.

## How Pakunoda finds it

1. Read both walker bodies by their kallsyms names.
2. Read `list_head.prev`, `ftrace_mod_map.list` and `ftrace_mod_map.mod` from
   BTF. `offsetof(list_head, prev)` also gives the pointer width.
3. Collect each body's pointer-width LOAD targets and intersect the two sets.
   Exactly one address must remain.
4. Check that the address heads a closed ring. `next` and `prev` must read as
   non-NULL, `next->prev` must be the head, and `walk_ring_tolerant` must
   return to the head within 8192 nodes.
5. Every node past the head must be an `ftrace_mod_map` whose `mod` is
   non-NULL. An empty list passes this check.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(sweep both walkers) --> B(shared pointer-width loads)
    B --> C{exactly one?}
    C -->|yes| D{ring of mod maps?}
    D -->|yes| P[ftrace_mod_maps named]
    A -->|a walker or BTF member missing| X[withheld or not recovered]
    C -->|0 or 2+| X
    D -->|no| X
```

## Details

The [config witness](tty_drivers.md#config-witness) runs first: a kernel whose BTF has no
[`struct ftrace_mod_map`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7122)
lacks the module-map code, and the name is not applicable. The list head and its users sit in the
[`CONFIG_MODULES`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7185)
block of the [`CONFIG_DYNAMIC_FTRACE`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L1034)
part of `ftrace.c`. How a body is read and decoded is explained once under
[Decoding the function that names the object](tty_drivers.md#code-anchored-step).

### The pointer-width load both walkers share

**What is read.** The swept bodies of
[`ftrace_mod_address_lookup`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7515)
and [`ftrace_mod_get_kallsym`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7536),
by their kallsyms names. Each opens a
[`list_for_each_entry_rcu`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7523)
over `&ftrace_mod_maps` (the second at
[`list_for_each_entry_rcu`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7545)),
and the walk starts by loading `head->next`: a pointer-width `LOAD` of the head's address. The
list itself dates from 4.15
([`ftrace_mod_maps`](https://elixir.bootlin.com/linux/v4.15/source/kernel/trace/ftrace.c#L5664));
at v5.10 it is
[`ftrace_mod_maps`](https://elixir.bootlin.com/linux/v5.10/source/kernel/trace/ftrace.c#L6280),
with the same two walkers.

**The check** ([`recover_ftrace_mod_maps`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ftrace_mod_maps.py#L81)).
Both bodies must read, or `FTRACE_MOD_MAPS_NO_BODY_WARNING` refuses. BTF must give
`offsetof(list_head, prev)`, `ftrace_mod_map.list` and `ftrace_mod_map.mod`, or
`FTRACE_MOD_MAPS_NO_BTF_WARNING` refuses.
[`_shared_loads`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ftrace_mod_maps.py#L126)
takes each body's `LOAD` targets of exactly `offsetof(list_head, prev)` bytes, the pointer width,
through [`loads_of_width`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L240),
and keeps the targets both bodies have. Exactly one must remain, or
`FTRACE_MOD_MAPS_AMBIGUOUS_WARNING` refuses and lists them.

**Why two bodies and pointer width.** One body is not enough. The module docstring records that
`ftrace_mod_get_kallsym` also walks other lists or reads per-symbol words, depending on build and
architecture. The unit tests model the measured 6.8 x86_64 shape, in which it also loads
`ftrace_ops_trampoline_list`. The intersection removes what only one body loads, and a load
narrower than a pointer cannot be `head->next`. The width comes from BTF, so it is never assumed.
No numeric threshold is involved.

![The two walkers' 8-byte load targets intersect in one address, which heads a ring of ftrace_mod_map entries whose mod members are set](../../assets/diagrams/ftrace-mod-maps-shared-load.svg)

**Worked example** (illustrative). `ftrace_mod_address_lookup` loads 8 bytes from
`0xffffffff83649a10`. `ftrace_mod_get_kallsym` loads 8 bytes from `0xffffffff83649a10` and from
`0xffffffff83649a40` (the trampoline list). The shared target is `0xffffffff83649a10`.

**Pinned by.** [`test_ftrace_mod_maps.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_ftrace_mod_maps.py#L119):
`test_shared_pointer_load_heading_a_ring_is_recovered`,
`test_trampoline_list_loaded_by_one_walker_only_is_not_a_candidate`,
`test_a_shared_narrow_load_is_ignored`, `test_two_shared_pointer_loads_are_refused`,
`test_no_shared_load_is_refused`, `test_either_missing_body_is_refused`,
`test_missing_element_btf_is_refused`.

### The ring of module maps

**What is read.** The candidate as a [`list_head`](../../reference/glossary.md#list-head), each
node's `next` and `prev`, and for every node past the head the word at
`ftrace_mod_map.mod − ftrace_mod_map.list` from the node. Each entry is a
[`struct ftrace_mod_map`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7122)
linked through its [`list`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7124)
member, and [`allocate_ftrace_mod_map`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7466)
always sets its [`mod`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7125).

**The check** ([`_heads_mod_map_ring`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ftrace_mod_maps.py#L136)).
`next` and `prev` read and are non-zero, and `next->prev` is the candidate. `walk_ring_tolerant`
must close the ring within [`_MAX_MOD_MAPS`](../../reference/thresholds.md#ftrace-mod-maps-max-ring)
= 8192 nodes. The walk accepts a [smear](../../reference/glossary.md#smear): at most
[2](../../reference/thresholds.md#smeared-links-floor) back-pointers that do not point back, or
[5 %](../../reference/thresholds.md#smeared-links-fraction) of the ring's nodes if that is more. Each stray
`prev` must name a ring member or a
[detached list head](../../reference/glossary.md#detached-list-head). The `mod` of every node
except the head must read as a non-NULL kernel pointer. Otherwise
`FTRACE_MOD_MAPS_NOT_A_RING_WARNING` refuses. An empty list passes: the kernel adds an entry only
for a module that frees its init text while a tracer is active.

**Why 8192.** The bound is a heuristic, not calibrated. The list holds at most one entry per
loaded module, and the comment on `_MAX_MOD_MAPS` says that a machine loads hundreds at most. Too small would
refuse a genuine ring on a host with many modules; too large only costs reads before an open
chain is refused. The `mod` test needs no
number: an entry exists only for a module.

**Worked example** (illustrative). `0xffffffff83649a10` reads `next = 0xffff888104c2b010`, the
`list` member 16 bytes into a slab object, after the `rcu_head`. That node's `prev` is the head
and its `mod` reads `0xffffffffc0a01000`. The second node's `mod` reads `0xffffffffc0b3c000`,
and its `next` returns to the head. `ftrace_mod_maps` is published under the route `recovery.ftrace_mod_maps`.

**Pinned by.** [`test_ftrace_mod_maps.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_ftrace_mod_maps.py#L119):
the ring and empty-ring cases, `test_broken_back_pointer_is_refused`,
`test_ring_that_does_not_close_is_refused`, `test_entry_without_a_module_is_refused`,
`test_null_head_is_refused`.

## Why the answer is unique

Each walk begins by loading `head->next`, so the head is a pointer-width load
in both bodies. Neither body alone is enough. The module docstring records
that `ftrace_mod_get_kallsym` also walks other lists or reads per-symbol words,
depending on build and architecture. On the measured 6.8 x86_64 shape that the
tests model, it also loads `ftrace_ops_trampoline_list`. The intersection removes what
only one body loads, and loads narrower than a pointer are not counted.

The ring check only corroborates the address the code singled out. An entry
exists only for a module, so a node with a NULL `mod` is not one.

### When it declines

The step runs only when the type table defines `struct ftrace_mod_map`: BTF, or
the research table under `--research`. Without that struct the name is not
applicable and nothing is recorded (`config_gate.py`).

- `FTRACE_MOD_MAPS_NO_BODY_WARNING`: one walker or both could not be read, or
  the run swept no bodies. This is the outcome under `KALLSYMS=n`, where neither
  name survives.
- `FTRACE_MOD_MAPS_NO_BTF_WARNING`: BTF lacks `list_head.prev`,
  `ftrace_mod_map.list` or `ftrace_mod_map.mod`.
- `FTRACE_MOD_MAPS_AMBIGUOUS_WARNING`: the walkers share zero or several
  pointer-width loads.
- `FTRACE_MOD_MAPS_NOT_A_RING_WARNING`: the candidate does not head a closed
  ring of `ftrace_mod_map` entries.

See [Kernel regimes](../../how-it-works/regimes.md) and the
[symbol index](index.md).

## Source and tests

- [`recovery/ftrace_mod_maps.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ftrace_mod_maps.py)
- [`symbol_synthesis/static_objects.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/static_objects.py) (`_STATIC_OBJECT_ROUTES`)
- [`symbol_synthesis/config_gate.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/config_gate.py)
- Tests: [`recovery/test_ftrace_mod_maps.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_ftrace_mod_maps.py),
  [`test_r242_wiring.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r242_wiring.py)
