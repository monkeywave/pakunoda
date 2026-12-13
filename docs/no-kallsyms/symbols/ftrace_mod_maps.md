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

The kernel keeps a list of ftrace maps in `ftrace_mod_maps`. Each map lets the kernel identify a
module's initialisation functions after it has released their code.

Volatility's `linux.kallsyms` reads the list if the profile contains both
`struct ftrace_mod_map` and `struct ftrace_mod_func`. It checks only the types before the read.
The ftrace check lists the symbol as optional (see `core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `static LIST_HEAD(ftrace_mod_maps)` in [`ftrace_mod_maps`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7189) |
| Used when | With `KALLSYMS_ALL=n`, kallsyms retains the names of both functions that walk the list and omits the list head. |
| Architectures | x86_64 and aarch64. Both have an instruction decoder. |
| Kernel versions | Any kernel for which BTF defines `struct ftrace_mod_map`. Pakunoda's Volatility contract includes the symbol from v4.15 onwards. |
| Pakunoda function | `recovery.ftrace_mod_maps.recover_ftrace_mod_maps` |

## What it is in the kernel

The kernel declares
[`ftrace_mod_maps`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7189)
as a static list head in `kernel/trace/ftrace.c`. If a tracer is active when the kernel frees a
module's initialisation code,
[`ftrace_free_mem`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7651)
calls
[`allocate_ftrace_mod_map`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7466).
This function allocates a
[`struct ftrace_mod_map`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7122),
sets its [`mod`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7125)
pointer and adds its
[`list`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7124) member to
the list with
[`list_add_rcu`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7482).

Two functions,
[`ftrace_mod_address_lookup`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7515)
and
[`ftrace_mod_get_kallsym`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7536),
read the list without changing it. Both use
`list_for_each_entry_rcu(mod_map, &ftrace_mod_maps, list)`. The kernel exports neither function.

## How Pakunoda finds it

1. **Locate the functions.** Use the two names in kallsyms to read and decode both function
   bodies.
2. **Read the layout.** Obtain the offsets of `list_head.prev`, `ftrace_mod_map.list` and
   `ftrace_mod_map.mod` from BTF. The offset `offsetof(list_head, prev)` also gives the pointer
   width.
3. **Compare the loads.** For each function, collect the targets of pointer-width loads. Exactly
   one address must occur in both sets.
4. **Check the ring.** At this address, `next` and `prev` must both be readable and non-NULL.
   For the first link, `next->prev == head` must hold. The function `walk_ring_tolerant` must
   return to the head within 8192 nodes, including the head.
5. **Check the entries.** Treat each node after the head as the `list` member of an
   `ftrace_mod_map`. Its `mod` pointer must be non-NULL. An empty list passes.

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

Pakunoda first checks the [config witness](tty_drivers.md#config-witness). If BTF lacks
[`struct ftrace_mod_map`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7122),
the symbol is inapplicable. In `ftrace.c`, the list head and the functions that use it are in
the
[`CONFIG_MODULES`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7185)
block within the
[`CONFIG_DYNAMIC_FTRACE`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L1034)
section. For the procedure that reads and decodes each function, see
[Decoding the function that names the object](tty_drivers.md#code-anchored-step).

### The pointer-width load both walkers share

**What is read.** Pakunoda looks up
[`ftrace_mod_address_lookup`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7515)
and
[`ftrace_mod_get_kallsym`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7536)
in kallsyms and examines both function bodies. The first uses
[`list_for_each_entry_rcu`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7523)
to walk the list at `&ftrace_mod_maps`. The second uses the same macro (see
[`list_for_each_entry_rcu`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7545)).

In both cases, the first step is to read `head->next`. As `next` is the first member, this gives
us a pointer-width `LOAD` at the address of the head. The kernel introduced the list in v4.15
(see
[`ftrace_mod_maps`](https://elixir.bootlin.com/linux/v4.15/source/kernel/trace/ftrace.c#L5664)).
In v5.10, the same two functions walk
[`ftrace_mod_maps`](https://elixir.bootlin.com/linux/v5.10/source/kernel/trace/ftrace.c#L6280).

**The check.** The function
[`recover_ftrace_mod_maps`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ftrace_mod_maps.py#L81)
requires both bodies. If either is unreadable, the result is `FTRACE_MOD_MAPS_NO_BODY_WARNING`.
BTF must supply `offsetof(list_head, prev)` and the offsets of `ftrace_mod_map.list` and
`ftrace_mod_map.mod`. A missing offset gives `FTRACE_MOD_MAPS_NO_BTF_WARNING`.

For each function,
[`_shared_loads`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ftrace_mod_maps.py#L126)
uses
[`loads_of_width`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L240)
to obtain the targets of loads of exactly `offsetof(list_head, prev)` bytes. The two sets must
have exactly one address in common. Otherwise, `FTRACE_MOD_MAPS_AMBIGUOUS_WARNING` gives the
count and lists the shared addresses.

**Why two bodies and pointer width.** As the module docstring notes, `ftrace_mod_get_kallsym`
can also walk other lists or read individual symbol fields. This depends on the build and
architecture. For example, the tests reproduce the loads measured on an x86_64 v6.8 image. On
this build, the function also reads `ftrace_ops_trampoline_list`.

The intersection excludes targets that occur in only one function. A load narrower than a
pointer cannot read `head->next` in full. BTF supplies the width, so this check needs no numeric
threshold.

![The two walkers' 8-byte load targets intersect in one address, which heads a ring of ftrace_mod_map entries whose mod members are set](../../assets/diagrams/ftrace-mod-maps-shared-load.svg)

**Worked example.** The addresses are illustrative. Suppose `ftrace_mod_address_lookup` reads 8
bytes at `0xffffffff83649a10`. The function `ftrace_mod_get_kallsym` reads 8 bytes at both
`0xffffffff83649a10` and `0xffffffff83649a40`. The latter is the address of the trampoline list.
Only `0xffffffff83649a10` occurs in both sets.

**Pinned by.** In
[`test_ftrace_mod_maps.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_ftrace_mod_maps.py#L119),
see `test_shared_pointer_load_heading_a_ring_is_recovered`,
`test_trampoline_list_loaded_by_one_walker_only_is_not_a_candidate`,
`test_a_shared_narrow_load_is_ignored`, `test_two_shared_pointer_loads_are_refused`,
`test_no_shared_load_is_refused`, `test_either_missing_body_is_refused` and
`test_missing_element_btf_is_refused`.

### The ring of module maps

**What is read.** Pakunoda interprets the candidate as a
[`list_head`](../../reference/glossary.md#list-head) and reads the `next` and `prev` links along
the ring. Each
[`struct ftrace_mod_map`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7122)
contains a [`list`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7124)
member. As
[`allocate_ftrace_mod_map`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7466)
sets the [`mod`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7125)
pointer on allocation, the walk also reads this pointer for each node after the head. Its offset
from the node is `ftrace_mod_map.mod − ftrace_mod_map.list`.

**The check.** The function
[`_heads_mod_map_ring`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ftrace_mod_maps.py#L136)
requires readable, non-zero `next` and `prev` pointers at the candidate address. The first
node's `prev` must point back to the candidate. A call to `walk_ring_tolerant` must close the
ring within 8192 nodes
([`_MAX_MOD_MAPS`](../../reference/thresholds.md#ftrace-mod-maps-max-ring)), including the head.

To allow for a [smear](../../reference/glossary.md#smear), the walk accepts up to
[2](../../reference/thresholds.md#smeared-links-floor) inconsistent back-pointers or
[5 %](../../reference/thresholds.md#smeared-links-fraction) of the nodes, whichever is greater.
Each such `prev` must point to a ring member or a
[detached list head](../../reference/glossary.md#detached-list-head). For every node except the
head, `mod` must be a readable, non-NULL kernel pointer. A failed check gives
`FTRACE_MOD_MAPS_NOT_A_RING_WARNING`.

An empty list is valid. The kernel adds a map only if a tracer is active when it frees a
module's initialisation code.

**Why 8192.** The limit is a heuristic without empirical calibration. The comment on
`_MAX_MOD_MAPS` assumes at most one entry per loaded module and estimates that a machine loads
at most a few hundred modules. A lower limit could exclude a valid ring on a host with many
modules. A higher one could increase the number of reads before an open chain fails. The check
on `mod` needs no threshold, as each entry belongs to a module.

**Worked example.** Suppose `next` at `0xffffffff83649a10` contains `0xffff888104c2b010`. This
is the address of the `list` member, 16 bytes into the slab object after the `rcu_head`. Its
`prev` points to the head and the `mod` field contains `0xffffffffc0a01000`.

The second node has `mod = 0xffffffffc0b3c000`. Its `next` pointer closes the ring. If the
remaining link checks pass, Pakunoda publishes `ftrace_mod_maps` and records
`recovery.ftrace_mod_maps` as the source.

**Pinned by.** In
[`test_ftrace_mod_maps.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_ftrace_mod_maps.py#L119),
see the tests for a closed ring and an empty list, as well as
`test_broken_back_pointer_is_refused`, `test_ring_that_does_not_close_is_refused`,
`test_entry_without_a_module_is_refused` and `test_null_head_is_refused`.

## Why the answer is unique

Both functions start the walk by reading `head->next`. A pointer-width load at the same address
in both bodies therefore identifies a candidate for the head. With only one function, the choice
could be ambiguous. In the measured x86_64 v6.8 case, only `ftrace_mod_get_kallsym` reads
`ftrace_ops_trampoline_list`. Comparing its pointer-width loads with those of
`ftrace_mod_address_lookup` excludes this address.

Only a unique address reaches the ring check. Each map belongs to a module, so a NULL `mod`
pointer rules out the candidate.

### When it declines

The step requires a definition of `struct ftrace_mod_map` in BTF or in the research table under
`--research`. Without that type, Pakunoda skips the symbol and records no refusal (see
`config_gate.py`).

- `FTRACE_MOD_MAPS_NO_BODY_WARNING` indicates that at least one of the functions was unreadable
  or no function bodies were available. With `KALLSYMS=n`, neither name is available from the
  exports.
- `FTRACE_MOD_MAPS_NO_BTF_WARNING` means that BTF lacks `list_head.prev`, `ftrace_mod_map.list`
  or `ftrace_mod_map.mod`.
- `FTRACE_MOD_MAPS_AMBIGUOUS_WARNING` reports zero or several shared targets of pointer-width
  loads.
- `FTRACE_MOD_MAPS_NOT_A_RING_WARNING` means that the candidate failed the checks for a closed
  ring of `ftrace_mod_map` entries.

See [Kernel regimes](../../how-it-works/regimes.md) for the conditions under which the method
runs. The [symbol index](index.md) lists the other symbols.

## Source and tests

- [`recovery/ftrace_mod_maps.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ftrace_mod_maps.py)
- [`symbol_synthesis/static_objects.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/static_objects.py) (`_STATIC_OBJECT_ROUTES`)
- [`symbol_synthesis/config_gate.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/config_gate.py)
- Tests: [`recovery/test_ftrace_mod_maps.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_ftrace_mod_maps.py),
  [`test_r242_wiring.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r242_wiring.py)
