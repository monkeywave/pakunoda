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

`ftrace_mod_maps` is the list of per-module ftrace maps that the kernel keeps
to name module text. Volatility's `linux.kallsyms` reads it, unguarded except
by a type check, when the profile carries `struct ftrace_mod_map`; the ftrace
check lists it as optional (`core/vol3_contract.py`).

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
is a static list head in `kernel/trace/ftrace.c`. For each loaded module that
has ftrace records,
[`allocate_ftrace_mod_map`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7466)
allocates a
[`struct ftrace_mod_map`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7122),
sets its [`mod`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7125)
and links its [`list`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7124)
member in with
[`list_add_rcu`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7482).

Two text functions only read the list. Both start with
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
4. Check that address heads a closed ring: `next` and `prev` readable and
   non-NULL, `next->prev` equal to the head, and the walk by `next` returning
   to the head (`walk_ring_tolerant`, at most 8192 nodes).
5. Every node past the head must be an `ftrace_mod_map` whose `mod` is
   non-NULL. An empty list passes this check.

```mermaid
flowchart TD
    A["ftrace_mod_address_lookup body"] --> C["pointer-width LOAD targets"]
    B["ftrace_mod_get_kallsym body"] --> D["pointer-width LOAD targets"]
    C --> E{"exactly one<br/>shared target?"}
    D --> E
    E -->|no| X1["withheld: ambiguous"]
    E -->|yes| F{"closed ring, every<br/>entry's mod set?"}
    F -->|yes| G["ftrace_mod_maps named"]
    F -->|no| X2["withheld: not a ring"]
```

## Why the answer is unique

Each walk begins by loading `head->next`, so the head is a pointer-width load
in both bodies. Neither body alone is enough. The module docstring records
that `ftrace_mod_get_kallsym` also walks `ftrace_ops_trampoline_list` on 6.8
x86_64, or reads per-symbol words on 6.1 arm64. The intersection removes what
only one body loads, and loads narrower than a pointer are not counted. The
ring check only corroborates the address the code singled out: an entry
exists only for a module, so a node with a NULL `mod` is not one.

### When it declines

The step runs only when BTF defines `struct ftrace_mod_map`. Without it the
name is not applicable and nothing is recorded (`config_gate.py`).

- `FTRACE_MOD_MAPS_NO_BODY_WARNING`: one of the two walkers could not be read.
  This is the outcome under `KALLSYMS=n`, where neither name survives.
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
