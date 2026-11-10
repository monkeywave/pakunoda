---
kernel_ref: v6.12
regimes: [KALLSYMS_ALL=n, KALLSYMS=n]
arch: [x86_64, aarch64]
technique: [data scan]
source:
  - src/pakunoda/symbol_synthesis/sysctl_root.py
  - src/pakunoda/recovery/sysctl_root.py
  - src/pakunoda/symbol_synthesis/windows.py
tests:
  - tests/unit/recovery/test_sysctl_root.py
  - tests/unit/recovery/test_scan.py
  - tests/unit/test_symbol_synthesis_binding.py
---

# `sysctl_table_root`

`sysctl_table_root` is the root of the kernel's sysctl table tree, the tree behind `/proc/sys`.
Pakunoda's Volatility contract lists it among the filesystem symbols a profile carries
(`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `static struct ctl_table_root sysctl_table_root` defined in [`sysctl_table_root`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_sysctl.c#L76) |
| Used when | The symbol table does not name it. The object is `static`, so `KALLSYMS_ALL=n` hides it and nothing exports it. Runs the same way under `KALLSYMS=n`, with BTF. |
| Architectures | x86_64 and aarch64. The scan has no architecture-specific step; it needs BTF and a linearly mapped data window. |
| Kernel versions | Every BTF kernel whose BTF describes `ctl_table_root` down to `default_set.dir.header`'s `root`, `set`, `ctl_table` and `ctl_table_arg`. |
| Pakunoda function | `recovery.sysctl_root.recover_sysctl_table_root`, run by `symbol_synthesis.sysctl_root.SysctlRootStep` |

## What it is in the kernel

[`sysctl_table_root`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_sysctl.c#L76) is a
static [`struct ctl_table_root`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L204).
Its first member is [`default_set`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L205),
a [`struct ctl_table_set`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L199)
whose [`dir`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L201) opens with a
[`header`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L195) of type
[`struct ctl_table_header`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L162).

The static initialiser makes the object describe itself:

- [`root`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_sysctl.c#L82) is set to
  `&sysctl_table_root`, its own address;
- [`set`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_sysctl.c#L83) is set to
  `&sysctl_table_root.default_set`, an address inside itself;
- [`ctl_table`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L165) and
  [`ctl_table_arg`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L174) both
  name the separate static array
  [`root_table`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/proc_sysctl.c#L70).

The header's own [`root`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L175)
and [`set`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sysctl.h#L176) members are
the fields the scan reads.

## How Pakunoda finds it

1. Resolve the size of `struct ctl_table_root` and the offsets of `default_set`,
   `default_set.dir.header.root`, `.set`, `.ctl_table` and `.ctl_table_arg` from BTF. Nothing
   assumes a layout.
2. Take the shared data window: `[_etext, _etext + 32 MiB)` when `_etext` is known, otherwise the
   span around `init_task`. It must translate as one contiguous block of the kernel image.
3. Read the window in overlapping chunks. A fast pass keeps every aligned address `A` whose
   `header.root` word equals `A`.
4. For each survivor, check that `header.set` equals `A + offsetof(default_set)`.
5. Check that `ctl_table` equals `ctl_table_arg`, is nonzero, is a kernel address, and lies
   outside the candidate's own extent.
6. Check that neither of the candidate's first two words points into its own extent.
7. Exactly one address must survive.

```mermaid
flowchart TD
    A[BTF offsets of ctl_table_root] --> B{all offsets resolved?}
    B -->|no| R[refused]
    B -->|yes| W{data window established?}
    W -->|no| R
    W -->|yes| C[scan: header.root == own address]
    C --> D{header.set == own default_set?}
    D -->|yes| E{ctl_table == ctl_table_arg, external kernel address?}
    E -->|yes| F{first two words not a self-ring?}
    F -->|yes| U{exactly one survivor?}
    U -->|yes| P[sysctl_table_root published]
    U -->|no| R
```

## Why the answer is unique

Only one static `ctl_table_root` exists, and its initialiser plants two self-pointers that no
ordinary data holds. The two self-pointers alone are not enough. The module docstring records a
second hit, `cgroup_roots`: a two-node `list_head` ring whose `next` and `prev` both point a fixed
distance into the object itself, which happens to line up with `root` and `set`. The external-table
test rejects it, because `root_table` is a separate array and the shared `ctl_table` and
`ctl_table_arg` value must lie outside the candidate. The self-ring test rejects it too: a
`list_head` that is its own ring points back into the candidate from its first two words. A
second survivor after all of this is a refusal, not a choice.

### When it declines

- `'sysctl_table_root' was not recovered: ` followed by `DATA_WINDOW_UNAVAILABLE_WARNING`: no
  linearly mapped data window could be established, so the scan was not run.
- `SYSCTL_TABLE_ROOT_NO_BTF_WARNING`: BTF does not describe `struct ctl_table_root` down to the
  header's `root`, `set`, `ctl_table` and `ctl_table_arg` members.
- `SYSCTL_TABLE_ROOT_NOT_FOUND_WARNING`: no address in the window has the initialiser's shape.
- `SYSCTL_TABLE_ROOT_AMBIGUOUS_WARNING`: several addresses carry the shape; the refusal lists up to
  eight of them.

See [regimes](../../how-it-works/regimes.md) for when this recovery runs and the
[symbol index](index.md) for the other recovered symbols.

## Source and tests

- [`symbol_synthesis/sysctl_root.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sysctl_root.py)
- [`recovery/sysctl_root.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/sysctl_root.py)
- [`symbol_synthesis/windows.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/windows.py)
- Tests: [`recovery/test_sysctl_root.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_sysctl_root.py),
  [`recovery/test_scan.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_scan.py),
  [`test_symbol_synthesis_binding.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_symbol_synthesis_binding.py)
