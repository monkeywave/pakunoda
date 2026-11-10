---
kernel_ref: v6.12
regimes: [BTF, KALLSYMS_ALL=n, KALLSYMS=n, no-BTF]
arch: [x86_64, aarch64, x86_32]
technique: [pointer chain]
source:
  - src/pakunoda/symbol_synthesis/pointer_chains.py
  - src/pakunoda/recovery/layout/derived.py
  - src/pakunoda/pipeline_stages/layout_leg.py
  - src/pakunoda/donor_data_symbols.py
tests:
  - tests/unit/test_pipeline_pointer_following.py
  - tests/unit/recovery/layout/test_derived.py
  - tests/unit/test_donor_data_symbols.py
---

# `init_files`

The file table of the idle task. Volatility 3's `LinuxStacker` takes its address while it
settles the KASLR shift (`core/vol3_contract.py`), so a profile without it fails before any
plugin runs.

## At a glance

| | |
|---|---|
| Kernel object | `struct files_struct init_files` defined in [`init_files`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L454) |
| Used when | kallsyms does not name it: a `CONFIG_KALLSYMS_ALL=n` table holds text symbols only, and a `CONFIG_KALLSYMS=n` kernel has no table |
| Architectures | x86_64 and aarch64 through BTF; any architecture the layout leg runs on (x86_64, aarch64, x86_32) through rule E′; x86_32 through a donor profile |
| Kernel versions | every release that has `files_struct.fdtab`, which includes 2.6.26 |
| Pakunoda function | `symbol_synthesis.pointer_chains.recover_init_files`, `recovery.layout.derived.derive_init_files` |

## What it is in the kernel

[`init_files`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L454) is a static
[`files_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L38).
[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) points at it
through [`files`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L126), the
[`task_struct.files`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1144)
member.

Its initialiser makes the object point into itself.
[`fdt`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L456) is set to the address of
the embedded [`fdtab`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L457), whose
[`max_fds`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L458) is
[`NR_OPEN_DEFAULT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L24)
(`BITS_PER_LONG`) and whose [`fd`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L459)
points at the embedded
[`fd_array`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L56). In the
struct, [`files_struct.fdt`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L46)
is immediately followed by
[`files_struct.fdtab`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L47),
a [`fdtable`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L26) that opens
with [`fdtable.max_fds`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L27)
and [`fdtable.fd`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L28).
Pakunoda uses that self-reference as its signature.

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

Three routes exist. Each fills a gap only: a name kallsyms supplied is never replaced.

1. **BTF route** (`recover_init_files`). BTF gives the offset of `task_struct.files`. The word at
   that offset in `init_task` is read and published, de-shifted into the link frame.
2. **Layout-leg route, rule E′** (`derive_init_files`). With no BTF and a text-only kallsyms, every
   non-zero word of `init_task` that the image places, and that does not point back into
   `init_task`, is a candidate. A candidate survives when its pointee, within its first 64 bytes
   (`FDT_REACH`), holds a word `fdt` equal to the address of the next word, followed by a
   32-bit `max_fds` equal to `BITS_PER_LONG`, followed by an `fd` pointer that lands no more than
   2048 bytes past `fdt` (`FD_ARRAY_REACH`). `_adopt_layout_derivations` then de-shifts the
   survivor and records it under `synthesised_symbols` with its evidence line.
3. **Donor route** (`donor_data_symbols.py`). On 32-bit x86 with a donor profile, the donor's link
   address plus the measured slide gives a candidate. `fdt` at that address must point at the
   object's own `fdtab`. That witness also measures the slide.

```mermaid
flowchart TD
    A{BTF describes task_struct.files?} -->|yes| B[read init_task.files, de-shift, gap-fill]
    A -->|no| C{which no-BTF leg runs?}
    C -->|layout leg, init_task named| D[in-image words of init_task]
    D --> E{pointee reads fdt to next word, max_fds, interior fd?}
    E -->|exactly one| F[init_files, recorded in synthesised_symbols]
    E -->|zero or several| G[refused]
    C -->|donor leg, x86_32| H{donor fdt self-reference agrees?}
    H -->|yes| I[donor link address adopted]
    H -->|no| G
```

## Why the answer is unique

In the BTF route the answer is a single read at a BTF-stated offset, so it has no competitor. A
kallsyms value, when present, wins the merge, and a disagreement between the two raises a
*"Symbol base disagreement"* warning.

In rule E′ the signature depends on the candidate's own address: `fdt` must equal the pointee's
address plus the offset of the next word. Any object can contain a pointer, but only an object
that embeds its first `fdtable` right after a pointer to it reads that way. The rule demands
exactly one survivor among all in-image pointers of the window. The module docstring records it
as unique over the full 16 KiB window a text-only table yields, statics past `init_task`
included. No `comm` bound is applied, because `files` is declared after `comm`.

### When it declines

- BTF route: it never files a refusal. It stays silent when BTF does not describe
  `task_struct.files` or the word did not read as a pointer.
- Rule E′, `init_task` unnamed: *"init_files: not in kallsyms and init_task is not in kallsyms to
  derive it from"*.
- Rule E′, not exactly one survivor: *"init_files: not in kallsyms and expected 1 in-image pointer
  in init_task whose pointee holds the fdt -> fdtab signature (fdt == &fdtab, max_fds ==
  BITS_PER_LONG, fd interior), found N (…) of M in-image pointer(s)"*.
- Donor route: the whole derivation declines when there is no banner anchor or the witnesses
  disagree on a slide.

See [regimes](../../how-it-works/regimes.md), the [init_task explainer](../../how-it-works/init-task.md)
and the [symbol index](index.md).

## Source and tests

- [`symbol_synthesis/pointer_chains.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py)
- [`recovery/layout/derived.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py)
- [`pipeline_stages/layout_leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py)
- [`donor_data_symbols.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_data_symbols.py)
- [`test_pipeline_pointer_following.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py)
- [`recovery/layout/test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py)
- [`test_donor_data_symbols.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_donor_data_symbols.py)
