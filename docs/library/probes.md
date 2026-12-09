# Probes

`pakunoda.probes` runs one pipeline step at a time against an image you open once.
Use it when a tool needs a single fact (which kernel, where `init_task` sits,
which page-table root) and a full `extract_isf` would be too slow or would answer
more than you asked.

Each probe is a thin wrapper over the code the pipeline itself calls, so it gives
the same answer as that step of `pakunoda extract`. One difference: a probe does
not receive the hints the pipeline passes between steps (banner offsets, the
running kernel's note). Pass them yourself where a probe accepts them, or the scan
covers the whole image and takes longer.

The examples use a flat raw image of a 32-bit Debian 5 system (kernel 2.6.26,
no BTF) named `memdump.img`, except where noted. Addresses and counts in the
outputs are illustrative.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart LR
    O[open_dump] --> B[best_banner]
    B --> A[resolve_arch]
    A --> V[scan_vmcoreinfo]
    B -- banner_hints --> K[scan_kallsyms]
    A --> K
    K -- runtime_symbols --> I[find_init_task]
    V -- vmcoreinfo --> I
    I -- init_task --> P[find_page_table_root]
    V -- vmcoreinfo --> P
```

## `open_dump`

Opens and maps the image and detects its container (raw, LiME, ELF core, ...).
The dump comes back already open, so a `with` block and an explicit `close()` both
work.

```python
from pakunoda import probes

with probes.open_dump("memdump.img") as dump:
    ...

dump = probes.open_dump("memdump.img")
...
dump.close()
```

A missing or unmappable file raises `pakunoda.errors.MemoryMapError`.

## `scan_banners` and `best_banner`

`scan_banners` lists every `Linux version ...` candidate, best first.
`best_banner` returns the first one, or `None`. Neither needs an architecture:
the banner is what tells you the architecture.

```pycon
>>> banner = probes.best_banner(dump)
>>> hex(banner.offset), banner.metadata["kernel_version"], banner.metadata["detected_arch"]
('0x2bf000', '2.6.26-2-686', 'x86_32')
>>> len(probes.scan_banners(dump))
3
```

`offset` is a physical address. `metadata` also holds `banner_text` and
`banner_bytes`.

!!! note "Not always the pipeline's final banner"
    A full extraction may switch to a banner copy closer to the BTF and kallsyms
    it found later. On an image with stale banner copies, `best_banner` and
    `extract_isf` can name different copies. A caller that must agree with
    `extract` has to run `extract`.

## `resolve_arch`

Turns a name into the `ArchDefinition` the other probes take. Every probe that
takes an architecture also accepts the plain name, so this is mostly useful to
fail early on a bad name.

```pycon
>>> arch = probes.resolve_arch(banner.metadata["detected_arch"])
>>> arch
X86_32Arch(name='x86_32', ptr=4, endian=little)
>>> probes.resolve_arch("sparc")
ValueError: unknown architecture 'sparc'; known: aarch64, arm32, arm32be, mips32, ...
```

## `scan_vmcoreinfo`

Finds the vmcoreinfo note the kernel writes for crash dumps. It returns a list,
best first, and an empty list when the kernel wrote none. By default, the list
holds only the best note. With `first_only=False`, it holds every candidate, at
most three.

```pycon
>>> note = next(iter(probes.scan_vmcoreinfo(dump, arch)), None)
>>> sorted(note.metadata["symbols"])[:4]
['_stext', 'contig_page_data', 'init_uts_ns', 'mem_map']
>>> note.metadata["pagesize"]
4096
```

`metadata` holds the note as printed: `symbols` (runtime addresses), `numbers`,
`offsets`, `sizes`, `pagesize`. The probe does not cross-check the note against
kallsyms; the pipeline does that before it trusts one.

## `scan_kallsyms`

Decodes the kernel's own symbol table. `banner_hints` points the search at the
kernel image first.

```pycon
>>> tables = probes.scan_kallsyms(dump, arch, banner_hints=[banner.offset])
>>> symbols = tables[0].metadata["symbols"]
>>> len(symbols), hex(symbols["start_kernel"])
(12879, '0xc037f582')
```

Addresses are runtime virtual addresses. On a kernel built without
`CONFIG_KALLSYMS_ALL` (as here) the table holds functions only, so data symbols
such as `init_task` are absent. The optional `deadline` is any object with a
`check(activity)` method. The scan calls `check` when it starts and during its
sweeps. When `check` raises `pakunoda.errors.ScanTimeoutError`, the probe stops
and raises it.

## `scan_btf`

Finds kernel BTF blobs. The example needs a BTF kernel, so it uses the x86_64
Ubuntu 22.04 LiME capture from the [Quickstart](../usage/quickstart.md).

```pycon
>>> btf = probes.scan_btf(dump, "x86_64", banner_hints=[banner.offset])
>>> len(btf), hex(btf[0].offset), btf[0].metadata["type_len"] > 0
(1, '0x561b3c08', True)
```

On the Debian 5 image it returns `[]`. `metadata` carries the BTF header fields
(`hdr_len`, `type_off`, `type_len`, `str_off`, `str_len`, ...). It takes the same
`deadline` and `banner_hints` as `scan_kallsyms`.

## `find_init_task`

Locates `init_task`, the first task on the kernel's task list, and says how sure
it is. Give it whatever symbols you have; it also works with none, by sweeping for
the `swapper` comm.

```pycon
>>> init_task = probes.find_init_task(dump, arch, runtime_symbols=symbols, vmcoreinfo=note)
>>> hex(init_task.phys), hex(init_task.va_to_pa_delta), init_task.source, init_task.verified
('0x34e300', '0xc0000000', 'self_reference', True)
>>> init_task.checks
('self_base_ptrs=3', 'external_refs=12', 'comm@+553')
```

The result is an `InitTaskResult`, or `None` when nothing was found.
`va_to_pa_delta` is runtime VA minus physical address. `checks` holds the evidence
in a form you can replay, and `candidates` lists the alternatives weighed.

!!! warning "Check `verified`"
    The probe never reports `verified=True` with a wrong base. It does return
    unverified best guesses. Do not walk `task_struct` fields from a base whose
    `verified` is False.

## `find_page_table_root`

Finds the kernel's page-table root (the DTB), its paging depth, and whether a
walk from it reproduces `init_task`'s mapping.

```pycon
>>> paging = probes.find_page_table_root(dump, arch, init_task, vmcoreinfo=note)
>>> paging
PagingResult(pgd_phys=3915776, levels=2, va_bits=32, page_size=4096,
             source='vmcoreinfo:swapper_pg_dir', la57_source='assumed', verified=True)
```

The root comes from a runtime `symbols` table naming `swapper_pg_dir` (or an alias
such as `init_top_pgt`), then from the note. With neither argument the probe scans
for a note itself. If you pass `symbols` alone and the table does not name the root
(a functions-only table, as here), the note is not scanned and the result is
`None`: pass the note too.

`la57_source` says where the depth came from: `"vmcoreinfo"`, `"caller"` (you
passed `va_bits`), `"self_test"` (both depths were walked and one verified) or
`"assumed"` (the architecture default). `verified` is True only when a walk from
the root reproduced a known mapping. Report a root with `verified` False. Do not
walk with it.

## All together

```python
from pakunoda import probes

with probes.open_dump("memdump.img") as dump:
    banner = probes.best_banner(dump)
    arch = probes.resolve_arch(banner.metadata["detected_arch"])
    note = next(iter(probes.scan_vmcoreinfo(dump, arch)), None)

    tables = probes.scan_kallsyms(dump, arch, banner_hints=[banner.offset])
    symbols = tables[0].metadata["symbols"] if tables else None

    init_task = probes.find_init_task(dump, arch, runtime_symbols=symbols, vmcoreinfo=note)
    paging = probes.find_page_table_root(dump, arch, init_task, vmcoreinfo=note)
```

On the Debian 5 image this ends with a verified
`init_task` at physical `0x34e300` and a verified two-level root at `0x3bc000`
(illustrative addresses).
Signatures and return types are on the [`pakunoda.probes`](api/probes.md) API page.
