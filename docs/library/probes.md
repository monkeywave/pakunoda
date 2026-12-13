# Probes

Open a memory image once and use `pakunoda.probes` to run individual pipeline steps. For
example, you can identify the kernel, locate [`init_task`](../reference/glossary.md#init-task)
or find the page-table root without waiting for `extract_isf` to build a complete profile.

Each probe calls the same code as the corresponding step of `pakunoda extract`. During
extraction, the pipeline passes information such as
[banner](../reference/glossary.md#banner-linux-banner) offsets and the running kernel's note
from one step to the next. When you call a probe directly, supply these hints where the probe
accepts them. Otherwise, the scanner may have to search the entire image, which takes longer.

Unless stated otherwise, the examples use `memdump.img`, a flat raw image of a 32-bit Debian 5
system (kernel 2.6.26, no [BTF](../reference/glossary.md#btf)). Addresses and counts are
illustrative.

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

`open_dump` opens the image, maps it into memory and detects the container format (raw,
[LiME](../reference/glossary.md#lime), [ELF core](../reference/glossary.md#elf-core), ...). Use
the open dump in a `with` block or close it explicitly with `close()`.

```python
from pakunoda import probes

with probes.open_dump("memdump.img") as dump:
    ...

dump = probes.open_dump("memdump.img")
...
dump.close()
```

For a missing or unmappable file, `open_dump` raises `pakunoda.errors.MemoryMapError`.

## `scan_banners` and `best_banner`

`scan_banners` returns all `Linux version ...` candidates, starting with the best match.
`best_banner` returns that match or `None` if there is none. Neither probe requires an
architecture, since the banner itself can identify it.

```pycon
>>> banner = probes.best_banner(dump)
>>> hex(banner.offset), banner.metadata["kernel_version"], banner.metadata["detected_arch"]
('0x2bf000', '2.6.26-2-686', 'x86_32')
>>> len(probes.scan_banners(dump))
3
```

`offset` gives the physical address. The `metadata` field also contains `banner_text` and
`banner_bytes`.

!!! note "Not always the pipeline's final banner"
    A memory image can contain stale copies of the banner. Once the pipeline has located BTF and
    [kallsyms](../reference/glossary.md#kallsyms), it may select a copy closer to those
    artefacts. If you need the exact choice made by `extract`, run the full extraction. The copy
    returned by `best_banner` can differ from the one selected by `extract_isf`.

## `resolve_arch`

`resolve_arch` converts a name to an `ArchDefinition`. All probes that require an architecture
also accept its name directly. Use `resolve_arch` if you want to detect an invalid name before
calling a probe.

```pycon
>>> arch = probes.resolve_arch(banner.metadata["detected_arch"])
>>> arch
X86_32Arch(name='x86_32', ptr=4, endian=little)
>>> probes.resolve_arch("sparc")
ValueError: unknown architecture 'sparc'; known: aarch64, arm32, arm32be, mips32, ...
```

## `scan_vmcoreinfo`

`scan_vmcoreinfo` searches for the [vmcoreinfo](../reference/glossary.md#vmcoreinfo) note that
the kernel writes for crash dumps. By default, it returns a list containing the best match, or
an empty list if no note was found. Set `first_only=False` to receive all candidates (at most
three), with the best match first.

```pycon
>>> note = next(iter(probes.scan_vmcoreinfo(dump, arch)), None)
>>> sorted(note.metadata["symbols"])[:4]
['_stext', 'contig_page_data', 'init_uts_ns', 'mem_map']
>>> note.metadata["pagesize"]
4096
```

The `metadata` field contains the values recorded by the kernel, including `osrelease`,
`symbols` (runtime addresses), `numbers`, `offsets`, `sizes` and `pagesize`. Before accepting a
note, the pipeline performs a [cross-check](../reference/glossary.md#cross-check) against
kallsyms. The probe omits this step.

## `scan_kallsyms`

`scan_kallsyms` decodes the kernel's symbol table. Pass `banner_hints` to search the kernel
image first.

```pycon
>>> tables = probes.scan_kallsyms(dump, arch, banner_hints=[banner.offset])
>>> symbols = tables[0].metadata["symbols"]
>>> len(symbols), hex(symbols["start_kernel"])
(12879, '0xc037f582')
```

The probe returns runtime virtual addresses. If the kernel was built without
[`CONFIG_KALLSYMS_ALL`](../reference/glossary.md#kallsyms-all), as in this example, the table
lists functions but omits data symbols such as `init_task`.

You can pass any object with a `check(activity)` method as the optional `deadline`. The scanner
calls `check` at the start of the scan and during each sweep. If the method raises
`pakunoda.errors.ScanTimeoutError`, the probe stops and propagates the exception.

## `scan_btf`

`scan_btf` locates kernel BTF blobs. Since the Debian kernel lacks BTF, this example uses the
x86_64 Ubuntu 22.04 LiME capture from the [Quickstart](../usage/quickstart.md).

```pycon
>>> btf = probes.scan_btf(dump, "x86_64", banner_hints=[banner.offset])
>>> len(btf), hex(btf[0].offset), btf[0].metadata["type_len"] > 0
(1, '0x561b3c08', True)
```

On the Debian 5 image, the probe returns `[]`. For each match, `metadata` contains the BTF
header fields (`hdr_len`, `type_off`, `type_len`, `str_off`, `str_len`, ...). `scan_btf` accepts
the same `deadline` and `banner_hints` arguments as `scan_kallsyms`.

## `find_init_task`

`find_init_task` locates `init_task` at the head of the kernel's
[task ring](../reference/glossary.md#task-ring) and reports whether it could verify the address.
Pass any symbols you have. If none are available, the probe searches for the `swapper` task name
(`comm`).

```pycon
>>> init_task = probes.find_init_task(dump, arch, runtime_symbols=symbols, vmcoreinfo=note)
>>> hex(init_task.phys), hex(init_task.va_to_pa_delta), init_task.source, init_task.verified
('0x34e300', '0xc0000000', 'self_reference', True)
>>> init_task.checks
('self_base_ptrs=3', 'external_refs=12', 'comm@+553')
```

The probe returns an `InitTaskResult` or `None` if it finds no candidate. Subtracting the
physical address from the runtime VA gives `va_to_pa_delta`. The `checks` field records the
evidence so you can repeat the checks, while `candidates` lists the alternatives the probe
considered.

!!! warning "Check `verified`"
    The probe can return an unverified candidate, but it never marks an incorrect base as
    `verified=True`. If `verified` is False, do not use that base to walk `task_struct` fields.

## `find_page_table_root`

`find_page_table_root` identifies the kernel's page-table root (DTB) and paging depth. It also
checks whether a walk from that root reproduces the mapping of `init_task`.

```pycon
>>> paging = probes.find_page_table_root(dump, arch, init_task, vmcoreinfo=note)
>>> paging
PagingResult(pgd_phys=3915776, levels=2, va_bits=32, page_size=4096,
             source='vmcoreinfo:swapper_pg_dir', la57_source='assumed', verified=True)
```

The probe first looks for `swapper_pg_dir` or an alias such as `init_top_pgt` in the runtime
`symbols` table, then checks the note. If you supply neither argument, it scans for a note.
Passing only `symbols` disables that scan.

In this example, the text-only table omits the root. If you pass only that table, the probe
returns `None`. Supply the note as well.

`la57_source` indicates how the probe obtained the paging depth. It can be `"vmcoreinfo"`,
`"caller"` if you supplied `va_bits`, `"self_test"` if exactly one candidate depth reproduced
the mapping, or `"assumed"` for the architecture's default.

The probe sets `verified` to True only if a walk from the root reproduced a known mapping. You
can report an unverified root, but do not use it for a page-table walk.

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

For the Debian 5 image, the example yields a verified `init_task` at physical address `0x34e300`
and a verified two-level root at `0x3bc000`. Both addresses are illustrative. See the
[`pakunoda.probes`](api/probes.md) API page for signatures and return types.
