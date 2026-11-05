# Leg C: CRC-certified donors

Struct layouts borrowed from a donor profile whose modversions CRCs prove they equal the image's.

A donor profile for a *near* build loads without complaint and resolves every member name. Whether
its offsets are this kernel's offsets is a separate question, and a version match cannot answer
it. Leg C answers it for the structs it can, with evidence the image itself carries: the CRCs a
`CONFIG_MODVERSIONS` kernel stamps on every exported symbol. Leg C is not a solver like legs A and
B. It is a tier of [donor selection](donor-ladder.md) plus a per-struct provenance record.

## What it is in the kernel

[`MODVERSIONS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/Kconfig#L161) lets the
module loader reject a module built against different type definitions. At build time,
`genksyms` computes a CRC32 for every `EXPORT_SYMBOL` over the symbol's *fully expanded* type:
[`expand_and_crc_sym`](https://elixir.bootlin.com/linux/v6.12/source/scripts/genksyms/genksyms.c#L528)
walks the definition token by token and recurses into every struct, union, enum and typedef it
names. Change one member of `struct task_struct`, or of a struct it points to, and the CRC of
[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L223) changes with it.
At load time [`check_version`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/version.c#L13)
compares a module's recorded CRCs against the kernel's, starting with
[`module_layout`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/version.c#L76).

The kernel keeps those CRCs in the
[`__kcrctab`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L497)
and `__kcrctab_gpl` sections. The linker script sorts them by symbol name, exactly as it sorts
`__ksymtab`, so entry *i* of `__kcrctab` belongs to entry *i* of `__ksymtab`.

How a CRC is stored changed in 5.19. Before it, each entry was a reference to an absolute
`__crc_<sym>` symbol whose *value* was the CRC
([`__CRC_SYMBOL`](https://elixir.bootlin.com/linux/v5.18/source/include/linux/export.h#L32) at
v5.18). From 5.19, modpost writes the value directly
([`SYMBOL_CRC`](https://elixir.bootlin.com/linux/v6.12/source/scripts/mod/modpost.c#L1815)), and
`__crc_<sym>` becomes a label *inside* `__kcrctab`
([`SYMBOL_CRC`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/export-internal.h#L65)).
The image's own table holds the CRC either way. What changes is what a DWARF-derived ISF records
under `__crc_<sym>`: the CRC before 5.19 (and before EL9.5 on Red Hat's backport), a slot address
from then on.

## The idea

Two kernels whose `init_task` CRCs agree carried the same `struct task_struct` definition through
the same preprocessor. So a donor whose recorded CRC equals the one carved from the image has the
image's `task_struct` member offsets, whatever its release string says.

```mermaid
flowchart LR
    subgraph image["Memory image"]
        KC["__kcrctab entry<br/>for init_task"]
    end
    subgraph build["At build time"]
        T["struct task_struct<br/>+ cred, nsproxy, pid_namespace"] --> G["genksyms: CRC32 over<br/>the expanded type"]
        G --> KC
    end
    subgraph index["Bundled CRC index"]
        D["donor row:<br/>__crc_init_task, layout digest"]
    end
    KC --> Q{CRCs equal?}
    D --> Q
    Q -->|yes| C["donor's task_struct offsets<br/>certified for this image"]
    Q -->|no| N["no certificate:<br/>version-matched at best"]
```

The invariant is checked, not assumed. The index builder refuses to ship a CRC class, one
`(arch, anchor, CRC)` triple, whose donors disagree on any sampled member offset. The loader
re-checks every shipped row with `verify_crc_classes` and drops an offending class with a warning
(*"CRC class … maps to differing offsets for … -- dropping the class from the CRC index"*), so a
hand-edited catalogue cannot certify a layout.

## How Pakunoda finds it

1. **Carve the table.**
   [`recovery/kcrctab.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py)
   locates `__kcrctab` and `__kcrctab_gpl` one of two ways. With `CONFIG_KALLSYMS_ALL=y`, the
   eight `__start___kcrctab`-style bound symbols give both runs exactly (`bounds_source:
   kallsyms`). Without them, the table is the gap between the carved `__ksymtab_gpl` array and the
   `__ksymtab_strings` blob, and it is believed only when that gap is exactly one CRC per export
   (`bounds_source: adjacent`).
2. **Decode the entries.** Three encodings exist, recorded as `layout`: `abs32` (every kernel from
   5.19, from 4.10 on ports such as x86 and arm64 that never selected `CONFIG_MODULE_REL_CRCS`, and
   before 4.10 on 32-bit ports, whose `unsigned long` CRC is 4 bytes), `rel32` (4.10 to 5.18 on ports
   that selected `CONFIG_MODULE_REL_CRCS`, followed self-relatively), and `abs64` (before 4.10 on
   64-bit ports, where a CRC was an 8-byte `unsigned long`). The width is measured from the span, never assumed.
3. **Name each CRC.** Names come by position from the `__ksymtab` carve, or from the per-export
   `__ksymtab_<name>` kallsyms symbols. When both exist, every slot both name must agree. A delta
   used to read the table is vouched for first: a sampled `kernel_symbol` entry must read back its
   own name.
4. **Gate the content.** At least 99 % of entries non-zero, at most 1 % repeated values, values
   that look like the claimed encoding, and the anchors `init_task` and `module_layout` paired
   whenever the export table carries them. Each gate rejects the whole table rather than trimming
   it. An empty table is what a `CONFIG_MODVERSIONS=n` kernel leaves, and it is reported as
   `modversions=False`, not as a decline.
5. **Record the anchors.** The CRCs of eleven anchor exports (`CRC_ANCHOR_NAMES`) are stored under
   `kcrctab.anchors` in the run metadata.
6. **Certify.** `certify` in
   [`donor_crc_index.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_crc_index.py)
   looks up every donor row of the same architecture in `src/pakunoda/vendor/donor_crc_index.json.gz`
   that shares at least one anchor CRC, and lists which structs each match covers.
7. **Select.** The `crc_certified` tier of
   [`profile_selector.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py)
   keeps only donors whose `init_task` CRC matches, ranks them by number of anchors matched, then
   by version proximity, then by the fixed nearest-build tie-break. The chosen donor still passes
   the same structural probe as every other donor (see the [donor ladder](donor-ladder.md)).

### What one anchor certifies

The expansion is recursive, so one anchor covers the structs reached through its type.

| Anchor export | Structs certified | Label |
|---|---|---|
| `init_task` | `task_struct`; `cred`, `nsproxy`, `pid_namespace` | direct; nested |
| `module_layout` | `module` | direct |
| `init_net` | `net` | direct |
| `mmput`, `get_task_mm` | `mm_struct` | direct |
| `d_alloc` | `dentry` | direct |
| `iput` | `inode` | direct |
| `fput` | `file`, `path` | direct |
| `path_get` | `path` | direct |
| `vfs_getattr` | `super_block`, through `struct kstat` | via-kstat |
| `init_pid_ns` | `pid_namespace` | direct |

When two anchors cover one struct, a direct label is preferred over a nested one.

## Per-struct provenance

After the gate keeps a donor, `stamp_type_provenance` writes one record per struct the donor
supplies, under `type_provenance` in the run metadata:

| Tier | When |
|---|---|
| `crc_certified_expansion` | a matched anchor covers the struct and nothing caps the claim |
| `crc_certified_empirical` | a matched anchor covers it, but the image is from a kABI-maintained family (RHEL, CentOS, RockyLinux, AlmaLinux, SUSE), or the donor and image banners name different compilers (gcc against clang) |
| `version_matched` | no matched anchor covers the struct |

A certified record names the anchor, the CRC, the label and the donor. On kABI families the
distribution keeps a CRC stable across edits, so there the implication has only been observed in
the corpus rather than built in, which is what the empirical cap says. A compiler mismatch caps
it too, because a CRC proves the definition, not what the compiler made of it.

## What is never certified

- **Sizes on kABI-frozen trees.** Those families pad structs while keeping the CRC. A CRC class
  whose donors agree on offsets but not on size is marked `size_uncertain`, and the record says
  so. A CRC certifies offsets there, never `sizeof`.
- **Structs no anchor reaches.** They stay `version_matched`, and the selection lists them as
  uncertified.
- **Donors from 5.19 on, in the index.** Their ISFs store a slot address under `__crc_<sym>`, not
  the CRC. The index builder ships only values it classified as true CRCs.
- **The build flavour, unless every anchor matched.** A donor matching `init_task` alone has proven
  `task_struct` and nothing about, say, PAE. Only a full match of every anchor the image carried
  lets this tier settle the flavour (`flavour_certain`).

## When it declines

The tier is silent, and the ladder continues with the next tier, when:

- the image carries no anchor CRCs: `CONFIG_MODVERSIONS=n`, or the carve was rejected with one of
  its *"__kcrctab rejected: …"* or *"__kcrctab not carved: …"* reasons;
- the architecture is unknown, which yields no candidates rather than every architecture's;
- no donor row of the image's architecture matches `init_task`, even if it matches other anchors.

A CRC-selected donor that the structural probe contradicts is refused like any other, unless
`--allow-unvalidated-profile` was given.

## Source

- [`recovery/kcrctab.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py),
  [`donor_crc_index.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_crc_index.py),
  [`profile_selector.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py)
- Tests: `tests/unit/recovery/test_kcrctab.py`, `tests/unit/test_donor_crc_index.py`,
  `tests/unit/test_profile_selector_crc.py`, `tests/unit/test_pipeline_kcrctab.py`

## Related pages

- [Donor ladder](donor-ladder.md), [Donor profiles](../usage/donors.md)
- [Layouts without BTF](index.md), [Leg B: code-derived offsets](leg-b-code-offsets.md)
- [Kernel regimes](../how-it-works/regimes.md)
