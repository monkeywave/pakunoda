# ISF output

What the emitted Volatility 3 ISF contains, why each part is there, and how Volatility matches
it to a dump.

The *Intermediate Symbol Format* (ISF) is the JSON profile Volatility 3 loads for a kernel. It
holds two things: the layout of the kernel's types, and the link-time address of its symbols.
Pakunoda emits ISF format `6.2.0`, and validates every profile against the JSON schema it vendors
at
[`src/pakunoda/vendor/isf_schema_6_2_0.json`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/vendor/isf_schema_6_2_0.json).

## The five sections

```mermaid
flowchart LR
    ISF[ISF JSON] --> M[metadata: format, producer, sources]
    ISF --> B[base_types: int, char, pointer, long ...]
    ISF --> U[user_types: structs and unions with field offsets]
    ISF --> E[enums: constants and their base type]
    ISF --> S[symbols: link-time address and type]
    S -->|type refers to| U
    U -->|fields refer to| B
    E -->|base refers to| B
```

The schema requires all five top-level keys, even when one is empty. `TypeStore.to_isf_dict`
writes them in a fixed order: `metadata`, `base_types`, `user_types`, `enums`, `symbols`.

A trimmed, illustrative profile for an x86_64 kernel looks like this:

```json
{
  "metadata": {
    "format": "6.2.0",
    "producer": {
      "name": "dwarf2json",
      "version": "0.9.0",
      "datetime": "2026-01-01T00:00:00Z",
      "pakunoda": {
        "name": "pakunoda",
        "version": "1.0.9",
        "profile_mode": "reconstructed",
        "kaslr_shift": "0x1e000000"
      }
    },
    "linux": {
      "symbols": [{"kind": "system-map", "name": "kallsyms"}],
      "types": [{"kind": "dwarf", "name": "vmlinux_btf"}]
    }
  },
  "base_types": {
    "char": {"kind": "char", "size": 1, "signed": true, "endian": "little"},
    "int": {"kind": "int", "size": 4, "signed": true, "endian": "little"},
    "long": {"kind": "int", "size": 8, "signed": true, "endian": "little"},
    "pointer": {"kind": "int", "size": 8, "signed": false, "endian": "little"}
  },
  "user_types": {
    "list_head": {
      "kind": "struct",
      "size": 16,
      "fields": {
        "next": {"offset": 0, "type": {"kind": "pointer", "subtype": {"kind": "struct", "name": "list_head"}}},
        "prev": {"offset": 8, "type": {"kind": "pointer", "subtype": {"kind": "struct", "name": "list_head"}}}
      }
    },
    "module_sect_attr": {"kind": "struct", "size": 0, "fields": {}}
  },
  "enums": {
    "mod_mem_type": {
      "base": "int",
      "size": 4,
      "constants": {"MOD_TEXT": 0, "MOD_DATA": 1, "MOD_RODATA": 2}
    }
  },
  "symbols": {
    "init_task": {
      "address": 18446744071608273216,
      "type": {"kind": "struct", "name": "task_struct"}
    },
    "linux_banner": {
      "address": 18446744071597273600,
      "type": {"kind": "array", "count": 0, "subtype": {"kind": "base", "name": "char"}},
      "constant_data": "TGludXggdmVyc2lvbiA2LjEyLjAtZXhhbXBsZSAoYnVpbGRlckBob3N0KSAoZ2NjIDE0LjIuMCkgIzEgU01QIFBSRUVNUFRfRFlOQU1JQwoA"
    }
  }
}
```

On disk Pakunoda writes the JSON with sorted keys. `pakunoda extract` names the file
`<dump stem>_profile.isf.json` unless `-o` gives a path or a directory.

## metadata

`format` is the ISF version, `6.2.0`. The schema accepts any `6.x.y`.

`producer` names `dwarf2json` version `0.9.0`. That is a compatibility identity, not a claim of
authorship. Some Volatility 3 plugins check the producer before they run: the code names
`linux.malware.hidden_modules`, which needs dwarf2json 0.8.0 or later, and `kmsg`/`dmesg`, which
need a version above 0.4.1. A profile that named itself anything else would be refused by them.

Pakunoda's own record sits one level down, in `metadata.producer.pakunoda`. The schema closes
`metadata` to new keys but leaves `producer` open, so that is the one place a provenance block can
live without breaking validation. It is written by
[`pipeline_stages/provenance.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/provenance.py):

| Key | When | Content |
|---|---|---|
| `name`, `version` | always | `pakunoda` and its version |
| `profile_mode` | always | `reconstructed` (built from the dump) or `selected` (a donor profile was chosen) |
| `kaslr_shift` | a slide was measured | the adopted slide as a hex string ([KASLR](kaslr.md)) |
| `paging_levels` | the kernel stated its depth | `{"levels": 4 or 5, "source": ...}` ([page tables](page-tables.md)) |
| `taint_flags_count` | a `taint_flags` array was settled | its element count |
| `synthetic_symbol_aliases` | non-empty | `{alias, source, address, justification}` per alias |
| `vol3_compat_tombstones` | non-empty | `{name: reason}` for each size-0 compatibility struct |
| `donor_profile` | `selected` mode | filename, SHA-256, kernel version, architecture, matched banner, selection tier, source URL, original producer |

A reconstructed profile always says `reconstructed`, so a missing mode never has to be read as
"written by an older Pakunoda". When a slide was not measured, `kaslr_shift` is left out rather
than written as `0x0`.

`metadata.linux` names the sources of `symbols` and `types`. The schema allows `dwarf`, `symtab`
and `system-map` as the `kind`; the `name` says where the data came from (on the BTF leg,
`kallsyms` and `vmlinux_btf`).

## base_types

Every base type carries `kind`, `size`, `signed` and `endian`. `endian` is `little` or `big`, taken
from the architecture definition, never hard-coded. Two entries are always emitted:

- `pointer`, sized to the architecture's pointer width. Without it Volatility's automagic cannot
  even detect the architecture, and `pakunoda validate` reports a missing `pointer` as an error.
- `long`, a signed alias that enum definitions refer to as their base.

## user_types

Structs and unions, each with a `size` and its `fields` at byte offsets. On the BTF leg these come
from the kernel's own type information ([BTF](btf.md)); without BTF, from the layout recovery legs
([Without BTF](../no-btf/index.md)).

Two kinds of size-0 entries are deliberate:

- A forward declaration that BTF never completes becomes a *tombstone*, `{"kind": "struct",
  "size": 0, "fields": {}}` (or `union`). When the same name has a full definition, the full
  definition wins.
- Some names that Volatility 3 plugins reference only exist on certain builds, such as
  `module_sect_attr`. When one is missing, Pakunoda emits a size-0 struct so the plugin can load,
  and records the reason under `vol3_compat_tombstones`.

## enums

Each enum has `size`, `base` and `constants`. The `base` usually names `int` or `long`, which is
why `long` is always present in `base_types`.

## symbols

Each symbol has a link-time `address` and a `type`. The addresses are de-shifted to the link-time
frame, because that is the frame Volatility expects ([KASLR](kaslr.md)).

A symbol's type is never left `void` when it is known. `ISFGenerator` resolves it in this order:
the Volatility contract in
[`core/vol3_contract.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vol3_contract.py),
then BTF, then `void`. A type is used only if it resolves within the same profile. For example,
`init_task` is `struct task_struct`, and `linux_banner` is an array of `char`.
[`generators/known_symbols.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/known_symbols.py)
derives its lookup table from the same contract.

### linux_banner and constant_data

[`linux_banner`](https://elixir.bootlin.com/linux/v6.12/source/init/version.c#L50) is the
`Linux version ...` string ([banner](banner.md)). Its symbol carries one extra field,
`constant_data`: the banner bytes, base64-encoded. Pakunoda strips trailing NUL and newline bytes
and appends exactly `\n\0` before encoding. The example above decodes to
`Linux version 6.12.0-example (builder@host) (gcc 14.2.0) #1 SMP PREEMPT_DYNAMIC\n\0`.

This field is how Volatility finds the right profile.

## How Volatility matches a profile to a dump

```mermaid
sequenceDiagram
    participant V as Volatility 3
    participant C as symbol cache
    participant D as memory image
    V->>C: read linux_banner constant_data of every ISF
    V->>D: scan the image for each banner string
    D-->>V: a banner matches
    V->>V: load that ISF as the symbol table
    V->>D: stack layers, translate with the profile's symbols
```

Pakunoda's docstrings record the mechanism. Volatility's Linux identifier base64-decodes each
profile's `constant_data` and uses it as a needle against the image. A profile whose banner is
empty never enters the banner dictionary, so it can never be selected for any image. The aarch64
fork of Volatility goes further and checks that the banner sits byte-exactly at the
`linux_banner` address; the x86_64 checkout has no equivalent check. Volatility also strips the
trailing `\x00\n` from remote identifiers before it compares them.

!!! tip "Let the automagic do it"
    Matching needs the profile on Volatility's symbol path before the layer stackers run.
    Pakunoda's `PakunodaAutomagic` writes the ISF there and re-indexes the identifier cache when
    Volatility has no profile for the image's banner. See
    [Volatility plugin](../usage/volatility-plugin.md).

## Checking a profile: `pakunoda validate`

[`pakunoda validate`](../usage/cli-reference.md#pakunoda-validate) checks an ISF file (`.json`,
`.json.xz`, or gzip and bzip2 by their magic bytes) without the dump. It runs the 6.2.0 schema,
then Pakunoda's own structure checks, then a Volatility loadability assessment.

| Check | Outcome when it fails |
|---|---|
| schema conformance | error |
| a top-level section is missing | error |
| no `pointer` base type | error |
| `linux_banner` address is zero or invalid | error |
| `format` does not start with `6.` | warning |
| critical structs or symbols missing | warning |
| `task_struct` fields missing | warning |
| `linux_banner` `constant_data` missing or undecodable | warning |
| no page-table root (DTB) symbol | warning |

```console
$ pakunoda validate profile.isf.json --json
```

The JSON payload carries `valid`, `loadable`, `unloadable_reason`, `errors`, `warnings` and
`plugin_readiness`. The exit status is 2 for an invalid profile, 3 for a profile Volatility
cannot load, 1 for warnings under `--strict`, and 5 when the file is not an ISF at all.
`-v` names every missing item behind each plugin verdict.

## Related pages

- [Banner](banner.md): how the banner is found in the dump.
- [KASLR](kaslr.md): why symbol addresses are in the link-time frame.
- [CLI reference](../usage/cli-reference.md)
