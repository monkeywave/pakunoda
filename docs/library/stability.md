# API stability

Pakunoda's public Python API is small on purpose. Everything else in the package
is internal and can change in any release.

## Public and stable

| Name | What it is |
|---|---|
| `pakunoda.extract_isf` | Runs the full pipeline. See [Library](index.md). |
| `pakunoda.__version__` | The package version string, e.g. `"1.1.0"`. |
| `pakunoda.probes` | The probe module and everything in its `__all__`. See [Probes](probes.md). |
| `pakunoda.btf` | Parse a [BTF](../reference/glossary.md#btf) blob: `parse_btf`, `read_btf_blob`, `BTFTypeTable`. See [its API page](api/btf.md). |
| `pakunoda.isf` | Build and judge [ISF](../reference/glossary.md#isf) documents: `generate_isf`, `validate`, `document_plugin_readiness`, `readiness_summary` and their result types. See [its API page](api/isf.md). |
| `pakunoda.checks` | The validation-check extension point. See [Writing a check](checks.md). |
| `pakunoda.errors` | The exception hierarchy, every class in its `__all__`. See [its API page](api/errors.md). |
| `pakunoda.PakunodaConfig` | The extraction configuration; the fields in `PUBLIC_CONFIG_FIELDS` are public. See [its API page](api/config.md). |
| `pakunoda.PagingResult` | The page-table root record (also `pakunoda.probes.PagingResult`). |
| `pakunoda.PipelineResult` | What `extract_isf` returns: the fields listed on its [API page](api/pipeline-result.md). |
| `pakunoda.StageProgress` | The `progress` callback type, `Callable[[str, float], None]`. |
| `pakunoda.CancelRequested` | The `cancel` predicate type, `Callable[[], bool]`. |

`pakunoda.__all__` is `["CancelRequested", "PagingResult", "PakunodaConfig",
"PipelineResult", "StageProgress", "__version__", "btf", "checks", "errors",
"extract_isf", "isf", "probes"]`. The package imports all but `extract_isf` and
`__version__` on first access, so `import pakunoda` stays cheap.
`pakunoda.probes.__all__` adds `open_dump`, `resolve_arch`, `detect_arch`,
`scan_banners`, `best_banner`, `scan_vmcoreinfo`, `scan_kallsyms`, `scan_btf`,
`find_init_task`, `find_page_table_root`, `assess_dump_viability`, and the types
`ArchLike`, `NoteLike`, `InitTaskResult`, `InitTaskCandidate`, `ScanResult`,
`PagingResult`, `PagingFormat` and `DumpViability`.

For these names, the signatures and return types are the contract.

Some parts are deliberately outside the contract, even on public objects:

- `PipelineResult.metadata` is a free-form record of per-step details. Read it for
  logs and reports. Do not parse it as a schema.
- The text of `errors` and `warnings` is prose, and a release can reword it. Two
  prefixes are stable: `"Cancelled by the caller"` and `"Timed out after"`.
- Stage names passed to a `progress` callback depend on the image and the release.
- Log records (logger `pakunoda` and its children) are diagnostics, not API.
  The package attaches a `logging.NullHandler`, so nothing reaches stderr unless
  the application configures logging. See [Library](index.md#logging).
- The keyword overrides `extract_isf` accepts are the fields of
  [`PakunodaConfig`](api/config.md). Those in
  `pakunoda.config.PUBLIC_CONFIG_FIELDS` are meant for callers; the other fields
  are not.
- The text of a `Finding` message and of `ValidationResult.errors` and
  `warnings` is prose. A finding's `check` name and `severity` are stable.

## Versioning

`pakunoda.__version__` is the single source of the package version (`pyproject.toml` reads it). Check it
when you cache profiles, so a new release can invalidate profiles an older one
built:

```python
import json
from pathlib import Path

import pakunoda

cached = json.loads(Path("provenance.json").read_text())  # what your cache recorded
if cached["pakunoda_version"] != pakunoda.__version__:
    ...  # rebuild
```

## Internal modules consumers use today

Some consumers, MemDiver among them, import internal modules directly, some of
them for jobs the public API does not cover yet. The list below records that use,
so that maintainers can change these modules with care. It is not a promise.

!!! warning "Internal, can change without notice"
    Any release can rename, move or remove a name in this table, or change its
    signature. Pin the Pakunoda version if you depend on one. Prefer the public
    API where it covers your case.

The *Public equivalent* column names the public import that does the same job,
where one exists. It is the same object, or a wrapper whose difference the
parentheses state. Switch to it, because the guarantees above cover it.

| Import | Purpose | Public equivalent |
|---|---|---|
| `pakunoda.core.dump_viability.assess_dump_viability` | Judge whether a dump holds real content rather than one repeated page. | `pakunoda.probes.assess_dump_viability` (returns `pakunoda.probes.DumpViability`) |
| `pakunoda.arch.detection.detect_arch_from_banner` | Detect the architecture from a `Linux version` [banner](../reference/glossary.md#banner-linux-banner) string. | `pakunoda.probes.detect_arch` (returns the architecture name, or None) |
| `pakunoda.parsers.btf.parser.BTFParser` | Parse a raw BTF blob into a type table. | `pakunoda.btf.parse_btf` (detects the [byte order](../reference/glossary.md#byte-order) itself) |
| `pakunoda.generators.isf_generator.ISFGenerator` | Turn BTF types and symbols into a Volatility 3 ISF. | `pakunoda.isf.generate_isf` (returns the ISF dict) |
| `pakunoda.recovery.utsname.carve_utsname` | Carve every `struct new_utsname` and name the static one. | None. |
| `pakunoda.config.PakunodaConfig` | The extraction configuration record. | `pakunoda.PakunodaConfig` |
| `pakunoda.recovery.ksymtab.carve_ksymtab` | Carve [`__ksymtab`](../reference/glossary.md#ksymtab) and return its exported symbols, or [decline](../reference/glossary.md#decline-refusal). | None. |
| `pakunoda.recovery.layout.leg.run_layout_legs` | Run the no-BTF [layout-recovery legs](../reference/glossary.md#leg-a-leg-b-leg-c) on [Tier A reads](../reference/glossary.md#tier-a-and-tier-b-reads). | None. `extract_isf(..., layout_leg=True)` runs them. |
| `pakunoda.recovery.layout.reads.image_reads_for` | Build the Tier A reads that the layout legs take, with the [image delta](../reference/glossary.md#image-delta) derived and self-tested. | None. |
| `pakunoda.generators.isf_validator.validate_isf` | Validate an ISF dict for Volatility 3 compatibility. | `pakunoda.isf.validate` (also runs registered checks unless `checks=` says otherwise) |
| `pakunoda.generators.isf_validator.document_plugin_readiness` | Judge an ISF document against each Volatility plugin's contract. | `pakunoda.isf.document_plugin_readiness` |
| `pakunoda.core.pagetable.PagingFormat` | Describe how one architecture spells a page-table descriptor. | `pakunoda.probes.PagingFormat` |
| `pakunoda.recovery.rbtree.walk_rbtree` | Walk a kernel red-black tree and return its node VAs in order. | None. |
| `pakunoda.recovery.xarray.walk_xarray` | Walk a kernel xarray and return its `(index, entry)` leaves. | None. |

MemDiver's tests also import `pakunoda.init_task.InitTaskCandidate` and
`InitTaskResult` (public as `pakunoda.probes.InitTaskCandidate` and
`pakunoda.probes.InitTaskResult`), `pakunoda.recovery.xarray.XaNodeLayout`,
`pakunoda.arch.data_refs.DataRefKind`, `pakunoda.arch.field_access.FieldAccess`
and `SymbolicBase`, and `pakunoda.core.layout_claims.LayoutClaim` and `LayoutTier`.
The last six have no public equivalent.

`pakunoda.isf.validate` differs from `validate_isf` in one default: with
`checks=None` it runs every check registered through `pakunoda.checks`. Pass
`checks=()` for the built-in checks alone.
