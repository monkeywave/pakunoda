# API stability

Pakunoda deliberately limits its public Python API to the names listed below. All other parts of
the package are internal and may change with any release.

## Public and stable

| Name | What it is |
|---|---|
| `pakunoda.extract_isf` | Runs the full pipeline. See [Library](index.md). |
| `pakunoda.__version__` | The package version string, e.g. `"1.1.0"`. |
| `pakunoda.probes` | The probe module and all names in its `__all__` list. See [Probes](probes.md). |
| `pakunoda.btf` | Functions and types for reading and parsing [BTF](../reference/glossary.md#btf) blobs (`parse_btf`, `read_btf_blob` and `BTFTypeTable`). See [its API page](api/btf.md). |
| `pakunoda.isf` | Functions for generating and assessing [ISF](../reference/glossary.md#isf) documents (`generate_isf`, `validate`, `document_plugin_readiness` and `readiness_summary`) and their result types. See [its API page](api/isf.md). |
| `pakunoda.checks` | Interfaces for adding validation checks. See [Writing a check](checks.md). |
| `pakunoda.errors` | The exception hierarchy, including every class in the module's `__all__` list. See [its API page](api/errors.md). |
| `pakunoda.PakunodaConfig` | The extraction configuration. Its public fields are listed in `PUBLIC_CONFIG_FIELDS`. See [its API page](api/config.md). |
| `pakunoda.PagingResult` | The page-table root record (also `pakunoda.probes.PagingResult`). |
| `pakunoda.PipelineResult` | The result returned by `extract_isf`. Its [API page](api/pipeline-result.md) lists the public fields. |
| `pakunoda.StageProgress` | The `progress` callback type, `Callable[[str, float], None]`. |
| `pakunoda.CancelRequested` | The `cancel` predicate type, `Callable[[], bool]`. |

`pakunoda.__all__` is `["CancelRequested", "PagingResult", "PakunodaConfig",
"PipelineResult", "StageProgress", "__version__", "btf", "checks", "errors",
"extract_isf", "isf", "probes"]`.
To keep `import pakunoda` fast, the package loads each name on first access except for
`extract_isf` and `__version__`.

The list in `pakunoda.probes.__all__` also includes `open_dump`, `resolve_arch`, `detect_arch`,
`scan_banners`, `best_banner`, `scan_vmcoreinfo`, `scan_kallsyms`, `scan_btf`, `find_init_task`,
`find_page_table_root`, `assess_dump_viability`, and the types `ArchLike`, `NoteLike`,
`InitTaskResult`, `InitTaskCandidate`, `ScanResult`, `PagingResult`, `PagingFormat` and
`DumpViability`.

The public contract covers the signatures and return types of these names.

Even on public objects, some details may change between releases.

- Use `PipelineResult.metadata` for logs and reports. The format of the information recorded at
  each step can change, so do not rely on a fixed schema.
- The wording in `errors` and `warnings` may change. The prefixes `"Cancelled by the caller"`
  and `"Timed out after"` are stable.
- Stage names passed to a `progress` callback depend on the image and the release.
- The `pakunoda` logger and its children provide diagnostic information outside the API
  contract. Since the package attaches a `logging.NullHandler`, no log messages appear on stderr
  unless the application configures logging. See [Library](index.md#logging).
- `extract_isf` accepts [`PakunodaConfig`](api/config.md) fields as keyword overrides. Only the
  fields listed in `pakunoda.config.PUBLIC_CONFIG_FIELDS` are public.
- The text of a `Finding` message and the messages in `ValidationResult.errors` and `warnings`
  may change. A finding's `check` name and `severity` are stable.

## Versioning

`pyproject.toml` reads the package version from `pakunoda.__version__`. Record this value when
you cache a profile. After an upgrade, you can then identify and invalidate profiles built with
an earlier release.

```python
import json
from pathlib import Path

import pakunoda

cached = json.loads(Path("provenance.json").read_text())  # what your cache recorded
if cached["pakunoda_version"] != pakunoda.__version__:
    ...  # rebuild
```

## Internal modules consumers use today

Some applications, including MemDiver, import internal modules directly. In some cases, the
public API does not yet provide the required functionality. The table documents these
dependencies so maintainers can consider them when changing the modules. It provides no
stability guarantee.

!!! warning "Internal, can change without notice"
    Any release can rename, move or remove an entry in this table or change its signature. If
    you depend on one of these interfaces, pin the Pakunoda version. Use the public API whenever
    it meets your requirements.

Where a public import exists, the *Public equivalent* column lists it. The import exposes the
same object or a wrapper with the differences given in parentheses. Use this public interface to
benefit from the guarantees described above.

| Import | Purpose | Public equivalent |
|---|---|---|
| `pakunoda.core.dump_viability.assess_dump_viability` | Check whether the image contains anything besides a single repeated page. | `pakunoda.probes.assess_dump_viability` (returns `pakunoda.probes.DumpViability`) |
| `pakunoda.arch.detection.detect_arch_from_banner` | Detect the architecture from a `Linux version` [banner](../reference/glossary.md#banner-linux-banner) string. | `pakunoda.probes.detect_arch` (returns the architecture name, or None) |
| `pakunoda.parsers.btf.parser.BTFParser` | Parse a raw BTF blob into a type table. | `pakunoda.btf.parse_btf` (detects the [byte order](../reference/glossary.md#byte-order) itself) |
| `pakunoda.generators.isf_generator.ISFGenerator` | Turn BTF types and symbols into a Volatility 3 ISF. | `pakunoda.isf.generate_isf` (returns the ISF dict) |
| `pakunoda.recovery.utsname.carve_utsname` | Carve all instances of `struct new_utsname` and identify the static instance. | None. |
| `pakunoda.config.PakunodaConfig` | The extraction configuration record. | `pakunoda.PakunodaConfig` |
| `pakunoda.recovery.ksymtab.carve_ksymtab` | Carve [`__ksymtab`](../reference/glossary.md#ksymtab) and return its exported symbols, or [decline](../reference/glossary.md#decline-refusal). | None. |
| `pakunoda.recovery.layout.leg.run_layout_legs` | Run the no-BTF [layout-recovery legs](../reference/glossary.md#leg-a-leg-b-leg-c) on [Tier A reads](../reference/glossary.md#tier-a-and-tier-b-reads). | None. `extract_isf(..., layout_leg=True)` runs them. |
| `pakunoda.recovery.layout.reads.image_reads_for` | Prepare Tier A reads for the layout legs after deriving the [image delta](../reference/glossary.md#image-delta) and testing it. | None. |
| `pakunoda.generators.isf_validator.validate_isf` | Validate an ISF dict for Volatility 3 compatibility. | `pakunoda.isf.validate` (also runs registered checks unless `checks=` says otherwise) |
| `pakunoda.generators.isf_validator.document_plugin_readiness` | Check whether the ISF meets the requirements of each Volatility plugin. | `pakunoda.isf.document_plugin_readiness` |
| `pakunoda.core.pagetable.PagingFormat` | Describe the format of a page-table descriptor for a specific architecture. | `pakunoda.probes.PagingFormat` |
| `pakunoda.recovery.rbtree.walk_rbtree` | Walk a kernel red-black tree and return its node VAs in order. | None. |
| `pakunoda.recovery.xarray.walk_xarray` | Walk a kernel xarray and return its `(index, entry)` leaves. | None. |

MemDiver's tests import `pakunoda.init_task.InitTaskCandidate` and `InitTaskResult`. Both types
are public as `pakunoda.probes.InitTaskCandidate` and `pakunoda.probes.InitTaskResult`.

Six other imports have no public equivalent. These are `pakunoda.recovery.xarray.XaNodeLayout`,
`pakunoda.arch.data_refs.DataRefKind`, `pakunoda.arch.field_access.FieldAccess` and
`SymbolicBase`, and `pakunoda.core.layout_claims.LayoutClaim` and `LayoutTier`.

One default differs between `pakunoda.isf.validate` and `validate_isf`. With `checks=None`, the
public function runs all checks registered through `pakunoda.checks`. Pass `checks=()` to run
only the built-in checks.
