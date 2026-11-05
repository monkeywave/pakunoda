# API stability

Pakunoda's public Python API is small on purpose. Everything else in the package
is internal and can change in any release.

## Public and stable

| Name | What it is |
|---|---|
| `pakunoda.extract_isf` | Runs the full pipeline. See [Library](index.md). |
| `pakunoda.__version__` | The package version string, e.g. `"1.0.9"`. |
| `pakunoda.probes` | The probe module and everything in its `__all__`. See [Probes](probes.md). |
| `pakunoda.PagingResult` | The page-table root record (also `pakunoda.probes.PagingResult`). |
| `pakunoda.PipelineResult` | What `extract_isf` returns: the fields listed on its [API page](api/pipeline-result.md). |
| `pakunoda.StageProgress` | The `progress` callback type, `Callable[[str, float], None]`. |
| `pakunoda.CancelRequested` | The `cancel` predicate type, `Callable[[], bool]`. |

`pakunoda.__all__` is `["CancelRequested", "PagingResult", "PipelineResult",
"StageProgress", "__version__", "extract_isf", "probes"]`. All but
`extract_isf` and `__version__` are imported on first access, so
`import pakunoda` stays cheap.
`pakunoda.probes.__all__` adds `open_dump`, `resolve_arch`, `scan_banners`,
`best_banner`, `scan_vmcoreinfo`, `scan_kallsyms`, `scan_btf`, `find_init_task`,
`find_page_table_root`, `assess_dump_viability`, and the types `ArchLike`,
`NoteLike`, `InitTaskResult`, `InitTaskCandidate`, `ScanResult`, `PagingResult`
and `DumpViability`.

For these names, the signatures and return types are the contract.

Some parts are deliberately left loose, even on public objects:

- `PipelineResult.metadata` is a free-form record of per-step details. Read it for
  logs and reports. Do not parse it as a schema.
- The text of `errors` and `warnings` is prose and may be reworded. Two prefixes
  are stable: `"Cancelled by the caller"` and `"Timed out after"`.
- Stage names passed to a `progress` callback depend on the image and the release.
- Log records (logger `pakunoda` and its children) are diagnostics, not API.
  The package attaches a `logging.NullHandler`, so nothing reaches stderr unless
  the application configures logging. See [Library](index.md#logging).
- The keyword overrides `extract_isf` accepts are the fields of
  [`PakunodaConfig`](api/config.md). The common ones (`arch`,
  `scan_timeout_seconds`, `offline`, `skip_donor`, `skip_btf`, `layout_leg`) are
  meant for callers; the harness-only fields are not.

## Versioning

`pakunoda.__version__` is the single source of the package version (`pyproject.toml` reads it). Check it
when you cache profiles, so a new release can invalidate profiles an older one
built:

```python
import pakunoda

if cached["pakunoda_version"] != pakunoda.__version__:
    ...  # rebuild
```

## Internal modules consumers use today

Some consumers, MemDiver among them, import internal modules directly for jobs the
public API does not cover yet. The list below records that use so changes can be
made with care. It is not a promise.

!!! warning "Internal, may change without notice"
    Every name in this table can be renamed, moved, re-signatured or removed in any
    release. Pin the Pakunoda version if you depend on one, and prefer the public
    API where it covers your case.

The *Public equivalent* column names the public import that is the same object,
where one exists. Switch to it: it is covered by the guarantees above.

| Import | Purpose | Public equivalent |
|---|---|---|
| `pakunoda.core.dump_viability.assess_dump_viability` | Judge whether a dump holds real content rather than one repeated page. | `pakunoda.probes.assess_dump_viability` (returns `pakunoda.probes.DumpViability`) |
| `pakunoda.arch.detection.detect_arch_from_banner` | Detect the architecture from a `Linux version` banner string. | None. `extract_isf` reports the architecture the run resolved as `measured_arch`. |
| `pakunoda.parsers.btf.parser.BTFParser` | Parse a raw BTF blob into a type table. | None. `extract_isf` runs it. |
| `pakunoda.generators.isf_generator.ISFGenerator` | Turn BTF types and symbols into a Volatility 3 ISF. | None. `extract_isf` runs it. |
| `pakunoda.recovery.utsname.carve_utsname` | Carve every `struct new_utsname` and name the static one. | None. |
| `pakunoda.config.PakunodaConfig` | The extraction configuration record. | None as an import; its fields are the `extract_isf` keywords. |
| `pakunoda.recovery.ksymtab.carve_ksymtab` | Carve `__ksymtab` and return its exported symbols, or decline. | None. |
| `pakunoda.recovery.layout.leg.run_layout_legs` | Run the no-BTF layout-recovery legs on image reads. | None. `extract_isf(..., layout_leg=True)` runs them. |
| `pakunoda.recovery.layout.reads.image_reads_for` | Build the image reads the layout legs take, with the delta derived and self-tested. | None. |
| `pakunoda.generators.isf_validator.validate_isf` | Validate an ISF dict for Volatility 3 compatibility. | None as a function; `PipelineResult.loadability.document_valid` and `document_errors` report it for a profile `extract_isf` built. |
| `pakunoda.generators.isf_validator.document_plugin_readiness` | Judge an ISF document against each Volatility plugin's contract. | None. |
| `pakunoda.core.pagetable.PagingFormat` | Describe how one architecture spells a page-table descriptor. | None as an import; `pakunoda.probes.resolve_arch(name).paging_format(...)` returns one, or None when the architecture declines. |
| `pakunoda.recovery.rbtree.walk_rbtree` | Walk a kernel red-black tree and return its node VAs in order. | None. |
| `pakunoda.recovery.xarray.walk_xarray` | Walk a kernel xarray and return its `(index, entry)` leaves. | None. |

MemDiver's tests also import `pakunoda.init_task.InitTaskCandidate` and
`InitTaskResult` (public as `pakunoda.probes.InitTaskCandidate` and
`pakunoda.probes.InitTaskResult`), `pakunoda.recovery.xarray.XaNodeLayout`,
`pakunoda.arch.data_refs.DataRefKind`, `pakunoda.arch.field_access.FieldAccess`
and `SymbolicBase`, and `pakunoda.core.layout_claims.LayoutClaim` and `LayoutTier`.
The last six have no public equivalent.

`PakunodaConfig` is internal as an import, but its fields are the public
`extract_isf` keywords described above.
