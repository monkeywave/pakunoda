# `PakunodaConfig`

The extraction configuration. You do not build one yourself: every keyword that
[`extract_isf`](pakunoda.md) does not name is passed to `PakunodaConfig` as a
field override. An unknown keyword raises `TypeError`.

```python
pakunoda.extract_isf("memdump.lime", offline=True, skip_donor=True)
```

## Fields for callers

| Field | Default | Effect |
|---|---|---|
| `arch` | `"auto"` | Architecture name, or `"auto"` to read it from the banner. Also the `arch` argument of `extract_isf`. |
| `scan_timeout_seconds` | `None` | Wall-clock limit for the run. Same setting as `timeout_s`. |
| `offline` | `False` | Never reach the network. The donor leg still uses profiles already on disk. |
| `skip_donor` | `False` | Do not try the donor leg at all. |
| `skip_btf` | `False` | Skip the BTF scan and force the no-BTF path. |
| `layout_leg` | `True` | Run the no-BTF layout-recovery leg before any donor. |
| `allow_unvalidated_profile` | `False` | Keep a fallback profile even when it contradicts the image's own `init_task`. |
| `skip_viability_check` | `False` | Skip the pre-flight that rejects images with no real content. |
| `output_compress`, `output_indent` | `False`, `2` | Used by the CLI when it writes the file; `isf_json` is a `dict` either way. |

The remaining fields (scanner limits, `verify_data_symbol_recovery`,
`force_recovery_tiers`, `kallsyms_regime`, `research_algorithms`) exist for the
evaluation harness and the `--research` and `--force-recovery` CLI options. The
[CLI reference](../../usage/cli-reference.md) describes the options that set them.

::: pakunoda.config.PakunodaConfig
    options:
      show_root_heading: true
      heading_level: 2
      members: false
