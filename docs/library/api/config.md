# `PakunodaConfig`

`PakunodaConfig` is the extraction configuration, exported as
`pakunoda.PakunodaConfig`. Every keyword that [`extract_isf`](pakunoda.md) does not
name is a field override. `extract_isf` raises `TypeError` for an unknown keyword.
To reuse one configuration across runs, build it once. Then pass it as `config=`.
Keywords still override its fields.

```python
import pakunoda

pakunoda.extract_isf("memdump.lime", offline=True, skip_donor=True)

config = pakunoda.PakunodaConfig(offline=True, skip_donor=True)
pakunoda.extract_isf("memdump.lime", config=config, timeout_s=600)
```

With `config=`, `arch="auto"` keeps `config.arch`. A named `arch` that
differs from a named `config.arch` raises `ValueError`, as does a `timeout_s` that
differs from `config.scan_timeout_seconds`.

## Fields for callers

`pakunoda.config.PUBLIC_CONFIG_FIELDS` holds these names as a `frozenset`.

| Field | Default | Effect |
|---|---|---|
| `arch` | `"auto"` | Architecture name, or `"auto"` to detect it from the image. Also the `arch` argument of `extract_isf`. |
| `scan_timeout_seconds` | `None` | Wall-clock limit for the run. Same setting as `timeout_s`. |
| `offline` | `False` | Never reach the network. The [donor](../../reference/glossary.md#donor) leg still uses profiles already on disk. |
| `skip_donor` | `False` | Do not try the donor leg at all. |
| `skip_btf` | `False` | Skip the [BTF](../../reference/glossary.md#btf) scan and force the no-BTF path. |
| `layout_leg` | `True` | Run the no-BTF layout-recovery leg before any donor. |
| `allow_unvalidated_profile` | `False` | Keep a fallback profile even when it contradicts the image's own [`init_task`](../../reference/glossary.md#init-task). |
| `skip_viability_check` | `False` | Skip the pre-flight that rejects images whose pages are all identical. |
| `output_indent` | `2` | JSON indentation the CLI writes the file with; `isf_json` is a `dict` either way. |

The remaining fields (scanner limits, `verify_data_symbol_recovery`,
`force_recovery_tiers`, `kallsyms_regime`, `research_algorithms`) exist for the
evaluation harness and the `--research` and `--force-recovery` CLI options. The
[CLI reference](../../usage/cli-reference.md) describes the options that set them.

::: pakunoda.config.PakunodaConfig
    options:
      show_root_heading: true
      heading_level: 2
      members: false
