# `PakunodaConfig`

The package exports the extraction settings as `pakunoda.PakunodaConfig`. To reuse the same
settings across runs, create a `PakunodaConfig` once and pass it to [`extract_isf`](pakunoda.md)
with `config=`.

Additional keyword arguments override the corresponding fields. If a keyword matches neither a
named argument of `extract_isf` nor a configuration field, the function raises `TypeError`.

```python
import pakunoda

pakunoda.extract_isf("memdump.lime", offline=True, skip_donor=True)

config = pakunoda.PakunodaConfig(offline=True, skip_donor=True)
pakunoda.extract_isf("memdump.lime", config=config, timeout_s=600)
```

When you pass `config=`, `arch="auto"` retains `config.arch`. If `arch` and `config.arch`
explicitly name different architectures, the call raises `ValueError`. The same applies if you
specify conflicting values for `timeout_s` and `config.scan_timeout_seconds`.

## Fields for callers

`pakunoda.config.PUBLIC_CONFIG_FIELDS` lists the following field names in a `frozenset`.

| Field | Default | Effect |
|---|---|---|
| `arch` | `"auto"` | Specify the architecture or use `"auto"` to detect it from the image. This corresponds to the `arch` argument of `extract_isf`. |
| `scan_timeout_seconds` | `None` | Set the wall-clock time limit for the run. This is the same setting as `timeout_s`. |
| `offline` | `False` | Disable network access. The [donor](../../reference/glossary.md#donor) leg can still use local profiles. |
| `skip_donor` | `False` | Skip donor selection entirely. |
| `skip_btf` | `False` | Skip the [BTF](../../reference/glossary.md#btf) scan and force the no-BTF path. |
| `layout_leg` | `True` | Attempt layout recovery on kernels without BTF before trying a donor. |
| `allow_unvalidated_profile` | `False` | Keep a fallback profile even when it contradicts the image's own [`init_task`](../../reference/glossary.md#init-task). |
| `skip_viability_check` | `False` | Skip the initial check that rejects images in which all pages are identical. |
| `output_indent` | `2` | Set the JSON indentation for files written by the CLI. The value of `isf_json` remains a `dict`. |

The evaluation harness and the CLI options `--research` and `--force-recovery` use the remaining
fields (scanner limits, `verify_data_symbol_recovery`, `force_recovery_tiers`, `kallsyms_regime`
and `research_algorithms`). See the [CLI reference](../../usage/cli-reference.md) for the
corresponding options.

::: pakunoda.config.PakunodaConfig
    options:
      show_root_heading: true
      heading_level: 2
      members: false
