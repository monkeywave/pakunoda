# Writing a check

`pakunoda.isf.validate` first runs the built-in checks on an [ISF](../reference/glossary.md#isf)
document. You can add a check for a local requirement, such as a symbol that one of your tools
needs. Each check receives a `CheckContext` and yields `Finding` objects.

To run the same checks with `extract_isf`, see
[Checks during extraction](#checks-during-extraction).

```python
import json
from pathlib import Path

from pakunoda import isf
from pakunoda.checks import Finding, Severity, check, register_check


@check("site.pid-hash")
def pid_hash_present(ctx):
    if "init_pid_ns" not in ctx.symbols:
        yield Finding("site.pid-hash", Severity.ERROR, "init_pid_ns is missing")


register_check(pid_hash_present)

profile = json.loads(Path("symbols/memdump.isf.json").read_text())  # any ISF file
result = isf.validate(profile, check_schema=False, arch="x86_64")
for finding in result.findings:
    print(finding.check, finding.severity.value, finding.message)
```

## What a check sees

`CheckContext` provides the document in `isf`. Its `arch` field contains the architecture name
you passed to `validate`, or `None` if you omitted it. The attributes `symbols`, `user_types`
and `base_types` refer to the corresponding sections of the document. For each symbol with an
integer address, `symbol_addresses` maps the name to that address.

The document must contain all five top-level sections (`metadata`, `base_types`, `user_types`,
`enums` and `symbols`) before your checks can run. If any are missing, `validate` lists each
missing section and stops checking the document.

## Findings

Each `Finding` identifies the check, its `Severity` and a message. An `ERROR` sets
`result.is_valid` to False and adds the message to `result.errors`. A `WARNING` adds it to
`result.warnings`. The `result.findings` list includes all findings, both built-in and custom,
in the order in which the checks reported them.

If a check raises an exception, validation continues. A single `ERROR` finding identifies both
the check and the exception.

## Registering

Use `register_check` to add a check to the process-wide registry and `unregister_check(name)` to
remove it. Pakunoda reserves names beginning with `isf.` for built-in checks. To reuse a
registered name, pass `replace=True`. Otherwise, a duplicate registration raises `ValueError`.

By default, `validate` runs every registered check after the built-in checks (`checks=None`).
Pass a list to select the additional checks for this call without changing the registry. Use
`checks=()` to run only the built-in checks.

```python
isf.validate(profile, checks=[pid_hash_present])  # just this one
isf.validate(profile, checks=())                   # built-ins only
```

## Checks during extraction

Once `extract_isf` has built a profile successfully, it can run the same checks as `validate`.
By default, `checks` is `None` and all registered checks run. A list selects only the specified
checks, while `checks=[]` disables user checks. The context's `arch` field contains the
architecture that Pakunoda identified (`result.measured_arch`).

```python
import pakunoda

result = pakunoda.extract_isf("memdump.lime", checks=[pid_hash_present])
for finding in result.validation_findings:
    print(finding.check, finding.severity.value, finding.message)
```

These checks are advisory. Since they run after the pipeline publishes the profile, their
findings cannot change `success` or `loadability`. The `pakunoda extract` command runs no user
checks, so they cannot affect its exit code.

Pakunoda appends user findings to `result.validation_findings` after the built-in findings. It
prefixes each message with `Validation: ` and adds it to `result.errors` for an `ERROR` or
`result.warnings` for a `WARNING`. Even if a check raises an exception, `extract_isf` returns
normally and records an `ERROR` finding. Failed, timed-out and cancelled runs skip all user
checks.

By the time your checks run, Pakunoda has already assessed loadability. Each check operates on
`context.isf`, a deep copy of `result.isf_json`, so changes to the copy cannot affect the
returned profile.

`result.validation_findings` collects the findings from every validation in the run. It contains
one `Finding` per `Validation: ` line in `result.errors` and `result.warnings`, in the same
order. Since built-in checks use names of the form `isf.*`, you can identify them with
`finding.check.startswith("isf.")`.

You can also implement the `Check` protocol with a class that provides a `name` attribute and a
`run(context)` method. The [API page](api/checks.md) lists the entire module.
