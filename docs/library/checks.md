# Writing a check

`pakunoda.isf.validate` runs Pakunoda's built-in checks on an
[ISF](../reference/glossary.md#isf) document, then yours. A check is a function that
receives a `CheckContext` and yields `Finding`s. Use one to test profiles against a
site rule that the built-ins do not cover. An example is a symbol that your own tools
need. `extract_isf` can run the same checks during an
extraction; see [Checks during extraction](#checks-during-extraction).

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

`CheckContext` carries the document as `isf` and the architecture name you passed
to `validate` as `arch` (`None` when you passed none). `symbols`, `user_types`
and `base_types` are the document's sections, and `symbol_addresses` maps each
symbol with an integer address to that address.

A check runs only when the document has every required top-level section:
`metadata`, `base_types`, `user_types`, `enums` and `symbols`. When one is
missing, `validate` reports each missing section and runs no further check.

## Findings

A `Finding` names its check, a `Severity` and a message. An `ERROR` makes
`result.is_valid` False and adds the message to `result.errors`; a `WARNING`
adds it to `result.warnings`. Every finding, built-in or yours, is also in
`result.findings`, in the order the checks reported them.

A check that raises does not stop validation. It becomes one `ERROR` finding
that names the check and the exception.

## Registering

`register_check` adds a check to a process-wide registry, and
`unregister_check(name)` removes it. Names starting with `isf.` are reserved for
the built-in checks, and registering a name twice raises `ValueError` unless you
pass `replace=True`.

`validate` with `checks=None`, the default, runs every registered check after the
built-ins. Pass a list to run exactly those checks without changing the registry,
or `checks=()` to run the built-ins alone:

```python
isf.validate(profile, checks=[pid_hash_present])  # just this one
isf.validate(profile, checks=())                   # built-ins only
```

## Checks during extraction

`extract_isf` runs checks too, over the profile of a successful run. Its
`checks` argument works like `validate`'s: `None`, the default, runs the
registered checks, a list runs exactly those, and `checks=[]` runs none. The
context's `arch` is the architecture the run resolved (`result.measured_arch`).

```python
import pakunoda

result = pakunoda.extract_isf("memdump.lime", checks=[pid_hash_present])
for finding in result.validation_findings:
    print(finding.check, finding.severity.value, finding.message)
```

These checks are advisory. They run after the pipeline has published the
profile, so they never change `success` or `loadability`. The `pakunoda extract`
command runs no user checks, so its exit code never depends on them.

Pakunoda adds each finding to `result.validation_findings`, after the built-in
validation's findings. It adds the message, prefixed `Validation: `, to
`result.errors` (an `ERROR`) or `result.warnings` (a `WARNING`). A check that
raises becomes an `ERROR` finding, and `extract_isf` still returns normally. A
run that fails, times out or is cancelled runs no user checks.

Checks receive a copy of the profile: `context.isf` is a deep copy of
`result.isf_json`. A check that modifies it cannot change the profile that
`extract_isf` returns. Pakunoda judged that profile's loadability before any check ran.

`result.validation_findings` holds exactly one `Finding` per `Validation: `
line in `result.errors` and `result.warnings`, in the same order. It accumulates
the findings of every validation that the run performed. Built-in checks are
named `isf.*`, so `finding.check.startswith("isf.")` separates them from your
advisory ones.

A class with a `name` attribute and a `run(context)` method works too: anything
that satisfies the `Check` protocol. The [API page](api/checks.md) lists the
whole module.
