"""Volatility 3 standalone plugin for ISF extraction.

Usage:
  vol3 --plugin-dir /path/to/pakunoda/src/pakunoda/volatility3 \\
       -f dump.raw pakunoda.Extract --output profile.isf.json
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pakunoda.pipeline import PipelineResult, Vol3Loadability

logger = logging.getLogger(__name__)

try:
    from volatility3.framework import interfaces, renderers
    from volatility3.framework.configuration import requirements
    HAS_VOLATILITY = True
except ImportError:
    HAS_VOLATILITY = False


#: The single column every non-fatal grid this plugin returns is shaped with.
#:
#: DELIBERATE, not inherited: the honest-reporting change below adds a verdict
#: that a skimmer must not miss, and the obvious way to carry it is a second
#: ``("Status", str)`` column. It is not taken, for three measured reasons.
#: (1) Every other row here -- ``Types: 26``, ``Kernel: 6.14.0`` -- is a fact
#: with no status to report, so a status column would be blank on most rows and
#: the verdict would be *less* prominent, not more. (2) The dump-path failure
#: below already returns a one-column ``("Status", str)`` grid and must keep
#: doing so; widening only the other return would leave one plugin emitting two
#: differently-shaped grids that share a column name meaning different things.
#: (3) The rows are prose, not records: ``Info`` was never a machine-readable
#: contract, and a consumer that wants structure has `PipelineResult.loadability`
#: or the CLI's ``--json`` payload, both of which carry the verdict as data.
#:
#: What replaces the column is ordering plus vocabulary: the verdict is the
#: FIRST row, and it reads "Extraction failed: the profile is not usable" --
#: the CLI's own wording -- so the top line of the output contradicts any
#: skim-reading of the counts beneath it.
_INFO_COLUMN = "Info"


def _blocking_verdict(loadability: Vol3Loadability | None) -> Vol3Loadability | None:
    """The verdict that makes this profile unusable, or ``None`` when none does.

    ``None`` in means "nobody assessed it", and that is deliberately treated as
    usable: absent evidence is not evidence of a defect, and a hand-built
    `PipelineResult` (a test double, a third-party driver) has none of the
    checks behind it. Every leg of `Pipeline` does assess -- see
    `Pipeline._record_validation` -- so a real run never takes that default.

    Mirrors `pakunoda.cli._blocking_verdict` deliberately rather than importing
    it: the CLI module pulls in ``click`` and the whole command tree, which a
    Volatility plugin has no business importing. The two are three lines and
    one decision; when that decision next changes, move it onto
    `Vol3Loadability` and let both front ends read it there.
    """
    if loadability is None or loadability.loadable:
        return None
    return loadability


def _verdict_lines(blocker: Vol3Loadability | None) -> list[str]:
    """The first rows of the report: can Volatility 3 load this thing.

    Placed first because it changes the meaning of every row after it. Before
    this existed the plugin reported ``ISF written to /path``, ``Types: 26``,
    ``Symbols: 108075`` for profiles Volatility refuses to construct a symbol
    table from -- the same lie the CLI was fixed for. The user's standing
    decision on that: "no it is a false/error. Because when it can't be used by
    volatility we don't win anything."

    Wording is taken verbatim from `cli._echo_unusable_profile` and
    `cli._echo_ready_to_use` so the two front ends do not grow two vocabularies
    for one verdict.
    """
    if blocker is None:
        return ["Ready to use with Volatility 3"]
    return ["Extraction failed: the profile is not usable", blocker.reason]


def _write_isf(isf: dict[str, object], output: Path) -> Path:
    """Write the profile to `output` and return where it landed."""
    output.parent.mkdir(parents=True, exist_ok=True)
    with open(output, "w") as f:
        json.dump(isf, f, indent=2, sort_keys=True)
    return output


def _artifact_line(
    isf: dict[str, object], output: str | None, *, usable: bool
) -> str:
    """Write the ISF if asked to, and say what happened to it.

    An unusable profile is still written when ``--output`` names a path. That
    is the CLI's precedent (`cli._write_isf`): an explicit output path is an
    artifact request, and the unusable profile is exactly the artifact the
    with/without-HMM ablation measures type coverage from. Refusing to emit it
    would delete the experiment. What must not happen -- and used to -- is
    writing it and calling that a success, so the line says which one it is.
    """
    if not output:
        if usable:
            return "ISF generated (use --output to save)"
        return "ISF not written; re-run with --output to keep it for inspection"
    path = _write_isf(isf, Path(output))
    if usable:
        return f"ISF written to {path}"
    return f"Written anyway for inspection: {path}"


def _summary_lines(result: PipelineResult) -> list[str]:
    """The counts and the kernel string, for a run that produced a profile."""
    lines = []
    ts = result.type_store
    if ts:
        lines.append(f"Types: {ts.type_count}")
        lines.append(f"Symbols: {ts.symbol_count}")
    if result.kernel_version:
        lines.append(f"Kernel: {result.kernel_version}")
    return lines


def _report_lines(result: PipelineResult, output: str | None) -> list[str]:
    """Every row of the report, in reading order.

    `result.errors` is printed on the emitting branch as well as the failing
    one. It is not empty there by construction: `Pipeline._record_validation`
    appends ISF validation failures to it, and the emitting leg sets
    ``success`` afterwards regardless -- so a schema-invalid profile used to
    reach the user with every recorded error suppressed.
    """
    if not (result.success and result.isf_json):
        return [f"Error: {e}" for e in result.errors]
    blocker = _blocking_verdict(result.loadability)
    lines = _verdict_lines(blocker)
    lines.append(_artifact_line(result.isf_json, output, usable=blocker is None))
    lines.extend(_summary_lines(result))
    lines.extend(f"Error: {e}" for e in result.errors)
    return lines


if HAS_VOLATILITY:

    class Extract(interfaces.plugins.PluginInterface):  # type: ignore[misc]
        """Extract ISF profile from memory dump via BTF + kallsyms."""

        _required_framework_version = (2, 0, 0)

        @classmethod
        def get_requirements(cls) -> list[object]:
            return [
                requirements.TranslationLayerRequirement(
                    name="primary",
                    description="Memory layer to scan",
                ),
                requirements.StringRequirement(
                    name="output",
                    description="Output ISF JSON file path",
                    optional=True,
                    default=None,
                ),
            ]

        def _dump_path(self) -> Path | None:
            """The file behind the configured layer, or ``None`` if unknowable."""
            layer = self.context.layers[self.config["primary"]]
            for dep_name in getattr(layer, "dependencies", []):
                dep = self.context.layers.get(dep_name)
                if dep and hasattr(dep, "location"):
                    return Path(dep.location.replace("file://", ""))
            return None

        def run(self) -> renderers.TreeGrid:
            from pakunoda.config import PakunodaConfig
            from pakunoda.pipeline import Pipeline

            dump_path = self._dump_path()
            if dump_path is None:
                return renderers.TreeGrid(
                    [("Status", str)],
                    [(0, ("Error: could not determine dump path",))],
                )

            pipeline = Pipeline()
            result = pipeline.run(dump_path, PakunodaConfig())

            lines = _report_lines(result, self.config.get("output"))
            return renderers.TreeGrid(
                [(_INFO_COLUMN, str)],
                [(0, (line,)) for line in lines],
            )
