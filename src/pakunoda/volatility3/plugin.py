"""Volatility 3 standalone plugin for ISF extraction.

Usage:
  vol3 --plugin-dir /path/to/pakunoda/src/pakunoda/volatility3 \\
       -f dump.lime plugin.Extract --output profile.isf.json

Volatility names a plugin after its module file, so this one lists as
``plugin.Extract``. A headerless raw image goes in with
``--single-location "file:///path/to/dump.raw"`` instead of ``-f``.

Every switch `pakunoda extract` exposes is exposed here under the same flag
name -- ``--arch``, ``--no-btf``, ``--research``, ``--allow-unvalidated-profile``,
``--skip-viability-check`` -- so a user who knows one front end knows the other.
See `_BOOLEAN_FLAGS` and `_pakunoda_config` for the mapping, and for what is
deliberately absent from it.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any

from pakunoda.config import PakunodaConfig

# Imported at module scope, unlike `pakunoda.pipeline` below: both are cheap and
# need no Volatility, so this module stays importable and testable without it.
from pakunoda.pipeline_stages.result import blocking_verdict as _blocking_verdict
from pakunoda.volatility3._location import dump_path_from_location

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pakunoda.pipeline import PipelineResult, Vol3Loadability

logger = logging.getLogger(__name__)

try:
    from volatility3.framework import interfaces, renderers
    from volatility3.framework.configuration import requirements

    HAS_VOLATILITY = True
except ImportError:
    HAS_VOLATILITY = False


#: The single column every grid for a pipeline run is shaped with.
#:
#: The usability verdict is carried by ordering, not by a second status column:
#: it is the first row, in the CLI's wording, so it frames the counts beneath
#: it. Most rows are facts with no status, and a consumer wanting structure has
#: `PipelineResult.loadability` or the CLI's ``--json`` payload.
_INFO_COLUMN = "Info"

#: The column of the grid returned when the extraction never *started*: no
#: local dump behind the layer, or plugin options that do not parse. Distinct
#: from `_INFO_COLUMN` because there was no run to report on; both grids are
#: one column wide, so nothing downstream branches on width.
_STATUS_COLUMN = "Status"

#: Opening phrase of both failure reports, shared because it is one verdict
#: with two causes: no profile at all (`_failure_lines`) and a profile
#: Volatility cannot load (`_verdict_lines`). Taken from
#: `cli._echo_extraction_failure`, which prints "Extraction failed:" above the
#: same error-then-warning list.
_EXTRACTION_FAILED = "Extraction failed"

#: The row that explains a failed run that recorded neither an error nor a
#: warning, so the user is pointed at the scan log rather than left with a
#: bare "Extraction failed".
_NO_RECORDED_REASON = "No reason was recorded; re-run 'pakunoda extract -v <dump>' for the scan log"

#: The configuration a `pakunoda extract` run with no options gets, and the
#: single source of every requirement default below, so none can drift from the
#: dataclass field it feeds.
_CONFIG_DEFAULTS = PakunodaConfig()


@dataclass(frozen=True)
class _BooleanFlag:
    """One on/off switch this plugin forwards into `PakunodaConfig`."""

    #: Volatility requirement name. Volatility's argparse bridge renders it as
    #: ``"--" + name.replace("_", "-")``, so this is the user-visible flag.
    name: str
    #: The `PakunodaConfig` field it sets -- not always the flag's own name:
    #: `skip_btf` is spelled ``--no-btf``, as on the CLI.
    field: str
    description: str


#: The boolean switches `pakunoda extract` exposes, in its own words.
#:
#: Deliberately absent: ``verify_data_symbol_recovery`` (an experiment-harness
#: switch the CLI does not expose either), the sizing and limit fields (tuning
#: constants), and ``scan_timeout_seconds`` -- the CLI's ``--timeout`` takes a
#: number, and a deadline is better set by the host application than by a
#: plugin option.
_BOOLEAN_FLAGS: tuple[_BooleanFlag, ...] = (
    _BooleanFlag(
        name="no_btf",
        field="skip_btf",
        description=(
            "Skip BTF scanning and use profile selection fallback. "
            "For testing the no-BTF path or for pre-5.2 kernels."
        ),
    ),
    _BooleanFlag(
        name="allow_unvalidated_profile",
        field="allow_unvalidated_profile",
        description=(
            "Keep a fallback profile even when it contradicts the dump's own "
            "init_task. Offsets from such a profile are unreliable; use only to "
            "inspect a near-miss match."
        ),
    ),
    _BooleanFlag(
        name="no_donor",
        field="skip_donor",
        description=(
            "Do not consider a donor profile: no index lookup, no cache probe, no "
            "selection. The kallsyms scan still runs and still feeds structural "
            "recovery. Use on an air-gapped host, for a run that must not depend "
            "on the local cache, or to tell a donor's answer from a structural one."
        ),
    ),
    _BooleanFlag(
        name="offline",
        field="offline",
        description=(
            "Never reach the network. Donor selection still runs against whatever "
            "is already on disk; only fetching a profile that is missing is "
            "refused."
        ),
    ),
    _BooleanFlag(
        name="skip_viability_check",
        field="skip_viability_check",
        description=(
            "Skip the pre-flight that rejects dumps whose pages are all identical "
            "(a failed acquisition). Use to force a scan of such a capture."
        ),
    ),
)


def _flag_value(config: Any, name: str, default: bool) -> bool:
    """Read one boolean requirement, distinguishing "unset" from "off".

    Volatility hands back ``None`` for an option nobody supplied (or never
    registered); that means "no opinion" and yields *default*, so a field
    whose default is ``True`` is never silently switched off here.
    """
    value = config.get(name)
    return default if value is None else bool(value)


def _research_algorithms(spec: Sequence[str] | str | None) -> frozenset[str]:
    """Resolve ``--research`` tokens into the set of enabled algorithm names.

    An absent or empty spec enables nothing. That cannot be passed through:
    `research.registry.resolve_research_spec` reads an empty spec as "enable
    everything", and Volatility's `ListRequirement` yields ``[]`` for an
    absent list. A bare string (from a config file or API caller) or a list
    (from the command line) is comma-joined and handed to that same spec
    parser, so groups and ``-name`` exclusions behave as on the CLI.
    """
    if spec is None:
        return frozenset()
    tokens = [spec] if isinstance(spec, str) else list(spec)
    joined = ",".join(token.strip() for token in tokens if token.strip())
    if not joined:
        return frozenset()

    from pakunoda.research.registry import resolve_research_spec

    try:
        return resolve_research_spec(joined)
    except ValueError as exc:
        # Name the option so the user knows which flag to fix.
        raise ValueError(f"invalid --research value {joined!r}: {exc}") from exc


def _pakunoda_config(config: Any) -> PakunodaConfig:
    """Build the run's `PakunodaConfig` from the plugin's parsed requirements.

    Built with `dataclasses.replace` over `_CONFIG_DEFAULTS`, so every field
    this plugin does not expose keeps its library default.

    Raises:
        ValueError: if ``--research`` names an algorithm or group that does not
            exist. `run()` turns that into a status row rather than a traceback.
    """
    # `Any`, not `object`: mypy checks the `**` expansion against each field's
    # own type, and the values here are genuinely heterogeneous.
    overrides: dict[str, Any] = {
        flag.field: _flag_value(config, flag.name, getattr(_CONFIG_DEFAULTS, flag.field))
        for flag in _BOOLEAN_FLAGS
    }
    overrides["arch"] = str(config.get("arch") or _CONFIG_DEFAULTS.arch)
    overrides["research_algorithms"] = _research_algorithms(config.get("research"))
    return replace(_CONFIG_DEFAULTS, **overrides)


def _verdict_lines(blocker: Vol3Loadability | None) -> list[str]:
    """The first rows of the report: can Volatility 3 load this thing.

    Placed first because it changes the meaning of every row after it: a
    profile Volatility cannot load is a failure, however many types it has.
    Wording follows `cli._echo_unusable_profile` and `cli._echo_ready_to_use`.
    """
    if blocker is None:
        return ["Ready to use with Volatility 3"]
    return [f"{_EXTRACTION_FAILED}: the profile is not usable", blocker.reason]


def _write_isf(isf: dict[str, object], output: Path) -> Path:
    """Write the profile to `output` and return where it landed."""
    output.parent.mkdir(parents=True, exist_ok=True)
    with open(output, "w") as f:
        json.dump(isf, f, indent=2, sort_keys=True)
    return output


def _artifact_line(isf: dict[str, object], output: str | None, *, usable: bool) -> str:
    """Write the ISF if asked to, and say what happened to it.

    An unusable profile is still written when ``--output`` names a path, as
    the CLI does (`cli._write_isf`): an explicit path is an artifact request.
    The line says whether the written file is usable.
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


def _diagnostic_lines(result: PipelineResult) -> list[str]:
    """The recorded errors, then the recorded warnings.

    Same order as `cli._echo_extract_summary` and `cli._echo_extraction_failure`.
    """
    return [f"Error: {e}" for e in result.errors] + [f"Warning: {w}" for w in result.warnings]


def _failure_lines(result: PipelineResult) -> list[str]:
    """The rows for a run that produced no profile at all.

    The header row keeps the grid non-empty even when `Pipeline` failed
    without recording a reason; see `_NO_RECORDED_REASON`.
    """
    lines = [_EXTRACTION_FAILED]
    lines.extend(_diagnostic_lines(result))
    if len(lines) == 1:
        lines.append(_NO_RECORDED_REASON)
    return lines


def _report_lines(result: PipelineResult, output: str | None) -> list[str]:
    """Every row of the report, in reading order.

    Never empty: the failing branch opens with `_EXTRACTION_FAILED` and the
    emitting one with a `_verdict_lines` verdict (Volatility renders an empty
    row list as an empty table). `result.errors` is printed on the emitting
    branch too, because `emit._record_validation` records ISF validation
    failures there on a run that still succeeds.
    """
    if not (result.success and result.isf_json):
        return _failure_lines(result)
    blocker = _blocking_verdict(result.loadability)
    lines = _verdict_lines(blocker)
    lines.append(_artifact_line(result.isf_json, output, usable=blocker is None))
    lines.extend(_summary_lines(result))
    lines.extend(_diagnostic_lines(result))
    return lines


if HAS_VOLATILITY:

    class Extract(interfaces.plugins.PluginInterface):  # type: ignore[misc]
        """Extract ISF profile from memory dump via BTF + kallsyms."""

        _required_framework_version = (2, 0, 0)

        @classmethod
        def get_requirements(cls) -> list[object]:
            """The plugin's options: the layer, an output path, and the CLI's own.

            The rest mirror `pakunoda extract` flags, defaulted from
            `_CONFIG_DEFAULTS`; verbosity, ``--json`` and ``--research-list``
            are left to Volatility and the CLI.
            """
            return [
                *cls._layer_and_output_requirements(),
                cls._arch_requirement(),
                cls._research_requirement(),
                *cls._boolean_requirements(),
            ]

        @staticmethod
        def _layer_and_output_requirements() -> list[object]:
            """The layer to scan and where to write the ISF."""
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

        @staticmethod
        def _arch_requirement() -> object:
            """``--arch``, offering every registered architecture."""
            # Imported here rather than at module scope: the arch registry
            # instantiates every supported `ArchDefinition`, and only the
            # requirement listing needs them.
            from pakunoda.arch.registry import list_archs

            return requirements.ChoiceRequirement(
                # Read from the registry, never hardcoded: a new
                # `ArchDefinition` becomes selectable here the moment it is
                # registered, exactly as it does for `pakunoda extract`.
                choices=["auto"] + list_archs(),
                name="arch",
                description="Target architecture (default: auto)",
                optional=True,
                default=_CONFIG_DEFAULTS.arch,
            )

        @staticmethod
        def _research_requirement() -> object:
            """``--research``, the research algorithms to enable."""
            return requirements.ListRequirement(
                element_type=str,
                name="research",
                description=(
                    "Enable research algorithms, by name or group "
                    "(e.g. 'structural', 'pointer_oracle constellation', "
                    "'all,-constellation'). Pass 'all' to enable everything."
                ),
                optional=True,
                # `PakunodaConfig.research_algorithms` defaults to an empty
                # frozenset, which argparse cannot carry; `None` is how an
                # absent list arrives, and `_research_algorithms` maps both
                # it and `[]` back to that empty frozenset.
                default=None,
            )

        @staticmethod
        def _boolean_requirements() -> list[object]:
            """One optional boolean per `_BOOLEAN_FLAGS` entry, defaulted from the config."""
            return [
                requirements.BooleanRequirement(
                    name=flag.name,
                    description=flag.description,
                    optional=True,
                    default=getattr(_CONFIG_DEFAULTS, flag.field),
                )
                for flag in _BOOLEAN_FLAGS
            ]

        def _dump_path(self) -> Path | None:
            """The file behind the configured layer, or ``None`` if unknowable.

            Depth-first from the primary layer, so the dump file precedes swap
            or ``.vmsn`` layers; a location naming no local file is skipped.
            """
            for layer in self._layers_top_down(self.config["primary"]):
                if not hasattr(layer, "location"):
                    continue
                # A percent-encoded `file://` URI; see `_location`.
                dump_path = dump_path_from_location(layer.location)
                if dump_path is not None:
                    return dump_path
            return None

        def _layers_top_down(self, top: str) -> list[Any]:
            """*top* and every layer beneath it, depth-first, each once.

            A name the context does not hold is skipped.
            """
            ordered: list[Any] = []
            seen: set[str] = set()
            pending = [top]
            while pending:
                name = pending.pop()
                layer = self.context.layers.get(name)
                if name in seen or layer is None:
                    continue
                seen.add(name)
                ordered.append(layer)
                pending.extend(reversed(list(getattr(layer, "dependencies", []))))
            return ordered

        @staticmethod
        def _status_grid(message: str) -> renderers.TreeGrid:
            """The one-row grid for a run that never started. See `_STATUS_COLUMN`."""
            return renderers.TreeGrid([(_STATUS_COLUMN, str)], [(0, (message,))])

        def run(self) -> renderers.TreeGrid:
            dump_path = self._dump_path()
            if dump_path is None:
                return self._status_grid("Error: could not determine dump path")

            try:
                config = _pakunoda_config(self.config)
            except ValueError as exc:
                # A mistyped option is reported in the grid, not as a traceback.
                return self._status_grid(f"Error: {exc}")

            return self._extraction_grid(dump_path, config)

        def _extraction_grid(self, dump_path: Path, config: PakunodaConfig) -> renderers.TreeGrid:
            """Run the pipeline and render its report, one row per line."""
            from pakunoda.pipeline import Pipeline

            pipeline = Pipeline()
            result = pipeline.run(dump_path, config)

            lines = _report_lines(result, self.config.get("output"))
            return renderers.TreeGrid(
                [(_INFO_COLUMN, str)],
                [(0, (line,)) for line in lines],
            )
