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

# Both imported at module scope, unlike `pakunoda.pipeline` below. `_location`
# pulls in nothing but `logging`, `pathlib` and `urllib`; `pakunoda.config` is a
# single frozen dataclass over the standard library. Neither costs a Volatility
# run that never reaches `run()` anything measurable, and neither needs
# Volatility to be installed -- so both stay importable, and testable, on a
# machine that does not have it.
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

#: The column of the grid returned when the extraction never *started*: no
#: local dump behind the layer, or plugin options that do not parse. Kept
#: distinct from `_INFO_COLUMN` by meaning, not by accident -- an ``Info`` grid
#: reports on a pipeline run, and on these paths there was no run to report on.
#: Both grids stay one column wide, so nothing downstream has to branch on
#: width to read the text.
_STATUS_COLUMN = "Status"

#: Opening phrase of both failure reports, shared because it is one verdict
#: with two causes: no profile at all (`_failure_lines`) and a profile
#: Volatility cannot load (`_verdict_lines`). Taken from
#: `cli._echo_extraction_failure`, which prints "Extraction failed:" above the
#: same error-then-warning list.
_EXTRACTION_FAILED = "Extraction failed"

#: The row that keeps the grid non-empty when the pipeline failed and recorded
#: neither an error nor a warning to explain itself.
#:
#: That combination is reachable, and it used to render as a table with zero
#: rows: `_report_lines` returned ``[f"Error: {e}" for e in result.errors]``,
#: which is ``[]`` for an empty `PipelineResult.errors`, and Volatility prints
#: an empty table for an empty row list. The user could then not tell "the
#: extraction failed" from "it worked and had nothing to say" -- the two
#: outcomes that matter most to separate. The header row above answers the
#: first question and this one answers the obvious follow-up.
_NO_RECORDED_REASON = "No reason was recorded; re-run 'pakunoda extract -v <dump>' for the scan log"

#: The configuration a `pakunoda extract` run with no options gets, and the
#: single source of every default below. Read rather than repeated so a
#: requirement's default cannot drift from the dataclass field it feeds, and
#: `_pakunoda_config` builds on top of it with `dataclasses.replace` so every
#: field this plugin does *not* expose keeps its library default structurally,
#: rather than by anyone remembering to pass it on.
_CONFIG_DEFAULTS = PakunodaConfig()


@dataclass(frozen=True)
class _BooleanFlag:
    """One on/off switch this plugin forwards into `PakunodaConfig`."""

    #: Volatility requirement name. Volatility's argparse bridge renders it as
    #: ``"--" + name.replace("_", "-")``, so this is the user-visible flag.
    name: str
    #: The `PakunodaConfig` field it sets -- not always the flag's own name.
    #: `skip_btf` is spelled ``--no-btf`` on the CLI, and the CLI's spelling
    #: wins here: a user should not have to learn two names for one switch just
    #: because they moved from `pakunoda extract` to `vol.py plugin.Extract`.
    field: str
    description: str


#: The boolean switches `pakunoda extract` exposes, in its own words.
#:
#: `PakunodaConfig` has one more -- ``verify_data_symbol_recovery`` -- and it is
#: deliberately absent: `cli.py` never exposes it either. Its callers are
#: `experiments/socket_symbol_gate.py` and `experiments/verify_symbol_recovery.py`,
#: which set it to force the recoveries -- the memory-content data-symbol tiers
#: and, since the ksymtab comparison, the `__ksymtab` carve and the per-CPU
#: tiers below it -- to run on dumps whose kallsyms already answers, so the two
#: halves can be compared. That is a reproduction harness talking to a library,
#: not a user option, and adding it here would put a knob in front of Volatility
#: users that the tool's own CLI does not offer. On a large dump it now costs a
#: full-dump `__ksymtab_strings` sweep on top of the recovery scans, which is a
#: further reason to keep it off the user-facing surface.
#:
#: The sizing and limit fields (``min_btf_size_bytes``, ``kallsyms_num_syms_max``,
#: ``token_table_max_size``, ...) are absent for the same reason: they are
#: tuning constants the CLI keeps out of the user's hands.
#:
#: ``scan_timeout_seconds`` used to be listed here too, and no longer belongs:
#: `cli.py` exposes it as ``--timeout``. It stays absent from this table anyway
#: because this table is boolean switches and a timeout takes a number -- but
#: also on purpose. It defaults to off, and a deadline is a decision about how
#: long *this* invocation may run, which the host application making the call
#: is better placed to make than a plugin option is.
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

    Volatility hands back ``None`` for an option nobody supplied -- and so does
    a hand-assembled config that never registered the requirement at all. That
    is *not* the same as ``False``: it means "no opinion", and the answer is the
    library default. Every default is currently ``False`` so the two produce the
    same value today; writing it this way is what stops a field whose default
    later becomes ``True`` from being silently switched off by this adapter.
    """
    value = config.get(name)
    return default if value is None else bool(value)


def _research_algorithms(spec: Sequence[str] | str | None) -> frozenset[str]:
    """Resolve ``--research`` tokens into the set of enabled algorithm names.

    Not a straight pass-through to `research.registry.resolve_research_spec`,
    because that function reads an *empty* spec as "enable everything"
    (``stripped == ""`` returns ``_ALL_CLI_NAMES``). That is right for a spec
    typed deliberately and catastrophic for the far commoner case of the option
    never being given: Volatility's `ListRequirement` yields ``[]`` for an
    absent list, and passing ``",".join([])`` straight through would turn every
    default Volatility run into a full research run. The CLI never meets this
    because Click hands its callback ``None``. So empty means OFF here, which
    also matches `PakunodaConfig.research_algorithms`' own default.

    A bare string is accepted alongside a list because a config file or an API
    caller can set the requirement to ``"structural,-slab_validator"`` in one
    piece, while ``--research structural constellation`` on the command line
    arrives as a list. Both are joined with commas and handed to the one spec
    parser the CLI uses, so groups (``r3``, ``all``) and exclusions (``-name``)
    behave identically on both front ends.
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
        # Named so the message says which option to fix. Click renders the same
        # failure as "Invalid value for '--research': ..."; a bare ValueError
        # escaping `run()` would instead reach the user as a Volatility
        # traceback with no mention of the flag they mistyped.
        raise ValueError(f"invalid --research value {joined!r}: {exc}") from exc


def _pakunoda_config(config: Any) -> PakunodaConfig:
    """Build the run's `PakunodaConfig` from the plugin's parsed requirements.

    Built with `dataclasses.replace` over `_CONFIG_DEFAULTS` rather than by
    calling `PakunodaConfig(...)`: the guarantee wanted here is "an invocation
    that sets nothing behaves exactly as the library's own default does", and
    `replace` makes that structural. A field added to `PakunodaConfig` tomorrow
    keeps its default through this function without anyone touching it.

    Raises:
        ValueError: if ``--research`` names an algorithm or group that does not
            exist. `run()` turns that into a status row rather than a traceback.
    """
    # `dict[str, Any]`, not `dict[str, object]`: mypy synthesizes `replace`'s
    # signature from the dataclass fields, so a `**` expansion is checked
    # against every field's own type (str, float, frozenset[str], ...) and an
    # `object` value satisfies none of them. The values here are genuinely
    # heterogeneous, so `Any` is the honest annotation rather than a silencer.
    overrides: dict[str, Any] = {
        flag.field: _flag_value(config, flag.name, getattr(_CONFIG_DEFAULTS, flag.field))
        for flag in _BOOLEAN_FLAGS
    }
    overrides["arch"] = str(config.get("arch") or _CONFIG_DEFAULTS.arch)
    overrides["research_algorithms"] = _research_algorithms(config.get("research"))
    return replace(_CONFIG_DEFAULTS, **overrides)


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
    return [f"{_EXTRACTION_FAILED}: the profile is not usable", blocker.reason]


def _write_isf(isf: dict[str, object], output: Path) -> Path:
    """Write the profile to `output` and return where it landed."""
    output.parent.mkdir(parents=True, exist_ok=True)
    with open(output, "w") as f:
        json.dump(isf, f, indent=2, sort_keys=True)
    return output


def _artifact_line(isf: dict[str, object], output: str | None, *, usable: bool) -> str:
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


def _diagnostic_lines(result: PipelineResult) -> list[str]:
    """The recorded errors, then the recorded warnings.

    That order is `cli._echo_extract_summary`'s and `cli._echo_extraction_failure`'s,
    both of which print errors above warnings; reading them in the same order on
    both front ends is the point.

    `PipelineResult.warnings` reached the user through neither branch of this
    plugin before -- the field was simply never read, so a run that fell back to
    a donor profile, or disagreed with itself about a symbol base, announced
    none of it. The CLI has printed them all along.
    """
    return [f"Error: {e}" for e in result.errors] + [f"Warning: {w}" for w in result.warnings]


def _failure_lines(result: PipelineResult) -> list[str]:
    """The rows for a run that produced no profile at all.

    The header row is what makes this branch non-empty by construction. Without
    it the rows were exactly the recorded errors, and `Pipeline` can fail with
    none: an empty grid then reported a failure as silence. See
    `_NO_RECORDED_REASON`.
    """
    lines = [_EXTRACTION_FAILED]
    lines.extend(_diagnostic_lines(result))
    if len(lines) == 1:
        lines.append(_NO_RECORDED_REASON)
    return lines


def _report_lines(result: PipelineResult, output: str | None) -> list[str]:
    """Every row of the report, in reading order.

    Never returns an empty list on either branch, and that is a property of the
    construction rather than a check at the end: the failing branch always
    opens with `_EXTRACTION_FAILED` and the emitting one always opens with a
    `_verdict_lines` verdict. Volatility renders an empty row list as an empty
    table, which is indistinguishable from a run that had nothing to report.

    `result.errors` is printed on the emitting branch as well as the failing
    one. It is not empty there by construction: `Pipeline._record_validation`
    appends ISF validation failures to it, and the emitting leg sets
    ``success`` afterwards regardless -- so a schema-invalid profile used to
    reach the user with every recorded error suppressed.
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

            Everything past ``output`` mirrors a `pakunoda extract` option under
            the same flag name. Before that, `run()` built a bare
            `PakunodaConfig()`, which left a Volatility user unable to select an
            architecture, force the no-BTF path, enable research mode, or bypass
            the viability pre-flight -- most of the tool was unreachable from
            inside Volatility.

            Every one of them is ``optional=True`` with `_CONFIG_DEFAULTS`'
            value for its field, so an invocation that sets nothing produces
            exactly `PakunodaConfig()`.

            Absent on purpose: ``-v/-d/-q/--json`` from the CLI, because
            verbosity and output format are Volatility's own concerns
            (``vol.py -vvv``, ``-r json``) and a second set of controls for them
            would fight the framework's; and ``--research-list``, which is a
            listing command rather than a setting -- ``pakunoda extract
            --research-list`` prints the same table without a dump.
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

            Every dependency carrying a ``location`` is tried, not just the
            first: `dump_path_from_location` declines a location that does not
            name a local file (another host, a non-``file`` scheme), and a layer
            stack that has one such dependency may still have a real file layer
            among the others.

            A decline folds into the caller's existing "could not determine dump
            path" report on purpose, instead of getting a row of its own. The
            two states differ in cause -- no file layer at all, versus a file
            layer naming something this process cannot open -- but not in
            consequence or in remedy: there is no local dump to scan, and the
            user has to point Volatility at one. `dump_path_from_location`
            already logs *which* location it declined and why, so the detail is
            not lost, it is just not in the grid.

            The walk starts at the primary layer and descends the whole stack
            depth-first, so the dump file comes before swap or ``.vmsn`` file
            layers: under ``--single-location`` a bare `FileLayer` can itself be
            ``primary``, and on a LiME image the file sits two levels down
            (``Intel32e`` -> `LimeLayer` -> `FileLayer`).
            """
            for layer in self._layers_top_down(self.config["primary"]):
                if not hasattr(layer, "location"):
                    continue
                # `.replace("file://", "")` used to stand here, and it is not
                # URL decoding: Volatility builds a FileLayer's `location` with
                # `Path.as_uri()`, so a dump at `/data/my dump.lime` arrived
                # percent-encoded and the strip left a literal `%20` in the
                # path. See `_location.dump_path_from_location`.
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
                # A mistyped option is a user error, not a crash: reported in
                # the grid the user is already reading rather than as a
                # traceback out of `run()`.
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
