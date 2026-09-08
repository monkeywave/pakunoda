"""Click-based CLI for pakunoda.

Commands:
  extract  — Generate ISF JSON from a memory dump
  probe    — Discover artifacts without generating ISF
  info     — Summarise an ISF profile or a memory dump
  validate — Validate an ISF file for Volatility 3 compatibility
"""

from __future__ import annotations

import json
import logging
import os
import shlex
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any, NoReturn

import click

from pakunoda import __version__
from pakunoda.arch.registry import list_archs
from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import PAKUNODA_PROVENANCE_KEY
from pakunoda.core.dump_viability import DumpViability, assess_dump_viability
from pakunoda.core.isf_io import (
    InputSniff,
    read_isf,
    refuse_on_sniff,
    sniff,
    vol3_discovery_problem,
)
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.core.scan_result import ScanResult
from pakunoda.errors import MemoryAccessError, NotAnISFError
from pakunoda.generators.isf_validator import (
    PluginReadiness,
    Verdict,
    document_plugin_readiness,
    readiness_summary,
    validate_isf,
)
from pakunoda.pipeline import Pipeline, PipelineResult, Vol3Loadability
from pakunoda.scanners.linux_banner_scanner import best_banner

if TYPE_CHECKING:
    from collections.abc import Mapping


#: Shared by ``extract`` and ``probe``: both run the pre-flight, so both need
#: the same escape hatch, and one definition keeps the help text from drifting
#: the way the duplicated ``--research`` blocks already have.
_skip_viability_option = click.option(
    "--skip-viability-check",
    "skip_viability_check",
    is_flag=True,
    default=False,
    help=(
        "Skip the pre-flight that rejects dumps whose pages are all identical "
        "(a failed acquisition). Use to force a scan of such a capture."
    ),
)


def _echo_unviable(viability: DumpViability, json_output: bool) -> None:
    """Report a dump that holds no content, and say how to override."""
    if json_output:
        click.echo(json.dumps({
            "viable": False,
            "reason": viability.reason,
            "pages_examined": viability.pages_examined,
            "distinct_pages": viability.distinct_pages,
        }, indent=2))
        return
    click.echo(viability.reason)
    click.echo("Scanners not run. Use --skip-viability-check to force.")


def _echo_detected_arch(arch: str, result: PipelineResult) -> None:
    """Name the architecture, but only when the run had to work it out.

    With an explicit ``--arch`` the pre-run banner already named it, so only
    auto-detection has something new to report. On a failing run the pipeline
    still sets ``architecture`` before the step that failed, so this also tells
    the user which arch the failing run assumed -- which is why the condition
    is shared rather than duplicated: it is the condition, not the message,
    that drifts.
    """
    if arch == "auto" and result.architecture:
        click.echo(f"Detected arch: {result.architecture.name}", err=True)


#: How many missing items a compact readiness row names before it elides the
#: rest. One is enough to act on -- the user's next step is the same whether a
#: plugin wants one type or nine -- and ``-v`` prints all of them.
_READINESS_ITEMS_SHOWN = 1

#: The verdicts a compact listing prints. READY needs no action and
#: NOT_APPLICABLE cannot be acted on -- the plugin does not exist on this
#: kernel or this architecture -- so both are left to ``-v``.
_ACTIONABLE_VERDICTS = frozenset({Verdict.DEGRADED, Verdict.BROKEN})


def _readiness_payload(
    isf: dict[str, object],
    *,
    arch: str | None = None,
    kernel_config: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """The ``--json`` shape: the counts, then a row per plugin.

    The key this lands under stays spelled ``plugin_readiness``: it is a
    machine contract consumers already index by name, and the qualification
    belongs on the human-readable line, where the misreading happened. What the
    verdicts mean is unchanged either way -- see
    `generators.isf_validator.document_plugin_readiness`.

    *arch* is the architecture the run measured from the image, absent when
    there was no image -- ``pakunoda validate`` is handed a profile and nothing
    else, so there the banner is the only scope there has ever been.
    """
    reports = document_plugin_readiness(isf, arch=arch, kernel_config=kernel_config)
    return {
        "summary": readiness_summary(reports),
        "plugins": [report.as_dict() for report in reports],
    }


#: What a verdict is called on screen, where it differs from the enum value.
#: Only READY is retitled. "READY" is the word that promised the plugin would
#: run, which is the one claim this report cannot make: it read the document,
#: not the dump. Under ``-v`` that word printed thirty times directly beneath a
#: caveat saying the opposite. The enum value stays ``"ready"`` -- the `--json`
#: payload and `readiness_summary` are machine contracts keyed on it -- so this
#: renames the label a human reads and nothing a consumer parses.
_VERDICT_LABELS = {Verdict.READY: "COMPLETE"}


def _verdict_label(verdict: Verdict) -> str:
    """The on-screen name for *verdict*."""
    return _VERDICT_LABELS.get(verdict, verdict.value.upper())


def _echo_verbose_row(report: PluginReadiness, *, err: bool) -> None:
    """One plugin's verdict with every item behind it spelled out.

    The reason line appears only on a NOT_APPLICABLE row, and it is printed
    *before* the missing items rather than instead of them. Two different
    things reach that verdict and only one of them arrives empty-handed: a
    contract ruled out by `_Scope.EXCLUDED` short-circuits before any check
    runs, so it genuinely has no gaps; a contract carrying a
    `config_dependent` member finds out halfway through, with findings
    already gathered. Those findings are kept and printed, because a
    config-gated field must not launder the real defects sitting beside it --
    a profile missing `fb_info.screen_base` as well still says so under the
    n/a verdict. The reason is what cannot be read off the gaps; the gaps are
    still worth reading.
    """
    click.echo(f"  {_verdict_label(report.verdict):<14} {report.plugin}", err=err)
    if report.reason:
        click.echo(f"      (not applicable) {report.reason}", err=err)
    for item in report.missing:
        click.echo(f"      {item}", err=err)
    for note in report.indeterminate:
        click.echo(f"      (not checked) {note}", err=err)


def _echo_compact_row(report: PluginReadiness, *, width: int, err: bool) -> None:
    """One actionable plugin, its verdict, and the first item it wants."""
    named = report.missing[:_READINESS_ITEMS_SHOWN]
    head = ", ".join(str(item) for item in named)
    elided = len(report.missing) - len(named)
    if elided > 0:
        head += f" (+{elided} more)"
    verdict = _verdict_label(report.verdict)
    click.echo(f"  {verdict:<9} {report.plugin:<{width}}  {head}", err=err)


def _echo_readiness_rows(
    reports: tuple[PluginReadiness, ...], *, verbose: bool, err: bool
) -> None:
    """One line per plugin worth mentioning, widest-name-aligned.

    NOT_APPLICABLE rows are absent from the compact listing on purpose: a
    plugin that cannot run on this kernel is not something the user can act on
    -- no profile of that kernel, Pakunoda's or dwarf2json's, would change the
    answer. That is the whole point of separating it from BROKEN, which *is*
    an instruction. Such a row may still carry missing items (a
    `config_dependent` member records the gap it excused), so ``-v`` lists it
    with both the reason and those items.
    """
    if verbose:
        for report in reports:
            _echo_verbose_row(report, err=err)
        return
    actionable = [report for report in reports if report.verdict in _ACTIONABLE_VERDICTS]
    if not actionable:
        return
    width = max(len(report.plugin) for report in actionable)
    for report in actionable:
        _echo_compact_row(report, width=width, err=err)


def _echo_plugin_readiness(
    isf: dict[str, object],
    *,
    arch: str | None = None,
    kernel_config: Mapping[str, str] | None = None,
    verbose: bool,
    err: bool,
) -> None:
    """Say what each Volatility plugin needs and whether the profile carries it.

    Printed at the end of a run because it is the question the user came with:
    until this existed, an unusable profile announced itself as
    ``AttributeError: Unable to find addr_min for type Void`` inside Volatility,
    with nothing pointing back at the symbol that was never typed.

    The heading names the evidence and the caveat states its limit; see
    `generators.isf_validator.document_plugin_readiness` for why that limit
    exists. Saying "N ready" invited the opposite reading, that the run had
    confirmed those plugins would produce correct rows against this image.

    Compact by default -- the plugins with nothing missing are the ones needing
    no action -- and every missing item under ``-v``.
    """
    reports = document_plugin_readiness(isf, arch=arch, kernel_config=kernel_config)
    summary = readiness_summary(reports)
    click.echo(
        f"\nISF document check: {summary['ready']} of {len(reports)} "
        f"Volatility 3 plugin contracts complete, {summary['degraded']} "
        f"degraded, {summary['broken']} broken, "
        f"{summary['not_applicable']} n/a",
        err=err,
    )
    click.echo(
        "  Checked against the profile only -- the dump was not read, so no "
        "verdict here is evidence a plugin will produce correct rows.",
        err=err,
    )
    _echo_readiness_rows(reports, verbose=verbose, err=err)
    if not verbose and summary["ready"] < len(reports):
        click.echo("  Re-run with -v for the full per-item detail.", err=err)


#: `extract` reached no emitting leg: there is no profile on disk to look at.
#: Unchanged from before the loadability gate, so a harness that only tests
#: ``rc != 0`` keeps its old meaning for this case.
_EXIT_NO_PROFILE = 2

#: `extract` wrote a profile that Volatility 3 cannot load. Distinct from
#: `_EXIT_NO_PROFILE` on purpose: the two demand different next steps -- one
#: leaves a file worth inspecting and one does not -- and a sweep that wants to
#: keep collecting unusable profiles as research artifacts needs to tell them
#: apart without parsing stderr.
_EXIT_UNUSABLE_PROFILE = 3

#: `extract` was abandoned at a stage boundary because ``--timeout`` had
#: passed. Distinct from `_EXIT_NO_PROFILE` because "we ran out of time" and
#: "this image carries no recoverable metadata" call for opposite next steps:
#: raise the limit and re-run, versus stop trying. Nothing is written on this
#: path -- see the guard in `extract`.
#:
#: NOT `experiments/ground_truth_harness.py`'s ``TIMEOUT_EXIT_CODE = 124``,
#: which is the shell convention for a child a *parent* killed. The two record
#: different events -- a run that stopped itself against a limit it was given,
#: versus a run that was cut off from outside -- and a harness that saw only
#: 124 could not tell them apart. Nothing in `experiments/` reads 4 yet: it
#: cannot occur there, because the gate never passes ``--timeout`` and the
#: default is off.
_EXIT_TIMEOUT = 4

#: The argument was not an ISF profile at all -- a memory dump, a text file, or
#: JSON that is not a profile. Distinct from `validate`'s own exit 2 ("this is
#: an ISF and it is invalid") because the two demand opposite next steps: build
#: a profile *from* this file, versus fix the profile you already have. A sweep
#: over a directory needs to tell "wrong file" from "bad profile" without
#: parsing stderr, which is the same argument `_EXIT_UNUSABLE_PROFILE` makes.
_EXIT_NOT_AN_ISF = 5

#: `info` was handed something that really is a memory dump and could not read
#: it -- an mmap failure, or a capture whose declared extents the file does not
#: cover. Distinct from `_EXIT_NOT_AN_ISF` because that code promises "this was
#: the wrong kind of file", and a sweep that could not tell a corrupt capture
#: from a `System.map` would act on the wrong one: one needs re-acquiring, the
#: other was never a dump at all.
_EXIT_UNREADABLE_DUMP = 6


def _echo_progress(stage: str, elapsed: float) -> None:
    """One heartbeat line per pipeline stage, on stderr.

    `click.echo` and not `logging`: this is not diagnostics, so it must not
    depend on ``-v``/``-d``, and it must not reach the `caplog` fixtures that
    assert an empty log elsewhere in the suite. stderr and not stdout because
    the ``--json`` payload owns stdout; the two streams are what let a run be
    watched and parsed at the same time.

    The elapsed figure is cumulative, so a stage's own cost is the gap to the
    next line -- and a run that hangs leaves the name of the stage it hung in
    as its last line, which is the whole point.
    """
    click.echo(f"[{elapsed:7.1f}s] {stage}", err=True)


def _write_isf(isf: dict[str, object], output: Path, indent: int) -> Path:
    """Write the profile and return the absolute path to it.

    Called for every run that produced an ISF, loadable or not. Writing used to
    be conditional on `PipelineResult.success`, which coupled "we made a
    profile" to "the profile is good"; the structural (WS8) leg is exactly the
    case where those differ, and its output is the artifact the with/without-HMM
    ablation measures type coverage from. Refusing to emit it would delete the
    experiment, so the coupling is broken here deliberately.

    The path is resolved because the ``-s`` argument the user pastes into
    Volatility 3 has to work from whatever directory they run it in.
    """
    output.parent.mkdir(parents=True, exist_ok=True)
    with open(output, "w") as f:
        json.dump(isf, f, indent=indent, sort_keys=True)
    return output.resolve()


def _blocking_verdict(loadability: Vol3Loadability | None) -> Vol3Loadability | None:
    """The verdict that fails this run, or ``None`` when nothing does.

    An unassessed result (``None`` in, ``None`` out) counts as usable. It means
    no one looked, which is not evidence of a defect: a hand-built
    `PipelineResult` from a test double or a third-party driver has none of the
    checks behind it, and turning silence into a failure would report a defect
    nothing measured. Every leg of `Pipeline` does look -- see
    `Pipeline._record_validation` -- so this default never applies to a real run.

    Returning the verdict rather than a bool is what lets the caller print
    `Vol3Loadability.reason` without re-testing for ``None``.
    """
    if loadability is None or loadability.loadable:
        return None
    return loadability


def _echo_ready_to_use(dump: Path, final_path: Path) -> None:
    """The paste-ready Volatility commands, for a profile Vol3 can load.

    Shell-quoted: these lines exist to be pasted, and a dump kept under a path
    with a space in it produced two commands that silently parsed as the wrong
    arguments.
    """
    symbols_dir = shlex.quote(str(final_path.parent))
    dump_arg = shlex.quote(str(dump))
    click.echo("\nReady to use with Volatility 3:", err=True)
    click.echo(f"  vol -f {dump_arg} -s {symbols_dir} linux.pslist", err=True)
    click.echo(f"  vol -f {dump_arg} -s {symbols_dir} linux.lsmod", err=True)
    click.echo(
        "\nIf Vol3 shows errors or empty results, clear its symbol cache:",
        err=True,
    )
    click.echo("  rm -f ~/.cache/volatility3/identifier.cache", err=True)
    click.echo(
        "Also ensure no other ISF files with the same kernel exist under "
        "the -s directory.",
        err=True,
    )


def _echo_unusable_profile(loadability: Vol3Loadability, final_path: Path) -> None:
    """Say the run failed, say which of the two failures it was, say where.

    Replaces the paste-ready command block rather than joining it: handing
    someone a ``vol -f ...`` line for a profile that cannot construct a symbol
    table is how this ended up reported as a success in the first place.

    The reason is printed without ``-v`` and without ``--json`` because it is
    the whole finding. `Vol3Loadability.reason` names the cause -- malformed
    document, or a broken pre-plugin gate, or both -- so the reader does not
    have to infer it from the error list above.
    """
    # Heading vocabulary deliberately shared with the no-profile path: both are
    # "Extraction failed", and the clause after the colon is the only thing that
    # differs, so a reader who has seen one recognises the other.
    click.echo("\nExtraction failed: the profile is not usable.", err=True)
    click.echo(f"  {loadability.reason}", err=True)
    click.echo(f"  Written anyway for inspection: {final_path}", err=True)


def _setup_logging(verbose: bool, debug: bool = False, quiet: bool = False) -> None:
    """Point the root logger at stderr at the level the flags asked for.

    ``--quiet`` is honoured here and not only in the ``click.echo`` calls.
    Until it was threaded through, a flag documented as "suppress all output
    except errors" still let every `logger.warning` in the pipeline onto
    stderr, because this function was never told about it. Explicit precedence:
    an operator who asks for both ``-q`` and ``-v`` asked for a debug log, so
    verbosity wins and quiet applies only to the echoed prose.
    """
    # Only ``--debug`` changes the format; the level is what the other flags
    # move. Spelling the shared format once keeps the three plain branches from
    # drifting apart for no reason.
    if debug or verbose:
        level = logging.DEBUG
    elif quiet:
        level = logging.ERROR
    else:
        level = logging.WARNING
    fmt = (
        "%(asctime)s %(name)s [%(levelname)s] %(message)s"
        if debug
        else "%(name)s: %(message)s"
    )
    logging.basicConfig(
        level=level,
        format=fmt,
        datefmt="%H:%M:%S",
        stream=sys.stderr,
    )


def _default_isf_name(dump: Path) -> str:
    """Return the ISF filename pakunoda picks when the user names no file."""
    return f"{dump.stem}_profile.isf.json"


def _resolve_output_path(dump: Path, spec: str | None) -> Path:
    """Turn the raw ``-o`` string into the file to write.

    ``spec`` stays a ``str`` rather than a ``Path`` because ``pathlib``
    discards a trailing separator (``Path("out/")`` stringifies as ``"out"``),
    and that separator is the only signal that a not-yet-existing ``out/`` was
    meant as a directory.
    """
    if spec is None:
        return dump.with_name(_default_isf_name(dump))
    path = Path(spec)
    if path.is_dir() or spec.endswith((os.sep, "/")):
        return path / _default_isf_name(dump)
    return path


def _parse_research(
    ctx: click.Context,
    param: click.Parameter,
    value: str | None,
) -> frozenset[str]:
    """Click callback: parse --research into a frozenset of algorithm names."""
    if value is None:
        return frozenset()
    from pakunoda.research.registry import resolve_research_spec
    try:
        return resolve_research_spec(value)
    except ValueError as e:
        raise click.BadParameter(str(e)) from e


@click.group()
@click.version_option(version=__version__, prog_name="pakunoda")
def main() -> None:
    """pakunoda — Volatility 3 ISF extractor from raw Linux memory dumps."""


@main.command()
@click.argument("dump", type=click.Path(exists=True, path_type=Path))
@click.option("-o", "--output", "output_spec", type=str, default=None,
              help="Output ISF path. A directory writes "
                   "<dumpname>_profile.isf.json inside it "
                   "(default: <dump>_profile.isf.json next to the dump)")
@click.option("--arch", default="auto",
              type=click.Choice(["auto"] + list_archs(), case_sensitive=False),
              help="Target architecture (default: auto)")
@click.option("--json", "json_output", is_flag=True, help="Machine-readable JSON output")
@click.option("-v", "--verbose", is_flag=True, help="Verbose debug output")
@click.option("-d", "--debug", is_flag=True,
              help="Debug mode: timestamped step-by-step diagnostics")
@click.option("-q", "--quiet", is_flag=True, help="Suppress all output except errors")
@click.option(
    "--timeout",
    "timeout_seconds",
    type=click.FloatRange(min=0),
    default=None,
    metavar="SECONDS",
    help=(
        "Give up after SECONDS and exit 4, writing no profile. Off by "
        "default. The deadline is checked between pipeline stages and again "
        "inside the BTF and kallsyms scans -- per candidate, and per 4 MB "
        "window on the kallsyms slow path. What it cannot interrupt is one "
        "pattern sweep, which runs to completion in C: measured, 0.4 seconds "
        "per GB of image warm and 1.6 cold. The no-BTF donor leg is not "
        "bounded at all yet. So it is a soft bound, overrun by seconds, not "
        "a hard kill."
    ),
)
@click.option(
    "--research",
    "research_algorithms",
    is_flag=False,
    flag_value="all",
    default=None,
    callback=_parse_research,
    expose_value=True,
    is_eager=False,
    metavar="[ALGORITHMS]",
    help=(
        "Enable research algorithms. Without value: enable all. "
        "Comma-separated to select specific algorithms or groups "
        "(e.g. 'structural', 'pointer_oracle,constellation'). "
        "Prefix with '-' to exclude (e.g. 'all,-constellation')."
    ),
)
@click.option(
    "--research-list",
    "research_list",
    is_flag=True,
    default=False,
    help="List available research algorithms and exit.",
)
@click.option(
    "--no-btf",
    "skip_btf",
    is_flag=True,
    default=False,
    help=(
        "Skip BTF scanning and use profile selection fallback. "
        "For testing the no-BTF path or for pre-5.2 kernels."
    ),
)
@click.option(
    "--allow-unvalidated-profile",
    "allow_unvalidated_profile",
    is_flag=True,
    default=False,
    help=(
        "Keep a fallback profile even when it contradicts the dump's own "
        "init_task. Offsets from such a profile are unreliable; use only to "
        "inspect a near-miss match."
    ),
)
@_skip_viability_option
def extract(
    dump: Path,
    output_spec: str | None,
    arch: str,
    json_output: bool,
    verbose: bool,
    debug: bool,
    quiet: bool,
    timeout_seconds: float | None,
    research_algorithms: frozenset[str],
    research_list: bool,
    skip_btf: bool,
    allow_unvalidated_profile: bool,
    skip_viability_check: bool,
) -> None:
    """Generate Volatility 3 ISF JSON from a raw memory dump.

    Exit status: 0 on a loadable profile, 2 when no profile was produced,
    3 when one was written that Volatility 3 cannot load, 4 when --timeout
    passed (nothing is written on that path).
    """
    _setup_logging(verbose, debug=debug, quiet=quiet)

    if research_list:
        from pakunoda.research.registry import (
            ResearchAlgorithm,
            list_research_groups,
        )
        click.echo("Research algorithms:", err=True)
        for algo in ResearchAlgorithm:
            click.echo(f"  {algo.cli_name:20s} {algo.meta.description}", err=True)
        click.echo("\nGroups:", err=True)
        for group, members in sorted(list_research_groups().items()):
            click.echo(f"  {group:20s} {', '.join(sorted(members))}", err=True)
        return

    output = _resolve_output_path(dump, output_spec)

    config = PakunodaConfig(
        arch=arch, research_algorithms=research_algorithms, skip_btf=skip_btf,
        allow_unvalidated_profile=allow_unvalidated_profile,
        skip_viability_check=skip_viability_check,
        scan_timeout_seconds=timeout_seconds,
    )
    pipeline = Pipeline()

    # ``json_output`` is deliberately NOT part of this guard any more. It
    # conflated "do not corrupt the payload" with "be silent", and the two are
    # different: the payload owns stdout, every line here goes to stderr, and
    # the real consumer proves they cannot collide -- the ground-truth harness
    # captures the two streams into separate pipes and parses stdout only.
    # ``--quiet`` remains the one flag that means silence.
    if not quiet:
        click.echo(
            f"pakunoda v{__version__} — Volatility 3 ISF extractor",
            err=True,
        )
        click.echo(f"Dump: {dump}", err=True)
        click.echo(f"Arch: {arch}", err=True)
        if research_algorithms:
            click.echo(f"Research: {', '.join(sorted(research_algorithms))}", err=True)

    result = pipeline.run(dump, config, progress=None if quiet else _echo_progress)

    # The two ways a run reaches no usable output, reported identically and
    # exited differently. `timed_out` is tested first, and independently of
    # `isf_json`, because it must hold for a `PipelineResult` this CLI did not
    # build: a test double or a third-party driver -- the same threat model
    # `_blocking_verdict` and `PipelineResult.loadability` name -- can hand back
    # a result that claims both. `Pipeline` never produces that shape (see
    # `_RunClock.begin`), but a front end that writes a profile because it
    # trusted an invariant it does not own is how a truncated ISF that
    # Volatility silently half-loads reaches disk.
    #
    # Everything below this point is the loadability question, which is
    # separate: "did the pipeline produce an ISF?" (`isf_json`) and "can
    # Volatility load it?" (`result.loadability`) have different answers on the
    # structural leg. The write is gated on the first and the exit status on
    # the second, so the unusable profile still lands on disk for the ablation
    # to measure while the run still reports the failure.
    if result.timed_out or result.isf_json is None:
        _echo_extraction_failure(result, arch=arch, json_output=json_output, quiet=quiet)
        sys.exit(_EXIT_TIMEOUT if result.timed_out else _EXIT_NO_PROFILE)

    final_path = _write_isf(result.isf_json, output, config.output_indent)
    # Recorded on the result rather than printed beside the paste-ready
    # commands, because those print on one of four paths: `--json` consumers
    # read `output_path` and would see nothing, `--quiet` prints nothing, and
    # an unusable profile takes the other branch and still lands on disk under
    # the same unfindable name. A warning about where the file went belongs
    # wherever the file is reported.
    discovery = vol3_discovery_problem(final_path)
    if discovery is not None:
        result.warnings.append(discovery)
    blocker = _blocking_verdict(result.loadability)

    if json_output:
        click.echo(json.dumps(
            _extract_payload(result, final_path, blocker=blocker), indent=2, default=str,
        ))
    elif not quiet:
        _echo_extract_summary(result, final_path, arch=arch, verbose=verbose)
        if blocker is None:
            _echo_ready_to_use(dump, final_path)
        else:
            _echo_unusable_profile(blocker, final_path)

    if blocker is not None:
        sys.exit(_EXIT_UNUSABLE_PROFILE)


def _extract_payload(
    result: PipelineResult, final_path: Path, *, blocker: Vol3Loadability | None
) -> dict[str, object]:
    """The ``--json`` shape for a run that wrote a profile.

    ``success`` is loadability, not emission: a profile Volatility cannot load
    wins nothing, so calling it a success was the bug this replaces.
    ``output_path`` is present either way -- the file was written either way,
    and a consumer that wants the unusable artifact needs to be told where it
    is.
    """
    ts = result.type_store
    isf = result.isf_json or {}
    return {
        "success": blocker is None,
        "output_path": str(final_path),
        # Prose for the one failure that is not inferable from `errors`: a
        # broken pre-plugin gate leaves `errors` empty, because it is not an
        # ISF validation finding at all. Always present so the key set is the
        # same on both outcomes; empty string when the profile is loadable.
        "unusable_reason": "" if blocker is None else blocker.reason,
        "kernel_version": result.kernel_version,
        "architecture": result.measured_arch,
        "type_count": ts.type_count if ts else 0,
        "symbol_count": ts.symbol_count if ts else 0,
        # A profile can be emitted *and* have recorded errors: the emitting leg
        # of the pipeline sets success=True unconditionally, while
        # Pipeline._record_validation appends ISF schema violations to
        # result.errors. Omitting this key made a schema-invalid
        # (Vol3-unloadable) profile report "success": true with no trace of the
        # failure anywhere in the JSON. Emit it here so all three JSON sites --
        # this one, the failure path, and `validate` -- agree on the key set.
        "errors": result.errors,
        "warnings": result.warnings,
        "timings": {k: round(v, 3) for k, v in result.timings.items()},
        # Which reconstruction path ran, and -- on the fallback path -- which
        # donor profile was selected and what the structural gate concluded.
        # Consumers previously had to infer the path by string-matching warning
        # prose.
        "metadata": result.metadata,
        # Per-plugin verdicts, so a consumer can gate on the plugin it is about
        # to run rather than on the profile as a whole.
        "plugin_readiness": _readiness_payload(
            isf, arch=result.measured_arch, kernel_config=result.kernel_config
        ),
    }


def _echo_extract_summary(
    result: PipelineResult, final_path: Path, *, arch: str, verbose: bool
) -> None:
    """The terminal summary for a run that wrote a profile, usable or not."""
    ts = result.type_store
    click.echo("", err=True)  # separate the summary from the scan log
    _echo_detected_arch(arch, result)
    click.echo(f"ISF generated: {final_path}", err=True)
    if ts:
        click.echo(
            f"  Types: {ts.type_count}  Symbols: {ts.symbol_count}  "
            f"Enums: {ts.enum_count}  Base types: {ts.base_type_count}",
            err=True,
        )
    if result.kernel_version:
        click.echo(f"  Kernel: {result.kernel_version}", err=True)
    # A written profile can still carry validation errors, so a terminal user
    # who only ever sees warnings is told the run was clean when it was not.
    # Errors first, matching the ordering of the failure path below.
    for e in result.errors:
        click.echo(f"  Error: {e}", err=True)
    for w in result.warnings:
        click.echo(f"  Warning: {w}", err=True)
    click.echo(f"  Time: {result.timings.get('total', 0):.2f}s", err=True)
    _echo_plugin_readiness(
        result.isf_json or {},
        arch=result.measured_arch,
        kernel_config=result.kernel_config,
        verbose=verbose,
        err=True,
    )


def _echo_research_leg_hint(*, err: bool) -> None:
    """Name the `--research` leg this run was eligible for and never asked.

    Worded down on purpose. The structural leg has never been shown to work
    end-to-end on a real dump, so a hint that reads like a fix would send the
    user down a path nothing here can vouch for -- worse than staying silent,
    because the silence at least costs them nothing. It names the leg, states
    the doubt, and stops.

    "Eligible" is deliberately the whole claim. Spelling out *which*
    preconditions held would put a second, untyped copy of
    `Pipeline._try_ws8_recovery`'s guard in a different module, free to drift
    the moment that guard grows a third condition -- and "eligible" is exactly
    what `PipelineResult.research_leg_untried` records. Enabling the leg means
    it gets to run, not that it gets anywhere.
    """
    click.echo(
        "  Not tried: the --research structural-recovery leg, which this run "
        "was eligible for.",
        err=err,
    )
    click.echo(
        "  It is experimental and has never been validated end-to-end on a "
        "real dump: it may fail the same way, or write a profile Volatility 3 "
        "cannot load.",
        err=err,
    )
    click.echo("  Re-run with --research to try it anyway.", err=err)


def _echo_extraction_failure(
    result: PipelineResult, *, arch: str, json_output: bool, quiet: bool
) -> None:
    """Report a run that produced no ISF at all.

    The research hint is terminal-only. It is advice about what the operator
    could try next, not a fact about the image, and the ``--json`` payload is
    read by harnesses that would have to decide what to do with an unvalidated
    suggestion. Keeping it out of that payload also keeps `result.warnings`
    -- which the ground-truth artifact does compare -- unmoved.
    """
    if json_output:
        click.echo(json.dumps({
            "success": False,
            "errors": result.errors,
            "warnings": result.warnings,
        }, indent=2))
    elif not quiet:
        _echo_detected_arch(arch, result)
        click.echo("Extraction failed:", err=True)
        for e in result.errors:
            click.echo(f"  Error: {e}", err=True)
        for w in result.warnings:
            click.echo(f"  Warning: {w}", err=True)
        if result.research_leg_untried:
            _echo_research_leg_hint(err=True)


@main.command()
@click.argument("dump", type=click.Path(exists=True, path_type=Path))
@click.option("--arch", default="auto",
              type=click.Choice(["auto"] + list_archs(), case_sensitive=False))
@click.option("-s", "--scanner", multiple=True,
              type=click.Choice(["btf", "kallsyms", "banner", "dtb"]),
              help="Scanners to run (default: all)")
@click.option("--json", "json_output", is_flag=True)
@click.option("-v", "--verbose", is_flag=True)
@click.option("-d", "--debug", is_flag=True,
              help="Debug mode: timestamped step-by-step diagnostics")
@click.option(
    "--research",
    "research_algorithms",
    is_flag=False,
    flag_value="all",
    default=None,
    callback=_parse_research,
    expose_value=True,
    is_eager=False,
    metavar="[ALGORITHMS]",
    help=(
        "Enable research algorithms. Without value: enable all. "
        "Comma-separated to select specific algorithms or groups "
        "(e.g. 'structural', 'pointer_oracle,constellation'). "
        "Prefix with '-' to exclude (e.g. 'all,-constellation')."
    ),
)
@click.option(
    "--research-list",
    "research_list",
    is_flag=True,
    default=False,
    help="List available research algorithms and exit.",
)
@_skip_viability_option
def probe(
    dump: Path,
    arch: str,
    scanner: tuple[str, ...],
    json_output: bool,
    verbose: bool,
    debug: bool,
    research_algorithms: frozenset[str],
    research_list: bool,
    skip_viability_check: bool,
) -> None:
    """Probe a memory dump for artifacts without generating ISF."""
    _setup_logging(verbose, debug=debug)

    if research_list:
        from pakunoda.research.registry import (
            ResearchAlgorithm,
            list_research_groups,
        )
        click.echo("Research algorithms:", err=True)
        for algo in ResearchAlgorithm:
            click.echo(f"  {algo.cli_name:20s} {algo.meta.description}", err=True)
        click.echo("\nGroups:", err=True)
        for group, members in sorted(list_research_groups().items()):
            click.echo(f"  {group:20s} {', '.join(sorted(members))}", err=True)
        return

    from pakunoda.arch.registry import get_arch as get_arch_fn
    from pakunoda.core.dump_viability import assess_dump_viability
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.scanners.btf_scanner import BTFScanner
    from pakunoda.scanners.dtb_scanner import DTBScanner
    from pakunoda.scanners.kallsyms_scanner import KallsymsScanner
    from pakunoda.scanners.linux_banner_scanner import LinuxBannerScanner

    config = PakunodaConfig(
        arch=arch,
        research_algorithms=research_algorithms,
        skip_viability_check=skip_viability_check,
    )
    arch_def = get_arch_fn(arch) if arch != "auto" else None
    scanners_to_run = scanner or ("banner", "dtb", "btf", "kallsyms")

    scanner_map = {
        "banner": LinuxBannerScanner,
        "dtb": DTBScanner,
        "btf": BTFScanner,
        "kallsyms": KallsymsScanner,
    }

    all_results: list[dict[str, object]] = []

    with MemoryDump(dump) as md:
        # Running four scanners across a dump with one distinct page takes
        # minutes to reach "No artifacts found." -- a message about the kernel
        # when the problem is the capture. Say what was measured instead.
        if not skip_viability_check:
            viability = assess_dump_viability(md)
            if not viability.is_viable:
                _echo_unviable(viability, json_output)
                return

        for name in scanners_to_run:
            cls = scanner_map.get(name)
            if cls is None:
                continue
            s = cls()
            results = s.scan(md, arch_def, config)
            for r in results:
                entry = {
                    "scanner": r.scanner_name,
                    "offset": f"{r.offset:#x}",
                    "confidence": round(r.confidence, 3),
                    "evidence": list(r.evidence),
                }
                entry.update({
                    k: v for k, v in r.metadata.items()
                    if k not in ("banner_bytes", "symbols")
                })
                all_results.append(entry)

    if json_output:
        click.echo(json.dumps(all_results, indent=2))
    else:
        if not all_results:
            click.echo("No artifacts found.")
        # Named `entry`, not `r`: the scan loop above binds `r` to a
        # ScanResult, and reusing the name here for the flattened dict made
        # mypy read every subscript against ScanResult.
        for entry in all_results:
            click.echo(
                f"[{entry['scanner']}] offset={entry['offset']}  "
                f"confidence={entry['confidence']}  evidence={entry['evidence']}"
            )


@main.command()
@click.argument(
    "target", type=click.Path(exists=True, dir_okay=False, path_type=Path)
)
@click.option("--json", "json_output", is_flag=True)
@click.option("--no-banner", "no_banner", is_flag=True,
              help="Skip the kernel-banner sweep when summarising a memory "
                   "dump. The sweep is one pass over the whole image -- about "
                   "0.4 s per GB warm, 1.6 s cold. It is the only slow step "
                   "on a dump that holds content; on a failed acquisition of "
                   "all-identical pages the viability pre-flight also reads "
                   "the whole image, and --skip-viability-check is what "
                   "avoids that one.")
@_skip_viability_option
def info(
    target: Path,
    json_output: bool,
    no_banner: bool,
    skip_viability_check: bool,
) -> None:
    """Summarise an ISF profile or a memory dump.

    Given a profile, reports its type and symbol counts, the kernel banner it
    carries, and whether the key structs are present. Given a memory dump,
    reports the container format, size, physical segments and the kernel
    banner found inside it. Accepts ``.json`` and ``.json.xz`` profiles.

    Which one it is comes from `core.isf_io.sniff`, not from the file
    extension: this corpus contains raw images named ``.lime`` and profiles
    that are compressed despite a ``.json`` name.

    The dump banner is `scanners.best_banner`'s -- one scan, no anchors. On an
    ARM64 image or one holding a stale banner copy, `extract` can settle on a
    different candidate after locating BTF and kallsyms; see `best_banner` for
    why that is the price of an answer in seconds rather than in a full run.
    """
    verdict = sniff(target)
    if verdict.kind == "dump":
        _echo_dump_info(
            target,
            json_output=json_output,
            no_banner=no_banner,
            skip_viability_check=skip_viability_check,
        )
        return
    _echo_isf_info(_read_isf_or_exit(target, verdict, json_output), target, json_output)


def _read_isf_or_exit(
    path: Path, verdict: InputSniff, json_output: bool
) -> dict[str, Any]:
    """Parse *path* as a profile, or refuse it the way the house does.

    The single place both `info` and `validate` turn a refusal into an
    operator-facing message and `_EXIT_NOT_AN_ISF`.

    Anything the sniff has already identified is refused on that verdict and
    never handed to `read_isf`. Parsing a memory dump as JSON only produces the
    decoder error this whole change exists to stop showing, and there is
    nothing to parse in a `System.map` either -- naming what the file is beats
    a syntax error pointing at its first line. Only a file that opens like a
    JSON document reaches the parser.
    """
    if verdict.kind != "isf":
        _fail_not_an_isf(refuse_on_sniff(path, verdict), json_output=json_output)
    try:
        return read_isf(path)
    except NotAnISFError as e:
        _fail_not_an_isf(str(e), json_output=json_output)


def _fail_not_an_isf(message: str, json_output: bool) -> NoReturn:
    """Refuse an argument that is not an ISF profile."""
    _fail(message, code=_EXIT_NOT_AN_ISF, json_output=json_output)


def _fail(message: str, code: int, json_output: bool) -> NoReturn:
    """Print *message* and exit *code*.

    Under ``--json`` the message goes out as a payload on stdout as well, so a
    harness parsing this command's output is never handed an empty stream for
    an input it could have rejected itself. The human copy stays on stderr in
    both modes, which is the split `_echo_progress` documents.
    """
    if json_output:
        click.echo(json.dumps({"kind": "error", "error": message}, indent=2))
    click.echo(message, err=True)
    sys.exit(code)


def _echo_isf_info(isf: dict[str, Any], isf_path: Path, json_output: bool) -> None:
    """Summarise a parsed ISF profile. The body `info` had before it routed."""
    metadata = isf.get("metadata", {})
    base_types = isf.get("base_types", {})
    user_types = isf.get("user_types", {})
    enums = isf.get("enums", {})
    symbols = isf.get("symbols", {})

    # Count struct vs union
    structs = sum(1 for t in user_types.values() if t.get("kind") == "struct")
    unions = sum(1 for t in user_types.values() if t.get("kind") == "union")

    # Extract banner if present
    banner_sym = symbols.get("linux_banner", {})
    banner = None
    if "constant_data" in banner_sym:
        import base64
        try:
            banner = base64.b64decode(banner_sym["constant_data"]).rstrip(b"\x00").decode("ascii", errors="replace")
        except (ValueError, UnicodeDecodeError):
            pass

    if json_output:
        result = {
            # Additive: `info` now has two payload shapes, and a consumer must
            # be able to tell them apart by a key that is present in both
            # rather than by the absence of one. Every pre-existing key keeps
            # its name and meaning.
            "kind": "isf",
            "format": metadata.get("format", "unknown"),
            "producer": metadata.get("producer", {}),
            "base_types": len(base_types),
            "structs": structs,
            "unions": unions,
            "enums": len(enums),
            "symbols": len(symbols),
            "banner": banner,
        }
        click.echo(json.dumps(result, indent=2))
    else:
        click.echo(f"ISF: {isf_path}")
        click.echo(f"  Format: {metadata.get('format', 'unknown')}")
        producer = metadata.get("producer", {})
        # Prefer Pakunoda's nested identity: the outer name is the
        # `VOL3_PRODUCER_NAME` compatibility identity on everything we emit,
        # so printing it would report `dwarf2json` for our own output.
        identity = producer.get(PAKUNODA_PROVENANCE_KEY) or producer
        click.echo(f"  Producer: {identity.get('name', '?')} v{identity.get('version', '?')}")
        click.echo(f"  Base types: {len(base_types)}")
        click.echo(f"  Structs: {structs}")
        click.echo(f"  Unions: {unions}")
        click.echo(f"  Enums: {len(enums)}")
        click.echo(f"  Symbols: {len(symbols)}")
        if banner:
            click.echo(f"  Banner: {banner[:80]}{'...' if len(banner) > 80 else ''}")

        # Show key types presence
        key_types = ["task_struct", "mm_struct", "file", "dentry", "inode", "module"]
        present = [t for t in key_types if t in user_types]
        missing = [t for t in key_types if t not in user_types]
        if present:
            click.echo(f"  Key types present: {', '.join(present)}")
        if missing:
            click.echo(f"  Key types missing: {', '.join(missing)}")


#: Past this many physical segments the list is elided. A LiME capture has two
#: to five; a long list would bury the size and banner lines that follow it.
_MAX_LISTED_SEGMENTS = 8


def _format_size(num_bytes: int) -> str:
    """Bytes in the largest unit that keeps the number readable.

    Binary multiples with decimal-looking labels, matching `memory_dump`'s
    existing ``/ 1024**3`` spelled as "GB". The unit has to adapt because the
    same helper prints a whole 3 GB image and the 640 KB real-mode segment
    beneath it, and a fixed GB scale renders the second as ``0.00 GB``.
    """
    for limit, unit in ((1024**3, "GB"), (1024**2, "MB"), (1024, "KB")):
        if num_bytes >= limit:
            return f"{num_bytes / limit:.2f} {unit}"
    return f"{num_bytes} bytes"


def _physical_extent(dump: MemoryDump) -> tuple[list[tuple[int, int]], int]:
    """A dump's physical ranges and their total size.

    Shared by `_echo_dump_facts`, which prints these, and `_dump_payload`,
    which serialises them, so the two renderings of one fact cannot drift.
    """
    ranges = dump.format.physical_ranges()
    return ranges, sum(end - start for start, end in ranges)


def _dump_payload(
    path: Path,
    dump: MemoryDump,
    viability: DumpViability | None,
    banner: ScanResult | None,
) -> dict[str, Any]:
    """The ``--json`` shape for a memory dump.

    ``physical_end`` is **exclusive**, following `DumpFormat.physical_ranges`.
    LiME's on-disk ``end`` is inclusive and `LiMEFormat.physical_ranges`
    converts; repeating the raw on-disk convention here would be a one-byte lie
    a consumer would trip on.
    """
    ranges, physical_bytes = _physical_extent(dump)
    meta = banner.metadata if banner is not None else {}
    return {
        "kind": "dump",
        "path": str(path),
        "format": dump.format.name,
        "size_bytes": len(dump),
        "physical_bytes": physical_bytes,
        "segments": [
            {"physical_start": start, "physical_end": end, "size_bytes": end - start}
            for start, end in ranges
        ],
        "readable_segment_count": len(dump.format.readable_ranges()),
        "viable": None if viability is None else viability.is_viable,
        "viability_reason": None if viability is None else viability.reason,
        "banner": meta.get("banner_text"),
        "kernel_version": meta.get("kernel_version"),
        "detected_arch": meta.get("detected_arch"),
    }


def _echo_dump_facts(path: Path, dump: MemoryDump) -> None:
    """The instant half of a dump summary: what the container declares."""
    ranges, physical_bytes = _physical_extent(dump)
    click.echo(f"Dump: {path}")
    click.echo(f"  Format: {dump.format.name}")
    click.echo(f"  Size: {_format_size(len(dump))} ({len(dump):,} bytes)")
    click.echo(
        f"  Segments: {len(ranges)}, "
        f"{_format_size(physical_bytes)} of physical memory"
    )
    for index, (start, end) in enumerate(ranges[:_MAX_LISTED_SEGMENTS]):
        click.echo(
            f"    [{index}] {start:#014x}-{end:#014x}  {_format_size(end - start)}"
        )
    if len(ranges) > _MAX_LISTED_SEGMENTS:
        click.echo(f"    ... and {len(ranges) - _MAX_LISTED_SEGMENTS} more")
    extra = len(dump.format.readable_ranges()) - len(ranges)
    if extra > 0:
        # The `/proc/kcore` case: `ELFCoreFormat` reports a vmalloc window as
        # readable but not as RAM. Saying so stops the two counts from looking
        # like a contradiction.
        click.echo(
            f"  Also readable: {extra} further segment(s) that are not RAM "
            f"(vmalloc/module space)"
        )


def _echo_dump_banner(banner: ScanResult | None) -> None:
    """The kernel identity a banner carries, or an honest note that there is none."""
    if banner is None:
        click.echo("  Banner: not found")
        click.echo(
            "  No Linux kernel banner is present, so this may not be a Linux "
            "memory image."
        )
        return
    text = str(banner.metadata.get("banner_text", "")).strip()
    for label, key in (("Kernel", "kernel_version"), ("Arch", "detected_arch")):
        value = banner.metadata.get(key)
        if value:
            click.echo(f"  {label}: {value}")
    click.echo(f"  Banner: {text[:80]}{'...' if len(text) > 80 else ''}")


def _echo_dump_info(
    path: Path, json_output: bool, no_banner: bool, skip_viability_check: bool
) -> None:
    """Summarise a memory dump: what it is, how big, and which kernel is in it.

    Ordered so the operator is never waiting on something cheap. The container
    facts print immediately; viability runs next because it is one comparison
    on any dump with content, and knowing a capture is empty turns a silent
    ``Banner: not found`` into an explanation; the banner sweep, the only part
    that costs a pass over the image, runs last.

    Exits 0 on an unviable dump. `info` describes; `extract` is what judges.
    """
    try:
        with MemoryDump(path) as dump:
            if not json_output:
                _echo_dump_facts(path, dump)
            viability = (
                None if skip_viability_check else assess_dump_viability(dump)
            )
            # Carried as the reason rather than a bool so the narrowing that
            # makes it printable is the same test that decides to print it.
            unusable = (
                viability.reason
                if viability is not None and not viability.is_viable
                else None
            )
            skip_banner = no_banner or unusable is not None
            banner = (
                None if skip_banner
                else _scan_for_banner(dump, json_output)
            )
            if json_output:
                click.echo(json.dumps(
                    _dump_payload(path, dump, viability, banner), indent=2
                ))
            elif unusable is not None:
                click.echo(f"  {unusable}")
            elif not no_banner:
                _echo_dump_banner(banner)
    except MemoryAccessError as e:
        _fail(f"{path} cannot be read as a memory dump: {e}",
              code=_EXIT_UNREADABLE_DUMP, json_output=json_output)


def _scan_for_banner(dump: MemoryDump, json_output: bool) -> ScanResult | None:
    """`scanners.best_banner`, announcing itself first because it is the slow part.

    Everything above this line in a dump summary is instant; this is the one
    pass over the image. stderr, so the notice never contaminates the ``--json``
    payload on stdout, and suppressed entirely under ``--json`` so a harness's
    log stays clean.
    """
    if not json_output:
        click.echo(
            f"Scanning {_format_size(len(dump))} for the kernel banner...",
            err=True,
        )
    return best_banner(dump)


@main.command()
@click.argument(
    "isf_path", type=click.Path(exists=True, dir_okay=False, path_type=Path)
)
@click.option("--json", "json_output", is_flag=True)
@click.option("--strict", is_flag=True, help="Treat warnings as errors")
@click.option("-v", "--verbose", is_flag=True,
              help="Name every missing item behind each plugin verdict")
def validate(isf_path: Path, json_output: bool, strict: bool, verbose: bool) -> None:
    """Validate an ISF JSON file for Volatility 3 compatibility.

    ISF-only, unlike `info`: there is nothing to schema-check inside a memory
    image. A dump is refused with `_EXIT_NOT_AN_ISF` and a pointer at the
    command that does take one, rather than being described here as well --
    two commands that both accept anything would leave neither meaning much.
    Accepts ``.json`` and ``.json.xz``.
    """
    isf = _read_isf_or_exit(isf_path, sniff(isf_path), json_output)

    result = validate_isf(isf)

    if json_output:
        click.echo(json.dumps({
            "valid": result.is_valid,
            "errors": result.errors,
            "warnings": result.warnings,
            "plugin_readiness": _readiness_payload(isf),
        }, indent=2))
    else:
        if result.is_valid and not result.warnings:
            click.echo(f"Valid: {isf_path}")
        elif result.is_valid:
            click.echo(f"Valid with warnings: {isf_path}")
            for w in result.warnings:
                click.echo(f"  Warning: {w}")
        else:
            click.echo(f"Invalid: {isf_path}")
            for e in result.errors:
                click.echo(f"  Error: {e}")
        # A schema-valid profile can still be unusable by half the plugin set,
        # which is precisely the case `validate` used to report as "Valid".
        _echo_plugin_readiness(isf, verbose=verbose, err=False)

    if not result.is_valid:
        sys.exit(2)
    elif strict and result.warnings:
        sys.exit(1)


if __name__ == "__main__":  # pragma: no cover - exercised by subprocess tests
    # Reached only via `python -m pakunoda.cli`. Importing this module builds
    # the click group but invokes nothing, so without this guard the command
    # exits 0 having printed nothing -- a no-op that reads as success, which is
    # worse than a hard failure. Fail loudly instead, naming the spelling that
    # works.
    #
    # Deliberately NOT `main()`: running this module as __main__ imports
    # pakunoda.cli a second time under a different name, constructing every
    # command object twice (the runpy double-import hazard). A second supported
    # spelling is not worth that, so do not "fix" this by making it work --
    # `python -m pakunoda` (see __main__.py) is the supported form.
    #
    # sys.exit, not `raise SystemExit`, to match the four exit paths above.
    # A string argument exits 1 and prints to stderr.
    sys.exit(
        "pakunoda: run `python -m pakunoda` (or the `pakunoda` command); "
        "`python -m pakunoda.cli` is not a supported entry point"
    )
