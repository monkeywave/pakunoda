"""Click-based CLI for pakunoda.

Commands:
  extract  — Generate ISF JSON from a memory dump
  probe    — Discover artifacts without generating ISF
  info     — Summarise an ISF profile or a memory dump
  validate — Validate an ISF file for Volatility 3 compatibility
  register-donor — Convert a Volatility 2 module.dwarf into a registered donor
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
from pakunoda.arch.registry import get_arch, list_archs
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
from pakunoda.donor_registry import (
    AppendOutcome,
    DonorRegistryError,
    append_donor,
    build_donor_row,
    conflicting_row,
    load_manifest,
    release_from_system_map_name,
    write_manifest,
)
from pakunoda.errors import (
    GenerationError,
    MemoryAccessError,
    NotAnISFError,
    ParseError,
)
from pakunoda.generators.dwarfdump_isf import (
    build_dwarfdump_type_store,
    missing_required_types,
)
from pakunoda.generators.isf_validator import (
    MissingRequirement,
    PluginReadiness,
    Verdict,
    document_plugin_readiness,
    readiness_summary,
    validate_isf,
)
from pakunoda.pipeline import (
    ARCH_CAVEATS_KEY,
    Pipeline,
    PipelineResult,
    Vol3Loadability,
    assess_vol3_loadability,
)
from pakunoda.profile_selector import (
    ISF_CACHE_DIR,
    PROFILE_MANIFEST_PATH,
    distro_from_banner,
)
from pakunoda.recovery.dwarfdump_profile import load_dwarfdump
from pakunoda.recovery.system_map import parse_system_map_file
from pakunoda.scanners.linux_banner_scanner import (
    best_banner,
    kernel_release_from_banner,
)

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.type_store import TypeStore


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


def _echo_arch_caveats(result: PipelineResult, *, err: bool) -> None:
    """Name what the architecture the run bound could not do.

    The operator-facing half of `pipeline.ARCH_CAVEATS_KEY`, whose record was
    written on every run and read by nothing: a declared capability gap that
    reaches no operator is the same class of defect as a readiness verdict that
    exits 0 while the profile is unloadable. `pipeline._publish_arch_caveats`
    records the fact and formats nothing; this formats and records nothing.

    Silent when there is nothing to report, which is most runs -- x86_64,
    aarch64 and x86_32 answer every modelled question at their default width.
    The key is written either way, because an absent key means the discovery
    wave never ran, but "no gaps" is not news and a line saying so would train
    the reader to skip the one that matters.

    Reads the recorded block rather than ``result.architecture``, so the
    terminal and the ``--json`` payload cannot disagree about a run's caveats,
    and prints the block's ``detail`` -- the `repr` -- rather than its ``arch``:
    both `arch.registry.X86_32` and the PAE instance are named ``x86_32``, and
    on an IA-32 image which of the two translated addresses is the whole content
    of the record.

    Deliberately not routed through ``result.warnings``, for the reason
    `pipeline._publish_arch_caveats` gives: the corpus gate diffs that list, and
    a caveat about a capability the run never needed would rewrite rows there.
    """
    block = result.metadata.get(ARCH_CAVEATS_KEY)
    if not isinstance(block, dict):
        return
    caveats = block.get("caveats") or []
    if not caveats:
        return
    click.echo(f"  Arch caveats: {block.get('detail', block.get('arch'))}", err=err)
    for caveat in caveats:
        click.echo(f"    {caveat}", err=err)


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


def _ordered_missing(report: PluginReadiness) -> list[MissingRequirement]:
    """*report*'s missing items, the ones that are fatal first.

    A compact row shows `_READINESS_ITEMS_SHOWN` of them and elides the rest,
    so which item comes first decides what the operator is told. Declaration
    order put ``type maple_tree: no definition`` -- an ``optional_set_type_class``
    name absent from every kernel below 6.1, and therefore not a problem at all
    on a 4.19 profile -- ahead of ``type module_sect_attr: no definition``,
    which is what makes pinned Volatility refuse the whole symbol table. The
    row read ``maple_tree ... (+1 more)`` and the ``+1`` was the only item that
    mattered.

    Stable within each group, so this reorders nothing else: it is
    `PluginReadiness.required_missing` first, then the remainder in the order
    the contract declares them.
    """
    # `required_missing` is exactly the non-optional items in declaration
    # order, so the two groups are a stable sort on that one flag -- False
    # before True -- and no identity bookkeeping is needed to keep a repeated
    # item from being counted in both halves.
    return sorted(report.missing, key=lambda item: item.optional)


def _echo_compact_row(report: PluginReadiness, *, width: int, err: bool) -> None:
    """One actionable plugin, its verdict, and the first item it wants."""
    named = _ordered_missing(report)[:_READINESS_ITEMS_SHOWN]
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

#: `register-donor` refused to register the donor it was handed. One code for
#: every refusal -- an unrecognised ``--arch``, a banner that names another
#: build, a ``module.dwarf`` missing a type Volatility binds unconditionally, a
#: manifest that is not manifest-shaped -- because all four call for the same
#: next step: fix the input and run it again. Nothing is written on this path;
#: the two writes are the last thing the command does and are atomic.
_EXIT_DONOR_REFUSED = 7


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
    # After the warnings and before the timing: a caveat is a standing property
    # of the profile just written, not an event during the run.
    _echo_arch_caveats(result, err=True)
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
        # A failure is where a capability gap is most likely to be the *cause*:
        # an architecture that cannot walk page tables cannot follow the
        # pointers the recovery legs follow, and the operator has no other way
        # to learn that from this output.
        _echo_arch_caveats(result, err=True)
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
    # The same judgement `extract` gates its own exit status on, asked here for
    # the same reason. Schema validity and loadability are different questions:
    # a document can satisfy the ISF schema completely and still be refused by
    # `LinuxKernelIntermedSymbols.__init__` before any plugin runs, and until
    # this call existed `validate` reported that document as "Valid with
    # warnings" and exited 0 -- the fail-open, in the one command whose entire
    # job is answering "can Volatility use this?".
    blocker = _blocking_verdict(assess_vol3_loadability(isf, result))

    if json_output:
        click.echo(json.dumps({
            "valid": result.is_valid,
            "loadable": blocker is None,
            "unloadable_reason": blocker.reason if blocker else "",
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
        if blocker is not None:
            _echo_unusable_profile(blocker, isf_path)

    if not result.is_valid:
        sys.exit(2)
    # Before `strict`, because this is not a matter of how strict the caller
    # asked to be: a profile the pinned Volatility refuses to construct a
    # symbol table from is unusable at any strictness. Shares `extract`'s code
    # so a harness can test the one condition once.
    if blocker is not None:
        sys.exit(_EXIT_UNUSABLE_PROFILE)
    if strict and result.warnings:
        sys.exit(1)


def _donor_banner(
    dump_path: Path | None, banner_text: str | None, json_output: bool
) -> str:
    """The banner to store on the donor row, from a dump or from the operator.

    Reading it out of the image is the supported way and the reason ``--dump``
    exists: tier T0 matches a normalised banner for *equality*, so a banner
    that is one byte away from the image's own is worse than none -- it demotes
    every selection for that build to a scored guess while looking correct in
    the manifest. `best_banner` ranks candidates by the evidence that separates
    the real ``linux_banner`` from the other copies of the same version string,
    which on ``debian32-memdump3.raw`` is eight hits and one answer.

    ``--banner`` is the escape hatch for an operator registering a donor
    without the image in hand, and is deliberately not the default.
    """
    if banner_text is not None:
        return banner_text
    if dump_path is None:
        _fail(
            "register-donor needs a banner: pass --dump to read it from the "
            "image (preferred) or --banner to state it",
            code=_EXIT_DONOR_REFUSED,
            json_output=json_output,
        )
    try:
        with MemoryDump(dump_path) as dump:
            found = best_banner(dump)
    except (MemoryAccessError, OSError) as e:
        _fail(
            f"cannot read {dump_path}: {e}",
            code=_EXIT_UNREADABLE_DUMP,
            json_output=json_output,
        )
    if found is None or not found.data:
        _fail(
            f"no Linux banner in {dump_path}; pass --banner to state it",
            code=_EXIT_DONOR_REFUSED,
            json_output=json_output,
        )
    return found.data.decode("ascii", errors="replace")


def _donor_isf_out(
    isf_out: Path | None,
    kernel_version: str,
    arch_name: str,
    distro: str | None = None,
) -> Path:
    """Where the converted donor ISF goes.

    Defaults into ``ISF_CACHE_DIR`` -- the directory `profile_selector` already
    resolves a relative ``isf_path`` against -- so a donor registered with no
    ``-o`` lands beside the harvested corpus and moves with
    ``PAKUNODA_CACHE_DIR``.

    The name follows the corpus convention ``<Distro>_<release>_<arch>``,
    *including* the distro when the banner names one. Leaving it out was a
    silent overwrite: ``4.19.0-12-686_x86_32.json`` is the same file for a
    Debian donor and an Ubuntu one, so registering the second replaced the
    first's bytes while the manifest went on describing the first. Not one of
    the 8,756 corpus filenames begins with a digit -- every one of them leads
    with its distro -- so this spelling is the corpus's, not a new one.

    ``None`` distro -- a banner naming no distro this corpus labels -- keeps
    the old two-part name rather than inventing a label, which is
    `donor_registry.build_donor_row`'s answer to the same question.
    """
    if isf_out is not None:
        return isf_out
    stem = f"{kernel_version}_{arch_name}"
    if distro:
        stem = f"{distro}_{stem}"
    return ISF_CACHE_DIR / f"{stem}.json"


def _donor_release(system_map_path: Path | None) -> str | None:
    """The release the donor's own artifacts name, warning when they do not.

    The `donor_registry.release_from_system_map_name` docstring has why this
    is the only channel. What matters at the call site is that ``None`` means
    *unverified*, not *agreed*: a renamed map degrades to a warning rather
    than a refusal, because unzipping the map to a bare ``System.map`` is what
    this command's own worked example used to produce, and refusing a
    legitimate registration over a filename would be a worse failure than the
    one being guarded.
    """
    if system_map_path is None:
        return None  # the symbol-less warning in `_donor_type_store` covers it
    release = release_from_system_map_name(system_map_path)
    if release is None:
        click.echo(
            f"warning: {system_map_path.name!r} is not named "
            f"System.map-<release>, so the donor's own kernel release cannot "
            f"be read and nothing checks that this module.dwarf describes the "
            f"kernel in the image",
            err=True,
        )
    return release


def _donor_type_store(
    module_dwarf: Path,
    arch: ArchDefinition,
    *,
    system_map_path: Path | None,
    banner: str,
    release: str,
    json_output: bool,
) -> TypeStore:
    """The donor's converted types and symbols, or a refusal that wrote nothing.

    Every refusal the *conversion* can raise lives here, so `register_donor`
    goes on to the manifest with three facts already settled: the
    ``module.dwarf`` parsed, the ``System.map`` parsed when one was given, and
    the type classes Volatility binds unconditionally are all present. Split
    out for that boundary rather than for length -- reads and refusals here,
    nothing that touches the disk. The row's own refusals are separate and
    stay at the call site, next to the writes they guard.

    *system_map_path* is optional and its absence is warned about rather than
    refused, because the dump's own kallsyms can supply the function symbols;
    what it cannot supply on a pre-BTF kernel is the data symbols, which is the
    half the map is for.
    """
    try:
        symbols = (
            parse_system_map_file(system_map_path)
            if system_map_path is not None
            else None
        )
        profile = load_dwarfdump(module_dwarf)
        store = build_dwarfdump_type_store(
            profile,
            arch,
            symbols=symbols,
            banner_bytes=banner.encode("ascii", errors="replace"),
            kernel_release=release,
        )
    except (ParseError, GenerationError, OSError) as e:
        _fail(
            f"cannot convert {module_dwarf}: {e}",
            code=_EXIT_DONOR_REFUSED,
            json_output=json_output,
        )

    # Asked before anything is written, because this is the question Volatility
    # answers with a ValueError during symbol-table construction -- before any
    # plugin runs -- and a donor that fails it is a file that can only ever
    # break a later run far from here.
    absent = missing_required_types(store)
    if absent:
        _fail(
            f"{module_dwarf} does not define {', '.join(absent)}, which "
            f"Volatility 3 binds unconditionally; this donor would refuse to "
            f"load",
            code=_EXIT_DONOR_REFUSED,
            json_output=json_output,
        )

    # Said out loud rather than left to the reader of a 33-line plugin report
    # much later: a symbol-less donor is the one failure mode of this command
    # that produces a file, registers a row, and still cannot be loaded.
    if not symbols:
        click.echo(
            "warning: no --system-map, so this donor carries types but no "
            "symbols; Volatility 3 will refuse the resulting profile unless "
            "the dump's own metadata supplies linux_banner and init_task",
            err=True,
        )
    return store


@main.command("register-donor")
@click.argument(
    "module_dwarf", type=click.Path(exists=True, dir_okay=False, path_type=Path)
)
@click.option("--arch", "arch_name", required=True,
              help="Architecture the donor describes; any registry spelling "
                   "(i386, i686, x86_32, x86 all mean IA-32)")
@click.option("--dump", "dump_path",
              type=click.Path(exists=True, dir_okay=False, path_type=Path),
              default=None,
              help="Read the banner from this memory image (preferred)")
@click.option("--banner", "banner_text", default=None,
              help="State the banner literally instead of reading an image")
@click.option("--system-map", "system_map_path",
              type=click.Path(exists=True, dir_okay=False, path_type=Path),
              default=None,
              help="The System.map shipped in the same Volatility 2 profile; "
                   "without it the donor carries types but no symbols")
@click.option("--kernel-version", "kernel_version", default=None,
              help="Kernel release; read from the banner when omitted")
@click.option("--distro", default=None,
              help="Distro label; read from the banner when omitted")
@click.option("-o", "--isf-out", "isf_out",
              type=click.Path(dir_okay=False, path_type=Path), default=None,
              help="Where to write the converted ISF (default: "
                   "<cache>/isf_profiles/<Distro>_<release>_<arch>.json)")
@click.option("--manifest", "manifest_path",
              type=click.Path(dir_okay=False, path_type=Path), default=None,
              help="Manifest to append to (default: the profile cache's)")
@click.option("--dry-run", is_flag=True,
              help="Convert and validate, then report without writing")
@click.option("--json", "json_output", is_flag=True, help="Machine-readable JSON output")
@click.option("-v", "--verbose", is_flag=True, help="Verbose debug output")
def register_donor(
    module_dwarf: Path,
    arch_name: str,
    dump_path: Path | None,
    banner_text: str | None,
    system_map_path: Path | None,
    kernel_version: str | None,
    distro: str | None,
    isf_out: Path | None,
    manifest_path: Path | None,
    dry_run: bool,
    json_output: bool,
    verbose: bool,
) -> None:
    """Convert a Volatility 2 module.dwarf into a registered donor profile.

    The offline half of the pre-BTF leg. ``dwarf2json`` -- which built all
    8,756 rows the profile cache holds -- reads DWARF *sections* out of an ELF
    file, so it cannot consume a Volatility 2 ``module.dwarf``, which is
    ``dwarfdump`` text. `generators.dwarfdump_isf` converts one; this command
    is what makes that reachable, and what writes the manifest row without
    which the conversion is a file nothing will ever select.

    Two writes, both at the end and both atomic: the ISF, and one appended row
    in the manifest `profile_selector` reads. Re-running is a no-op -- the
    append dedups on ``isf_path`` plus normalised banner plus release, which
    the live manifest's 268 duplicate filenames disprove as a single field --
    so this is safe to put in a script.

    **Harvest-time, never extract-time.** `pipeline` does not call any of this:
    a run that rewrote the manifest it was about to read would make its result
    depend on how often it had been run. Register the donor once, then run
    ``pakunoda extract`` as usual.

    The registered row is outside ``subsets.tiny``/``medium``/``full`` until a
    ``full`` re-extension, which this command does perform -- see
    `donor_registry._refreshed_subsets` for why the curated two are left alone.

    **Pass ``--system-map``.** A Volatility 2 Linux profile is a zip of
    ``module.dwarf`` *and* ``boot/System.map-<release>``, and the two halves
    answer different questions: the dwarf gives struct layouts, the map gives
    addresses. Without the map the donor carries its types and zero symbols,
    so the emitted profile has no ``linux_banner`` for
    ``volatility3.automagic.LinuxStacker`` to find and no ``init_task`` for
    ``pslist`` -- measured on the 4.19 i386 donor, where the map is the
    difference between a profile Volatility refuses and 173 ``pslist`` rows.
    The dump's own kallsyms supplies the function symbols either way; what it
    does not supply on that kernel is the data symbols, which is what the map
    is for.

    **Keep the map's name.** ``System.map-<release>`` is the donor's only
    statement of which kernel it describes -- its contents name no build, and
    every other input here is read off the image -- so a map unzipped under
    that name is what makes the command able to refuse a ``module.dwarf`` from
    a different build than the dump. A renamed map is accepted with a warning
    and the donor goes in unverified. To register a donor that genuinely
    describes another build, give it its own identity rather than the image's:
    ``--banner`` with that kernel's banner and ``--kernel-version``, with
    ``--dump`` left off.

    Example, the 4.19 i386 donor, both halves out of the one profile zip.
    Backslash continuations are left out because a docstring eats them;
    wrap the last line in a shell as usual.

    \b
        MAP=System.map-4.19.0-12-686
        unzip -p PROFILE.zip volatility/tools/linux/module.dwarf > module.dwarf
        unzip -p PROFILE.zip boot/$MAP > $MAP
        pakunoda register-donor module.dwarf --arch i386 --system-map $MAP --dump DUMP
    """
    _setup_logging(verbose)
    manifest = manifest_path if manifest_path is not None else PROFILE_MANIFEST_PATH

    arch = get_arch(arch_name)
    if arch is None:
        _fail(
            f"unknown architecture {arch_name!r}; known: "
            f"{', '.join(sorted(list_archs()))}",
            code=_EXIT_DONOR_REFUSED,
            json_output=json_output,
        )

    banner = _donor_banner(dump_path, banner_text, json_output)
    release = kernel_version or kernel_release_from_banner(banner)
    if not release:
        _fail(
            "cannot read a kernel release from the banner; pass "
            "--kernel-version",
            code=_EXIT_DONOR_REFUSED,
            json_output=json_output,
        )

    # The donor's own identity. Every other input to the row -- banner,
    # release, distro -- is read off the *image*, so this is the one fact that
    # can disagree with the rest, and the one that catches a module.dwarf from
    # a different build than the dump. Read here, before the conversion, so
    # the renamed-map warning reaches the operator ahead of the slow part;
    # *enforced* in `build_donor_row`, where no caller can route around it.
    donor_release = _donor_release(system_map_path)

    # Every refusal the conversion can raise, and nothing that writes: see
    # `_donor_type_store`. Past this line the types are proven and only the
    # row's own validations stand between here and the two writes.
    store = _donor_type_store(
        module_dwarf,
        arch,
        system_map_path=system_map_path,
        banner=banner,
        release=release,
        json_output=json_output,
    )

    # A pre-flight with ``require_file=False``: it runs every refusal except
    # the file check, so a banner naming another build or an unrecognised
    # architecture stops the command *before* it writes anything and leaves no
    # orphaned profile behind. Nothing the row is built from changes when the
    # ISF appears -- `Path.resolve()` is non-strict and every other input is
    # already in hand -- so the row this returns is the row the manifest gets.
    # Read once and handed to both the row and the filename, so the label the
    # distro-scoped tiers rank on and the label in the ISF's name cannot
    # disagree. `build_donor_row` derives the same value when handed None.
    label = distro if distro is not None else distro_from_banner(banner)
    target = _donor_isf_out(isf_out, release, arch.name, distro=label)
    try:
        row = build_donor_row(
            banner=banner,
            kernel_version=release,
            arch=arch_name,
            isf_path=target,
            distro=label,
            require_file=False,
            donor_release=donor_release,
        )
        document = load_manifest(manifest)
    except DonorRegistryError as e:
        _fail(str(e), code=_EXIT_DONOR_REFUSED, json_output=json_output)

    # Asked before the ISF is written, because the write is what destroys the
    # evidence: two donors resolving to one path leave the second one's bytes
    # on disk under the first one's row, and `append_donor` reports the
    # collision as an idempotent no-op. `-o` is the way out, and the operator
    # has to choose -- guessing a second name here would hide the collision
    # just as thoroughly.
    clash = conflicting_row(document, row)
    if clash is not None:
        _fail(
            f"{row['isf_path']} is already registered to kernel "
            f"{clash.get('kernel_version')!r}; writing this donor there would "
            f"replace that profile's bytes while its manifest row went on "
            f"describing it. Pass -o to write this donor somewhere else",
            code=_EXIT_DONOR_REFUSED,
            json_output=json_output,
        )

    if not dry_run:
        _write_isf(store.to_isf_dict(), target, indent=2)
        # The one refusal the pre-flight deferred, asked now that the file is
        # supposed to exist: the row that reaches the manifest still cannot
        # dangle, and a dangling row poisons donor selection far from its
        # cause. Spelled the way `build_donor_row` spells it, because this is
        # that check moved rather than a second one.
        written = target.expanduser()
        if not written.is_file():
            _fail(
                f"isf_path is not a file: {written}",
                code=_EXIT_DONOR_REFUSED,
                json_output=json_output,
            )
    try:
        outcome = append_donor(document, row)
        # Last of all, so an interruption can leave an unregistered profile on
        # disk -- harmless, and a re-run registers it -- but never a row
        # pointing at nothing.
        if not dry_run:
            write_manifest(manifest, outcome.document)
    except DonorRegistryError as e:
        _fail(str(e), code=_EXIT_DONOR_REFUSED, json_output=json_output)

    _echo_donor_registration(
        row, outcome, manifest=manifest, dry_run=dry_run, json_output=json_output
    )


def _echo_donor_registration(
    row: dict[str, Any],
    outcome: AppendOutcome,
    *,
    manifest: Path,
    dry_run: bool,
    json_output: bool,
) -> None:
    """Report what `register_donor` wrote, or would have written.

    The row goes out whole under ``--json`` because it is the thing a harness
    has to check: every field in it is a selection input, and a caller that has
    to re-read the manifest to see what was registered cannot tell an append
    from a no-op.
    """
    if json_output:
        click.echo(json.dumps({
            "kind": "donor_registration",
            "dry_run": dry_run,
            "appended": outcome.appended,
            "index": outcome.index,
            "total": outcome.total,
            "manifest": str(manifest),
            "row": row,
        }, indent=2))
        return
    if dry_run:
        verb = "would register"
    elif outcome.appended:
        verb = "registered"
    else:
        verb = "already registered"
    click.echo(f"{verb}: {row['filename']}")
    click.echo(f"  arch:           {row['arch']}")
    click.echo(f"  kernel version: {row['kernel_version']}")
    click.echo(f"  distro:         {row['distro']}")
    click.echo(f"  banner:         {row['banner'].strip()}")
    click.echo(f"  isf:            {row['isf_path']}")
    click.echo(f"  manifest:       {manifest} (row {outcome.index} of {outcome.total})")
    if not dry_run:
        click.echo(
            "The row is outside subsets.tiny/medium until a harvest re-run "
            "redraws them; subsets.full now covers it."
        )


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
