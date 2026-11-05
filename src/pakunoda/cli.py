"""Click-based CLI for pakunoda.

Commands:
  extract  — Generate ISF JSON from a memory dump
  probe    — Discover artifacts without generating ISF
  info     — Summarise an ISF profile or a memory dump
  validate — Validate an ISF file for Volatility 3 compatibility
  register-donor — Convert a Volatility 2 module.dwarf into a registered donor
  donor    — Manage the donor corpus: add, list, fetch, sync
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import shlex
import shutil
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, NoReturn

import click

from pakunoda import __version__, donor_index, profile_selector
from pakunoda.arch.detection import read_banner_arch
from pakunoda.arch.evidence import ArchSupport
from pakunoda.arch.registry import canonical_arch_name, get_arch, list_archs
from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import PAKUNODA_PROVENANCE_KEY
from pakunoda.core.dump_viability import DumpViability, assess_dump_viability
from pakunoda.core.isf_io import (
    VOL3_ISF_SUFFIXES,
    InputSniff,
    read_isf,
    refuse_on_sniff,
    sniff,
    vol3_discovery_problem,
)
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.donor_index import CollidingIndexError, DonorIndexError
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
from pakunoda.forced_recovery import FORCE_RECOVERY_TIERS, resolve_force_recovery_spec
from pakunoda.generators.dwarfdump_isf import (
    build_dwarfdump_type_store,
    missing_required_types,
)
from pakunoda.generators.isf_validator import (
    MissingRequirement,
    PluginReadiness,
    Verdict,
    banner_text,
    document_plugin_readiness,
    isf_pointer_size,
    readiness_summary,
    validate_isf,
)
from pakunoda.inspect_btf import BTFFileReport, inspect_btf_blob
from pakunoda.pipeline import (
    ARCH_CAVEATS_KEY,
    Pipeline,
    PipelineResult,
    Vol3Loadability,
    assess_vol3_loadability,
)
from pakunoda.pipeline_stages.result import blocking_verdict as _blocking_verdict
from pakunoda.profile_selector import (
    ISF_CACHE_DIR,
    PROFILE_MANIFEST_PATH,
    PROFILE_SOURCE_CACHE,
    PROFILE_SOURCE_INDEX,
    arch_named_by_banner,
    distro_from_banner,
)
from pakunoda.recovery.dwarfdump_profile import load_dwarfdump
from pakunoda.recovery.system_map import parse_system_map_file
from pakunoda.scanners.linux_banner_scanner import (
    best_banner,
    kernel_release_from_banner,
)

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping, Sequence

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.scan_result import ScanResult
    from pakunoda.core.type_store import TypeStore
    from pakunoda.core.upstream_defects import UpstreamDefect

    # Annotation-only, and that is the whole reason it is here rather than at
    # module scope: importing `donor_fetch` eagerly pulls in `urllib.request`
    # -> `http.client` -> `email.parser`, measured at 12.3 ms of the CLI's
    # import cost, on every `pakunoda --version` that never touches the donor
    # leg. `profile_selector._donor_fetcher` keeps its own `donor_fetch`
    # import function-local for exactly this reason; the two runtime users
    # here -- `donor fetch` and `donor sync` -- import inside their bodies.
    from pakunoda.donor_fetch import FetchOutcome
    from pakunoda.generators.isf_validator import ValidationResult
    from pakunoda.scanners.base import Scanner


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
        click.echo(
            json.dumps(
                {
                    "viable": False,
                    "reason": viability.reason,
                    "pages_examined": viability.pages_examined,
                    "distinct_pages": viability.distinct_pages,
                },
                indent=2,
            )
        )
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


#: What a defect line says it is. The wording carries the whole point of
#: `core.upstream_defects`: the item beneath a COMPLETE row is Volatility's
#: bug, and reading it as one more thing our profile failed to supply is the
#: confusion that registry exists to prevent.
_DEFECT_PREFIX = "(Volatility bug, not a profile gap)"

#: What a source-read entry appends. `core.upstream_defects.DefectEvidence`
#: keeps the two evidence classes distinguishable in the table, and printing
#: them identically here would undo that on the one surface a human reads.
#:
#: Worded as *not reproduced on ground truth* rather than "never executed".
#: The admission rule `core.upstream_defects` enforces is reproduction against
#: a dwarf2json ground-truth ISF, and two entries have since been executed
#: against a real 7.0 image on a Pakunoda profile without meeting it -- so a
#: tag saying they had only been read would now be false.
_UNREPRODUCED_SUFFIX = " [not reproduced on ground truth]"


#: What an entry conditioned on an image feature appends. The readiness report
#: keeps such an entry when the profile does not state the feature, so the row
#: must say the defect bites only images that have it. True in both cases the
#: entry is shown: the profile states the feature, or states nothing.
_IMAGE_CONDITION_SUFFIX = " [only on images with {condition}]"


def _defect_line(defect: UpstreamDefect) -> str:
    """One upstream defect as a verbose row prints it, evidence class included."""
    suffix = "" if defect.reproduced_on_ground_truth else _UNREPRODUCED_SUFFIX
    if defect.image_condition is not None:
        suffix += _IMAGE_CONDITION_SUFFIX.format(condition=defect.image_condition)
    return f"      {_DEFECT_PREFIX} {defect.summary}{suffix}"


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

    The defect lines come last, after the gaps, because they answer a
    different question: `generators.isf_validator.PluginReadiness.
    upstream_defects` records bugs in Volatility, and a COMPLETE row can carry
    one. They reached `--json` and nothing else, so an operator reading "33 of
    33 complete" was told nothing about the plugins that will still fail --
    the same defect `_echo_arch_caveats` was written for, a declared limitation
    that reaches no operator.
    """
    click.echo(f"  {_verdict_label(report.verdict):<14} {report.plugin}", err=err)
    if report.reason:
        click.echo(f"      (not applicable) {report.reason}", err=err)
    for item in report.missing:
        click.echo(f"      {item}", err=err)
    for note in report.indeterminate:
        click.echo(f"      (not checked) {note}", err=err)
    for note in report.expected_absent:
        click.echo(f"      (not expected) {note}", err=err)
    for defect in report.upstream_defects:
        click.echo(_defect_line(defect), err=err)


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


def _echo_readiness_rows(reports: tuple[PluginReadiness, ...], *, verbose: bool, err: bool) -> None:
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
        "Also ensure no other ISF files with the same kernel exist under the -s directory.",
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
    fmt = "%(asctime)s %(name)s [%(levelname)s] %(message)s" if debug else "%(name)s: %(message)s"
    logging.basicConfig(
        level=_log_level(verbose, debug=debug, quiet=quiet),
        format=fmt,
        datefmt="%H:%M:%S",
        stream=sys.stderr,
    )


def _log_level(verbose: bool, *, debug: bool, quiet: bool) -> int:
    """The root-logger level the flags ask for; verbosity beats ``--quiet``."""
    if debug or verbose:
        return logging.DEBUG
    if quiet:
        return logging.ERROR
    return logging.WARNING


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


def _parse_force_recovery(
    ctx: click.Context,
    param: click.Parameter,
    value: str | None,
) -> frozenset[str]:
    """Click callback: parse --force-recovery into a frozenset of tier names.

    A bare flag arrives as ``all`` (its ``flag_value``), so an empty value can
    only be spelled out -- ``--force-recovery=`` -- and is refused rather than
    read as every tier.
    """
    if value is None:
        return frozenset()
    if not value.replace(",", "").strip():
        raise click.BadParameter(FORCE_RECOVERY_EMPTY_SPEC)
    try:
        return resolve_force_recovery_spec(value)
    except ValueError as e:
        raise click.BadParameter(_force_recovery_misuse(value, str(e))) from e


#: `_parse_force_recovery`'s refusal of an explicitly empty tier list.
FORCE_RECOVERY_EMPTY_SPEC = "empty tier list; pass --force-recovery=all or name the tiers to force"


def _force_recovery_misuse(value: str, message: str) -> str:
    """*message*, plus a placement hint when click took the dump path as tiers.

    ``extract --force-recovery dump.lime`` hands the path to the option, because
    the option takes an optional value; the tier error alone does not say so.
    """
    if not Path(value).exists():
        return message
    return (
        f"{message}. '{value}' is a file: put --force-recovery after the dump "
        "path or pass --force-recovery=all"
    )


@click.group()
@click.version_option(version=__version__, prog_name="pakunoda")
def main() -> None:
    """pakunoda — Volatility 3 ISF extractor from raw Linux memory dumps."""


@main.command()
@click.argument("dump", type=click.Path(exists=True, path_type=Path))
@click.option(
    "-o",
    "--output",
    "output_spec",
    type=str,
    default=None,
    help="Output ISF path. A directory writes "
    "<dumpname>_profile.isf.json inside it "
    "(default: <dump>_profile.isf.json next to the dump)",
)
@click.option(
    "--arch",
    default="auto",
    type=click.Choice(["auto"] + list_archs(), case_sensitive=False),
    help="Target architecture (default: auto)",
)
@click.option("--json", "json_output", is_flag=True, help="Machine-readable JSON output")
@click.option("-v", "--verbose", is_flag=True, help="Verbose debug output")
@click.option(
    "-d", "--debug", is_flag=True, help="Debug mode: timestamped step-by-step diagnostics"
)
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
        "window on the kallsyms slow path -- on every leg, the no-BTF donor "
        "and structural-recovery legs included. What it cannot interrupt is "
        "one pattern sweep, which runs to completion in C: measured, 0.4 "
        "seconds per GB of image warm and 1.6 cold. Donor *downloads* are "
        "bounded separately, by their own per-request socket timeout. So it "
        "is a soft bound, overrun by seconds, not a hard kill."
    ),
)
@click.option(
    "--research",
    "research_algorithms",
    is_flag=False,
    flag_value="all",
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
    "--force-recovery",
    "force_recovery_tiers",
    is_flag=False,
    flag_value="all",
    callback=_parse_force_recovery,
    metavar="[TIERS]",
    help=(
        "Run recovery tiers even when nothing they supply is missing, and "
        "record a per-tier cross-check against the emitted table (metadata "
        "key forced_recovery_crosscheck_provenance; a disagreement is also a "
        "warning). Without value: all tiers. Comma-separated to select: "
        f"{', '.join(FORCE_RECOVERY_TIERS)}. Gap-fill only: kallsyms still "
        "wins every name. Costs full-dump scans."
    ),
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
@click.option(
    "--no-donor",
    "skip_donor",
    is_flag=True,
    default=False,
    help=(
        "Do not consider a donor profile: no index lookup, no cache probe, no "
        "selection. The kallsyms scan still runs and still feeds structural "
        "recovery. Use on an air-gapped host, for a run that must not depend "
        "on the local cache, or to tell a donor's answer from a structural one."
    ),
)
@click.option(
    "--no-layout-leg",
    "no_layout_leg",
    is_flag=True,
    default=False,
    help=(
        "Skip the layout-recovery leg, which pins the pslist/pstree layout "
        "from the image's own init_task and task ring on a no-BTF kernel with "
        "kallsyms. Use to tell its answer from a donor's."
    ),
)
@click.option(
    "--offline",
    "offline",
    is_flag=True,
    default=False,
    help=(
        "Never reach the network. Donor selection still runs against whatever "
        "is already on disk; only fetching a profile that is missing is "
        "refused."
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
    force_recovery_tiers: frozenset[str],
    skip_btf: bool,
    allow_unvalidated_profile: bool,
    skip_donor: bool,
    no_layout_leg: bool,
    offline: bool,
    skip_viability_check: bool,
) -> None:
    """Generate Volatility 3 ISF JSON from a raw memory dump.

    Exit status: 0 on a loadable profile, 2 when no profile was produced,
    3 when one was written that Volatility 3 cannot load, 4 when --timeout
    passed (nothing is written on that path).
    """
    _setup_logging(verbose, debug=debug, quiet=quiet)
    if research_list:
        _echo_research_list()
        return
    output = _resolve_output_path(dump, output_spec)
    config = PakunodaConfig(
        arch=arch,
        research_algorithms=research_algorithms,
        skip_btf=skip_btf,
        allow_unvalidated_profile=allow_unvalidated_profile,
        skip_donor=skip_donor,
        layout_leg=not no_layout_leg,
        offline=offline,
        skip_viability_check=skip_viability_check,
        scan_timeout_seconds=timeout_seconds,
        force_recovery_tiers=force_recovery_tiers,
    )
    pipeline = Pipeline()
    if not quiet:
        _echo_extract_header(dump, arch, research_algorithms, force_recovery_tiers)
    result = pipeline.run(dump, config, progress=None if quiet else _echo_progress)
    _finish_extract(
        dump,
        result,
        output,
        config.output_indent,
        arch=arch,
        json_output=json_output,
        quiet=quiet,
        verbose=verbose,
    )


def _echo_research_list() -> None:
    """Print the research algorithms and groups ``--research-list`` asks for."""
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


def _echo_extract_header(
    dump: Path,
    arch: str,
    research_algorithms: frozenset[str],
    force_recovery_tiers: frozenset[str],
) -> None:
    """The stderr preamble naming the tool, the dump and the options in force.

    ``json_output`` is deliberately NOT part of the guard around this any
    more. It conflated "do not corrupt the payload" with "be silent", and the
    two are different: the payload owns stdout, every line here goes to
    stderr, and the real consumer proves they cannot collide -- the
    ground-truth harness captures the two streams into separate pipes and
    parses stdout only. ``--quiet`` remains the one flag that means silence.
    """
    click.echo(
        f"pakunoda v{__version__} — Volatility 3 ISF extractor",
        err=True,
    )
    click.echo(f"Dump: {dump}", err=True)
    click.echo(f"Arch: {arch}", err=True)
    if research_algorithms:
        click.echo(f"Research: {', '.join(sorted(research_algorithms))}", err=True)
    if force_recovery_tiers:
        click.echo(f"Forced recovery: {', '.join(sorted(force_recovery_tiers))}", err=True)


def _finish_extract(
    dump: Path,
    result: PipelineResult,
    output: Path,
    indent: int,
    *,
    arch: str,
    json_output: bool,
    quiet: bool,
    verbose: bool,
) -> None:
    """Report a finished run, write its profile, and exit with its status.

    The two ways a run reaches no usable output are reported identically and
    exited differently. `timed_out` is tested first, and independently of
    `isf_json`, because it must hold for a `PipelineResult` this CLI did not
    build: a test double or a third-party driver -- the same threat model
    `_blocking_verdict` and `PipelineResult.loadability` name -- can hand back
    a result that claims both. `Pipeline` never produces that shape (see
    `_RunClock.begin`), but a front end that writes a profile because it
    trusted an invariant it does not own is how a truncated ISF that
    Volatility silently half-loads reaches disk.

    Everything after that is the loadability question, which is separate:
    "did the pipeline produce an ISF?" (`isf_json`) and "can Volatility load
    it?" (`result.loadability`) have different answers on the structural leg.
    The write is gated on the first and the exit status on the second, so the
    unusable profile still lands on disk for the ablation to measure while the
    run still reports the failure.
    """
    if result.timed_out or result.isf_json is None:
        _echo_extraction_failure(result, arch=arch, json_output=json_output, quiet=quiet)
        sys.exit(_EXIT_TIMEOUT if result.timed_out else _EXIT_NO_PROFILE)
    final_path = _write_isf(result.isf_json, output, indent)
    _record_discovery_problem(result, final_path)
    blocker = _blocking_verdict(result.loadability)
    if json_output:
        click.echo(
            json.dumps(
                _extract_payload(result, final_path, blocker=blocker),
                indent=2,
                default=str,
            )
        )
    elif not quiet:
        _echo_written_profile(dump, result, final_path, blocker, arch=arch, verbose=verbose)
    if blocker is not None:
        sys.exit(_EXIT_UNUSABLE_PROFILE)


def _record_discovery_problem(result: PipelineResult, final_path: Path) -> None:
    """Warn on *result* when Volatility 3 would not discover *final_path*.

    Recorded on the result rather than printed beside the paste-ready
    commands, because those print on one of four paths: `--json` consumers
    read `output_path` and would see nothing, `--quiet` prints nothing, and an
    unusable profile takes the other branch and still lands on disk under the
    same unfindable name. A warning about where the file went belongs wherever
    the file is reported.
    """
    discovery = vol3_discovery_problem(final_path)
    if discovery is not None:
        result.warnings.append(discovery)


def _echo_written_profile(
    dump: Path,
    result: PipelineResult,
    final_path: Path,
    blocker: Vol3Loadability | None,
    *,
    arch: str,
    verbose: bool,
) -> None:
    """The terminal report for a run that wrote a profile, usable or not."""
    _echo_extract_summary(result, final_path, arch=arch, verbose=verbose)
    if blocker is None:
        _echo_ready_to_use(dump, final_path)
    else:
        _echo_unusable_profile(blocker, final_path)


def _extract_payload(
    result: PipelineResult, final_path: Path, *, blocker: Vol3Loadability | None
) -> dict[str, object]:
    """The ``--json`` shape for a run that wrote a profile.

    ``success`` is loadability, not emission: a profile Volatility cannot load
    wins nothing, so calling it a success was the bug this replaces.
    ``output_path`` is present either way -- the file was written either way,
    and a consumer that wants the unusable artifact needs to be told where it
    is.

    ``unusable_reason`` is prose for the one failure that is not inferable from
    ``errors``: a broken pre-plugin gate leaves ``errors`` empty, because it is
    not an ISF validation finding at all. Always present so the key set is the
    same on both outcomes; empty string when the profile is loadable.

    ``errors`` is emitted because a profile can be emitted *and* have recorded
    errors: the emitting leg of the pipeline sets success=True unconditionally,
    while Pipeline._record_validation appends ISF schema violations to
    result.errors. Omitting this key made a schema-invalid (Vol3-unloadable)
    profile report "success": true with no trace of the failure anywhere in the
    JSON. Emitting it here keeps all three JSON sites -- this one, the failure
    path, and `validate` -- agreeing on the key set.

    ``metadata`` says which reconstruction path ran, and -- on the fallback
    path -- which donor profile was selected and what the structural gate
    concluded; consumers previously had to infer the path by string-matching
    warning prose. ``plugin_readiness`` carries per-plugin verdicts, so a
    consumer can gate on the plugin it is about to run rather than on the
    profile as a whole.
    """
    return {
        "success": blocker is None,
        "output_path": str(final_path),
        "unusable_reason": "" if blocker is None else blocker.reason,
        "kernel_version": result.kernel_version,
        "architecture": result.measured_arch,
        **_store_counts(result.type_store),
        "errors": result.errors,
        "warnings": result.warnings,
        "timings": {k: round(v, 3) for k, v in result.timings.items()},
        "metadata": result.metadata,
        "plugin_readiness": _readiness_payload(
            result.isf_json or {},
            arch=result.measured_arch,
            kernel_config=result.kernel_config,
        ),
    }


def _store_counts(ts: TypeStore | None) -> dict[str, int]:
    """The ``type_count``/``symbol_count`` pair of the ``--json`` payload."""
    return {
        "type_count": ts.type_count if ts else 0,
        "symbol_count": ts.symbol_count if ts else 0,
    }


def _echo_extract_summary(
    result: PipelineResult, final_path: Path, *, arch: str, verbose: bool
) -> None:
    """The terminal summary for a run that wrote a profile, usable or not.

    A written profile can still carry validation errors, so a terminal user who
    only ever sees warnings would be told the run was clean when it was not;
    errors print first, matching the ordering of the failure path. The arch
    caveats come after the warnings and before the timing: a caveat is a
    standing property of the profile just written, not an event during the run.
    """
    click.echo("", err=True)  # separate the summary from the scan log
    _echo_detected_arch(arch, result)
    click.echo(f"ISF generated: {final_path}", err=True)
    _echo_store_counts(result.type_store)
    if result.kernel_version:
        click.echo(f"  Kernel: {result.kernel_version}", err=True)
    _echo_errors_and_warnings(result)
    _echo_arch_caveats(result, err=True)
    click.echo(f"  Time: {result.timings.get('total', 0):.2f}s", err=True)
    _echo_plugin_readiness(
        result.isf_json or {},
        arch=result.measured_arch,
        kernel_config=result.kernel_config,
        verbose=verbose,
        err=True,
    )


def _echo_store_counts(ts: TypeStore | None) -> None:
    """The one-line type/symbol/enum/base-type census, when there is a store."""
    if ts:
        click.echo(
            f"  Types: {ts.type_count}  Symbols: {ts.symbol_count}  "
            f"Enums: {ts.enum_count}  Base types: {ts.base_type_count}",
            err=True,
        )


def _echo_errors_and_warnings(result: PipelineResult) -> None:
    """Every recorded error, then every warning, one per stderr line."""
    for e in result.errors:
        click.echo(f"  Error: {e}", err=True)
    for w in result.warnings:
        click.echo(f"  Warning: {w}", err=True)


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
        "  Not tried: the --research structural-recovery leg, which this run was eligible for.",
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
        click.echo(
            json.dumps(
                {
                    "success": False,
                    "errors": result.errors,
                    "warnings": result.warnings,
                },
                indent=2,
            )
        )
    elif not quiet:
        _echo_extraction_failure_text(result, arch=arch)


def _echo_extraction_failure_text(result: PipelineResult, *, arch: str) -> None:
    """The terminal report for a run that produced no ISF.

    The arch caveats are printed because a failure is where a capability gap
    is most likely to be the *cause*: an architecture that cannot walk page
    tables cannot follow the pointers the recovery legs follow, and the
    operator has no other way to learn that from this output.
    """
    _echo_detected_arch(arch, result)
    click.echo("Extraction failed:", err=True)
    _echo_errors_and_warnings(result)
    _echo_arch_caveats(result, err=True)
    if result.research_leg_untried:
        _echo_research_leg_hint(err=True)


@main.command()
@click.argument("dump", type=click.Path(exists=True, path_type=Path))
@click.option(
    "--arch", default="auto", type=click.Choice(["auto"] + list_archs(), case_sensitive=False)
)
@click.option(
    "-s",
    "--scanner",
    multiple=True,
    type=click.Choice(["btf", "kallsyms", "banner", "dtb"]),
    help="Scanners to run (default: all)",
)
@click.option("--json", "json_output", is_flag=True)
@click.option("-v", "--verbose", is_flag=True)
@click.option(
    "-d", "--debug", is_flag=True, help="Debug mode: timestamped step-by-step diagnostics"
)
@click.option(
    "--research",
    "research_algorithms",
    is_flag=False,
    flag_value="all",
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
        _echo_research_list()
        return
    config = PakunodaConfig(
        arch=arch,
        research_algorithms=research_algorithms,
        skip_viability_check=skip_viability_check,
    )
    arch_def = get_arch(arch) if arch != "auto" else None
    scanners_to_run = scanner or ("banner", "dtb", "btf", "kallsyms")
    all_results = _probe_scan(dump, scanners_to_run, arch_def, config, json_output)
    if all_results is not None:
        _echo_probe_results(all_results, json_output)


def _probe_scanner_map() -> dict[str, type[Scanner]]:
    """The scanner class behind each ``probe --scanner`` name, imported lazily."""
    from pakunoda.scanners.btf_scanner import BTFScanner
    from pakunoda.scanners.dtb_scanner import DTBScanner
    from pakunoda.scanners.kallsyms_scanner import KallsymsScanner
    from pakunoda.scanners.linux_banner_scanner import LinuxBannerScanner

    return {
        "banner": LinuxBannerScanner,
        "dtb": DTBScanner,
        "btf": BTFScanner,
        "kallsyms": KallsymsScanner,
    }


def _probe_scan(
    dump: Path,
    scanners_to_run: Sequence[str],
    arch_def: ArchDefinition | None,
    config: PakunodaConfig,
    json_output: bool,
) -> list[dict[str, object]] | None:
    """Every hit of every named scanner, or ``None`` when the dump is unviable.

    Running four scanners across a dump with one distinct page takes minutes
    to reach "No artifacts found." -- a message about the kernel when the
    problem is the capture. So the viability pre-flight runs first and, when
    it fails, says what was measured instead.
    """
    scanner_map = _probe_scanner_map()
    all_results: list[dict[str, object]] = []
    with MemoryDump(dump) as md:
        if not config.skip_viability_check:
            viability = assess_dump_viability(md)
            if not viability.is_viable:
                _echo_unviable(viability, json_output)
                return None
        for name in scanners_to_run:
            cls = scanner_map.get(name)
            if cls is None:
                continue
            all_results.extend(_probe_entry(r) for r in cls().scan(md, arch_def, config))
    return all_results


def _probe_entry(r: ScanResult) -> dict[str, object]:
    """One scan hit flattened for ``probe``, minus its bulky metadata."""
    entry: dict[str, object] = {
        "scanner": r.scanner_name,
        "offset": f"{r.offset:#x}",
        "confidence": round(r.confidence, 3),
        "evidence": list(r.evidence),
    }
    entry.update({k: v for k, v in r.metadata.items() if k not in ("banner_bytes", "symbols")})
    return entry


def _echo_probe_results(all_results: list[dict[str, object]], json_output: bool) -> None:
    """Print ``probe``'s hits as JSON or as one line per hit."""
    if json_output:
        click.echo(json.dumps(all_results, indent=2))
        return
    if not all_results:
        click.echo("No artifacts found.")
    for entry in all_results:
        click.echo(
            f"[{entry['scanner']}] offset={entry['offset']}  "
            f"confidence={entry['confidence']}  evidence={entry['evidence']}"
        )


@main.command()
@click.argument("target", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--json", "json_output", is_flag=True)
@click.option(
    "--no-banner",
    "no_banner",
    is_flag=True,
    help="Skip the kernel-banner sweep when summarising a memory "
    "dump. The sweep is one pass over the whole image -- about "
    "0.4 s per GB warm, 1.6 s cold. It is the only slow step "
    "on a dump that holds content; on a failed acquisition of "
    "all-identical pages the viability pre-flight also reads "
    "the whole image, and --skip-viability-check is what "
    "avoids that one.",
)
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
    _setup_logging(False)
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


def _read_isf_or_exit(path: Path, verdict: InputSniff, json_output: bool) -> dict[str, Any]:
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


def _fail_unknown_arch(arch_name: str, json_output: bool) -> NoReturn:
    """Refuse an ``--arch`` the registry does not know, and list what it does.

    One wording for the whole tool. ``register-donor`` and ``donor list`` each
    spelled this out, and `_add_one_donor` names the same registry in a third
    message; the list of known spellings has to come from `list_archs` at the
    moment of the refusal, because an architecture that closes its capability
    gaps becomes selectable by existing rather than by somebody remembering to
    edit a message.
    """
    _fail(
        f"unknown architecture {arch_name!r}; known: {', '.join(sorted(list_archs()))}",
        code=_EXIT_DONOR_REFUSED,
        json_output=json_output,
    )


def _fail_no_release(option: str, json_output: bool) -> NoReturn:
    """Refuse a banner no kernel release can be read from, naming the way out.

    *option* is the flag that supplies one by hand, and it genuinely differs
    between the two callers -- ``register-donor`` takes ``--kernel-version``
    and ``donor fetch`` takes ``--kernel`` -- which is why it is a parameter
    rather than a third literal in the message.
    """
    _fail(
        f"cannot read a kernel release from the banner; pass {option}",
        code=_EXIT_DONOR_REFUSED,
        json_output=json_output,
    )


def _open_manifest(manifest_path: Path | None, json_output: bool) -> tuple[Path, dict[str, Any]]:
    """The manifest *manifest_path* names and its parsed document.

    ``register-donor``, ``donor add`` and ``donor list`` all resolve the
    default the same way and all turn a `DonorRegistryError` into the same
    `_EXIT_DONOR_REFUSED`, so the pair belongs in one place.

    The ``None`` sentinel is load-bearing and is why the default is resolved
    *here* rather than in `_manifest_option`: `PROFILE_MANIFEST_PATH` is a
    rebindable module constant and click evaluates its decorators at import,
    so a default baked into the option would freeze the cache root this
    process happened to start with.
    """
    manifest = manifest_path if manifest_path is not None else PROFILE_MANIFEST_PATH
    try:
        return manifest, load_manifest(manifest)
    except DonorRegistryError as e:
        _fail(str(e), code=_EXIT_DONOR_REFUSED, json_output=json_output)


def _echo_isf_info(isf: dict[str, Any], isf_path: Path, json_output: bool) -> None:
    """Summarise a parsed ISF profile. The body `info` had before it routed."""
    if json_output:
        click.echo(json.dumps(_isf_info_payload(isf), indent=2))
    else:
        _echo_isf_info_text(isf, isf_path)


def _count_kind(user_types: dict[str, Any], kind: str) -> int:
    """How many of *user_types* are of *kind* (``struct`` or ``union``)."""
    return sum(1 for t in user_types.values() if t.get("kind") == kind)


def _isf_info_payload(isf: dict[str, Any]) -> dict[str, Any]:
    """The ``info --json`` shape for a profile.

    ``kind`` is additive: `info` has two payload shapes, and a consumer must be
    able to tell them apart by a key that is present in both rather than by
    the absence of one. Every pre-existing key keeps its name and meaning.
    """
    metadata = isf.get("metadata", {})
    user_types = isf.get("user_types", {})
    return {
        "kind": "isf",
        "format": metadata.get("format", "unknown"),
        "producer": metadata.get("producer", {}),
        "base_types": len(isf.get("base_types", {})),
        "structs": _count_kind(user_types, "struct"),
        "unions": _count_kind(user_types, "union"),
        "enums": len(isf.get("enums", {})),
        "symbols": len(isf.get("symbols", {})),
        "banner": banner_text(isf),
    }


def _echo_isf_info_text(isf: dict[str, Any], isf_path: Path) -> None:
    """The terminal rendering of `_isf_info_payload`, plus the key-type check.

    The producer line prefers Pakunoda's nested identity: the outer name is the
    `VOL3_PRODUCER_NAME` compatibility identity on everything we emit, so
    printing it would report `dwarf2json` for our own output.
    """
    payload = _isf_info_payload(isf)
    producer = payload["producer"]
    identity = producer.get(PAKUNODA_PROVENANCE_KEY) or producer
    click.echo(f"ISF: {isf_path}")
    click.echo(f"  Format: {payload['format']}")
    click.echo(f"  Producer: {identity.get('name', '?')} v{identity.get('version', '?')}")
    click.echo(f"  Base types: {payload['base_types']}")
    click.echo(f"  Structs: {payload['structs']}")
    click.echo(f"  Unions: {payload['unions']}")
    click.echo(f"  Enums: {payload['enums']}")
    click.echo(f"  Symbols: {payload['symbols']}")
    banner = payload["banner"]
    if banner:
        click.echo(f"  Banner: {banner[:80]}{'...' if len(banner) > 80 else ''}")
    _echo_key_types(isf.get("user_types", {}))


def _echo_key_types(user_types: dict[str, Any]) -> None:
    """Say which of the structs most plugins lean on are present and missing."""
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
    click.echo(f"  Segments: {len(ranges)}, {_format_size(physical_bytes)} of physical memory")
    _echo_segments(ranges)
    _echo_non_ram_segments(len(dump.format.readable_ranges()) - len(ranges))


def _echo_segments(ranges: list[tuple[int, int]]) -> None:
    """List the physical segments, eliding past `_MAX_LISTED_SEGMENTS`."""
    for index, (start, end) in enumerate(ranges[:_MAX_LISTED_SEGMENTS]):
        click.echo(f"    [{index}] {start:#014x}-{end:#014x}  {_format_size(end - start)}")
    if len(ranges) > _MAX_LISTED_SEGMENTS:
        click.echo(f"    ... and {len(ranges) - _MAX_LISTED_SEGMENTS} more")


def _echo_non_ram_segments(extra: int) -> None:
    """Note *extra* readable segments that are not RAM, when there are any.

    The `/proc/kcore` case: `ELFCoreFormat` reports a vmalloc window as
    readable but not as RAM. Saying so stops the two counts from looking like
    a contradiction.
    """
    if extra > 0:
        click.echo(
            f"  Also readable: {extra} further segment(s) that are not RAM (vmalloc/module space)"
        )


def _echo_dump_banner(banner: ScanResult | None) -> None:
    """The kernel identity a banner carries, or an honest note that there is none."""
    if banner is None:
        click.echo("  Banner: not found")
        click.echo("  No Linux kernel banner is present, so this may not be a Linux memory image.")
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
            _describe_open_dump(
                path,
                dump,
                json_output=json_output,
                no_banner=no_banner,
                skip_viability_check=skip_viability_check,
            )
    except MemoryAccessError as e:
        _fail(
            f"{path} cannot be read as a memory dump: {e}",
            code=_EXIT_UNREADABLE_DUMP,
            json_output=json_output,
        )


def _describe_open_dump(
    path: Path,
    dump: MemoryDump,
    *,
    json_output: bool,
    no_banner: bool,
    skip_viability_check: bool,
) -> None:
    """`_echo_dump_info`'s body once *dump* is open, in its cheap-first order."""
    if not json_output:
        _echo_dump_facts(path, dump)
    viability = None if skip_viability_check else assess_dump_viability(dump)
    unusable = _unviable_reason(viability)
    skip_banner = no_banner or unusable is not None
    banner = None if skip_banner else _scan_for_banner(dump, json_output)
    if json_output:
        click.echo(json.dumps(_dump_payload(path, dump, viability, banner), indent=2))
    elif unusable is not None:
        click.echo(f"  {unusable}")
    elif not no_banner:
        _echo_dump_banner(banner)


def _unviable_reason(viability: DumpViability | None) -> str | None:
    """Why the dump is unviable, or ``None`` when it is viable or unchecked.

    Carried as the reason rather than a bool so the narrowing that makes it
    printable is the same test that decides to print it.
    """
    if viability is not None and not viability.is_viable:
        return viability.reason
    return None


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
@click.argument("isf_path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--json", "json_output", is_flag=True)
@click.option("--strict", is_flag=True, help="Treat warnings as errors")
@click.option(
    "-v", "--verbose", is_flag=True, help="Name every missing item behind each plugin verdict"
)
def validate(isf_path: Path, json_output: bool, strict: bool, verbose: bool) -> None:
    """Validate an ISF JSON file for Volatility 3 compatibility.

    ISF-only, unlike `info`: there is nothing to schema-check inside a memory
    image. A dump is refused with `_EXIT_NOT_AN_ISF` and a pointer at the
    command that does take one, rather than being described here as well --
    two commands that both accept anything would leave neither meaning much.
    Accepts ``.json`` and ``.json.xz``.
    """
    _setup_logging(False)
    isf = _read_isf_or_exit(isf_path, sniff(isf_path), json_output)
    result = validate_isf(isf)
    blocker = _blocking_verdict(assess_vol3_loadability(isf, result))
    if json_output:
        click.echo(json.dumps(_validate_payload(isf, result, blocker), indent=2))
    else:
        _echo_validation(isf, isf_path, result, blocker, verbose=verbose)
    _exit_on_validation(result, blocker, strict=strict)


def _validate_payload(
    isf: dict[str, Any], result: ValidationResult, blocker: Vol3Loadability | None
) -> dict[str, Any]:
    """The ``validate --json`` shape.

    ``loadable`` is the same judgement `extract` gates its own exit status on,
    asked here for the same reason. Schema validity and loadability are
    different questions: a document can satisfy the ISF schema completely and
    still be refused by `LinuxKernelIntermedSymbols.__init__` before any plugin
    runs, and until this was asked `validate` reported that document as "Valid
    with warnings" and exited 0 -- the fail-open, in the one command whose
    entire job is answering "can Volatility use this?".
    """
    return {
        "valid": result.is_valid,
        "loadable": blocker is None,
        "unloadable_reason": blocker.reason if blocker else "",
        "errors": result.errors,
        "warnings": result.warnings,
        "plugin_readiness": _readiness_payload(isf),
    }


def _echo_validation(
    isf: dict[str, Any],
    isf_path: Path,
    result: ValidationResult,
    blocker: Vol3Loadability | None,
    *,
    verbose: bool,
) -> None:
    """The terminal rendering of a validation.

    The plugin readiness is printed because a schema-valid profile can still be
    unusable by half the plugin set, which is precisely the case `validate`
    used to report as "Valid".
    """
    _echo_validity(isf_path, result)
    _echo_plugin_readiness(isf, verbose=verbose, err=False)
    if blocker is not None:
        _echo_unusable_profile(blocker, isf_path)


def _echo_validity(isf_path: Path, result: ValidationResult) -> None:
    """The ``Valid``/``Valid with warnings``/``Invalid`` verdict and its findings."""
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


def _exit_on_validation(
    result: ValidationResult, blocker: Vol3Loadability | None, *, strict: bool
) -> None:
    """Exit with `validate`'s status: 2 invalid, unusable, 1 strict warnings.

    The unusable check comes before `strict`, because it is not a matter of
    how strict the caller asked to be: a profile the pinned Volatility refuses
    to construct a symbol table from is unusable at any strictness. It shares
    `extract`'s code so a harness can test the one condition once.
    """
    if not result.is_valid:
        sys.exit(2)
    if blocker is not None:
        sys.exit(_EXIT_UNUSABLE_PROFILE)
    if strict and result.warnings:
        sys.exit(1)


def _echo_btf_report(report: BTFFileReport, path: Path) -> None:
    """Print the report as a human would want to read it over a paste."""
    click.echo(f"{path.name}: {_format_size(report.size)}")
    click.echo(f"  container:   {report.container}")
    click.echo(f"  byte order:  {report.endianness.name.lower()}")
    click.echo(f"  version:     {report.version}   flags: {report.flags:#x}")
    _echo_btf_sections(report)
    _echo_btf_base(report)
    _echo_btf_parse(report)
    for note in report.notes:
        click.echo(f"  note:        {note}")


def _echo_btf_sections(report: BTFFileReport) -> None:
    """The section table, or MALFORMED when the sections do not tile."""
    sec = report.sections
    if sec is None:
        click.echo("  sections:    MALFORMED (they do not tile the payload)")
        return
    click.echo(f"  types:       off={sec.type_off} len={sec.type_len:,}")
    click.echo(
        f"  layout:      off={sec.layout_off} len={sec.layout_len:,}"
        f"{'' if sec.has_layout else '   (absent)'}"
    )
    click.echo(f"  strings:     off={sec.str_off} len={sec.str_len:,}")
    for off, length in sec.extra:
        click.echo(f"  unknown sec: off={off} len={length:,}")
    click.echo(
        f"  total size:  {sec.total_size:,}"
        f"{'' if sec.total_size == report.size else '  (!= file size)'}"
    )


def _echo_btf_base(report: BTFFileReport) -> None:
    """Whether the blob is base BTF, split BTF, or cannot be told.

    Do not call a truncated file split BTF. The two look identical from the
    header alone, and this command exists to tell them apart.
    """
    if report.strings_start_with_nul:
        click.echo("  base BTF:    yes")
    elif not report.strings_present:
        click.echo("  base BTF:    unknown -- string section is past end of file")
    else:
        click.echo("  base BTF:    NO  -- split/module BTF")


def _echo_btf_parse(report: BTFFileReport) -> None:
    """The parse outcome, with the type census when it succeeded.

    The first-named id is the number that mattered: modern pahole sorts types
    by name, so every anonymous type precedes the first named one. A
    first-named id in the tens of thousands is normal, not a symptom.
    """
    if report.parse_error:
        click.echo(f"  parse:       FAILED -- {report.parse_error}")
        return
    click.echo(
        f"  parse:       OK -- {report.type_count:,} types, "
        f"{report.named_count:,} named, "
        f"{report.struct_count:,} structs/unions"
    )
    click.echo(f"  first named: id {report.first_named_id} ({report.first_named_name!r})")


@main.command("inspect-btf")
@click.argument("btf_path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--json", "json_output", is_flag=True)
def inspect_btf(btf_path: Path, json_output: bool) -> None:
    """Describe a raw .BTF blob: container version, sections, parseability.

    Point it at ``/sys/kernel/btf/vmlinux`` on a live machine, or at a ``.BTF``
    section carved out of a vmlinux.  That file is a few megabytes and holds no
    process memory, so it is the cheap way to find out why extraction behaved
    oddly on a kernel nobody here has an image of -- far cheaper than shipping
    the dump.

    Exit status: 0 when the blob parses, `_EXIT_UNUSABLE_PROFILE` when it does
    not, and `_EXIT_NO_PROFILE` when the file is not BTF at all.
    """
    _setup_logging(False)
    report = inspect_btf_blob(btf_path.read_bytes())
    if report is None:
        _fail(
            f"{btf_path} does not start with a BTF magic",
            _EXIT_NO_PROFILE,
            json_output,
        )

    if json_output:
        click.echo(json.dumps(_btf_report_payload(report, btf_path), indent=2))
    else:
        _echo_btf_report(report, btf_path)
    sys.exit(0 if report.ok else _EXIT_UNUSABLE_PROFILE)


def _btf_report_payload(report: BTFFileReport, path: Path) -> dict[str, Any]:
    """Machine-readable form of the same facts `_echo_btf_report` prints."""
    return {
        "kind": "btf-report",
        "path": str(path),
        "size": report.size,
        "container": report.container,
        "endianness": report.endianness.name.lower(),
        "version": report.version,
        "flags": report.flags,
        "hdr_len": report.hdr_len,
        "sections": _btf_sections_payload(report),
        "base_btf": report.strings_start_with_nul,
        "strings_present": report.strings_present,
        "parse_error": report.parse_error,
        "type_count": report.type_count,
        "named_count": report.named_count,
        "first_named_id": report.first_named_id,
        "first_named_name": report.first_named_name,
        "struct_count": report.struct_count,
        "notes": report.notes,
    }


def _btf_sections_payload(report: BTFFileReport) -> dict[str, Any] | None:
    """The ``sections`` member of `_btf_report_payload`; ``None`` if malformed."""
    sec = report.sections
    if sec is None:
        return None
    return {
        "type_off": sec.type_off,
        "type_len": sec.type_len,
        "str_off": sec.str_off,
        "str_len": sec.str_len,
        "layout_off": sec.layout_off,
        "layout_len": sec.layout_len,
        "extra": [list(pair) for pair in sec.extra],
        "total_size": sec.total_size,
    }


def _donor_banner(dump_path: Path | None, banner_text: str | None, json_output: bool) -> str:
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
    return _read_dump_banner(dump_path, json_output)


def _read_dump_banner(dump_path: Path, json_output: bool) -> str:
    """Carve the banner out of *dump_path*, or refuse naming which half failed.

    Shared by `_donor_banner` and ``donor fetch --for``, which want the same
    scan for opposite reasons -- one is stamping a donor row's identity, the
    other is asking which donor to download -- and would drift into two
    different answers for one image if each carved its own.

    `_scan_for_banner` rather than `best_banner` directly, so an operator
    watching a multi-gigabyte image knows the one slow step has started; that
    notice goes to stderr and is suppressed under ``--json``, so neither
    caller's payload can be contaminated by it.

    Two exit codes on purpose. An image that cannot be opened is
    `_EXIT_UNREADABLE_DUMP` -- re-acquire it -- while an image that opens and
    holds no banner is `_EXIT_DONOR_REFUSED`, which the operator answers by
    stating the banner instead.
    """
    try:
        with MemoryDump(dump_path) as dump:
            found = _scan_for_banner(dump, json_output)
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
    suffix: str = ".json",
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

    *suffix* defaults to the plain ``.json`` every ``register-donor``
    conversion writes, and exists for `donor add`, which copies a profile the
    operator already has: `core.isf_io.read_isf` accepts ``.json.xz``,
    ``.json.gz`` and ``.json.bz2``, and renaming a compressed donor to
    ``.json`` on the way into the cache would leave a file whose name lies
    about its bytes.
    """
    if isf_out is not None:
        return isf_out
    stem = f"{kernel_version}_{arch_name}"
    if distro:
        stem = f"{distro}_{stem}"
    return ISF_CACHE_DIR / f"{stem}{suffix}"


def _donor_release(system_map_path: Path | None) -> str | None:
    """The release the donor's own artifacts name, warning when they do not.

    The `donor_registry.release_from_system_map_name` docstring has why this
    is the only channel. What matters at the call site is that ``None`` means
    *unverified*, not *agreed*: a renamed map degrades to a warning rather
    than a refusal, because unzipping the map to a bare ``System.map`` is what
    this command's own worked example used to produce, and refusing a
    legitimate registration over a filename would be a worse failure than the
    one being guarded.

    This is the donor's own identity. Every other input to the row -- banner,
    release, distro -- is read off the *image*, so this is the one fact that
    can disagree with the rest, and the one that catches a module.dwarf from a
    different build than the dump. `register_donor` reads it before the
    conversion, so the renamed-map warning reaches the operator ahead of the
    slow part; it is *enforced* in `build_donor_row`, where no caller can route
    around it.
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
    stay at the call site, next to the writes they guard. Past this call the
    types are proven and only the row's own validations stand between
    `register_donor` and its two writes.

    *system_map_path* is optional and its absence is warned about rather than
    refused, because the dump's own kallsyms can supply the function symbols;
    what it cannot supply on a pre-BTF kernel is the data symbols, which is the
    half the map is for.
    """
    try:
        symbols = _read_system_map(system_map_path)
        store = build_dwarfdump_type_store(
            load_dwarfdump(module_dwarf),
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
    _refuse_missing_required_types(store, module_dwarf, json_output)
    if not symbols:
        _warn_symbolless_donor()
    return store


def _read_system_map(system_map_path: Path | None) -> dict[str, int] | None:
    """The parsed ``System.map``, or ``None`` when none was given."""
    if system_map_path is None:
        return None
    return parse_system_map_file(system_map_path)


def _refuse_missing_required_types(store: TypeStore, module_dwarf: Path, json_output: bool) -> None:
    """Refuse a donor lacking a type class Volatility binds unconditionally.

    Asked before anything is written, because this is the question Volatility
    answers with a ValueError during symbol-table construction -- before any
    plugin runs -- and a donor that fails it is a file that can only ever
    break a later run far from here.
    """
    absent = missing_required_types(store)
    if absent:
        _fail(
            f"{module_dwarf} does not define {', '.join(absent)}, which "
            f"Volatility 3 binds unconditionally; this donor would refuse to "
            f"load",
            code=_EXIT_DONOR_REFUSED,
            json_output=json_output,
        )


def _warn_symbolless_donor() -> None:
    """Warn that a donor registered without ``--system-map`` has no symbols.

    Said out loud rather than left to the reader of a 33-line plugin report
    much later: a symbol-less donor is the one failure mode of this command
    that produces a file, registers a row, and still cannot be loaded.
    """
    click.echo(
        "warning: no --system-map, so this donor carries types but no "
        "symbols; Volatility 3 will refuse the resulting profile unless "
        "the dump's own metadata supplies linux_banner and init_task",
        err=True,
    )


def _adoptable_row(
    document: dict[str, Any],
    *,
    banner: str,
    release: str,
    arch: str,
    target: Path,
    distro: str | None,
    gerund: str,
    verb: str,
    donor_release: str | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """The manifest row for a donor about to be filed at *target*, or the refusal.

    Exactly one half is ever set. The sequence is `register_donor`'s and
    ``donor add``'s both, which had it written out twice:
    `donor_registry.build_donor_row` with ``require_file`` off, then
    `donor_registry.conflicting_row`, then a four-line clash message that was
    verbatim the other's but for two words.

    ``require_file=False`` is the pre-flight: it runs every refusal except the
    file check, so a banner naming another build or an unrecognised
    architecture stops the caller *before* it writes anything and leaves no
    orphaned profile behind. Nothing the row is built from changes when the ISF
    appears -- `Path.resolve()` is non-strict and every other input is already
    in hand -- so the row this returns is the row the manifest gets. Each
    caller re-asks the deferred file check after its own write.

    The clash is asked here, before either caller writes, because the write is
    what destroys the evidence: two donors resolving to one path leave the
    second one's bytes on disk under the first one's row, and `append_donor`
    reports the collision as an idempotent no-op. ``-o`` is the way out, and
    the operator has to choose -- guessing a second name here would hide the
    collision just as thoroughly.

    *gerund* and *verb* are one action in the two grammatical forms the message
    needs: ``("writing", "write")`` for the conversion ``register-donor``
    performs, ``("copying", "file")`` for the import ``donor add`` performs.
    The distinction is worth keeping -- one emits fresh bytes and the other
    moves an existing file -- and it is the only thing that differed.

    The banner refusal is left to `build_donor_row` rather than pre-empted
    here, even though an unreadable architecture is also fatal: that function
    checks the banner first and its message already explains that tier T0
    matches a banner exactly, so a donor without one can never be selected.
    A second wording here would put two explanations of one refusal in the tool.
    """
    try:
        row = build_donor_row(
            banner=banner,
            kernel_version=release,
            arch=arch,
            isf_path=target,
            distro=distro,
            require_file=False,
            donor_release=donor_release,
        )
    except DonorRegistryError as e:
        return None, str(e)

    clash = conflicting_row(document, row)
    if clash is not None:
        return None, _clash_message(row, clash, gerund=gerund, verb=verb)
    return row, None


def _clash_message(row: dict[str, Any], clash: dict[str, Any], *, gerund: str, verb: str) -> str:
    """The refusal for a donor whose ISF path is already another kernel's."""
    return (
        f"{row['isf_path']} is already registered to kernel "
        f"{clash.get('kernel_version')!r}; {gerund} this donor there would "
        f"replace that profile's bytes while its manifest row went on "
        f"describing it. Pass -o to {verb} this donor somewhere else"
    )


# ---------------------------------------------------------------------------
# Options shared by register-donor and the donor group
# ---------------------------------------------------------------------------

#: Every command that reads or writes a donor manifest takes it -- ``donor
#: add``, ``donor list``, ``donor fetch`` and ``register-donor``. (``donor
#: sync`` does not: it never touches the manifest at all.)
#:
#: Not a convenience. `profile_selector` resolves ``PAKUNODA_CACHE_DIR`` **once
#: at import time**, so setting that variable later -- from a test body, from a
#: wrapper script, from a shell that already started this process -- moves
#: nothing. Naming the manifest explicitly is the only way to point any of
#: these commands at a manifest that is not the one the cache root chose, which
#: is what keeps the whole test suite off ``~/.cache/pakunoda``.
#:
#: ``default=None`` is a sentinel and not an oversight: `PROFILE_MANIFEST_PATH`
#: is rebindable and click evaluates this decorator at **import**, so a default
#: named here would freeze the cache root this process started with.
#: `_open_manifest` resolves the sentinel at call time.
_manifest_option = click.option(
    "--manifest",
    "manifest_path",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Manifest to read or append to (default: the profile cache's)",
)

#: One spelling of ``--json`` for the group, so the four subcommands cannot
#: drift into three different help strings for one flag.
_donor_json_option = click.option(
    "--json", "json_output", is_flag=True, help="Machine-readable JSON output"
)

#: Same argument for ``-v``, and it closes a real gap rather than tidying one.
#: Only `donor add` had it, so `donor list`, `donor fetch` and `donor sync`
#: never called `_setup_logging` at all -- which left every `logger` record they
#: emit to reach stderr through `logging.lastResort`, unformatted and at
#: warning or above, with no way to ask for more. `donor sync` is the one that
#: hurt: its ``GET`` lines and its refusals are logged, and an operator
#: diagnosing a stale catalogue could not see them.
_donor_verbose_option = click.option("-v", "--verbose", is_flag=True, help="Verbose debug output")

#: ``--offline`` for the two donor subcommands that can reach the network.
#:
#: One wording covers both because the flag means one thing -- no socket is
#: opened -- and the two commands differ only in what they would have read.
#: ``extract`` keeps its own: there the flag does not refuse the command, it
#: narrows it to what is already on disk, which is a different promise.
_offline_option = click.option(
    "--offline",
    is_flag=True,
    help="Refuse to download; report what would have been transferred",
)


@main.command("register-donor")
@click.argument("module_dwarf", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option(
    "--arch",
    "arch_name",
    required=True,
    help="Architecture the donor describes; any registry spelling "
    "(i386, i686, x86_32, x86 all mean IA-32)",
)
@click.option(
    "--dump",
    "dump_path",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="Read the banner from this memory image (preferred)",
)
@click.option(
    "--banner",
    "banner_text",
    default=None,
    help="State the banner literally instead of reading an image",
)
@click.option(
    "--system-map",
    "system_map_path",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="The System.map shipped in the same Volatility 2 profile; "
    "without it the donor carries types but no symbols",
)
@click.option(
    "--kernel-version",
    "kernel_version",
    default=None,
    help="Kernel release; read from the banner when omitted",
)
@click.option("--distro", default=None, help="Distro label; read from the banner when omitted")
@click.option(
    "-o",
    "--isf-out",
    "isf_out",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Where to write the converted ISF (default: "
    "<cache>/isf_profiles/<Distro>_<release>_<arch>.json)",
)
@_manifest_option
@click.option("--dry-run", is_flag=True, help="Convert and validate, then report without writing")
@_donor_json_option
@_donor_verbose_option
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

    For a donor that is **already** a Volatility 3 ISF -- a profile from
    another machine, a symbol pack, a dwarf2json run of your own -- there is
    nothing to convert: use ``pakunoda donor add`` instead, which writes the
    same manifest row from the profile as it stands.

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
    arch = _resolve_donor_arch(arch_name, json_output)
    banner = _donor_banner(dump_path, banner_text, json_output)
    release = _donor_kernel_release(kernel_version, banner, json_output)
    donor_release = _donor_release(system_map_path)
    store = _donor_type_store(
        module_dwarf,
        arch,
        system_map_path=system_map_path,
        banner=banner,
        release=release,
        json_output=json_output,
    )
    label = _donor_distro_label(distro, banner)
    target = _donor_isf_out(isf_out, release, arch.name, distro=label)
    manifest, document = _open_manifest(manifest_path, json_output)
    row = _registration_row_or_fail(
        document,
        json_output,
        banner=banner,
        release=release,
        arch=arch_name,
        target=target,
        distro=label,
        donor_release=donor_release,
    )
    if not dry_run:
        _write_donor_isf(store, target, json_output)
    outcome = _append_and_save(document, row, manifest, dry_run=dry_run, json_output=json_output)
    _echo_donor_registration(
        row, outcome, manifest=manifest, dry_run=dry_run, json_output=json_output
    )


def _resolve_donor_arch(arch_name: str, json_output: bool) -> ArchDefinition:
    """The registry's architecture for *arch_name*, or `_fail_unknown_arch`."""
    arch = get_arch(arch_name)
    if arch is None:
        _fail_unknown_arch(arch_name, json_output)
    return arch


def _donor_kernel_release(kernel_version: str | None, banner: str, json_output: bool) -> str:
    """``--kernel-version`` when given, else the banner's release, else refuse."""
    release = kernel_version or kernel_release_from_banner(banner)
    if not release:
        _fail_no_release("--kernel-version", json_output)
    return release


def _donor_distro_label(distro: str | None, banner: str) -> str | None:
    """``--distro`` when given, else the label the banner implies.

    Read once and handed to both the row and the filename, so the label the
    distro-scoped tiers rank on and the label in the ISF's name cannot
    disagree. `build_donor_row` derives the same value when handed None.
    """
    return distro if distro is not None else distro_from_banner(banner)


def _registration_row_or_fail(
    document: dict[str, Any],
    json_output: bool,
    *,
    banner: str,
    release: str,
    arch: str,
    target: Path,
    distro: str | None,
    donor_release: str | None,
) -> dict[str, Any]:
    """`register_donor`'s pre-flight: the row to append, or a refusal.

    Run before the write, not after it: `_adoptable_row`'s docstring is why
    both of its refusals have to be asked while the command can still leave
    nothing behind.
    """
    row, refusal = _adoptable_row(
        document,
        banner=banner,
        release=release,
        arch=arch,
        target=target,
        distro=distro,
        donor_release=donor_release,
        gerund="writing",
        verb="write",
    )
    if row is None:
        _fail(str(refusal), code=_EXIT_DONOR_REFUSED, json_output=json_output)
    return row


def _write_donor_isf(store: TypeStore, target: Path, json_output: bool) -> None:
    """Write the converted donor ISF, then re-ask the deferred file check.

    The one refusal the pre-flight deferred, asked now that the file is
    supposed to exist: the row that reaches the manifest still cannot dangle,
    and a dangling row poisons donor selection far from its cause. Spelled the
    way `build_donor_row` spells it, because this is that check moved rather
    than a second one.
    """
    _write_isf(store.to_isf_dict(), target, indent=2)
    written = target.expanduser()
    if not written.is_file():
        _fail(
            f"isf_path is not a file: {written}",
            code=_EXIT_DONOR_REFUSED,
            json_output=json_output,
        )


def _append_and_save(
    document: dict[str, Any],
    row: dict[str, Any],
    manifest: Path,
    *,
    dry_run: bool,
    json_output: bool,
) -> AppendOutcome:
    """Append *row* and, unless *dry_run*, write the manifest back.

    The manifest write is last of all, so an interruption can leave an
    unregistered profile on disk -- harmless, and a re-run registers it -- but
    never a row pointing at nothing.
    """
    try:
        outcome = append_donor(document, row)
        if not dry_run:
            write_manifest(manifest, outcome.document)
    except DonorRegistryError as e:
        _fail(str(e), code=_EXIT_DONOR_REFUSED, json_output=json_output)
    return outcome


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
        click.echo(
            json.dumps(
                {
                    "kind": "donor_registration",
                    "dry_run": dry_run,
                    "appended": outcome.appended,
                    "index": outcome.index,
                    "total": outcome.total,
                    "manifest": str(manifest),
                    "row": row,
                },
                indent=2,
            )
        )
        return
    _echo_registered_row(row, outcome, manifest=manifest, dry_run=dry_run)


def _echo_registered_row(
    row: dict[str, Any], outcome: AppendOutcome, *, manifest: Path, dry_run: bool
) -> None:
    """The terminal rendering of `_echo_donor_registration`."""
    click.echo(f"{_registration_verb(outcome, dry_run=dry_run)}: {row['filename']}")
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


def _registration_verb(outcome: AppendOutcome, *, dry_run: bool) -> str:
    """How `_echo_donor_registration` names what happened to the row."""
    if dry_run:
        return "would register"
    if outcome.appended:
        return "registered"
    return "already registered"


# ---------------------------------------------------------------------------
# donor: one group over the two donor stores
# ---------------------------------------------------------------------------

#: Donor commands read the four spellings `core.isf_io.read_isf` accepts from
#: `core.isf_io.VOL3_ISF_SUFFIXES`, which this module already imports, rather
#: than restating the tuple. Three character-identical copies of it lived here,
#: and a fifth spelling added to `read_isf` would have reached none of them.
#:
#: Suffix matching is used only to *find* candidates and to name the copy;
#: `read_isf` itself detects the compression by magic, so a mis-suffixed file is
#: still refused for what it is rather than for its name.
#:
#: The tuple's order is load-bearing where it is scanned for a *match*: the
#: plain ``.json`` comes first and cannot shadow the compressed spellings,
#: because ``"a.json.xz".endswith(".json")`` is false.


@main.group("donor")
def donor() -> None:
    """Manage the donor profiles a pre-BTF run selects from.

    Two stores, and telling them apart is the whole mental model.
    ``profile_manifest.json`` is **the donors this machine has**: every row in
    it names a file on disk, and `donor add` and ``register-donor`` are what
    write it. ``donor_index.json.gz`` is **the catalogue of donors that
    exist**: 11,123 upstream rows shipped inside the wheel, naming files this
    machine does not have, which `donor sync` refreshes and `donor fetch`
    turns into files.

    `donor list` is the command that makes "why did it pick that donor, or
    none" answerable without reading a 4 MB JSON document by hand. Its
    ``source`` column calls the first store ``cache`` and the second
    ``index`` -- the same two words an extraction stamps as
    ``profile_source``, so one report can be read against the other.
    """


# ---------------------------------------------------------------------------
# donor add
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _DonorAdd:
    """What `_add_one_donor` did with one file, adopted or refused.

    A value rather than an exception because a directory import must survive a
    refusal: the whole worth of importing a directory is partial progress, and
    a raise would throw away every file after the first bad one. Frozen, per
    the project's value-object rule, so a later iteration cannot rewrite an
    earlier verdict in the list being collected.
    """

    source: Path
    ok: bool
    detail: str
    appended: bool = False
    row: dict[str, Any] | None = None


def _isf_suffix(path: Path) -> str:
    """The compression-preserving suffix a copy of *path* should carry.

    Walks `core.isf_io.VOL3_ISF_SUFFIXES` rather than a third hand-written copy
    of it. The plain ``.json`` leading that tuple is harmless here for the
    reason the note beside the import gives -- it cannot match a compressed
    name -- and the ``.json`` fallback still covers a donor whose name ends in
    none of the four.
    """
    name = path.name.lower()
    return next((s for s in VOL3_ISF_SUFFIXES if name.endswith(s)), ".json")


def _donor_sources(path: Path, json_output: bool) -> list[Path]:
    """The profiles `donor add` was pointed at: one file, or a directory's.

    Sorted, so a directory import reports in an order that does not depend on
    the filesystem, and so two runs over one directory produce the same table.
    An empty directory is refused rather than reported as a vacuous success --
    "added 0 of 0" reads as working.
    """
    if path.is_file():
        return [path]
    found = sorted(
        child
        for child in path.rglob("*")
        if child.is_file() and child.name.lower().endswith(VOL3_ISF_SUFFIXES)
    )
    if not found:
        _fail(
            f"{path} holds no profile named {', '.join(VOL3_ISF_SUFFIXES)}",
            code=_EXIT_DONOR_REFUSED,
            json_output=json_output,
        )
    return found


def _arch_from_isf(isf: Mapping[str, Any]) -> str | None:
    """The architecture *isf*'s pointer width names, when only one does.

    An ISF states no architecture -- dwarf2json writes none, and neither does
    this tool -- so the one fact available is the width of the ``pointer`` base
    type. That width is decisive exactly when a single architecture this build
    serves completely has it: 4 bytes is x86_32 alone, because arm32 and mips32
    are `arch.evidence.ArchSupport.PARTIAL` here, while 8 bytes is x86_64 *and*
    aarch64 and therefore not an answer.

    Derived from the registry rather than written out, so an architecture that
    later closes its capability gaps changes this answer by existing rather
    than by somebody remembering to edit a list here.

    ``None`` means "say it with ``--arch``", never "assume the common one".
    `donor_registry.build_donor_row` refuses an unreadable architecture for the
    reason that makes guessing worse than asking: the selector's compatibility
    gate is *permissive* on a row whose arch it cannot read, so a wrong guess
    does not fail loudly -- it offers a 32-bit donor to a 64-bit dump.
    """
    size = isf_pointer_size(isf)
    if size is None:
        return None
    complete = [
        arch.name
        for name in list_archs()
        if (arch := get_arch(name)) is not None
        and arch.pointer_size == size
        and ArchSupport.for_arch(arch) is ArchSupport.COMPLETE
    ]
    return complete[0] if len(complete) == 1 else None


def _arch_from_banner(banner: str) -> str | None:
    """The architecture *banner* states outright, when it states one.

    Stronger evidence than `_arch_from_isf`, and available one line earlier in
    the ``donor add`` path: a banner names its architecture, while a pointer
    width is only ever an inference from one and is decisive on 4 bytes alone.

    `arch.detection.read_banner_arch` and not `detect_arch_from_banner`,
    because only the **anchored** half of that reading may answer here. An
    anchored rule matched a position that can only mean an architecture; the
    unanchored ones are bare substring tests, and the one that matters is
    ``amd64`` -- a token that names Debian and Ubuntu *build hosts*, so it
    appears on kernels cross-built on an amd64 machine whatever they were built
    for. Letting that answer would file a cross-built donor under x86_64 with
    no warning, and `donor_registry.build_donor_row`'s own reason applies: the
    selector's compatibility gate is permissive on a row whose arch it cannot
    read, so a wrong guess does not fail loudly.
    """
    reading = read_banner_arch(banner)
    if reading.arch is None or not reading.anchored:
        return None
    return reading.arch.name


def _donor_add_target(
    source: Path,
    isf_out: Path | None,
    *,
    release: str,
    arch_name: str,
    distro: str | None,
    directory_import: bool,
) -> Path:
    """Where *source* is copied to.

    ``-o`` means two different things by necessity: on one file it names the
    destination file, and on a directory import it names the destination
    *directory*, because one path cannot be the destination of many files. The
    name inside it is the corpus convention `_donor_isf_out` already builds,
    so an imported donor is filed exactly as a converted one is.
    """
    if isf_out is not None and not directory_import:
        return isf_out
    named = _donor_isf_out(None, release, arch_name, distro=distro, suffix=_isf_suffix(source))
    return named if isf_out is None else isf_out / named.name


def _add_one_donor(
    document: dict[str, Any],
    source: Path,
    *,
    arch_name: str | None,
    banner_override: str | None,
    isf_out: Path | None,
    directory_import: bool,
    dry_run: bool,
) -> tuple[dict[str, Any], _DonorAdd]:
    """Adopt one ISF into *document*, returning the merged document and a verdict.

    The order of the steps is `register_donor`'s, for `register_donor`'s
    reasons, and the shared half of it is `_adoptable_row`: every refusal the
    row can raise is asked with ``require_file`` off, *before* the copy, so a
    rejected donor leaves nothing behind; the copy happens next; and the
    manifest row is appended last, so an interruption can leave an unregistered
    file on disk but never a row pointing at nothing.
    """
    try:
        isf = read_isf(source)
    except NotAnISFError as e:
        return document, _DonorAdd(source, False, str(e))
    banner = banner_override if banner_override is not None else (banner_text(isf) or "")
    arch = arch_name or _arch_from_profile(banner, isf)
    if arch is None and banner.strip():
        return document, _DonorAdd(
            source, False, _UNREADABLE_DONOR_ARCH.format(known=", ".join(sorted(list_archs())))
        )
    row, refusal = _donor_add_row(
        document,
        source,
        banner,
        arch or "",
        isf_out=isf_out,
        directory_import=directory_import,
    )
    if row is None:
        return document, _DonorAdd(source, False, str(refusal))
    return _adopt_donor_row(document, source, row, dry_run=dry_run)


#: `_add_one_donor`'s refusal when neither banner nor pointer width names an arch.
_UNREADABLE_DONOR_ARCH = (
    "cannot read an architecture from this profile: its banner names "
    "none and its pointer base type does not name one architecture "
    "uniquely; pass --arch ({known})"
)


def _arch_from_profile(banner: str, isf: Mapping[str, Any]) -> str | None:
    """The architecture a donor profile names: banner first, pointer width second.

    A banner names its architecture outright -- that is what `arch.detection`
    reads it for -- and a width is only ever an inference from it, decisive on
    4 bytes and useless on 8. Asking the weaker evidence first would answer
    x86_32 for a 32-bit ARM donor whose banner said so. The width rule stays as
    the fallback because it is genuinely distinct: a profile can carry a
    ``pointer`` base type and no readable banner at all.
    """
    return _arch_from_banner(banner) or _arch_from_isf(isf)


def _donor_add_row(
    document: dict[str, Any],
    source: Path,
    banner: str,
    arch: str,
    *,
    isf_out: Path | None,
    directory_import: bool,
) -> tuple[dict[str, Any] | None, str | None]:
    """`_adoptable_row` for one ``donor add`` source, filed where it will be copied."""
    release = kernel_release_from_banner(banner) or ""
    label = distro_from_banner(banner)
    target = _donor_add_target(
        source,
        isf_out,
        release=release,
        arch_name=arch,
        distro=label,
        directory_import=directory_import,
    )
    return _adoptable_row(
        document,
        banner=banner,
        release=release,
        arch=arch,
        target=target,
        distro=label,
        gerund="copying",
        verb="file",
    )


def _adopt_donor_row(
    document: dict[str, Any], source: Path, row: dict[str, Any], *, dry_run: bool
) -> tuple[dict[str, Any], _DonorAdd]:
    """Copy *source* into place (unless *dry_run*), then append its *row*."""
    if not dry_run:
        try:
            _copy_donor_isf(source, Path(row["isf_path"]))
        except OSError as e:
            return document, _DonorAdd(source, False, f"cannot copy {source}: {e}")
    try:
        outcome = append_donor(document, row)
    except DonorRegistryError as e:  # pragma: no cover - append validates nothing today
        return document, _DonorAdd(source, False, str(e))
    verb = "would register" if dry_run else ("added" if outcome.appended else "already registered")
    return outcome.document, _DonorAdd(
        source, True, f"{verb}: {row['filename']}", outcome.appended, row
    )


def _copy_donor_isf(source: Path, target: Path) -> None:
    """Put *source*'s bytes at *target*, unless they are already the same file.

    The same-file guard is what makes ``donor add`` idempotent on a profile the
    operator already keeps inside ``ISF_CACHE_DIR``: `shutil.copy2` on a file
    and itself raises `SameFileError`, and refusing a re-add for that would
    contradict the dedup that makes a second run a no-op.
    """
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists() and target.resolve() == source.resolve():
        return
    shutil.copy2(source, target)


@donor.command("add")
@click.argument("path", type=click.Path(exists=True, path_type=Path))
@click.option(
    "--arch",
    "arch_name",
    default=None,
    help="Architecture the donor describes; inferred from the "
    "profile's pointer width when that names one uniquely",
)
@click.option(
    "--banner",
    "banner_text",
    default=None,
    help="State the banner literally instead of reading the profile's own linux_banner",
)
@click.option(
    "--dump",
    "dump_path",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="Read the banner from this memory image instead",
)
@click.option(
    "-o",
    "--isf-out",
    "isf_out",
    type=click.Path(path_type=Path),
    default=None,
    help="Where to file the profile (a directory when PATH is one; "
    "default: <cache>/isf_profiles/<Distro>_<release>_<arch>)",
)
@_manifest_option
@click.option("--dry-run", is_flag=True, help="Read and validate, then report without writing")
@_donor_json_option
@_donor_verbose_option
def donor_add(
    path: Path,
    arch_name: str | None,
    banner_text: str | None,
    dump_path: Path | None,
    isf_out: Path | None,
    manifest_path: Path | None,
    dry_run: bool,
    json_output: bool,
    verbose: bool,
) -> None:
    """Register a Volatility 3 ISF you already have as a donor.

    The counterpart to ``register-donor``, and the distinction is exactly the
    one that has confused this project before: ``register-donor`` *converts* a
    Volatility 2 ``module.dwarf`` -- ``dwarfdump`` text -- into an ISF and then
    registers it, while this command converts nothing. It takes a profile that
    is already a Volatility 3 ISF, copies it into the donor cache and writes
    the manifest row without which the file is something nothing will ever
    select.

    Identity is read out of the profile itself. Volatility stores
    ``linux_banner``'s bytes in that symbol's ``constant_data``, every upstream
    donor sampled carries it, and the kernel release and distro are then read
    off that banner -- so the no-argument form is the normal one. ``--banner``
    and ``--dump`` are for a profile that carries none; a banner is never
    invented from a filename, because tier T0 matches a banner for equality and
    a banner that is one byte away from the image's own is worse than no donor
    at all.

    **A directory argument imports every profile under it** -- ``.json``,
    ``.json.xz``, ``.json.gz``, ``.json.bz2`` -- and one refusal does not abort
    the walk. That is deliberately unlike ``register-donor``, which fails fast
    on the single donor it was given: a directory import's whole value is
    partial progress, so each file gets its own verdict, the table reports all
    of them, and the command exits non-zero only when *every* file was refused.

    \b
        pakunoda donor add Ubuntu_5.15.0-173-generic_x86_64.json
        pakunoda donor add ~/symbols/linux --arch x86_64
    """
    _setup_logging(verbose)
    banner = (
        None
        if banner_text is None and dump_path is None
        else _donor_banner(dump_path, banner_text, json_output)
    )
    sources = _donor_sources(path, json_output)
    manifest, document = _open_manifest(manifest_path, json_output)
    document, results = _add_donors(
        document,
        sources,
        arch_name=arch_name,
        banner_override=banner,
        isf_out=isf_out,
        directory_import=path.is_dir(),
        dry_run=dry_run,
    )
    adopted = [result for result in results if result.ok]
    if adopted and not dry_run:
        _save_manifest(manifest, document, json_output)
    _echo_donor_add(results, manifest=manifest, dry_run=dry_run, json_output=json_output)
    if not adopted:
        sys.exit(_EXIT_DONOR_REFUSED)


def _add_donors(
    document: dict[str, Any],
    sources: Sequence[Path],
    *,
    arch_name: str | None,
    banner_override: str | None,
    isf_out: Path | None,
    directory_import: bool,
    dry_run: bool,
) -> tuple[dict[str, Any], list[_DonorAdd]]:
    """`_add_one_donor` over every source, threading the merged document."""
    results: list[_DonorAdd] = []
    for source in sources:
        document, result = _add_one_donor(
            document,
            source,
            arch_name=arch_name,
            banner_override=banner_override,
            isf_out=isf_out,
            directory_import=directory_import,
            dry_run=dry_run,
        )
        results.append(result)
    return document, results


def _save_manifest(manifest: Path, document: dict[str, Any], json_output: bool) -> None:
    """Write *document* to *manifest*, refusing with `_EXIT_DONOR_REFUSED` on failure."""
    try:
        write_manifest(manifest, document)
    except (DonorRegistryError, OSError) as e:
        _fail(str(e), code=_EXIT_DONOR_REFUSED, json_output=json_output)


def _echo_donor_add(
    results: Sequence[_DonorAdd],
    *,
    manifest: Path,
    dry_run: bool,
    json_output: bool,
) -> None:
    """Report every file `donor add` looked at, adopted or not.

    One payload shape for one file and for a directory of two hundred, so a
    harness never has to branch on how the command was invoked. The whole row
    goes out under ``--json`` for `_echo_donor_registration`'s reason: every
    field in it is a selection input, and a caller that has to re-read the
    manifest to see what was registered cannot tell an append from a no-op.
    """
    added, already, refused = _donor_add_counts(results)
    if json_output:
        click.echo(
            json.dumps(
                {
                    "kind": "donor_add",
                    "dry_run": dry_run,
                    "manifest": str(manifest),
                    "added": added,
                    "already_registered": already,
                    "refused": refused,
                    "results": [_donor_add_result_payload(r) for r in results],
                },
                indent=2,
            )
        )
        return
    _echo_donor_add_lines(results)
    click.echo(f"{added} added, {already} already registered, {refused} refused ({manifest})")
    if dry_run:
        click.echo("--dry-run: nothing was copied and no row was written.")


def _donor_add_counts(results: Sequence[_DonorAdd]) -> tuple[int, int, int]:
    """How many files were added, were already registered, and were refused."""
    added = sum(1 for r in results if r.ok and r.appended)
    already = sum(1 for r in results if r.ok and not r.appended)
    refused = sum(1 for r in results if not r.ok)
    return added, already, refused


def _donor_add_result_payload(r: _DonorAdd) -> dict[str, Any]:
    """One element of the ``donor add --json`` ``results`` list."""
    return {
        "path": str(r.source),
        "ok": r.ok,
        "appended": r.appended,
        "detail": r.detail,
        "row": r.row,
    }


def _echo_donor_add_lines(results: Sequence[_DonorAdd]) -> None:
    """One line per file `donor add` looked at.

    An adopted donor's detail already opens with what happened to it
    ("added: <file>"), so only a refusal has to name its file here.
    """
    for result in results:
        click.echo(
            result.detail if result.ok else f"refused: {result.source.name}: {result.detail}"
        )


# ---------------------------------------------------------------------------
# donor list
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _DonorListRow:
    """One row of the census, tagged with where it came from and whether it is here."""

    source: str
    cached: bool
    row: dict[str, Any]


def _cached_isf_paths() -> frozenset[str]:
    """Every file under the ISF cache, from one directory walk.

    The census resolves 19,879 rows, and asking the filesystem about each one
    is what that used to cost: the `Path.is_file` per row measures 51.9 ms out
    of a ~200 ms command, and on a machine where none of the 11,123 catalogue
    rows are cached, 11,123 of those calls are guaranteed misses. One walk
    answers all of them: 9.5 ms for 8,320 files, plus 15.0 ms of membership
    tests, against 51.9 ms of stats.

    **Strings, not `Path` objects.** Building 8,320 `Path` instances costs a
    further 26 ms here and hands the whole saving back -- measured, after the
    `Path` spelling made the command 40 ms *slower* end to end. `os.path.join`
    on `os.walk`'s own strings is what the 9.5 ms figure above is.

    `profile_selector.ISF_CACHE_DIR` is read through the module at call time
    and not through this module's import-time binding of the same name, for
    `donor_fetch`'s reason: tests rebind that attribute with ``patch.object``
    and a value captured at import would be the real cache.

    A missing cache directory walks to nothing, which is the right answer --
    a machine with no cache has no cached donors.
    """
    return frozenset(
        os.path.join(root, name)
        for root, _dirs, files in os.walk(profile_selector.ISF_CACHE_DIR)
        for name in files
    )


def _row_is_cached(row: Mapping[str, Any], on_disk: frozenset[str]) -> bool:
    """Whether *row*'s file is on disk, answered from the pre-walked set.

    Resolution is `profile_selector._profile_isf_path` and not a join of
    ``ISF_CACHE_DIR`` here, nor a third coercion of ``isf_path``: that function
    is what the loader and the provenance stamp both go through, and a census
    that resolved paths its own way would report a donor as cached that the
    pipeline then could not find. The copy this replaced passed ``isf_path``
    through uncoerced, so a row carrying a non-string value resolved
    differently here than in the pipeline.

    The ``is_file`` fallback is for the one case the walk cannot cover: a
    manifest row may carry an **absolute** ``isf_path`` pointing outside the
    cache -- that is what the absolute spelling is *for*, and 168 rows in the
    author's manifest use it -- and such a file is not in the walk however
    present it is. Rows inside the cache never reach it, which is what keeps
    the 11,123 guaranteed misses free.
    """
    path = profile_selector._profile_isf_path(row)  # noqa: SLF001
    if path is None:
        return False
    if str(path) in on_disk:
        return True
    return not path.is_relative_to(profile_selector.ISF_CACHE_DIR) and path.is_file()


def _donor_source(row: Mapping[str, Any]) -> str:
    """Which store *row* came from, in `profile_selector`'s own vocabulary.

    `donor_index.is_fetchable` and not "which list did this come out of",
    because that function is the single answer to this question everywhere
    else: it is what `profile_selector` asks before stamping
    ``profile_source`` on an extraction, and a census that inferred the same
    fact a second way could disagree with the report the pipeline emits.

    `PROFILE_SOURCE_CACHE` is spelled ``cache`` and this command used to spell
    the same thing ``manifest``. One word had to go, and the constant's wins:
    its value is stamped into `PipelineResult.metadata` and out through every
    ``extract --json`` report, so changing it is an output-format break, while
    this column is the newer surface. The ``donor`` group's help text still
    teaches the two *stores* by their file names -- ``profile_manifest.json``
    against ``donor_index.json.gz`` -- which is a different statement and
    stays true.
    """
    return PROFILE_SOURCE_INDEX if donor_index.is_fetchable(row) else PROFILE_SOURCE_CACHE


def _donor_row_matches(
    row: dict[str, Any], *, arch: str | None, distro: str | None, kernel: str | None
) -> bool:
    """Whether *row* survives the three filters, all of them optional.

    ``--arch`` goes through the selector's **own** compatibility gate rather
    than comparing the row's ``arch`` field here. The field is not the whole
    answer: 8,588 of the 8,756 rows in the author's manifest declare no ``arch``
    at all and are recovered by sniffing their ``path``, so a field comparison
    would report ``0 cache`` donors for ``--arch x86_64`` on a machine
    holding thousands of them. This command exists to explain a selection, and
    a census that read architecture differently from the selector would answer
    a question nobody asked. That gate is permissive where neither side states
    an architecture, which is why a row can be listed under an architecture it
    does not name.

    Each filter is a plain guard: an absent one lets every row through, and a
    present one that the row fails ends the question. The last is spelled as
    the positive test it is rather than as a third guard, because ``ruff``'s
    ``SIM103`` reads a guard followed by a bare ``return True`` as a negated
    condition written the long way -- which is how the double negative this
    replaced got here in the first place.
    """
    if arch is not None and not profile_selector._arch_compatible(arch, row):  # noqa: SLF001
        return False
    if distro is not None and str(row.get("distro") or "").lower() != distro.lower():
        return False
    if kernel is None:
        return True
    return kernel.lower() in str(row.get("kernel_version") or "").lower()


@donor.command("list")
@click.option("--arch", "arch_name", default=None, help="Only this architecture")
@click.option("--distro", default=None, help="Only this distro label")
@click.option("--kernel", default=None, help="Only releases containing this text")
@click.option("--cached-only", is_flag=True, help="Only donors whose file is already on disk")
@_manifest_option
@click.option(
    "--limit", type=int, default=50, show_default=True, help="Rows to print; 0 prints all of them"
)
@_donor_json_option
@_donor_verbose_option
def donor_list(
    arch_name: str | None,
    distro: str | None,
    kernel: str | None,
    cached_only: bool,
    manifest_path: Path | None,
    limit: int,
    json_output: bool,
    verbose: bool,
) -> None:
    """List the donors this machine has and the ones the catalogue knows of.

    Both stores in one table, each row carrying the two facts that decide
    whether it can serve a run: ``source`` says whether the row came from
    ``profile_manifest.json`` (a donor this machine has) or from the shipped
    catalogue (one that merely exists), and ``cached`` says whether the file it
    names is on disk right now. A catalogue row that is not cached needs
    ``donor fetch`` before any run can use it.

    Read-only. Nothing here writes a manifest, a catalogue or a profile.

    Worth knowing when the two columns disagree with a selection: the selector
    consults the **manifest first** and reaches the catalogue only when the
    manifest holds no row for the dump's architecture at all -- so a catalogue
    row can be listed here and still never be considered.
    """
    _setup_logging(verbose)
    wanted = _wanted_arch(arch_name, json_output)
    _manifest, document = _open_manifest(manifest_path, json_output)
    rows = _donor_census(
        document, arch=wanted, distro=distro, kernel=kernel, cached_only=cached_only
    )
    _echo_donor_list(rows, limit=limit, json_output=json_output)


def _wanted_arch(arch_name: str | None, json_output: bool) -> str | None:
    """The canonical spelling of ``--arch``, ``None`` when absent; refuse unknown."""
    if arch_name is None:
        return None
    wanted = canonical_arch_name(arch_name)
    if wanted is None:
        _fail_unknown_arch(arch_name, json_output)
    return wanted


def _donor_census(
    document: dict[str, Any],
    *,
    arch: str | None,
    distro: str | None,
    kernel: str | None,
    cached_only: bool,
) -> list[_DonorListRow]:
    """Every manifest row, then every catalogue row, that passes the filters.

    No ``dict(row)`` copy: nothing downstream mutates a census row, and the
    ``--json`` path already builds a fresh dict per row.
    """
    on_disk = _cached_isf_paths()
    rows: list[_DonorListRow] = []
    for candidates in (
        list(document.get("profiles", [])),
        donor_index.load_index_profiles(),
    ):
        for row in candidates:
            if not _donor_row_matches(row, arch=arch, distro=distro, kernel=kernel):
                continue
            cached = _row_is_cached(row, on_disk)
            if cached_only and not cached:
                continue
            rows.append(_DonorListRow(_donor_source(row), cached, row))
    return rows


def _echo_donor_list(rows: Sequence[_DonorListRow], *, limit: int, json_output: bool) -> None:
    """Print the census, truncated to *limit* rows, and always the full counts.

    The counts are computed over every matching row and the truncation is
    applied only to what is *printed*, so ``--limit`` can never change the
    answer to "how many donors are there" -- which is the question this command
    exists to answer.

    Two facts that sound alike and are not, so the human table names them
    apart: ``SOURCE`` is which store described the row -- `_donor_source`'s
    ``cache`` or ``index`` -- and ``ON DISK`` is whether the file it names is
    here right now. A ``cache`` row can be missing its file, and an ``index``
    row is on disk as soon as ``donor fetch`` has run.
    """
    shown = rows if limit <= 0 else rows[:limit]
    counts = Counter(row.source for row in rows)
    cached = sum(1 for row in rows if row.cached)
    if json_output:
        click.echo(json.dumps(_donor_list_payload(rows, shown, counts, cached), indent=2))
        return
    _echo_donor_table(shown)
    click.echo(
        f"{len(rows)} donors: {counts[PROFILE_SOURCE_CACHE]} cache, "
        f"{counts[PROFILE_SOURCE_INDEX]} index; {cached} on disk"
    )
    if len(shown) < len(rows):
        click.echo(f"{len(rows) - len(shown)} more not shown (--limit 0 for all).")


def _donor_list_payload(
    rows: Sequence[_DonorListRow],
    shown: Sequence[_DonorListRow],
    counts: Counter[str],
    cached: int,
) -> dict[str, Any]:
    """The ``donor list --json`` shape: full counts, then the shown rows."""
    return {
        "kind": "donor_list",
        "total": len(rows),
        PROFILE_SOURCE_CACHE: counts[PROFILE_SOURCE_CACHE],
        PROFILE_SOURCE_INDEX: counts[PROFILE_SOURCE_INDEX],
        "cached": cached,
        "shown": len(shown),
        "rows": [{"source": row.source, "cached": row.cached, **row.row} for row in shown],
    }


def _echo_donor_table(shown: Sequence[_DonorListRow]) -> None:
    """The human census table: header, then one line per shown row.

    The ARCH column is the selector's reading, not the raw field: most harvest
    rows declare no ``arch`` and would print "?" beside a filename that plainly
    names one.
    """
    click.echo(f"{'SOURCE':9} {'ON DISK':7} {'ARCH':8} {'KERNEL':28} DONOR")
    for row in shown:
        click.echo(
            f"{row.source:9} {'yes' if row.cached else 'no':7} "
            f"{profile_selector._profile_arch(row.row) or '?':8} "  # noqa: SLF001
            f"{str(row.row.get('kernel_version') or '?'):28} "
            f"{row.row.get('filename') or row.row.get('isf_path') or '?'}"
        )


# ---------------------------------------------------------------------------
# donor fetch
# ---------------------------------------------------------------------------


#: The catalogue's file name, taken from the default rather than restated, so
#: the sibling `_selector_manifest` looks for is the same name the real cache
#: uses even if `donor_index` renames it.
_CACHE_INDEX_NAME = donor_index.CACHE_INDEX_PATH.name


@contextlib.contextmanager
def _selector_manifest(manifest_path: Path | None) -> Iterator[None]:
    """Point the selector at the donor store rooted beside *manifest_path*.

    ``--manifest`` has to reach the selector, and the selector reads its
    manifest from a module constant it resolved once at import -- so rebinding
    that constant is the only way to ask it about another file. The same
    manoeuvre `tests/unit/test_cache_paths.py` exists to keep working, done
    here rather than by threading a parameter through
    `select_profile_from_manifest`, whose signature is depended on by the
    pipeline and by a dozen tests.

    **Both stores move, not one.** A selection ranks the manifest's rows and
    the catalogue's together, so rebinding only `PROFILE_MANIFEST_PATH` left
    ``--manifest X`` ranking X's rows against *this machine's* synced
    catalogue -- two stores from two places, and a result that depended on when
    the operator last ran ``donor sync``. `donor_index.CACHE_INDEX_PATH` is the
    catalogue's sibling in the real cache by construction, so the sibling of
    the named manifest is where the matching catalogue would be; when there is
    none, `donor_index._index_path` falls back to the catalogue shipped in the
    wheel, which is the deterministic answer rather than a machine-specific
    one.

    `donor_index.clear_index_cache` on both edges, because the parse is an
    ``lru_cache``: without it the rebinding would be served the catalogue this
    process had already parsed, and the restore would leave the scratch one
    cached for everything after.

    Restored in a ``finally``, because a process that left either rebound would
    quietly answer every later selection from a store the operator named once.
    """
    if manifest_path is None:
        yield
        return
    previous = profile_selector.PROFILE_MANIFEST_PATH
    previous_index = donor_index.CACHE_INDEX_PATH
    profile_selector.PROFILE_MANIFEST_PATH = manifest_path
    donor_index.CACHE_INDEX_PATH = manifest_path.parent / _CACHE_INDEX_NAME
    donor_index.clear_index_cache()
    try:
        yield
    finally:
        profile_selector.PROFILE_MANIFEST_PATH = previous
        donor_index.CACHE_INDEX_PATH = previous_index
        donor_index.clear_index_cache()


@donor.command("fetch")
@click.option(
    "--for",
    "dump_path",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="Fetch the donor this memory image would select",
)
@click.option(
    "--banner", "banner_text", default=None, help="Fetch the donor this banner would select"
)
@click.option(
    "--kernel",
    "release_text",
    default=None,
    help="Fetch the donor this kernel release would select",
)
@click.option(
    "--arch",
    "arch_name",
    default=None,
    help="Architecture of the target kernel (default: read from the banner)",
)
@_offline_option
@_manifest_option
@_donor_json_option
@_donor_verbose_option
def donor_fetch(
    dump_path: Path | None,
    banner_text: str | None,
    release_text: str | None,
    arch_name: str | None,
    offline: bool,
    manifest_path: Path | None,
    json_output: bool,
    verbose: bool,
) -> None:
    """Put the donor a dump would select into the cache, ahead of time.

    For preparing an air-gapped machine: run this where there is a network,
    copy the cache, and the later extraction finds its donor on disk. The
    target is named the way it is known -- ``--for`` a memory image, whose
    banner is then carved out of it, ``--banner`` for the banner itself, or
    ``--kernel`` for a bare release.

    **The selection goes through the pipeline's own selector**, tiers and all,
    and the tier that matched is printed. Resolving it any other way would let
    this command warm a file the pipeline then declines to use, which is a
    worse failure than not warming anything: the cache would look prepared.
    For the same reason a missing ``--arch`` is read from the banner the way
    ``extract`` reads a banner; an explicit ``--arch`` wins. Only the banner:
    where it names no architecture, ``extract`` goes on to an architecture
    cascade over the image and this command selects among every
    architecture's donors, so pass ``--arch`` there.

    Nothing is written to ``profile_manifest.json``. A catalogue row is already
    selectable without one, and writing would blur the line `donor sync`
    depends on: the manifest is donors I have, the index is the catalogue of
    donors that exist.
    """
    _setup_logging(verbose)
    _require_one_fetch_target(dump_path, banner_text, release_text, json_output)
    banner = _read_dump_banner(dump_path, json_output) if dump_path is not None else banner_text
    release = release_text or kernel_release_from_banner(banner or "") or ""
    if not release:
        _fail_no_release("--kernel", json_output)
    arch_name = arch_name or _infer_fetch_arch(banner, json_output)
    row, tier = _select_fetch_donor(release, banner, arch_name, manifest_path, json_output)
    outcome = _download_donor(row, offline=offline)
    _echo_donor_fetch(row, outcome, tier=tier, json_output=json_output)
    if not outcome.ok:
        sys.exit(_EXIT_DONOR_REFUSED)


#: `_infer_fetch_arch`'s notice when no banner names an architecture.
_FETCH_ARCH_UNREAD = (
    "warning: no banner names an architecture; selecting among donors of "
    "every architecture (extract would go on to read the architecture from "
    "the image itself; donor fetch reads only the banner) -- pass --arch to "
    "choose one"
)


def _infer_fetch_arch(banner: str | None, json_output: bool) -> str | None:
    """The architecture *banner* names, read as ``extract`` reads a banner, or ``None``.

    `profile_selector.arch_named_by_banner`, the very reading the selector
    filters on when it is handed no architecture, so the stderr note names the
    architecture the selection used: without one the selector ranks every
    donor on version alone, which handed an i386 image an amd64 donor
    (DOC-F2). It is not full parity with ``extract``: where the banner names
    no architecture, ``extract`` goes on to `discovery._bind_cascade_arch`'s
    cascade over the image, and this answers ``None``, keeping the unfiltered
    selection and saying so on stderr. The detected name goes to stderr too,
    only outside ``--json``, as `_scan_for_banner`'s notice does.
    """
    arch_name = arch_named_by_banner(banner)
    if arch_name is None:
        click.echo(_FETCH_ARCH_UNREAD, err=True)
        return None
    if not json_output:
        click.echo(f"architecture: {arch_name} (read from the banner)", err=True)
    return arch_name


def _require_one_fetch_target(
    dump_path: Path | None,
    banner_text: str | None,
    release_text: str | None,
    json_output: bool,
) -> None:
    """Refuse unless exactly one of ``--for``, ``--banner``, ``--kernel`` was given."""
    named = [value for value in (dump_path, banner_text, release_text) if value is not None]
    if len(named) != 1:
        _fail(
            "donor fetch needs exactly one of --for, --banner or --kernel",
            code=_EXIT_DONOR_REFUSED,
            json_output=json_output,
        )


def _select_fetch_donor(
    release: str,
    banner: str | None,
    arch_name: str | None,
    manifest_path: Path | None,
    json_output: bool,
) -> tuple[dict[str, Any], str]:
    """The pipeline selector's donor for the target and the tier that matched it."""
    tiers: list[str] = []
    with _selector_manifest(manifest_path):
        row = profile_selector.select_profile_from_manifest(
            release, banner, arch_name, tier_sink=tiers
        )
    if row is None:
        _fail(
            f"no donor matches kernel {release!r}"
            + (f" on {arch_name}" if arch_name else "")
            + "; run `pakunoda donor sync` if the catalogue is stale",
            code=_EXIT_DONOR_REFUSED,
            json_output=json_output,
        )
    return row, tiers[0] if tiers else "unknown"


def _download_donor(row: dict[str, Any], *, offline: bool) -> FetchOutcome:
    """`donor_fetch.fetch_donor` over a fresh `UrllibFetcher`.

    Imported here and not at module scope: this is one of the two commands
    that can open a socket, and `donor_fetch` drags in `urllib.request` ->
    `http.client` -> `email.parser` behind it.
    """
    from pakunoda.donor_fetch import UrllibFetcher, fetch_donor

    return fetch_donor(row, fetcher=UrllibFetcher(), offline=offline)


def _echo_donor_fetch(
    row: Mapping[str, Any],
    outcome: FetchOutcome,
    *,
    tier: str,
    json_output: bool,
) -> None:
    """Report the selection and the transfer as one record.

    The tier belongs here and not only in the log: a donor fetched at T2 is a
    scored guess and a donor fetched at T0 is an exact banner match, and an
    operator preparing an air-gapped machine is entitled to know which one they
    are about to carry off.
    """
    size = outcome.path.stat().st_size if outcome.path and outcome.path.is_file() else None
    if json_output:
        click.echo(json.dumps(_donor_fetch_payload(row, outcome, tier=tier, size=size), indent=2))
        return
    click.echo(f"selected: {row.get('filename') or row.get('isf_path')} (tier {tier})")
    click.echo(f"  kernel: {row.get('kernel_version')}  arch: {row.get('arch')}")
    click.echo(f"  url:    {outcome.url or '(not an upstream donor)'}")
    click.echo(f"  path:   {outcome.path or '(nothing written)'}")
    if size is not None:
        click.echo(f"  size:   {_format_size(size)}")
    if outcome.sha256 is not None:
        click.echo(f"  sha256: {outcome.sha256}")
    click.echo(f"  {_fetch_summary(outcome)}")


def _donor_fetch_payload(
    row: Mapping[str, Any], outcome: FetchOutcome, *, tier: str, size: int | None
) -> dict[str, Any]:
    """The ``donor fetch --json`` record.

    It carries the exact byte count for a harness, which is why the human
    ``size`` line is `_format_size`, the module's one human-size helper, rather
    than a raw byte count: the human line owes the reader a magnitude.
    """
    return {
        "kind": "donor_fetch",
        "ok": outcome.ok,
        "tier": tier,
        "reason": outcome.reason,
        "detail": outcome.detail,
        "url": outcome.url,
        "path": str(outcome.path) if outcome.path else None,
        "bytes": size,
        "sha256": outcome.sha256,
        "row": dict(row),
    }


def _fetch_summary(outcome: FetchOutcome) -> str:
    """The outcome's detail, prefixed by its reason unless it already opens with it.

    `FetchReason.OFFLINE`'s detail begins "offline: ...", and printing
    "offline: offline: ..." reads as a defect in the tool rather than as a
    refusal by it.
    """
    summary = outcome.detail
    if not summary.startswith(outcome.reason):
        summary = f"{outcome.reason}: {summary}"
    return summary


# ---------------------------------------------------------------------------
# donor sync
# ---------------------------------------------------------------------------


@donor.command("sync")
@click.option(
    "--ref",
    default=None,
    help=f"Repository ref to index (default: {donor_index.REPO_REF}; there is no 'main' branch)",
)
@click.option(
    "--url",
    "raw_base",
    default=None,
    help="Raw-content root to read banners.json from (default: the upstream repository)",
)
@_offline_option
@_donor_json_option
@_donor_verbose_option
def donor_sync(
    ref: str | None,
    raw_base: str | None,
    offline: bool,
    json_output: bool,
    verbose: bool,
) -> None:
    """Refresh the catalogue of donors that exist upstream.

    **This never rewrites ``profile_manifest.json``.** That is what keeps a
    manifest an operator can only rebuild by re-registering every donor by hand
    safe by construction, and it is what gives the two stores one clean mental
    model: the manifest is donors I have, the index is the catalogue of donors
    that exist.

    Two documents are read -- upstream's ``banners/banners.json`` and the
    recursive git tree -- and converted by the same
    `donor_index.rows_from_upstream` that produced the catalogue shipped in the
    wheel, so a refreshed copy and the bundled one cannot come to mean
    different things. The result is written to the donor cache, where it wins
    over the wheel's copy: the wheel's is frozen at release time and upstream
    gains kernels weekly.

    ``--ref`` and ``--url`` are for a private mirror and for indexing something
    other than ``master``, and the catalogue written here **records both**. It
    has to: every row's ``blob_sha1`` and ``size`` are measured against the
    source that was read, so a later `donor_index.upstream_url_for` that
    assumed the default host would download the wrong bytes and refuse them at
    the hash check -- a refusal an operator reads as "GitHub served me an error
    page" rather than as the mismatch it is.
    """
    _setup_logging(verbose)
    if offline:
        _fail(
            "offline: donor sync must read upstream's banners.json and git "
            "tree, so it cannot run; the catalogue shipped in the wheel stays "
            "in use and nothing was written",
            code=_EXIT_DONOR_REFUSED,
            json_output=json_output,
        )
    before = len(donor_index.load_index_profiles())
    catalogue = _build_sync_catalogue(ref, raw_base, json_output)
    destination = donor_index.CACHE_INDEX_PATH
    _install_sync_catalogue(catalogue, destination, json_output)
    _echo_donor_sync(catalogue, before=before, destination=destination, json_output=json_output)


def _build_sync_catalogue(
    ref: str | None, raw_base: str | None, json_output: bool
) -> donor_index.UpstreamCatalogue:
    """Read and convert upstream's catalogue, or refuse with `_EXIT_DONOR_REFUSED`.

    `donor_fetch` is imported here and not at module scope: `donor sync` is one
    of the two commands that open a socket, and `donor_fetch` drags in
    `urllib.request` -> `http.client` -> `email.parser` behind it.

    `build_catalogue` and not the five steps by hand: deriving a raw base from
    a ref, reading the two upstream documents, converting them and refusing a
    colliding result is one sequence that `experiments/build_donor_index.py`
    also performs, and only that side used to run the collision check -- while
    this command writes into the cache, where its catalogue *wins* over the
    bundled copy. The ``--url`` option is passed through as given, ``None``
    included, so the default stays `donor_index.raw_base_for`'s single
    spelling of that URL.

    A collision prints the census beside the refusal, which is the reason
    `CollidingIndexError` carries one: "two rows claim one path" is not
    actionable without the numbers the generator prints on this failure.
    """
    from pakunoda.donor_fetch import INDEX_USER_AGENT, UrllibFetcher

    try:
        return donor_index.build_catalogue(
            ref=ref or donor_index.REPO_REF,
            raw_base=raw_base,
            fetcher=UrllibFetcher(user_agent=INDEX_USER_AGENT),
        )
    except CollidingIndexError as e:
        click.echo(e.census, err=True)
        _fail(str(e), code=_EXIT_DONOR_REFUSED, json_output=json_output)
    except DonorIndexError as e:
        _fail(str(e), code=_EXIT_DONOR_REFUSED, json_output=json_output)


def _install_sync_catalogue(
    catalogue: donor_index.UpstreamCatalogue, destination: Path, json_output: bool
) -> None:
    """Write *catalogue* to *destination* and drop the parsed-index cache.

    Without the cache clear the rest of *this* process keeps answering
    selections from the catalogue it parsed before the write:
    `_load_index_rows` is an `lru_cache`, so the file on disk and the rows in
    memory would disagree for the remaining lifetime of the command.
    """
    try:
        donor_index.write_index(
            destination,
            donor_index.index_document(
                catalogue.rows, ref=catalogue.ref, raw_base=catalogue.raw_base
            ),
        )
    except OSError as e:
        _fail(
            f"cannot write {destination}: {e}",
            code=_EXIT_DONOR_REFUSED,
            json_output=json_output,
        )
    donor_index.clear_index_cache()


def _echo_donor_sync(
    catalogue: donor_index.UpstreamCatalogue,
    *,
    before: int,
    destination: Path,
    json_output: bool,
) -> None:
    """Report the refreshed catalogue's shape, how it moved, and its source.

    The delta is against the catalogue that was in use a moment ago -- the
    cache copy if there was one, the wheel's otherwise -- which is the number
    an operator can act on: "+37" says upstream gained kernels, and "0" after a
    fresh install says the wheel was already current.

    ``ref`` and ``url`` are printed because they are now *stored*, and a
    reported source that the written document did not carry is exactly the
    disagreement this reconciles: these two lines and the envelope are the same
    two values -- which is why they are read off the `UpstreamCatalogue` that
    was written rather than off the options that asked for it.

    The two censuses come off that value too. `build_catalogue` counted them
    once from the rows it converted, and a census computed a second time from
    the same list is a census that can be worded two ways.
    """
    if json_output:
        click.echo(
            json.dumps(
                _donor_sync_payload(catalogue, before=before, destination=destination),
                indent=2,
            )
        )
        return
    rows = catalogue.rows
    click.echo(f"catalogue: {destination}")
    click.echo(f"  ref:     {catalogue.ref}")
    click.echo(f"  url:     {catalogue.raw_base}")
    click.echo(f"  rows:    {len(rows)} ({len(rows) - before:+d} against {before})")
    click.echo(f"  arch:    {dict(sorted(catalogue.by_arch.items()))}")
    click.echo(f"  distro:  {dict(sorted(catalogue.by_distro.items()))}")
    click.echo("profile_manifest.json was not touched; donor sync never writes it.")


def _donor_sync_payload(
    catalogue: donor_index.UpstreamCatalogue, *, before: int, destination: Path
) -> dict[str, Any]:
    """The ``donor sync --json`` record of `_echo_donor_sync`."""
    rows = catalogue.rows
    return {
        "kind": "donor_sync",
        "ref": catalogue.ref,
        "url": catalogue.raw_base,
        "index": str(destination),
        "rows": len(rows),
        "previous_rows": before,
        "delta": len(rows) - before,
        "by_arch": dict(sorted(catalogue.by_arch.items())),
        "by_distro": dict(sorted(catalogue.by_distro.items())),
    }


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
