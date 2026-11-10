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

    # Annotation-only: importing `donor_fetch` eagerly pulls in
    # `urllib.request` and `http.client`, a cost every `pakunoda --version`
    # would pay. Its runtime users (`donor fetch`, `donor sync`) import it
    # inside their bodies.
    from pakunoda.donor_fetch import FetchOutcome
    from pakunoda.generators.isf_validator import ValidationResult
    from pakunoda.scanners.base import Scanner


#: Shared by ``extract`` and ``probe``: both run the pre-flight, and one
#: definition keeps the help text identical.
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

    With an explicit ``--arch`` the pre-run banner already named it. On a
    failing run the pipeline still sets ``architecture`` before the failing
    step, so this also says which arch that run assumed.
    """
    if arch == "auto" and result.architecture:
        click.echo(f"Detected arch: {result.architecture.name}", err=True)


def _echo_arch_caveats(result: PipelineResult, *, err: bool) -> None:
    """Name what the architecture the run bound could not do.

    The operator-facing half of `pipeline.ARCH_CAVEATS_KEY`, which
    `discovery._publish_arch_caveats` records. Silent when there are no
    caveats, which is most runs. Reads the recorded block rather than
    ``result.architecture``, so terminal and ``--json`` cannot disagree, and
    prints its ``detail`` (the `repr`) because the plain and PAE i386
    definitions are both named ``x86_32``. Not routed through
    ``result.warnings``, which the corpus gate diffs.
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


#: How many missing items a compact readiness row names before eliding the
#: rest. One is enough to act on; ``-v`` prints all of them.
_READINESS_ITEMS_SHOWN = 1

#: The verdicts a compact listing prints. READY needs no action and
#: NOT_APPLICABLE cannot be acted on, so both are left to ``-v``.
_ACTIONABLE_VERDICTS = frozenset({Verdict.DEGRADED, Verdict.BROKEN})


def _readiness_payload(
    isf: dict[str, object],
    *,
    arch: str | None = None,
    kernel_config: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """The ``--json`` shape: the counts, then a row per plugin.

    It lands under the ``plugin_readiness`` key, a machine contract; see
    `generators.isf_validator.document_plugin_readiness` for what the verdicts
    mean. *arch* is the architecture read from the image, None when there was
    no image (``pakunoda validate``), where the banner is the only scope.
    """
    reports = document_plugin_readiness(isf, arch=arch, kernel_config=kernel_config)
    return {
        "summary": readiness_summary(reports),
        "plugins": [report.as_dict() for report in reports],
    }


#: What a verdict is called on screen, where it differs from the enum value.
#: Only READY is retitled: the report read the document, not the dump, so it
#: cannot promise a plugin will run. The enum value stays ``"ready"`` because
#: the ``--json`` payload and `readiness_summary` are keyed on it.
_VERDICT_LABELS = {Verdict.READY: "COMPLETE"}


def _verdict_label(verdict: Verdict) -> str:
    """The on-screen name for *verdict*."""
    return _VERDICT_LABELS.get(verdict, verdict.value.upper())


#: What a defect line says it is: the item beneath a COMPLETE row is a
#: Volatility bug (`core.upstream_defects`), not a gap in the profile.
_DEFECT_PREFIX = "(Volatility bug, not a profile gap)"

#: What an entry not reproduced on ground truth appends, keeping the two
#: `core.upstream_defects.DefectEvidence` classes apart on screen. The wording
#: names the admission rule (reproduction against a dwarf2json ground-truth
#: ISF) rather than claiming the entry was never executed.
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

    A NOT_APPLICABLE row prints its reason *before* its missing items, not
    instead of them: a contract with a ``config_dependent`` member reaches
    that verdict with findings already gathered, and a config-gated field must
    not hide the real gaps beside it. Upstream-defect lines come last, since a
    COMPLETE row can still carry a Volatility bug
    (`generators.isf_validator.PluginReadiness.upstream_defects`).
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

    A compact row shows only `_READINESS_ITEMS_SHOWN` of them, so a required
    item must not be hidden behind an optional one (``maple_tree`` is absent
    before 6.1 by design). A stable sort on ``optional``: the
    `PluginReadiness.required_missing` items first, each group in declaration
    order.
    """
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

    The compact listing shows only `_ACTIONABLE_VERDICTS`: no profile would
    change a NOT_APPLICABLE answer, while BROKEN is an instruction. ``-v``
    lists every row, NOT_APPLICABLE ones with their reason and any items.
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

    The heading names the evidence and the caveat its limit: only the
    profile was checked (see
    `generators.isf_validator.document_plugin_readiness`), so no verdict says
    a plugin will produce correct rows. Compact by default, every missing
    item under ``-v``.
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
_EXIT_NO_PROFILE = 2

#: `extract` wrote a profile that Volatility 3 cannot load. Distinct from
#: `_EXIT_NO_PROFILE` because this leaves a file worth inspecting, and a sweep
#: must tell the two apart without parsing stderr.
_EXIT_UNUSABLE_PROFILE = 3

#: `extract` was abandoned at a stage boundary because ``--timeout`` had
#: passed; nothing is written. Distinct from `_EXIT_NO_PROFILE` ("raise the
#: limit and re-run" versus "stop trying"), and from the shell's 124, which
#: means a parent killed the process rather than the run stopping itself.
_EXIT_TIMEOUT = 4

#: The argument was not an ISF profile at all -- a memory dump, a text file, or
#: JSON that is not a profile. Distinct from `validate`'s exit 2 ("an invalid
#: ISF"), so a sweep can tell "wrong file" from "bad profile" without parsing
#: stderr.
_EXIT_NOT_AN_ISF = 5

#: `info` was handed a real memory dump and could not read it -- an mmap
#: failure, or declared extents the file does not cover. Distinct from
#: `_EXIT_NOT_AN_ISF`: a corrupt capture needs re-acquiring, a wrong file
#: was never a dump.
_EXIT_UNREADABLE_DUMP = 6

#: `register-donor` refused the donor it was handed: an unrecognised
#: ``--arch``, a banner naming another build, a ``module.dwarf`` missing a type
#: Volatility binds unconditionally, or a malformed manifest. One code, since
#: each means "fix the input and re-run". Nothing is written on this path.
_EXIT_DONOR_REFUSED = 7


def _echo_progress(stage: str, elapsed: float) -> None:
    """One heartbeat line per pipeline stage, on stderr.

    `click.echo` rather than `logging`, so it does not depend on ``-v``/``-d``;
    stderr because ``--json`` owns stdout. The elapsed time is cumulative, and
    a hung run's last line names the stage it hung in.
    """
    click.echo(f"[{elapsed:7.1f}s] {stage}", err=True)


def _write_isf(isf: dict[str, object], output: Path, indent: int) -> Path:
    """Write the profile and return the absolute path to it.

    Called for every run that produced an ISF, loadable or not: an unusable
    profile is still an artifact worth inspecting. The path is resolved so the
    ``-s`` argument pasted into Volatility 3 works from any directory.
    """
    output.parent.mkdir(parents=True, exist_ok=True)
    with open(output, "w") as f:
        json.dump(isf, f, indent=indent, sort_keys=True)
    return output.resolve()


def _echo_ready_to_use(dump: Path, final_path: Path) -> None:
    """The paste-ready Volatility commands, for a profile Vol3 can load.

    Shell-quoted, since the lines exist to be pasted and paths may hold spaces.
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

    Replaces the paste-ready ``vol`` commands, which would be wrong for a
    profile that cannot construct a symbol table. The reason
    (`Vol3Loadability.reason`: malformed document, broken pre-plugin gate, or
    both) is printed regardless of ``-v`` because it is the finding.
    """
    # Same "Extraction failed" heading as the no-profile path; only the clause
    # after the colon differs.
    click.echo("\nExtraction failed: the profile is not usable.", err=True)
    click.echo(f"  {loadability.reason}", err=True)
    click.echo(f"  Written anyway for inspection: {final_path}", err=True)


def _setup_logging(verbose: bool, debug: bool = False, quiet: bool = False) -> None:
    """Point the root logger at stderr at the level the flags asked for.

    ``--quiet`` raises the level to ERROR so pipeline warnings are suppressed
    too. With both ``-q`` and ``-v`` verbosity wins, and quiet applies only to
    the echoed prose.
    """
    # Only ``--debug`` changes the format; the other flags move the level.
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

    Printed under ``--json`` too: every line goes to stderr and the payload
    owns stdout, so they cannot collide. ``--quiet`` is the flag for silence.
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

    A timed-out or ISF-less run is reported as a failure and nothing is
    written. `timed_out` is checked independently of `isf_json`, so a result
    from a test double or third-party driver claiming both cannot put a
    truncated ISF on disk. Otherwise the write is gated on `isf_json` and the
    exit status on `result.loadability`, so an unusable profile is still
    written while the run reports the failure.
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
    commands, which only one output path prints, so ``--json``, ``--quiet``
    and unusable-profile runs carry the warning too.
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

    ``success`` is loadability, not emission; ``output_path`` is present
    either way, since the file was written either way. ``unusable_reason``
    explains a failure ``errors`` cannot (a broken pre-plugin gate is not a
    validation finding) and is empty when loadable. ``errors`` carries the ISF
    schema violations a written profile can still have, matching the failure
    path and `validate`. ``metadata`` says which reconstruction path ran (and
    which donor, if any); ``plugin_readiness`` lets a consumer gate per plugin.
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

    A written profile can still carry validation errors, so errors print
    first, as on the failure path. Arch caveats follow the warnings, as a
    standing property of the profile rather than an event of the run.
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

    Worded down on purpose: the structural leg is unvalidated end-to-end, so
    the hint must not read like a fix. "Eligible" is the whole claim, exactly
    what `PipelineResult.research_leg_untried` records; restating which
    preconditions held would duplicate the pipeline's guard here.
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

    The research hint is terminal-only: it is advice, not a fact about the
    image, so it stays out of the ``--json`` payload and `result.warnings`.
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

    The arch caveats are printed because a capability gap (say, no page-table
    walk) may be the cause of the failure.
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

    The viability pre-flight runs first, so an empty capture is reported as
    such in seconds rather than as "No artifacts found." after minutes.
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

    Shared by `info` and `validate`; a refusal exits `_EXIT_NOT_AN_ISF`.
    Anything *verdict* identified as not an ISF is refused by naming what it
    is, never handed to `read_isf`, so the operator does not see a JSON
    decoder error about a memory dump or a ``System.map``.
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

    Under ``--json`` the message is also emitted as a payload on stdout, so a
    harness never parses an empty stream. The human copy always goes to stderr.
    """
    if json_output:
        click.echo(json.dumps({"kind": "error", "error": message}, indent=2))
    click.echo(message, err=True)
    sys.exit(code)


def _fail_unknown_arch(arch_name: str, json_output: bool) -> NoReturn:
    """Refuse an ``--arch`` the registry does not know, and list what it does.

    One wording for the whole tool. The known spellings come from `list_archs`
    at refusal time, so a newly selectable architecture is listed without
    editing the message.
    """
    _fail(
        f"unknown architecture {arch_name!r}; known: {', '.join(sorted(list_archs()))}",
        code=_EXIT_DONOR_REFUSED,
        json_output=json_output,
    )


def _fail_no_release(option: str, json_output: bool) -> NoReturn:
    """Refuse a banner no kernel release can be read from, naming the way out.

    *option* is the flag that supplies one by hand: ``--kernel-version`` for
    ``register-donor``, ``--kernel`` for ``donor fetch``.
    """
    _fail(
        f"cannot read a kernel release from the banner; pass {option}",
        code=_EXIT_DONOR_REFUSED,
        json_output=json_output,
    )


def _open_manifest(manifest_path: Path | None, json_output: bool) -> tuple[Path, dict[str, Any]]:
    """The manifest *manifest_path* names and its parsed document.

    A `DonorRegistryError` exits `_EXIT_DONOR_REFUSED`. ``None`` means
    `PROFILE_MANIFEST_PATH`, resolved here at call time rather than in the
    option's default, because click evaluates decorators at import and the
    constant is rebindable.
    """
    manifest = manifest_path if manifest_path is not None else PROFILE_MANIFEST_PATH
    try:
        return manifest, load_manifest(manifest)
    except DonorRegistryError as e:
        _fail(str(e), code=_EXIT_DONOR_REFUSED, json_output=json_output)


def _echo_isf_info(isf: dict[str, Any], isf_path: Path, json_output: bool) -> None:
    """Summarise a parsed ISF profile, as JSON or text."""
    if json_output:
        click.echo(json.dumps(_isf_info_payload(isf), indent=2))
    else:
        _echo_isf_info_text(isf, isf_path)


def _count_kind(user_types: dict[str, Any], kind: str) -> int:
    """How many of *user_types* are of *kind* (``struct`` or ``union``)."""
    return sum(1 for t in user_types.values() if t.get("kind") == kind)


def _isf_info_payload(isf: dict[str, Any]) -> dict[str, Any]:
    """The ``info --json`` shape for a profile.

    ``kind`` tells `info`'s two payload shapes apart by a key both carry.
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

    Binary multiples with "GB"/"MB"/"KB" labels, as `memory_dump` prints them.
    The unit adapts so a whole image and a 640 KB segment both read sensibly.
    """
    for limit, unit in ((1024**3, "GB"), (1024**2, "MB"), (1024, "KB")):
        if num_bytes >= limit:
            return f"{num_bytes / limit:.2f} {unit}"
    return f"{num_bytes} bytes"


def _physical_extent(dump: MemoryDump) -> tuple[list[tuple[int, int]], int]:
    """A dump's physical ranges and their total size.

    Shared by `_echo_dump_facts` and `_dump_payload` so the two agree.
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

    ``physical_end`` is exclusive, following `DumpFormat.physical_ranges`
    (which converts LiME's inclusive on-disk ``end``).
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

    Cheap first: container facts, then viability (which explains a missing
    banner on an empty capture), then the banner sweep, the one pass over the
    image. Exits 0 on an unviable dump: `info` describes, `extract` judges. An
    unreadable dump exits `_EXIT_UNREADABLE_DUMP`.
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
    """Why the dump is unviable, or ``None`` when it is viable or unchecked."""
    if viability is not None and not viability.is_viable:
        return viability.reason
    return None


def _scan_for_banner(dump: MemoryDump, json_output: bool) -> ScanResult | None:
    """`scanners.best_banner`, announcing itself first because it is the slow part.

    The notice goes to stderr and is suppressed under ``--json``.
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

    ``loadable`` is the judgement `extract` gates its exit status on. It is
    separate from ``valid``: a schema-valid document can still be refused by
    `LinuxKernelIntermedSymbols.__init__` before any plugin runs.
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

    Plugin readiness is printed because a schema-valid profile can still be
    unusable by many plugins.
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

    Unusable is checked before *strict*, since it holds at any strictness, and
    shares `extract`'s exit code.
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

    A truncated file is not called split BTF: the two look identical from the
    header alone.
    """
    if report.strings_start_with_nul:
        click.echo("  base BTF:    yes")
    elif not report.strings_present:
        click.echo("  base BTF:    unknown -- string section is past end of file")
    else:
        click.echo("  base BTF:    NO  -- split/module BTF")


def _echo_btf_parse(report: BTFFileReport) -> None:
    """The parse outcome, with the type census when it succeeded.

    Modern pahole sorts types by name, so every anonymous type precedes the
    first named one; a first-named id in the tens of thousands is normal.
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

    Reading it from the image (``--dump``) is preferred: tier T0 matches a
    normalised banner for equality, so a banner one byte off silently demotes
    every selection for that build to a scored guess. ``--banner`` is the
    escape hatch for registering without the image.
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

    Shared by `_donor_banner` and ``donor fetch --for`` so both get one
    answer for one image; goes through `_scan_for_banner` for its progress
    notice. An unopenable image exits `_EXIT_UNREADABLE_DUMP` (re-acquire
    it); one with no banner exits `_EXIT_DONOR_REFUSED` (state it instead).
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

    *isf_out* when given; else ``ISF_CACHE_DIR`` (which `profile_selector`
    resolves relative ``isf_path`` against), named by the corpus convention
    ``<Distro>_<release>_<arch>``. The distro keeps two builds of one release
    from overwriting each other; with no *distro* the name is
    ``<release>_<arch>``. *suffix* lets `donor add` keep a compressed
    profile's real extension.
    """
    if isf_out is not None:
        return isf_out
    stem = f"{kernel_version}_{arch_name}"
    if distro:
        stem = f"{distro}_{stem}"
    return ISF_CACHE_DIR / f"{stem}{suffix}"


def _donor_release(system_map_path: Path | None) -> str | None:
    """The release the donor's own artifacts name, warning when they do not.

    Read from the ``System.map-<release>`` filename (see
    `donor_registry.release_from_system_map_name`). It is the donor's own
    identity, the one input not read off the image, so `build_donor_row` uses
    it to refuse a ``module.dwarf`` from a different build. ``None`` means
    unverified, not agreed: a renamed map is warned about, not refused.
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

    Every conversion refusal lives here and nothing touches the disk: on
    return the ``module.dwarf`` (and ``System.map``, if given) parsed and the
    type classes Volatility binds unconditionally are present. A missing
    *system_map_path* is warned about, not refused, since the dump's kallsyms
    can supply function symbols, though not the data symbols the map is for.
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

    Asked before anything is written: Volatility raises ValueError for such a
    donor during symbol-table construction, before any plugin runs.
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

    A symbol-less donor registers a row and still may not load, so it is
    said up front.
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

    Exactly one half is set. Shared by ``register-donor`` and ``donor add``:
    `donor_registry.build_donor_row` with ``require_file=False``, a pre-flight
    running every refusal except the file check so nothing is written for a
    refused donor (each caller re-checks the file after writing), then
    `donor_registry.conflicting_row`. The clash must be asked before the write,
    which would otherwise leave this donor's bytes under another kernel's row
    while `append_donor` reports a no-op; ``-o`` is the way out.

    *gerund* and *verb* phrase the action for the message:
    ``("writing", "write")`` or ``("copying", "file")``.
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

#: ``--manifest`` for every command that reads or writes a donor manifest
#: (``donor sync`` does not). `profile_selector` resolves ``PAKUNODA_CACHE_DIR``
#: once at import, so this is the only way to point a running process at
#: another manifest. ``None`` is resolved at call time by `_open_manifest`.
_manifest_option = click.option(
    "--manifest",
    "manifest_path",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Manifest to read or append to (default: the profile cache's)",
)

#: One spelling of ``--json`` for the donor commands.
_donor_json_option = click.option(
    "--json", "json_output", is_flag=True, help="Machine-readable JSON output"
)

#: One spelling of ``-v`` for the donor commands; each calls `_setup_logging`
#: so their logged records (``donor sync``'s ``GET`` lines, for one) can be
#: seen.
_donor_verbose_option = click.option("-v", "--verbose", is_flag=True, help="Verbose debug output")

#: ``--offline`` for the two donor subcommands that can reach the network: no
#: socket is opened. ``extract`` has its own, which narrows the run to what is
#: on disk rather than refusing.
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

    Read once and handed to both the row and the filename so they agree.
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

    Runs before the write, so a refusal leaves nothing behind (see
    `_adoptable_row`).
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

    The file check the pre-flight deferred, worded as `build_donor_row`
    words it, so no manifest row can point at a missing file.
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

    The row goes out whole under ``--json``: every field is a selection
    input, and ``appended`` tells an append from a no-op.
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

# Donor commands take the suffixes `core.isf_io.read_isf` accepts from
# `core.isf_io.VOL3_ISF_SUFFIXES`. Suffixes only find candidates and name the
# copy; `read_isf` detects compression by magic. The plain ``.json`` cannot
# shadow a compressed spelling, since ``"a.json.xz".endswith(".json")`` is false.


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

    A value rather than an exception, so a directory import survives one
    refusal and reports every file.
    """

    source: Path
    ok: bool
    detail: str
    appended: bool = False
    row: dict[str, Any] | None = None


def _isf_suffix(path: Path) -> str:
    """The compression-preserving suffix a copy of *path* should carry.

    The first matching `core.isf_io.VOL3_ISF_SUFFIXES` entry, else ``.json``.
    """
    name = path.name.lower()
    return next((s for s in VOL3_ISF_SUFFIXES if name.endswith(s)), ".json")


def _donor_sources(path: Path, json_output: bool) -> list[Path]:
    """The profiles `donor add` was pointed at: one file, or a directory's.

    Sorted, so the report order does not depend on the filesystem. A directory
    with no profile is refused rather than reported as "added 0 of 0".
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

    An ISF states no architecture, so the width of its ``pointer`` base type
    is the only fact; it decides when exactly one registry architecture with
    `arch.evidence.ArchSupport.COMPLETE` has that width (8 bytes is both
    x86_64 and aarch64). ``None`` means "pass ``--arch``": the selector's
    compatibility gate is permissive on an unreadable arch, so a wrong guess
    would not fail loudly.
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

    Only an anchored `arch.detection.read_banner_arch` reading answers: the
    unanchored rules are substring tests, and ``amd64`` names Debian and
    Ubuntu *build hosts*, so it appears on kernels cross-built there for any
    target.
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

    *isf_out* names the destination file for one source and the destination
    directory for a directory import; names inside it follow `_donor_isf_out`.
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

    The order is `register_donor`'s: every row refusal first
    (`_adoptable_row`), so a rejected donor leaves nothing behind; then the
    copy; then the row, so an interruption never leaves a row pointing at
    nothing.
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

    The banner states the architecture; the width is only an inference, so
    it is the fallback for a profile with no readable banner.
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

    The same-file guard keeps a re-add of a profile already inside
    ``ISF_CACHE_DIR`` a no-op instead of a `shutil.SameFileError`.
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

    One payload shape for one file or a directory. Whole rows go out under
    ``--json``, as in `_echo_donor_registration`.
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

    One walk answers the census's per-row "is it cached" questions far more
    cheaply than a stat per row. Strings, not `Path` objects, because building
    thousands of `Path` instances would cost more than the walk saves.
    `profile_selector.ISF_CACHE_DIR` is read at call time so a rebound value
    (as tests do) is honoured. A missing cache directory yields nothing.
    """
    return frozenset(
        os.path.join(root, name)
        for root, _dirs, files in os.walk(profile_selector.ISF_CACHE_DIR)
        for name in files
    )


def _row_is_cached(row: Mapping[str, Any], on_disk: frozenset[str]) -> bool:
    """Whether *row*'s file is on disk, answered from the pre-walked set.

    Paths resolve through `profile_selector._profile_isf_path`, as the loader
    does, so the census and the pipeline agree on what is cached. The
    ``is_file`` fallback covers an absolute ``isf_path`` outside the cache,
    which the walk cannot see; rows inside the cache never reach it.
    """
    path = profile_selector._profile_isf_path(row)  # noqa: SLF001
    if path is None:
        return False
    if str(path) in on_disk:
        return True
    return not path.is_relative_to(profile_selector.ISF_CACHE_DIR) and path.is_file()


def _donor_source(row: Mapping[str, Any]) -> str:
    """Which store *row* came from, in `profile_selector`'s own vocabulary.

    Decided by `donor_index.is_fetchable`, the same test `profile_selector`
    applies before stamping ``profile_source`` on an extraction, so this
    column and the extraction report agree.
    """
    return PROFILE_SOURCE_INDEX if donor_index.is_fetchable(row) else PROFILE_SOURCE_CACHE


def _donor_row_matches(
    row: dict[str, Any], *, arch: str | None, distro: str | None, kernel: str | None
) -> bool:
    """Whether *row* survives the three filters, all of them optional.

    *arch* goes through the selector's own compatibility gate rather than the
    row's ``arch`` field, which most harvested rows leave unset (the selector
    reads their path instead). That gate is permissive where the row states no
    architecture, so such a row can be listed under any *arch*. An absent
    filter lets every row through.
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

    Rows are not copied; nothing downstream mutates them.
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

    Counts cover every matching row, so ``--limit`` never changes them.
    ``SOURCE`` is the store that described the row (`_donor_source`) and
    ``ON DISK`` whether its file is here now; the two are independent.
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

    The ARCH column is the selector's reading, since most harvested rows
    declare no ``arch`` field.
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


#: The catalogue's file name, the sibling `_selector_manifest` looks for.
_CACHE_INDEX_NAME = donor_index.CACHE_INDEX_PATH.name


@contextlib.contextmanager
def _selector_manifest(manifest_path: Path | None) -> Iterator[None]:
    """Point the selector at the donor store rooted beside *manifest_path*.

    The selector reads module constants resolved at import, so rebinding them
    is the only way to point it at another manifest. Both stores move: the
    manifest, and the catalogue beside it (`donor_index` falls back to the
    wheel's copy when there is none), so ``--manifest X`` never ranks X's rows
    against this machine's synced catalogue. The parsed-index cache is cleared
    on both edges, and the originals are restored in a ``finally``.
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

    Uses `profile_selector.arch_named_by_banner`, the reading the selector
    itself applies, since without an architecture the selector ranks every
    donor on version alone. Unlike ``extract``, there is no cascade over the
    image when the banner names none: this returns ``None`` and says so on
    stderr. The detected name is echoed to stderr outside ``--json``.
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

    `donor_fetch` is imported here, not at module scope, to keep its
    `urllib.request` import off the CLI's startup path.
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

    The tier is part of the report: T0 is an exact banner match, a later
    tier a scored guess, and the operator should know which they carry off.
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

    Carries the exact byte count; the human ``size`` line uses `_format_size`.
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

    Avoids "offline: offline: ..." for `FetchReason.OFFLINE`, whose detail
    already starts with its reason.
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

    `donor_fetch` is imported here to keep `urllib.request` off the CLI's
    startup path. `donor_index.build_catalogue` is the same sequence the
    bundled index's generator runs, collision check included. *raw_base* is
    passed through as given (``None`` too), so `donor_index.raw_base_for` owns
    the default URL. A collision prints `CollidingIndexError.census` beside
    the refusal.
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

    The parse is ``lru_cache``-d, so without the clear this process would
    keep selecting from the catalogue it parsed before the write.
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

    The delta is against the catalogue in use a moment ago (the cache copy,
    else the wheel's). ``ref``, ``url`` and both censuses are read off the
    written `UpstreamCatalogue`, not the options, so the report matches what
    was stored.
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
    # Reached only via `python -m pakunoda.cli`, which would otherwise exit 0
    # silently. Deliberately not `main()`: running this module as __main__
    # imports pakunoda.cli twice (the runpy double-import hazard). The
    # supported form is `python -m pakunoda`. A string argument exits 1 and
    # prints to stderr.
    sys.exit(
        "pakunoda: run `python -m pakunoda` (or the `pakunoda` command); "
        "`python -m pakunoda.cli` is not a supported entry point"
    )
