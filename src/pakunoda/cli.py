"""Click-based CLI for pakunoda.

Commands:
  extract  — Generate ISF JSON from a memory dump
  probe    — Discover artifacts without generating ISF
  info     — Show info about an ISF file
  validate — Validate an ISF file for Volatility 3 compatibility
"""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path

import click

from pakunoda import __version__
from pakunoda.arch.registry import list_archs
from pakunoda.config import PakunodaConfig
from pakunoda.generators.isf_validator import validate_isf
from pakunoda.pipeline import Pipeline


def _setup_logging(verbose: bool, debug: bool = False) -> None:
    if debug:
        level = logging.DEBUG
        fmt = "%(asctime)s %(name)s [%(levelname)s] %(message)s"
    elif verbose:
        level = logging.DEBUG
        fmt = "%(name)s: %(message)s"
    else:
        level = logging.WARNING
        fmt = "%(name)s: %(message)s"
    logging.basicConfig(
        level=level,
        format=fmt,
        datefmt="%H:%M:%S",
        stream=sys.stderr,
    )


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
@click.option("-o", "--output", type=click.Path(path_type=Path), default=None,
              help="Output ISF JSON path (default: <dump>_profile.isf.json)")
@click.option("--arch", default="auto",
              type=click.Choice(["auto"] + list_archs(), case_sensitive=False),
              help="Target architecture (default: auto)")
@click.option("--json", "json_output", is_flag=True, help="Machine-readable JSON output")
@click.option("-v", "--verbose", is_flag=True, help="Verbose debug output")
@click.option("-d", "--debug", is_flag=True,
              help="Debug mode: timestamped step-by-step diagnostics")
@click.option("-q", "--quiet", is_flag=True, help="Suppress all output except errors")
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
def extract(
    dump: Path,
    output: Path | None,
    arch: str,
    json_output: bool,
    verbose: bool,
    debug: bool,
    quiet: bool,
    research_algorithms: frozenset[str],
    research_list: bool,
    skip_btf: bool,
    allow_unvalidated_profile: bool,
) -> None:
    """Generate Volatility 3 ISF JSON from a raw memory dump."""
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

    if output is None:
        output = dump.with_name(f"{dump.stem}_profile.isf.json")

    config = PakunodaConfig(
        arch=arch, research_algorithms=research_algorithms, skip_btf=skip_btf,
        allow_unvalidated_profile=allow_unvalidated_profile,
    )
    pipeline = Pipeline()

    if not quiet and not json_output:
        click.echo(
            f"pakunoda v{__version__} — Volatility 3 ISF extractor",
            err=True,
        )
        click.echo(f"Dump: {dump}", err=True)
        click.echo(f"Arch: {arch}", err=True)
        if research_algorithms:
            click.echo(f"Research: {', '.join(sorted(research_algorithms))}", err=True)

    result = pipeline.run(dump, config)

    if result.success and result.isf_json:
        # Write ISF JSON
        output.parent.mkdir(parents=True, exist_ok=True)
        with open(output, "w") as f:
            json.dump(result.isf_json, f, indent=config.output_indent, sort_keys=True)

        if json_output:
            info = {
                "success": True,
                "output_path": str(output),
                "kernel_version": result.kernel_version,
                "architecture": result.architecture.name if result.architecture else None,
                "type_count": result.type_store.type_count if result.type_store else 0,
                "symbol_count": result.type_store.symbol_count if result.type_store else 0,
                "warnings": result.warnings,
                "timings": {k: round(v, 3) for k, v in result.timings.items()},
                # Which reconstruction path ran, and -- on the fallback path --
                # which donor profile was selected and what the structural gate
                # concluded. Consumers previously had to infer the path by
                # string-matching warning prose.
                "metadata": result.metadata,
            }
            click.echo(json.dumps(info, indent=2, default=str))
        elif not quiet:
            ts = result.type_store
            click.echo(f"\nISF generated: {output}", err=True)
            if ts:
                click.echo(
                    f"  Types: {ts.type_count}  Symbols: {ts.symbol_count}  "
                    f"Enums: {ts.enum_count}  Base types: {ts.base_type_count}",
                    err=True,
                )
            if result.kernel_version:
                click.echo(f"  Kernel: {result.kernel_version}", err=True)
            for w in result.warnings:
                click.echo(f"  Warning: {w}", err=True)
            total = result.timings.get("total", 0)
            click.echo(f"  Time: {total:.2f}s", err=True)

            symbols_dir = output.parent
            click.echo("\nReady to use with Volatility 3:", err=True)
            click.echo(
                f"  vol -f {dump} -s {symbols_dir} linux.pslist",
                err=True,
            )
            click.echo(
                f"  vol -f {dump} -s {symbols_dir} linux.lsmod",
                err=True,
            )
            click.echo(
                "\nIf Vol3 shows errors or empty results, clear its symbol cache:",
                err=True,
            )
            click.echo(
                "  rm -f ~/.cache/volatility3/identifier.cache",
                err=True,
            )
            click.echo(
                "Also ensure no other ISF files with the same kernel exist under the -s directory.",
                err=True,
            )
    else:
        if json_output:
            info = {
                "success": False,
                "errors": result.errors,
                "warnings": result.warnings,
            }
            click.echo(json.dumps(info, indent=2))
        elif not quiet:
            click.echo("Extraction failed:", err=True)
            for e in result.errors:
                click.echo(f"  Error: {e}", err=True)
            for w in result.warnings:
                click.echo(f"  Warning: {w}", err=True)
        sys.exit(2)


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
def probe(
    dump: Path,
    arch: str,
    scanner: tuple[str, ...],
    json_output: bool,
    verbose: bool,
    debug: bool,
    research_algorithms: frozenset[str],
    research_list: bool,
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
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.scanners.btf_scanner import BTFScanner
    from pakunoda.scanners.dtb_scanner import DTBScanner
    from pakunoda.scanners.kallsyms_scanner import KallsymsScanner
    from pakunoda.scanners.linux_banner_scanner import LinuxBannerScanner

    config = PakunodaConfig(arch=arch, research_algorithms=research_algorithms)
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
        for r in all_results:
            click.echo(
                f"[{r['scanner']}] offset={r['offset']}  "
                f"confidence={r['confidence']}  evidence={r['evidence']}"
            )


@main.command()
@click.argument("isf_path", type=click.Path(exists=True, path_type=Path))
@click.option("--json", "json_output", is_flag=True)
def info(isf_path: Path, json_output: bool) -> None:
    """Show information about an ISF JSON file."""
    with open(isf_path) as f:
        isf = json.load(f)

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
        click.echo(f"  Producer: {producer.get('name', '?')} v{producer.get('version', '?')}")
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


@main.command()
@click.argument("isf_path", type=click.Path(exists=True, path_type=Path))
@click.option("--json", "json_output", is_flag=True)
@click.option("--strict", is_flag=True, help="Treat warnings as errors")
def validate(isf_path: Path, json_output: bool, strict: bool) -> None:
    """Validate an ISF JSON file for Volatility 3 compatibility."""
    with open(isf_path) as f:
        isf = json.load(f)

    result = validate_isf(isf)

    if json_output:
        click.echo(json.dumps({
            "valid": result.is_valid,
            "errors": result.errors,
            "warnings": result.warnings,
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

    if not result.is_valid:
        sys.exit(2)
    elif strict and result.warnings:
        sys.exit(1)
