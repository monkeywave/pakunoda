"""Render ``docs/usage/cli-reference.md`` from the click group ``pakunoda.cli:main``.

Usage: ``python docs/_tools/gen_cli_reference.py [--check]``.
"""

from __future__ import annotations

import inspect
import re
import sys
from typing import TYPE_CHECKING

import click
from _generated import generated_banner, run
from inventory import DOCS_ROOT

from pakunoda.cli import main as cli_main

if TYPE_CHECKING:
    from pathlib import Path

OUTPUT = DOCS_ROOT / "usage" / "cli-reference.md"
PROGRAM = "pakunoda"


def _usage(command: click.Command, context: click.Context, path: list[str]) -> str:
    return " ".join([*path, *command.collect_usage_pieces(context)])


def _param_name(param: click.Parameter) -> str:
    if isinstance(param, click.Option):
        names = [*param.opts, *param.secondary_opts]
        return ", ".join(f"`{name}`" for name in names)
    return f"`{(param.name or '').upper()}`"


def _param_detail(param: click.Parameter, context: click.Context) -> str:
    if isinstance(param, click.Option):
        record = param.get_help_record(context)
        detail = record[1] if record else ""
    else:
        detail = f"Argument ({param.type.name})" + ("" if param.required else ", optional")
    text = " ".join(detail.split()).replace("|", "\\|")
    # Keep path placeholders and underscores visible in the rendered table.
    return re.sub(r"<\w+>[\w./<>-]*", r"`\g<0>`", text)


def _params_table(command: click.Command, context: click.Context) -> list[str]:
    params = [p for p in command.get_params(context) if "--help" not in getattr(p, "opts", ())]
    if not params:
        return []
    rows = ["| Parameter | Description |", "|---|---|"]
    rows += [f"| {_param_name(p)} | {_param_detail(p, context)} |" for p in params]
    return [*rows, ""]


def _help_text(help_text: str) -> str:
    """A command's docstring as Markdown: dedented, click's ``\\b`` markers dropped."""
    lines = inspect.cleandoc(click.unstyle(help_text)).splitlines()
    return "\n".join(line for line in lines if line.strip() != "\b").strip()


def _section(command: click.Command, path: list[str], depth: int) -> list[str]:
    context = click.Context(command, info_name=" ".join(path))
    lines = [f"{'#' * depth} `{' '.join(path)}`", ""]
    if command.help:
        lines += [_help_text(command.help), ""]
    lines += ["```text", _usage(command, context, path), "```", ""]
    lines += _params_table(command, context)
    if isinstance(command, click.Group):
        for name in sorted(command.commands):
            lines += _section(command.commands[name], [*path, name], min(depth + 1, 4))
    return lines


def render_cli_reference() -> str:
    """The whole CLI reference page as Markdown."""
    header = [
        "# CLI reference",
        "",
        "This reference lists all `pakunoda` commands, arguments and options. "
        "The generator reads the Click definitions in `src/pakunoda/cli.py`.",
        "",
    ]
    body = _section(cli_main, [PROGRAM], 2)
    text = "\n".join(header + body).rstrip() + "\n"
    return generated_banner(__file__) + text


def render() -> dict[Path, str]:
    return {OUTPUT: render_cli_reference()}


if __name__ == "__main__":
    sys.exit(run(render, __doc__ or ""))
