"""Entry point for ``python -m pakunoda``.

Mirrors the console script declared in ``pyproject.toml``
(``[project.scripts] pakunoda = "pakunoda.cli:main"``) so that running the
package as a module behaves the same as the installed command. Without this
file ``python -m pakunoda`` dies with "cannot be directly executed", and
``python -m pakunoda.cli`` -- the obvious next thing to try -- silently exits 0
having done nothing, because importing that module only *builds* the click
group. A no-op that exits 0 reads as success, which makes it the worse of the
two failures.

One cosmetic difference survives: click derives the program name from
``__package__`` plus the ``__main__`` module, so usage and help render as
``python -m pakunoda ...`` rather than ``pakunoda ...``. ``--version`` is
unaffected because ``cli.main`` passes ``prog_name`` explicitly.
"""

from __future__ import annotations

from pakunoda.cli import main

if __name__ == "__main__":
    # click's standalone mode raises SystemExit itself, so main() never returns
    # and there is no exit status to forward.
    main()
