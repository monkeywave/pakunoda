"""Entry point for ``python -m pakunoda``.

Mirrors the console script declared in ``pyproject.toml``
(``[project.scripts] pakunoda = "pakunoda.cli:main"``) so that running the
package as a module behaves the same as the installed command. Without this
file ``python -m pakunoda`` dies with "cannot be directly executed".

``python -m pakunoda.cli`` -- the obvious next thing to try -- is not a
supported spelling either, but it fails loudly rather than quietly: its
``__main__`` guard exits 1 naming this one. See that guard in ``cli.py`` for
why it has to.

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
