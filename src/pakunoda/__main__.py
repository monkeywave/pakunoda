"""Entry point for ``python -m pakunoda``.

Runs the same `cli.main` as the ``pakunoda`` console script declared in
``pyproject.toml``. ``python -m pakunoda.cli`` is not supported and exits 1
naming this spelling instead.

Click derives the program name from ``__package__``, so usage and help render
as ``python -m pakunoda ...``. ``--version`` is unaffected because the CLI's
``version_option`` names ``prog_name`` explicitly.
"""

from __future__ import annotations

from pakunoda.cli import main

if __name__ == "__main__":
    # click's standalone mode raises SystemExit itself, so main() never returns
    # and there is no exit status to forward.
    main()
