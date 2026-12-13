# Install

Pakunoda requires Python 3.10 or later. Apart from the Python standard library, it uses only
`click`, `jsonschema` and `fastjsonschema` at runtime.

## From the repository

```bash
git clone https://github.com/monkeywave/pakunoda.git
cd pakunoda
pip install -e .
```

If you use [uv](https://docs.astral.sh/uv/), run the following commands in the repository
directory.

```bash
uv venv
uv pip install -e .
```

Both methods install the `pakunoda` command. You can also run `python -m pakunoda`.

```console
$ pakunoda --version
pakunoda, version 1.1.0
```

## Optional extras

| Extra | Installs | Needed for |
|---|---|---|
| `volatility3` | `volatility3==2.27.0` | running the [Volatility 3 plugin and automagic](volatility-plugin.md) in the same environment |
| `dev` | `pytest` and three of its plugins, `mypy`, `ruff`, `hypothesis` and `build` | running the test suite |
| `docs` | `zensical`, `mkdocstrings`, `mkdocstrings-python` | building this site with Python 3.11 or later. On Python 3.10, this extra installs nothing. |

```bash
pip install -e ".[volatility3]"
pip install -e ".[dev]" && pytest
```

!!! note "Volatility 3 version"
    You can build a profile without Volatility 3. To use it, install a release of Volatility 3
    that supports the kernel in the image. Older releases may expect different kernel
    structures. If `pslist` fails even though Pakunoda reports a usable profile, first try a
    newer version of Volatility 3.
