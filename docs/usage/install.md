# Install

Pakunoda needs Python 3.10 or later. Its runtime dependencies are `click`,
`jsonschema` and `fastjsonschema`; everything else is the standard library.

## From the repository

```bash
git clone https://github.com/monkeywave/pakunoda.git
cd pakunoda
pip install -e .
```

With [uv](https://docs.astral.sh/uv/) instead of pip:

```bash
uv venv
uv pip install -e .
```

Either way you get the `pakunoda` command. `python -m pakunoda` works too.

```console
$ pakunoda --version
pakunoda, version 1.1.0
```

## Optional extras

| Extra | Installs | Needed for |
|---|---|---|
| `volatility3` | `volatility3==2.27.0` | running the [Volatility 3 plugin and automagic](volatility-plugin.md) in the same environment |
| `dev` | `pytest` and three of its plugins, `mypy`, `ruff`, `hypothesis` and `build` | running the test suite |
| `docs` | `zensical`, `mkdocstrings`, `mkdocstrings-python` | building this site (Python 3.11 or later; on 3.10 the extra installs nothing) |

```bash
pip install -e ".[volatility3]"
pip install -e ".[dev]" && pytest
```

!!! note "Volatility 3 version"
    Pakunoda does not need Volatility 3 to build a profile. To *use* the profile,
    your Volatility 3 must be recent enough to support the kernel in the image.
    Newer kernels change structures that older Volatility releases do not know.
    If `pslist` fails on a profile that Pakunoda reported as usable, try a newer
    Volatility 3 first.
