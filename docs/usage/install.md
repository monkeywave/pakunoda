# Installation

Install Pakunoda from [PyPI](https://pypi.org/project/pakunoda/) with pip:

```bash
pip install pakunoda
```

Pakunoda requires Python 3.10 or later.

## Use a virtual environment

To keep Pakunoda separate from other Python packages, create a virtual environment with
`python -m venv .venv`. Activate it with `source .venv/bin/activate` on Linux or macOS, or
`.\.venv\Scripts\Activate.ps1` in Windows PowerShell. Use that environment for the install
command and the walkthrough.

## From the repository

To install the version in a source checkout, run these commands in your Python environment.

```bash
git clone https://github.com/monkeywave/pakunoda.git
cd pakunoda
python -m pip install .
```

For development, use `python -m pip install -e .` in the checkout so edits to the Python
source take effect immediately. With [uv](https://docs.astral.sh/uv/), you can create an
environment and install the editable package from the checkout with:

```bash
uv venv
source .venv/bin/activate
uv pip install -e .
```

### Build a wheel and source distribution

To create distributable packages, run these commands from the root of the checkout.
The wheel (`.whl`) and source archive (`.tar.gz`) are written to `dist/`.

```bash
python -m pip install build
python -m build
```

## Optional extras

### Volatility 3

Pakunoda can build profiles on its own. To list processes in the [Quickstart](quickstart.md)
or run the [Volatility 3 plugin and automagic](volatility-plugin.md), install the
Volatility extra in the same environment. It provides the `vol` command.

```bash
python -m pip install "pakunoda[volatility3]"
```

For an editable source install, use `python -m pip install -e ".[volatility3]"` in the
checkout.

The extra installs Volatility 3 2.28.2 or later from PyPI. Volatility 3 2.28.2 has no ARM64
translation layer, so ARM64 images need a fork that adds one. If `pslist` fails or returns no
rows, see [Troubleshooting](troubleshooting.md#profile-written-but-plugins-fail).

### Development and documentation

| Extra | Installs | Needed for |
|---|---|---|
| `dev` | `pytest` and three of its plugins, `mypy`, `ruff`, `hypothesis` and `build` | running the test suite |
| `docs` | `zensical`, `mkdocstrings`, `mkdocstrings-python` | building this site with Python 3.11 or later. On Python 3.10, this extra installs nothing. |

To install the test dependencies and run the suite from the checkout:

```bash
python -m pip install -e ".[dev]"
pytest
```

## Verify the installation

Run the following command in the environment where you installed Pakunoda. It prints the
installed version. You can also use `python -m pakunoda --version`.

```bash
pakunoda --version
```
