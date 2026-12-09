# Volatility 3 plugin

Pakunoda also runs inside Volatility 3. Point Volatility's `--plugin-dir` at the
package's `volatility3` directory and you get two things:

- **`plugin.Extract`**, a plugin that builds an [ISF](../reference/glossary.md#isf) from the
  image Volatility has open, with some of the switches of `pakunoda extract`.
- **`PakunodaAutomagic`**, which builds and registers a profile during the run when
  any Linux plugin needs one and Volatility has none for the image's
  [banner](../reference/glossary.md#banner-linux-banner).

Pakunoda must be importable by the Python that runs Volatility. Install both into
one environment (`pip install -e ".[volatility3]"`, see [Install](install.md)).

The plugin directory is `src/pakunoda/volatility3` in a source checkout. For an
installed package, print it with:

```bash
python -c "import pakunoda.volatility3, os; print(os.path.dirname(pakunoda.volatility3.__file__))"
```

## The `Extract` plugin

```console
$ python vol.py -q --plugin-dir <pakunoda>/src/pakunoda/volatility3 \
      -f memdump.lime plugin.Extract --output memdump.isf.json
Volatility 3 Framework 2.28.2

Info

Ready to use with Volatility 3
ISF written to memdump.isf.json
Types: 12219
Symbols: 138234
Kernel: 5.15.0-173-generic
```

The counts and offsets in the examples on this page are illustrative.

The plugin name is `plugin.Extract`, after the module file `plugin.py`. Its
options are `--output`, `--arch`, `--research`, `--no-btf`,
`--allow-unvalidated-profile`, `--no-donor`, `--offline` and
`--skip-viability-check`. Most have the same meaning as on the
[command line](cli-reference.md). Two differ:

- `--output` names a file, not a directory. Without `--output`, the plugin reports
  the profile but does not write it.
- `--research` takes algorithm or group names, and a bare `--research` enables
  nothing. Use `--research all` to enable every algorithm.

The first row of the report is the verdict. The plugin reports a profile that
Volatility 3 cannot load as unusable, never as a success, even when `--output` writes it.

A headerless raw image needs `--single-location` instead of `-f`, as for any
Volatility plugin (see [Raw dumps and containers](raw-dumps.md)):

```bash
python vol.py -q --plugin-dir <pakunoda>/src/pakunoda/volatility3 \
    --single-location "file:///cases/memdump.img" plugin.Extract --output memdump.isf.json
```

`Extract` scans the file behind Volatility's layer stack and percent-decodes the
`file://` URL, so `file:///cases/my%20dump.img` names `/cases/my dump.img`. It
answers `Error: could not determine dump path` only when no layer names a local
file, for example a `file://` URL with a host other than `localhost`.

## The automagic

With `--plugin-dir` set, every Linux plugin run also loads `PakunodaAutomagic`.
It runs before Volatility's own layer stackers and checks four things,
cheapest first:

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A{needs a profile?} -- no --> X[stand down]
    A -- yes --> D(extract ISF)
    D --> E{loadable?}
    E -- no --> X
    E -- yes --> F["write under the Volatility cache,<br/>re-index, bind the symbol table"]
```

The first diamond holds three of the four checks, made in this order. Any "no" stands the
automagic down before it reads more than the configuration and one banner scan:

1. The Linux plugin still has a symbol table to fill.
2. The run names a single dump location that is a local file.
3. Volatility has no ISF for the dump's banner yet. When Volatility knows no Linux banners at
   all, or the dump has no findable banner, this check passes and extraction runs.

The fourth check is the `loadable?` diamond: the automagic neither uses nor caches a profile
that Volatility could not load. When the extraction produces no profile, the automagic stands
down in the same way.

So the normal Volatility command works on an unknown kernel with no `-s`:

```console
$ python vol.py -q --plugin-dir <pakunoda>/src/pakunoda/volatility3 \
      -f memdump.lime linux.pslist.PsList
Volatility 3 Framework 2.28.2

OFFSET (V)      PID  TID  PPID  COMM      ...
0x9fc341243080  1    1    0     systemd   ...
0x9fc341246100  2    2    0     kthreadd  ...
```

The generated profile goes to `symbols/pakunoda/` under Volatility's cache
directory (`$XDG_CACHE_HOME/volatility3`, by default `~/.cache/volatility3`). The
next run finds it there and the automagic stands down after one banner scan.
Delete that `pakunoda` directory to discard every profile it made.

The automagic never raises an exception into the Volatility run. It logs any failure, and
the plugin continues as it would without Pakunoda.
