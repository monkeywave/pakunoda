# Volatility 3 plugin

You can run Pakunoda within Volatility 3. Set `--plugin-dir` to Pakunoda's `volatility3`
directory to load both components.

- **`plugin.Extract`** builds an [ISF](../reference/glossary.md#isf) from the image that
  Volatility has open. It supports a subset of the `pakunoda extract` options.
- **`PakunodaAutomagic`** builds and registers a profile during analysis if a Linux plugin
  requires one and Volatility has no profile for the image's
  [banner](../reference/glossary.md#banner-linux-banner).

The Python interpreter that runs Volatility must be able to import Pakunoda. Install both in the
same environment with `pip install -e ".[volatility3]"` (see [Install](install.md)).

In a source checkout, the plugin directory is `src/pakunoda/volatility3`. For an installed
package, use the following command to display its location.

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

The name `plugin.Extract` refers to the module `plugin.py`. The plugin accepts `--output`,
`--arch`, `--research`, `--no-btf`, `--allow-unvalidated-profile`, `--no-donor`, `--offline` and
`--skip-viability-check`. All but two of these options work as they do on the
[command line](cli-reference.md).

- `--output` requires a file name. If you omit this option, the plugin reports the profile
  without writing it.
- Pass algorithm or group names to `--research`. On its own, the option enables nothing. Use
  `--research all` to enable every algorithm.

The first row gives Pakunoda's verdict. If the profile fails the load checks, the plugin
marks it as unusable even when `--output` writes the file.

For a headerless image, use `-f` with the file path or `--single-location` with its file URL
(see [Raw dumps and containers](raw-dumps.md)).

```bash
python vol.py -q --plugin-dir <pakunoda>/src/pakunoda/volatility3 \
    --single-location "file:///cases/memdump.img" plugin.Extract --output memdump.isf.json
```

`Extract` scans the file underlying Volatility's layer stack. It decodes percent escapes in the
`file://` URL, so `file:///cases/my%20dump.img` refers to `/cases/my dump.img`. The plugin
reports `Error: could not determine dump path` only if no layer identifies a local file. This
can occur when a `file://` URL specifies a host other than `localhost`.

## The automagic

With `--plugin-dir` set, Volatility loads `PakunodaAutomagic` each time you run a Linux plugin.
Before Volatility starts its own layer stackers, the automagic performs four checks in order of
increasing cost.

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

The first decision in the diagram combines three checks. If any of them fails, the automagic
stops after reading the configuration and scanning for the banner at most once.

1. The Linux plugin still needs a symbol table.
2. The configuration specifies a single dump location that refers to a local file.
3. Volatility has no ISF for the dump's banner. If Volatility has no Linux banners in its cache
   or Pakunoda cannot find a banner in the dump, this check also passes and extraction starts.

After extraction, the fourth check (`loadable?`) examines Pakunoda's
[assessment of the profile](../library/api/pipeline-result.md#loadability). If there is no
profile or it fails the checks, the automagic stops without using or caching it.

You can therefore run the usual Volatility command for an unknown kernel without specifying
`-s`.

```console
$ python vol.py -q --plugin-dir <pakunoda>/src/pakunoda/volatility3 \
      -f memdump.lime linux.pslist.PsList
Volatility 3 Framework 2.28.2

OFFSET (V)      PID  TID  PPID  COMM      ...
0x9fc341243080  1    1    0     systemd   ...
0x9fc341246100  2    2    0     kthreadd  ...
```

The automagic stores the profile in `symbols/pakunoda/` under Volatility's cache directory.
On Linux, this directory defaults to `~/.cache/volatility3` unless you set `XDG_CACHE_HOME`.

Volatility 3 2.28.2 searches the default cache's `symbols` directory on subsequent runs.
Version 2.27.0 needs this path again when you start a new process. With the default Linux
cache, pass `-s "$HOME/.cache/volatility3/symbols"`.
If Volatility indexes the saved profile and the banner matches, the automagic stops after
one banner scan. To remove the profiles it created, delete the `pakunoda` subdirectory.

If the automagic fails, it logs the failure and lets the plugin continue as it would without
Pakunoda. Exceptions do not propagate to Volatility.
