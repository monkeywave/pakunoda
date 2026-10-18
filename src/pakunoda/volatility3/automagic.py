"""Volatility 3 automagic plugin for pakunoda.

`PakunodaAutomagic` runs at priority 5 and *seeds Volatility's own symbol
store* before the layer stackers run. It does not, any longer, wait for a
translation layer to exist and then inject a symbol table into it.

Flow:
1. Does this plugin's requirement tree contain a symbol table nobody has filled?
2. Which dump is this run about? Read `automagic.LayerStacker.single_location`,
   which is the only statement of that before any layer exists.
3. Cost gate: does Volatility already have a profile for this dump's
   `linux_banner`? If so, stand down -- see `_volatility_already_has_a_profile`.
4. Extract BTF + kallsyms, and refuse outright if Volatility cannot load the
   result (`_blocking_verdict`).
5. Write the ISF onto Volatility's symbol search path and re-index the
   identifier cache, so `LayerStacker` at priority 10 can find it.
6. Bind the plugin's symbol table requirement to the file just written.

WHY PRIORITY 5, AND WHY THE OLD PRIORITY-41 INJECTION IS GONE
-------------------------------------------------------------
This module used to run at 41, one step behind `LinuxSymbolFinder` (40), walk
the requirement tree for an unsatisfied `SymbolTableRequirement`, find the dump
under its sibling translation layer, extract, and inject. Every one of those
steps works. The strategy does not, and cannot, in the case pakunoda exists
for. MEASURED 2026-08-26 by `experiments/vol3_automagic_e2e.py` against the
4 GB `fedora-41_6.11.4-301.fc41.x86_64.lime`, on a code state where all three
earlier R100 wiring defects were already fixed::

    OUTCOME: invoked_but_declined
    decline_stage: no_constructed_layer_for_symbol_requirement
    __call__ invocations: 1   pipeline runs: 0   injected: False   rows: 0
    symbol gap: {"unsatisfied": true, "layer_constructed": false,
                 "backing_file": null}

The chicken-and-egg behind that line, read out of the volatility3 2.27.0
installed in `env/`:

  * `LayerStacker` (priority 10) is what builds the Intel layer. It delegates
    to `LinuxIntelStacker` / `LinuxIntelVMCOREINFOStacker`, and both open with
    `symbol_cache.load_cache_manager().get_identifier_dictionary(
    operating_system="linux")` followed by `if not linux_banners: return None`
    (framework/automagic/linux.py:38-46, and the same shape at 249-259).
  * `LinuxIntelStacker` needs a banner -> ISF hit to build a temporary symbol
    table, and it needs that table to locate `init_top_pgt` and derive the DTB
    (linux.py:56-105). No ISF, no DTB, no layer.
  * So on an *unknown* kernel there is no Intel layer at any priority above 10,
    and an automagic at 41 has no layer to pair the unsatisfied symbol
    requirement with. The pairing walk is correct and unreachable.

Priority 5 is the whole open interval. `SymbolCacheMagic` and
`ConstructionMagic` are both 0 and both must precede this: the first
constructs `~/.cache/volatility3/identifier.cache` in its `__init__` and
indexes the store in its `__call__` (framework/automagic/symbol_cache.py:
219-234), which is the dictionary the cost gate consults and the file
`load_cache_manager` refuses to open when absent. `LayerStacker` is 10 and
must follow. Nothing stock sits between them, so 5 is the midpoint of an empty
interval rather than a position relative to a neighbour -- any of 1..9 behaves
identically, and 5 says "early, deliberately, not adjacent to anything".

The old injection path is DELETED rather than kept alongside, and that is a
decision, not an oversight. Keeping both would need two automagic classes,
because `priority` is one number per class and Volatility calls each instance
exactly once (framework/automagic/__init__.py:132-140). The second class would
have nothing to do: once the seed lands, `LinuxIntelStacker` builds the layer
at 10 and `LinuxSymbolFinder` fills the symbol table at 40 from the very file
pakunoda wrote, so a priority-41 pakunoda would find the requirement satisfied
on every run where seeding worked, and would find no layer on every run where
it did not. Both branches are no-ops. What the deleted code knew that is worth
keeping is recorded where it still applies: the layer-stack walk to a backing
file is superseded by `single_location` (see `_dump_under_analysis`), and the
`symbol_mask` finding is preserved on `_bind_symbol_tables`, which explains why
this module deliberately does not write that key.
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
from pathlib import Path
from typing import TYPE_CHECKING

# Imported at module scope, unlike `pakunoda.pipeline` below: `_location`
# pulls in nothing but `logging`, `pathlib` and `urllib`, so it costs a
# Volatility run that never reaches `_try_extract` essentially nothing, and it
# has no Volatility dependency of its own to guard against.
from pakunoda.pipeline_stages.result import blocking_verdict as _blocking_verdict
from pakunoda.volatility3._location import dump_path_from_location

if TYPE_CHECKING:
    # Imported for typing only. `pakunoda.pipeline` pulls in the whole
    # reconstruction stack, and this module is imported by Volatility's plugin
    # loader on *every* vol.py run, including the ones that never reach
    # `_try_extract`. The runtime imports therefore stay inside the methods
    # that need them, exactly as they already were.
    from pakunoda.pipeline import PipelineResult

logger = logging.getLogger(__name__)

#: The symbol table class to bind. Identical to `LinuxSymbolFinder.symbol_class`
#: (framework/automagic/linux.py:216), because a pakunoda-built ISF is loaded by
#: exactly the same machinery as a dwarf2json-built one. Not a class attribute:
#: nothing overrides it, and a constant reads as the invariant it is.
SYMBOL_CLASS = "volatility3.framework.symbols.linux.LinuxKernelIntermedSymbols"

#: Trailing bytes that separate two spellings of the same kernel banner rather
#: than two kernels. `linux_banner` in `.rodata` ends `"\n\0"`;
#: `LinuxBannerScanner` stops at the `\n` and reports the text without it, while
#: `ISFGenerator` stamps `constant_data` as `banner + b"\n\x00"` so that a
#: Volatility scan of raw memory matches byte for byte. Volatility itself
#: applies the same normalisation to remotely-published identifiers
#: (framework/automagic/symbol_cache.py:449-452, "Linux banners dumped by
#: dwarf2json end with \x00\n. If not stripped, the banner cannot match").
#: Comparing raw would make the cost gate miss every profile in the store.
_BANNER_TERMINATORS = b"\x00\n"

try:
    import volatility3.symbols
    from volatility3.framework import constants, interfaces
    from volatility3.framework.automagic import stacker, symbol_cache
    from volatility3.framework.configuration import requirements

    HAS_VOLATILITY = True
except ImportError:
    HAS_VOLATILITY = False


def _banner_key(banner: bytes) -> bytes:
    """The comparable form of a kernel banner. See `_BANNER_TERMINATORS`."""
    return banner.rstrip(_BANNER_TERMINATORS)


def _scan_banner(dump_path: Path) -> bytes | None:
    """The best `linux_banner` in *dump_path*, or None if it holds none.

    This is one scanner, not `Pipeline.run`: it is the cost gate, and the whole
    point of the gate is that it costs seconds rather than the minute a full
    reconstruction takes. `LinuxBannerScanner._scan` locates candidates with
    `mmap.find` on the literal `b"Linux version "` and applies the regex only at
    those few offsets, then returns them best-first under its own ordering key
    -- so element 0 is the one `Pipeline._discovery_wave` would also pick.

    MEASURED 2026-08-26 on `fedora-41_6.11.4-301.fc41.x86_64.lime` (4 GB, cold
    page cache): 6.9 s, 6 candidate banners, element 0 the real one.
    """
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.scanners.linux_banner_scanner import best_banner

    with MemoryDump(dump_path) as dump:
        result = best_banner(dump)
    return result.data if result is not None else None


if HAS_VOLATILITY:
    #: The seed lives in a subdirectory of the symbol store, not directly in
    #: it, and named rather than inlined because the two-level shape is
    #: load-bearing: `_ensure_on_symbol_search_path` puts the PARENT on
    #: Volatility's search path, so everything pakunoda writes stays
    #: distinguishable from a user's own ISF files sitting alongside it and
    #: `rm -rf .../symbols/pakunoda` remains a safe way to discard it all.
    _SEED_SUBDIR = "pakunoda"

    def _symbol_store_root() -> Path:
        """The `symbols/` directory under Volatility's per-user cache root.

        `constants.CACHE_PATH` is `$XDG_CACHE_HOME/volatility3` (or
        `~/.cache/volatility3`), computed at import time, and volatility3's
        constants module already `os.makedirs`es it
        (framework/constants/__init__.py:74-87). Building on it rather than on
        `Path.home()` is what makes this obey `XDG_CACHE_HOME`, which is how
        `experiments/vol3_automagic_e2e.py` isolates a test run from the
        developer's real store.
        """
        return Path(constants.CACHE_PATH) / "symbols"

    def _ensure_on_symbol_search_path(directory: Path) -> None:
        """Guarantee Volatility will look inside *directory* for ISF files.

        R101, and the reason the previous destination was inert on a default
        invocation. Volatility does NOT search `~/.cache/volatility3/symbols`.
        `SqliteCache.update` enumerates
        `IntermediateSymbolTable.file_symbol_url("")`, which iterates
        `volatility3.symbols.__path__` and `rglob`s each entry
        (framework/symbols/intermed.py:216-235); and
        `volatility3/symbols/__init__.py` is literally
        `__path__ = constants.SYMBOL_BASEPATHS`, i.e. the two directories that
        ship inside the package. The cache directory reached that list only when
        the user happened to pass it as `-s`, because `vol.py` prepends
        `--symbol-dirs` to it (cli/__init__.py:288-291).

        Appending is therefore load-bearing, not defensive. It is done against
        `volatility3.symbols.__path__` rather than `constants.SYMBOL_BASEPATHS`
        because `-s` REPLACES the module attribute with a new list, so the two
        names are the same object only in the default case.

        A containment test, not equality: `file_symbol_url` recurses, so an
        entry that is an ancestor of *directory* already covers it, and
        appending again would make `update()` index every file twice.
        """
        target = directory.resolve()
        for entry in volatility3.symbols.__path__:
            existing = Path(entry).resolve()
            if existing == target or existing in target.parents:
                return
        volatility3.symbols.__path__.append(str(directory.parent))
        logger.debug(
            "PakunodaAutomagic: added %s to Volatility's symbol search path",
            directory.parent,
        )

    def _cached_linux_banners() -> dict[bytes, str]:
        """Volatility's banner -> ISF map, i.e. exactly what the stackers read.

        `LinuxIntelStacker.stack` calls
        `load_cache_manager().get_identifier_dictionary(operating_system=
        "linux")` and gives up when it is empty (framework/automagic/linux.py:
        37-46); `LinuxSymbolFinder.banners` reads the same dictionary
        (framework/automagic/symbol_finder.py:51-63). Asking the same question
        the same way is what makes the cost gate's answer mean "Volatility can
        already do this without me" rather than "some file exists somewhere".

        `load_cache_manager()` raises `ValueError` when the cache file is
        missing (symbol_cache.py:501-507). That is not an error here: it means
        `SymbolCacheMagic` has not run, so Volatility knows no banners at all,
        which is the same situation as an empty dictionary.
        """
        try:
            manager = symbol_cache.load_cache_manager()
        except ValueError as exc:
            logger.debug("PakunodaAutomagic: no identifier cache yet (%s)", exc)
            return {}
        identifiers: dict[bytes, str] = manager.get_identifier_dictionary(operating_system="linux")
        return identifiers

    def _dump_under_analysis(
        context: interfaces.context.ContextInterface,
    ) -> Path | None:
        """The dump this run is about, read before any layer exists.

        At priority 5 there are no layers, so the old walk from a translation
        layer down to a `FileLayer.location` has nothing to walk. The
        replacement is the same source `LayerStacker` itself uses: it reads
        `self.config.get("single_location", None)` twice --
        `framework/automagic/stacker.py:68` for the bail-out and 110 for the
        `FileLayer` it builds -- and an automagic's `self.config` is
        `context.config` branched at its own `config_path`, which for
        `LayerStacker` is `automagic.LayerStacker`. So the value lives at
        `automagic.LayerStacker.single_location`, and reading it is reading
        exactly the file the stacker is about to open.

        It is a URL, not a path: `vol.py` sets it with
        `requirements.URIRequirement.location_from_file`, which goes through
        `pathlib.Path.as_uri()` and percent-encodes. Decoded with the shared
        `dump_path_from_location` rather than a `.replace("file://", "")`, for
        the reason recorded in that module -- a dump at `/data/my dump.lime`
        arrives as `file:///data/my%20dump.lime`.

        Absence is expected and is not an error: a UI may construct the
        requirement tree itself and never set `single_location`, in which case
        `LayerStacker` raises `ValueError` at line 69-72 and pakunoda has
        nothing to identify either.
        """
        key = interfaces.configuration.path_join(
            constants.AUTOMAGIC_CONFIG_PATH,
            stacker.LayerStacker.__name__,
            "single_location",
        )
        location = context.config.get(key, None)
        if not isinstance(location, str) or not location:
            logger.info(
                "PakunodaAutomagic: no %s in this run's configuration; nothing to identify",
                key,
            )
            return None
        return dump_path_from_location(location)

    def _timed_banner_scan(dump_path: Path) -> tuple[bytes | None, float]:
        """`_scan_banner` over *dump_path*, with the seconds the sweep took."""
        started = time.perf_counter()
        banner = _scan_banner(dump_path)
        elapsed = time.perf_counter() - started
        return banner, elapsed

    def _banner_is_known(banner: bytes, known: dict[bytes, str]) -> bool:
        """True when *banner* matches a key of Volatility's identifier dictionary."""
        wanted = _banner_key(banner)
        return any(isinstance(key, bytes) and _banner_key(key) == wanted for key in known)

    def _log_no_banner(dump_path: Path, elapsed: float, known_count: int) -> None:
        """Report a banner gate that found no `linux_banner` to match."""
        logger.info(
            "PakunodaAutomagic: no linux_banner in %s (gate cost %.1fs over %d known banners)",
            dump_path,
            elapsed,
            known_count,
        )

    def _log_banner_gate(banner: bytes, elapsed: float, known_count: int, matched: bool) -> None:
        """Report the banner gate's cost and verdict."""
        logger.info(
            "PakunodaAutomagic: banner gate took %.1fs over %d known "
            "banners; Volatility %s a profile for %s",
            elapsed,
            known_count,
            "already has" if matched else "has no",
            banner[:64].decode("ascii", "replace"),
        )

    class PakunodaAutomagic(interfaces.automagic.AutomagicInterface):  # type: ignore[misc]
        """Seed Volatility's symbol store from the dump, before the stackers run."""

        priority = 5
        exclusion_list = ["mac", "windows"]

        def __call__(
            self,
            context: interfaces.context.ContextInterface,
            config_path: str,
            requirement: interfaces.configuration.RequirementInterface,
            progress_callback: interfaces.plugins.ProgressCallback | None = None,
        ) -> list[object]:
            """Seed a profile for this run's dump, if this run needs one.

            `requirement` is the plugin's requirement *root*, not a single
            requirement to act on: the runner builds
            `requirements.MultiRequirement(name=configurable_class.__name__)`,
            hangs every `configurable.get_requirements()` off it, and passes
            that root to every automagic (framework/automagic/__init__.py:
            126-138).

            The four gates (in `_seed_profile`) are ordered by cost, cheapest
            first, because at priority 5 this runs on *every* Linux plugin
            invocation and a full extraction takes about a minute:

              1. no unsatisfied symbol table  -> microseconds (tree walk)
              2. no `single_location`         -> microseconds (config read)
              3. Volatility already has this  -> ~7 s (one banner scan)
              4. extraction                   -> ~60 s

            Gate 1 is not redundant with gate 3. A plugin such as
            `linux.banners.Banners` asks for a translation layer and no symbol
            table at all, and no amount of seeding would help it.

            The blanket ``except`` -- DECISION 2026-08-26 (R100), unchanged by
            R101: KEEP the blanket catch.

            Volatility's runner calls each automagic bare --
            `automagic(context, config_path, requirement, progress_callback)`
            at framework/automagic/__init__.py:138 -- and collects whatever
            escapes into the traceback list it returns and prints. An
            unhandled exception from this optional third-party automagic
            would therefore surface as a pakunoda stack trace on a run the
            user never asked pakunoda to take part in. At priority 5 that is
            a stronger argument than it was at 41, not a weaker one: this now
            runs ahead of every stacker, so an exception here would precede
            and visually blame the part of the run that was going to work.

            The catch does not hide anything -- `logger.exception` logs at
            ERROR with the traceback. What hid the R100 defects was that no
            test ran the real path, which
            `tests/unit/vol3_adapter/test_automagic.py` and the e2e harness
            now both do.

            Every exit returns ``[]``, the "this automagic contributed
            nothing to return" idiom. Verified against the volatility3 2.27.0
            installed in `env/`: `AutomagicInterface.__call__` is typed
            `-> Optional[List[Any]]` and its base body is literally
            `return []` (framework/interfaces/automagic.py:70-79); the runner
            discards the value entirely (framework/automagic/__init__.py:138
            calls it as a statement); and the stock `LinuxSymbolFinder` is
            typed `-> None` and returns nothing at all
            (framework/automagic/symbol_finder.py:65-71). The only automagic
            that returns a populated list is `ConstructLayers`, and that list
            is config paths that remain *unsatisfied*, consumed by its own
            recursion (framework/automagic/construct_layers.py:74-77). An
            automagic contributes solely by side effect, here on
            `context.config` and on Volatility's symbol store.
            """
            try:
                self._seed_profile(context, config_path, requirement, progress_callback)
            except Exception:
                logger.exception(
                    "PakunodaAutomagic failed under %s; contributing nothing",
                    config_path,
                )
            return []

        def _seed_profile(
            self,
            context: interfaces.context.ContextInterface,
            config_path: str,
            requirement: interfaces.configuration.RequirementInterface,
            progress_callback: interfaces.plugins.ProgressCallback | None,
        ) -> None:
            """The four cost-ordered gates of `__call__`; bind the seed if all pass."""
            pending = self._unsatisfied_symbol_tables(context, config_path, requirement)
            if not pending:
                logger.debug(
                    "PakunodaAutomagic: no unfilled symbol table under %s",
                    config_path,
                )
                return

            dump_path = self._dump_needing_extraction(context)
            if dump_path is None:
                return

            isf_path = self._try_extract(dump_path, progress_callback)
            if isf_path is None:
                return

            self._bind_symbol_tables(context, pending, isf_path)

        def _dump_needing_extraction(
            self, context: interfaces.context.ContextInterface
        ) -> Path | None:
            """Gates 2 and 3: the dump under analysis, unless Volatility has its profile."""
            dump_path = _dump_under_analysis(context)
            if dump_path is None:
                return None

            if self._volatility_already_has_a_profile(dump_path):
                return None

            logger.info(
                "PakunodaAutomagic: no profile for %s, attempting ISF extraction",
                dump_path,
            )
            return dump_path

        def _unsatisfied_symbol_tables(
            self,
            context: interfaces.context.ContextInterface,
            config_path: str,
            requirement: interfaces.configuration.RequirementInterface,
        ) -> list[tuple[str, interfaces.configuration.ConstructableRequirementInterface]]:
            """Every (parent_path, symbol table requirement) still unfilled.

            `find_requirements` is
            `(context, config_path, requirement_root, requirement_type,
            shortcut=True) -> List[Tuple[str, RequirementInterface]]`
            (framework/interfaces/automagic.py:84-125) -- a list of
            `(sub_config_path, requirement)` pairs, not of names.

            `shortcut=False` matches `SymbolFinder.__call__`
            (framework/automagic/symbol_finder.py:79-88). With the default
            `True`, `find_requirements` descends only through requirements that
            are themselves unsatisfied and returns only ones unsatisfied at the
            path it reached; the satisfaction test is redone per requirement
            against its own parent path below either way, so the shortcut buys
            nothing and changes what is visible.

            `unsatisfied` is asked against `parent_path`, not `sub_path`: it
            joins its own name on (framework/configuration/requirements.py:447).

            MEASURED on the real `linux.pslist.PsList` tree by
            `experiments/vol3_automagic_e2e.py`, 2026-08-26: with the
            `config_path` of `"plugins"` that `vol.py` passes, the single pair
            is `('plugins.PsList.kernel.symbol_table_name',
            SymbolTableRequirement)`, whose parent is
            `'plugins.PsList.kernel'`. The plugin name appears once here and
            twice in the unit tests, because those hand in a `config_path` of
            `"plugins.PsList"` -- the relationship is
            `path_join(config_path, root.name, ...)`, not a fixed string.
            """
            found = self.find_requirements(
                context,
                config_path,
                requirement,
                (requirements.SymbolTableRequirement,),
                shortcut=False,
            )
            pending = []
            for sub_path, sub_requirement in found:
                parent_path = interfaces.configuration.parent_path(sub_path)
                if sub_requirement.unsatisfied(context, parent_path):
                    pending.append((parent_path, sub_requirement))
            return pending

        @staticmethod
        def _volatility_already_has_a_profile(dump_path: Path) -> bool:
            """True when the dump's banner is already a key Volatility can use.

            THE COST GATE. At priority 5 this class runs on every Linux plugin
            invocation, including every run where a dwarf2json profile is
            sitting in the symbol store, and a full extraction costs about a
            minute. Running it there would make pakunoda a tax on Volatility
            rather than a fallback for it.

            The gate is correct because it asks the same question the consumer
            asks. `LinuxIntelStacker` builds its Intel layer if and only if the
            dump contains a banner that is a key of
            `get_identifier_dictionary(operating_system="linux")`
            (framework/automagic/linux.py:37-52). So "that key is present"
            is not a proxy for "Volatility can do this without pakunoda" --
            it is the same predicate, evaluated over the same dictionary, one
            priority level earlier.

            It is cheap because the two halves are cheap. The dictionary is a
            single SQLite `SELECT`. The banner is one `mmap.find` sweep:
            MEASURED 6.9 s over a 4 GB LiME image with a cold page cache,
            against ~60 s for the extraction it avoids -- and the sweep is
            skipped entirely when the dictionary is empty, which is the
            unknown-kernel case pakunoda exists for.

            Two "unknown" answers both fall through to extraction on purpose.
            An empty dictionary means Volatility knows no Linux kernel at all.
            No banner in the dump means nothing to match against, and an image
            whose `linux_banner` cannot be found is precisely the degraded
            capture pakunoda's fallbacks are for. Neither is evidence that a
            profile already exists.
            """
            known = _cached_linux_banners()
            if not known:
                logger.info(
                    "PakunodaAutomagic: Volatility knows no Linux banners; "
                    "skipping the banner gate and extracting"
                )
                return False

            banner, elapsed = _timed_banner_scan(dump_path)
            if banner is None:
                _log_no_banner(dump_path, elapsed, len(known))
                return False

            matched = _banner_is_known(banner, known)
            _log_banner_gate(banner, elapsed, len(known), matched)
            return matched

        def _try_extract(
            self,
            dump_path: Path,
            progress_callback: interfaces.plugins.ProgressCallback | None = None,
        ) -> Path | None:
            """Reconstruct a profile and seed it, or return None having seeded nothing.

            Returns the path of the seeded ISF so the caller can bind the
            requirement to that exact file rather than to whatever the
            identifier cache resolves the banner to.
            """
            result = self._run_extraction(dump_path)
            if result is None or not self._is_safe_to_seed(result):
                return None

            isf_path = self._cache_isf(result)
            self._refresh_identifier_cache(progress_callback)
            return isf_path

        @staticmethod
        def _run_extraction(dump_path: Path) -> PipelineResult | None:
            """Run the pipeline over *dump_path*; None when it produced no profile."""
            from pakunoda.config import PakunodaConfig
            from pakunoda.pipeline import Pipeline

            pipeline = Pipeline()
            result = pipeline.run(dump_path, PakunodaConfig())

            if not result.success or result.isf_json is None:
                logger.warning("Pakunoda extraction failed: %s", result.errors)
                return None
            return result

        @staticmethod
        def _is_safe_to_seed(result: PipelineResult) -> bool:
            """Refuse to seed a profile Volatility 3 cannot load.

            The CLI does the OPPOSITE with this same fact -- `cli._write_isf`
            writes an unloadable ISF to disk on purpose and prints where --
            and a future reader will read the two as an inconsistency to be
            tidied up. They are not inconsistent. They differ because the
            destination differs:

              CLI destination: the path the user named with `-o`. An
              ARTIFACT location. Nothing reads it unless a human points
              something at it, and the unloadable profile written there is
              the artifact the with/without-HMM ablation measures type
              coverage from (see the docstring of `cli._write_isf`).

              This destination: Volatility's own symbol store. A FUNCTIONAL
              location -- Volatility indexes and searches it on its own
              initiative.

            "On its own initiative", measured against the volatility3 2.27.0
            installed in env/ on 2026-08-26:
              - `SqliteCache.update()` (framework/automagic/symbol_cache.py:
                291-433) walks every ISF under `volatility3.symbols.__path__`
                and records, per file, the `linux_banner` it carries
                (`LinuxIdentifier.get_identifier`, same file, line 80-88)
                into `<CACHE_PATH>/identifier.cache`.
              - `LinuxIntelStacker` (via `LayerStacker`, priority 10) and
                `LinuxSymbolFinder` (priority 40) both read that banner ->
                location mapping back out and use it without consulting
                pakunoda again.

            R101 makes this MORE dangerous, not less, which is why the gate
            is unchanged: the old destination was only ever searched when the
            user pointed `-s` at it, whereas `_ensure_on_symbol_search_path`
            now guarantees it is searched. An unloadable ISF written here is
            a banner-keyed entry that a LATER Volatility run selects in
            preference to anything else, and that run then dies inside symbol
            table construction with no mention of pakunoda in the error. The
            project already ships the manual antidote for exactly this
            failure mode -- "clear its symbol cache: rm -f
            ~/.cache/volatility3/identifier.cache" (README.md:85) -- which is
            the cost being avoided here, not a licence to incur it.

            Same fact, opposite correct action: writing an unusable artifact
            is useless at worst; poisoning a functional store is harmful.
            """
            blocking = _blocking_verdict(result.loadability)
            if blocking is not None:
                logger.warning(
                    "PakunodaAutomagic: not contributing this profile and not caching it -- %s",
                    blocking.reason,
                )
                return False
            return True

        @staticmethod
        def _cache_isf(result: PipelineResult) -> Path:
            """Write the profile into Volatility's symbol store, keyed by banner.

            Reached only for a profile `_blocking_verdict` cleared: this
            directory is on Volatility's own search path -- see
            `_ensure_on_symbol_search_path`, which puts it there -- so what
            lands here outlives the run that wrote it.
            """
            cache_dir = _symbol_store_root() / _SEED_SUBDIR
            cache_dir.mkdir(parents=True, exist_ok=True)
            _ensure_on_symbol_search_path(cache_dir)

            banner_hash = hashlib.sha256(result.banner_bytes or b"unknown").hexdigest()[:16]
            arch_name = result.architecture.name if result.architecture else "unknown"
            cache_path = cache_dir / f"{banner_hash}-{arch_name}.json"

            with open(cache_path, "w") as f:
                json.dump(result.isf_json, f)

            logger.info("Cached ISF at: %s", cache_path)
            return cache_path

        @staticmethod
        def _refresh_identifier_cache(
            progress_callback: interfaces.plugins.ProgressCallback | None = None,
        ) -> None:
            """Re-index the symbol store so the stackers see the new banner.

            Writing the file is not enough. `SymbolCacheMagic` runs at priority
            0 -- ahead of this -- and its `__call__` is exactly
            `self._cache.update(progress_callback)`
            (framework/automagic/symbol_cache.py:231-234), so by the time
            pakunoda writes anything the index has already been built without
            it. `LinuxIntelStacker` at priority 10 then reads that stale index
            and finds no banner for this dump, and the seed is inert.

            `update()` is the call, and it is the ONLY one: the interface also
            declares `add_identifier(location, operating_system, identifier)`,
            which looks like the surgical alternative, but `SqliteCache` never
            implements it -- the declaration at symbol_cache.py:107-109 is an
            abstract stub on a class whose metaclass does not enforce
            abstractness, so calling it silently returns `None` and writes no
            row. MEASURED against volatility3 2.27.0 in `env/`:
            `"add_identifier" in SqliteCache.__dict__` is False.

            `update()` is cheap here despite walking the whole store: it
            processes only locations that are new or whose mtime is newer than
            the cached timestamp (symbol_cache.py:301-360). The remote-ISF leg
            (line 437) is skipped entirely because `constants.REMOTE_ISF_URL`
            defaults to `None`, so this does not reach the network unless the
            user asked for a remote list with `--remote-isf-url`.
            """
            try:
                manager = symbol_cache.load_cache_manager()
            except ValueError as exc:
                # Nothing to refresh: no `SymbolCacheMagic` has run, so no
                # index exists to be stale. The seeded file will be indexed by
                # whichever run builds the cache first.
                logger.warning(
                    "PakunodaAutomagic: seeded a profile but could not "
                    "re-index Volatility's identifier cache (%s)",
                    exc,
                )
                return
            manager.update(progress_callback)

        @staticmethod
        def _bind_symbol_tables(
            context: interfaces.context.ContextInterface,
            pending: list[tuple[str, interfaces.configuration.ConstructableRequirementInterface]],
            isf_path: Path,
        ) -> None:
            """Point each unfilled symbol table at the file pakunoda just wrote.

            Two keys, at the paths `IntermediateSymbolTable` reads its settings
            from: `path_join(parent_path, requirement.name, ...)`. MEASURED on
            `linux.pslist.PsList`, 2026-08-26, that is
            `plugins.PsList.kernel.symbol_table_name.class` and
            `.isf_url`. They are the same two keys
            `SymbolFinder._banner_scan` writes
            (framework/automagic/symbol_finder.py:157-163), because the thing
            being configured is the same class.

            This is what makes the seed a *contribution to this run* and not
            only a deposit in a store. It also pins the choice: `_banner_scan`
            resolves a banner through `get_identifier_dictionary`, which
            collapses duplicate identifiers to the last row it reads
            (symbol_cache.py:460-479, logging "Duplicate entry for
            identifier"), so a second ISF carrying the same banner -- a
            truncated one, or a remote entry -- could otherwise be selected
            over the profile pakunoda measured from this very dump.

            DELIBERATELY NOT WRITTEN: `symbol_mask`, and no `construct` call.
            Both need the translation layer, and at priority 5 there is none;
            `LinuxSymbolFinder` at 40 supplies the mask from the layer that by
            then exists and constructs the table. Guessing the value instead
            would be worse than omitting it, and the file already carries the
            measurement that proves it. `symbol_mask` is a bitwise AND applied
            to EVERY symbol address the table returns -- `address = address &
            self.config["symbol_mask"]`, in all three lookup paths of
            `IntermediateSymbolTable` (framework/symbols/intermed.py:407-408,
            667-668, 726-727), guarded only by `if self.config.get(
            "symbol_mask", 0)`, so 0 disables masking and any other value is
            applied unconditionally. The correct value is
            `DataLayerInterface.address_mask`,
            `(1 << ceil(log2(maximum_address))) - 1`
            (framework/interfaces/layers.py:141-144), which for `Intel32e`
            (`_maxvirtaddr = 48`) is 0x0000FFFFFFFFFFFF. An earlier revision of
            this module wrote the `_text` address there instead: MEASURED on
            x86_64 kernel 6.14, with `symbol_mask = 0xFFFFFFFF81000000`, a
            symbol at 0xFFFFFFFF8341B940 comes back as 0xFFFFFFFF81000000 --
            equal to `_text`, and wrong -- so `init_task` and `init_mm`
            collapse onto one another and `pslist` cannot work at all. Omitting
            the key leaves masking off until the one actor that can see the
            layer sets it, which is the only safe order.
            """
            path_join = interfaces.configuration.path_join
            for parent_path, requirement in pending:
                context.config[path_join(parent_path, requirement.name, "class")] = SYMBOL_CLASS
                context.config[path_join(parent_path, requirement.name, "isf_url")] = (
                    isf_path.as_uri()
                )
                logger.info(
                    "PakunodaAutomagic: bound %s.%s to %s",
                    parent_path,
                    requirement.name,
                    isf_path,
                )
