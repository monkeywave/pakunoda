"""Volatility 3 automagic plugin for pakunoda.

`PakunodaAutomagic` runs at priority 5 and *seeds Volatility's own symbol
store* before the layer stackers run.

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

Why priority 5: on an unknown kernel no translation layer can exist without a
profile. `LayerStacker` (10) delegates to `LinuxIntelStacker`, which needs a
banner -> ISF hit in the identifier cache to locate `init_top_pgt` and derive
the DTB (framework/automagic/linux.py), so an automagic that waited for a layer
would never see one. `SymbolCacheMagic` and `ConstructionMagic` (both 0) must
run first, because the former creates and indexes the identifier cache the
cost gate consults. Once the seed lands, `LinuxIntelStacker` builds the layer
and `LinuxSymbolFinder` (40) constructs the table from pakunoda's file.
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
from pathlib import Path
from typing import TYPE_CHECKING

# Imported at module scope, unlike `pakunoda.pipeline` below: both are cheap and
# have no Volatility dependency of their own.
from pakunoda.pipeline_stages.result import blocking_verdict as _blocking_verdict
from pakunoda.volatility3._location import dump_path_from_location

if TYPE_CHECKING:
    # Typing only: `pakunoda.pipeline` pulls in the whole reconstruction stack,
    # and Volatility's plugin loader imports this module on every vol.py run.
    from pakunoda.pipeline import PipelineResult

logger = logging.getLogger(__name__)

#: The symbol table class to bind. Identical to `LinuxSymbolFinder.symbol_class`
#: (framework/automagic/linux.py), because a pakunoda-built ISF is loaded by the
#: same machinery as a dwarf2json-built one.
SYMBOL_CLASS = "volatility3.framework.symbols.linux.LinuxKernelIntermedSymbols"

#: Trailing bytes that separate two spellings of the same kernel banner rather
#: than two kernels. `LinuxBannerScanner` reports the text without the `"\n"`,
#: while `ISFGenerator` stamps `constant_data` as `banner + b"\n\x00"`, and
#: Volatility strips the same bytes from remotely published identifiers
#: (framework/automagic/symbol_cache.py). Comparing raw would make the cost gate
#: miss every profile in the store.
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

    One scanner rather than `Pipeline.run`, because this is the cost gate: a
    single `mmap.find` sweep for ``b"Linux version "`` takes seconds where a
    full reconstruction takes about a minute. `best_banner` ranks candidates
    as the pipeline's discovery stage does, so its pick is the pipeline's.
    """
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.scanners.linux_banner_scanner import best_banner

    with MemoryDump(dump_path) as dump:
        result = best_banner(dump)
    return result.data if result is not None else None


if HAS_VOLATILITY:
    #: The seed lives in a subdirectory of the symbol store, which is what
    #: `_ensure_on_symbol_search_path` puts on the search path, so pakunoda's
    #: files stay distinct from a user's own ISFs and
    #: ``rm -rf .../symbols/pakunoda`` safely discards them all.
    _SEED_SUBDIR = "pakunoda"

    def _symbol_store_root() -> Path:
        """The `symbols/` directory under Volatility's per-user cache root.

        Built on `constants.CACHE_PATH` (``$XDG_CACHE_HOME/volatility3`` or
        ``~/.cache/volatility3``), so it obeys ``XDG_CACHE_HOME``.
        """
        return Path(constants.CACHE_PATH) / "symbols"

    def _ensure_on_symbol_search_path(directory: Path) -> None:
        """Guarantee Volatility will look inside *directory* for ISF files.

        Volatility indexes only `volatility3.symbols.__path__` (its own
        directories unless `-s` replaced the list), so *directory*'s parent is
        appended there. An entry that already contains *directory* covers it,
        since the search recurses; appending again would index files twice.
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
        """Volatility's banner -> ISF map, exactly what the stackers read.

        `LinuxIntelStacker` and `LinuxSymbolFinder` both read this dictionary,
        so asking it means "Volatility can already do this without pakunoda".
        A missing cache file (`load_cache_manager` raises `ValueError`) means
        `SymbolCacheMagic` has not run, which is the same as an empty map.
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

        Read from `automagic.LayerStacker.single_location`, the value
        `LayerStacker` itself opens as its `FileLayer`. It is a percent-encoded
        URL (`vol.py` builds it with `Path.as_uri()`), decoded by
        `dump_path_from_location`. Absent when a UI builds the requirement tree
        without it; then `LayerStacker` fails too, and this returns None.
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

            *requirement* is the plugin's requirement root. Acts only by side
            effect and returns ``[]``. The blanket ``except`` (logged at ERROR)
            keeps this optional automagic from printing a traceback on a run.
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
            """Run the gates cheapest first (tree walk, config read, banner scan, extraction)."""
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

            `shortcut=False` matches `SymbolFinder.__call__`; the shortcut
            would only hide requirements, since satisfaction is re-tested below
            anyway. `unsatisfied` is asked against the parent path because it
            joins its own name on. For `linux.pslist.PsList` under
            ``config_path="plugins"`` the single pair is
            ``('plugins.PsList.kernel', SymbolTableRequirement)``.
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

            The cost gate that keeps pakunoda a fallback rather than a tax on
            every run. It is the stackers' own predicate: `LinuxIntelStacker`
            builds its layer if and only if a banner in the dump is a key of
            the identifier dictionary. The banner sweep is skipped when the
            dictionary is empty, the unknown-kernel case pakunoda exists for.

            An empty dictionary and a dump with no findable banner both fall
            through to extraction: neither is evidence a profile exists, and a
            capture without a findable banner is what the fallbacks are for.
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

            Unlike the CLI's output path, the symbol store is indexed by
            banner on Volatility's own initiative: a later run would select an
            unloadable seed and die with no mention of pakunoda.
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

            Reached only for a profile `_blocking_verdict` cleared, because this
            directory is on Volatility's search path (see
            `_ensure_on_symbol_search_path`) and outlives the run.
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

            `SymbolCacheMagic` (priority 0) indexed the store before the seed
            existed. `update()` is the only working call (`SqliteCache` never
            implements `add_identifier`) and only processes new or newer files.
            """
            try:
                manager = symbol_cache.load_cache_manager()
            except ValueError as exc:
                # No index exists to be stale; whichever run builds the cache
                # first will index the seeded file.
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

            Writes `SymbolFinder`'s ``class`` and ``isf_url`` keys, pinning
            this file over any other ISF with the same banner. `symbol_mask`
            needs the layer and is left to `LinuxSymbolFinder`: a guessed mask
            would collapse distinct symbol addresses together.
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
