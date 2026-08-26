"""Volatility 3 automagic plugin for pakunoda.

PakunodaAutomagic runs at priority 41 (after LinuxSymbolFinder at 40)
as a fallback ISF generator when no pre-built profile is available.

Flow:
1. Check if ISF already found -> skip
2. Scan physical layer for BTF + kallsyms
3. Refuse outright if Volatility cannot load the profile (see `_blocking_verdict`)
4. Write ISF to cache file (IntermediateSymbolTable requires isf_url)
5. Inject into Volatility context with symbol_mask for KASLR
"""

from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path
from typing import TYPE_CHECKING

# Imported at module scope, unlike `pakunoda.pipeline` below: `_location`
# pulls in nothing but `logging`, `pathlib` and `urllib`, so it costs a
# Volatility run that never reaches `_try_extract` essentially nothing, and it
# has no Volatility dependency of its own to guard against.
from pakunoda.volatility3._location import dump_path_from_location

if TYPE_CHECKING:
    # Imported for typing only. `pakunoda.pipeline` pulls in the whole
    # reconstruction stack, and this module is imported by Volatility's plugin
    # loader on *every* vol.py run, including the ones that never reach
    # `_try_extract`. The runtime imports therefore stay inside the methods
    # that need them, exactly as they already were.
    from pakunoda.pipeline import PipelineResult, Vol3Loadability

logger = logging.getLogger(__name__)

try:
    from volatility3.framework import interfaces
    from volatility3.framework.configuration import requirements
    HAS_VOLATILITY = True
except ImportError:
    HAS_VOLATILITY = False


def _blocking_verdict(
    loadability: Vol3Loadability | None,
) -> Vol3Loadability | None:
    """The verdict that disqualifies this profile, or ``None`` when none does.

    ``None`` in means *not assessed*, and it maps to ``None`` out -- usable.
    Absent evidence is not evidence of a defect: a hand-built `PipelineResult`
    (a test double, a third-party driver) has none of the checks behind it, and
    manufacturing a refusal out of silence is the mistake `PluginReadiness`
    separates `indeterminate` from `missing` to avoid. Every emitting leg of
    `Pipeline` does assess it -- see `Pipeline._record_validation` -- so this
    default never applies to a real run.

    Returning the verdict rather than a bool is what lets the caller log
    `Vol3Loadability.reason` without re-testing for ``None``.

    Deliberately not reused from `cli._blocking_verdict`, which is the same two
    lines: importing `pakunoda.cli` here would pull `click` into every
    Volatility run and invert the layering (an adapter depending on the CLI).
    The shared thing is the *rule*, and the rule lives in `Vol3Loadability`.
    """
    if loadability is None or loadability.loadable:
        return None
    return loadability


if HAS_VOLATILITY:

    class PakunodaAutomagic(interfaces.automagic.AutomagicInterface):  # type: ignore[misc]
        """Extract ISF from memory dump when no pre-built profile exists."""

        priority = 41
        exclusion_list = ["mac", "windows"]

        def __call__(
            self,
            context: interfaces.context.ContextInterface,
            config_path: str,
            requirement: interfaces.configuration.RequirementInterface,
            progress_callback: interfaces.plugins.ProgressCallback | None = None,
        ) -> list[object]:
            if not isinstance(requirement, requirements.SymbolTableRequirement):
                return []
            if not requirement.unsatisfied(context, config_path):
                return []

            logger.info("PakunodaAutomagic: attempting ISF extraction")

            try:

                # Find the physical layer
                #
                # DEFECT, measured 2026-08-26 against the volatility3 2.27.0 in
                # env/ and left unfixed here because it is a separate bug from
                # the loadability refusal this change is about: this call is
                # missing an argument, and the loop below misreads what it
                # returns. `AutomagicInterface.find_requirements` is
                # `(context, config_path, requirement_root, requirement_type,
                # shortcut=True)` (framework/interfaces/automagic.py:135-139),
                # so passing the type tuple third binds it to
                # `requirement_root` and raises
                # "find_requirements() missing 1 required positional argument:
                # 'requirement_type'" -- swallowed by the blanket except below,
                # which is why it has never been visible. It also returns
                # `List[Tuple[str, RequirementInterface]]`, not layer names, so
                # `context.layers.get(layer_name)` would fail on the tuple even
                # once the call is corrected. Fixing both needs a real dump to
                # verify against; raised rather than patched blind.
                layer_reqs = self.find_requirements(
                    context, config_path,
                    (requirements.TranslationLayerRequirement,),
                )
                if not layer_reqs:
                    return []

                for layer_name in layer_reqs:
                    layer = context.layers.get(layer_name)
                    if layer is None:
                        continue

                    # Get physical layer location
                    for dep_name in getattr(layer, "dependencies", []):
                        dep_layer = context.layers.get(dep_name)
                        if not dep_layer or not hasattr(dep_layer, "location"):
                            continue

                        # `.replace("file://", "")` used to stand here. It is
                        # not URL decoding: Volatility builds a FileLayer's
                        # `location` with `Path.as_uri()`, so a dump at
                        # `/data/my dump.lime` arrives percent-encoded and the
                        # strip yielded a path with a literal `%20` in it. See
                        # `_location.dump_path_from_location` for the full
                        # rationale and the Windows-drive edge case.
                        dump_path = dump_path_from_location(dep_layer.location)
                        if dump_path is None:
                            # DECISION: keep searching, do not abandon.
                            #
                            # `None` means this dependency does not name a file
                            # on this machine (a remote scheme, or a `file://`
                            # URL naming another host). That is a fact about
                            # THIS dependency, not about the layer stack, and
                            # the loop above is a search for a scannable
                            # backing file rather than a commitment to the
                            # first candidate.
                            #
                            # Multiple dependencies is the normal case, not a
                            # hypothetical: measured 2026-08-26 against the
                            # volatility3 2.27.0 in env/, `Intel.dependencies`
                            # returns `[self._base_layer] + self._swap_layers`
                            # (framework/layers/intel.py:403-406). A swapfile
                            # served over a non-local URL therefore sits in the
                            # same list as the memory image, and returning on
                            # it would drop pakunoda out of a run whose real
                            # dump is right there in the next iteration.
                            #
                            # It is also the consistent choice: the `continue`
                            # directly above already skips a dependency with no
                            # `location` at all, and "location I cannot open"
                            # belongs in that same category of "not a dump for
                            # me", not in a category of its own. Nothing is
                            # lost silently -- the helper has already logged a
                            # WARNING naming the location and why it declined.
                            continue

                        return self._try_extract(
                            context, config_path, requirement,
                            dump_path,
                        )

            # Left as wide as it was found, deliberately. Volatility's runner
            # calls each automagic bare -- `automagic(context, config_path,
            # requirement, progress_callback)` at
            # framework/automagic/__init__.py:138 -- and collects whatever
            # escapes into the traceback list it returns, so an unhandled
            # exception from this optional third-party automagic would surface
            # in vol.py's output as a pakunoda stack trace on a run the user
            # never asked pakunoda to take part in. The catch converts that
            # into one log line and a clean "contributed nothing".
            #
            # The refusal added in `_try_extract` does NOT interact with this:
            # it returns, it does not raise, so it reaches the caller through
            # the normal path with the WARNING already emitted. Widening or
            # narrowing this catch would change behaviour on failure modes
            # nothing in this change touches, so it stays as it is. Its known
            # cost -- it also swallows genuine bugs in the code above -- is
            # recorded here rather than fixed silently.
            except Exception:
                logger.exception("PakunodaAutomagic failed")

            return []

        def _try_extract(
            self,
            context: interfaces.context.ContextInterface,
            config_path: str,
            requirement: interfaces.configuration.RequirementInterface,
            dump_path: Path,
        ) -> list[object]:
            """Run the pipeline and contribute the profile, if it is usable.

            Every exit returns ``[]``, which is the "this automagic contributed
            nothing" idiom. Verified against the volatility3 2.27.0 installed
            in `env/`: `AutomagicInterface.__call__` is typed
            `-> Optional[List[Any]]` and its base body is literally `return []`
            (framework/interfaces/automagic.py:70-79); the runner discards the
            value entirely (framework/automagic/__init__.py:138 calls it as a
            statement); and the stock `LinuxSymbolFinder` -- the automagic this
            one backstops -- is typed `-> None` and returns nothing at all
            (framework/automagic/symbol_finder.py:65-70). The only automagic
            that returns a populated list is `ConstructLayers`, and that list
            is config paths that remain *unsatisfied*, consumed by its own
            recursion (framework/automagic/construct_layers.py:74-77). An
            automagic contributes solely by side effect on `context.config`;
            withholding the side effect *is* the refusal, and ``[]`` is the
            honest report of it.
            """
            from pakunoda.config import PakunodaConfig
            from pakunoda.pipeline import Pipeline

            pipeline = Pipeline()
            result = pipeline.run(dump_path, PakunodaConfig())

            if not result.success or result.isf_json is None:
                logger.warning("Pakunoda extraction failed: %s", result.errors)
                return []

            # Refuse to contribute a profile Volatility 3 cannot load.
            #
            # The CLI does the OPPOSITE with this same fact -- `cli._write_isf`
            # writes an unloadable ISF to disk on purpose and prints where --
            # and a future reader will read the two as an inconsistency to be
            # tidied up. They are not inconsistent. They differ because the
            # destination differs:
            #
            #   CLI destination: the path the user named with `-o`. An
            #   ARTIFACT location. Nothing reads it unless a human points
            #   something at it, and the unloadable profile written there is
            #   the artifact the with/without-HMM ablation measures type
            #   coverage from -- refusing to write it would delete the
            #   experiment (see the docstring of `cli._write_isf`).
            #
            #   This destination: ~/.cache/volatility3/symbols/pakunoda/. A
            #   FUNCTIONAL location -- Volatility's own symbol store, which
            #   Volatility indexes and searches on its own initiative.
            #
            # "On its own initiative", measured against the volatility3 2.27.0
            # installed in env/ on 2026-08-26:
            #   - `SqliteCache.update()` (framework/automagic/symbol_cache.py:299)
            #     walks every ISF under `volatility3.symbols.__path__` and
            #     records, per file, the `linux_banner` it carries
            #     (`LinuxIdentifier.get_identifier`, same file, line 88) into
            #     ~/.cache/volatility3/identifier.cache.
            #   - `LinuxSymbolFinder` -- priority 40, i.e. AHEAD of this
            #     automagic's 41 -- reads that banner -> location mapping back
            #     out (framework/automagic/symbol_finder.py:52-64) and
            #     satisfies the symbol table requirement from it, without ever
            #     consulting pakunoda.
            #   - That search path contains this directory whenever it is
            #     passed as `-s` (cli/__init__.py:288-291 prepends
            #     `--symbol-dirs` to `SYMBOL_BASEPATHS`), which is precisely
            #     the invocation shape this project documents and prints
            #     (README.md:88, `cli._echo_ready_to_use`).
            #
            # So an unloadable ISF written here is not inert. It is a
            # banner-keyed entry that a LATER Volatility run can select in
            # preference to anything else, and that run then dies inside
            # symbol table construction with no mention of pakunoda in the
            # error. The project already ships the manual antidote for exactly
            # this failure mode -- "clear its symbol cache: rm -f
            # ~/.cache/volatility3/identifier.cache" (README.md:85) -- which is
            # the cost being avoided here, not a licence to incur it.
            #
            # Same fact, opposite correct action: writing an unusable artifact
            # is useless at worst; poisoning a functional store is harmful.
            #
            # Injecting the class would compound it. The gate that
            # `Vol3Loadability.broken_gates` reports BROKEN is
            # `volatility3.LinuxKernelIntermedSymbols` -- the very class the
            # injection below names -- so `requirement.construct(...)` would
            # raise from deep inside symbol table construction. Leaving the
            # requirement untouched lets Volatility report it as unsatisfied,
            # which is a diagnosis; a ValueError out of an ISF the user never
            # knew was generated is not.
            blocking = _blocking_verdict(result.loadability)
            if blocking is not None:
                logger.warning(
                    "PakunodaAutomagic: not contributing this profile and not "
                    "caching it -- %s",
                    blocking.reason,
                )
                return []

            cache_path = self._cache_isf(result)
            self._inject_symbol_table(
                context, config_path, requirement, result, cache_path,
            )

            return []

        @staticmethod
        def _cache_isf(result: PipelineResult) -> Path:
            """Write the profile into Volatility's symbol store, keyed by banner.

            Reached only for a profile `_blocking_verdict` cleared: this
            directory is on Volatility's own search path, so what lands here
            outlives the run that wrote it.
            """
            cache_dir = Path.home() / ".cache" / "volatility3" / "symbols" / "pakunoda"
            cache_dir.mkdir(parents=True, exist_ok=True)

            banner_hash = hashlib.sha256(
                result.banner_bytes or b"unknown"
            ).hexdigest()[:16]
            arch_name = result.architecture.name if result.architecture else "unknown"
            cache_path = cache_dir / f"{banner_hash}-{arch_name}.json"

            with open(cache_path, "w") as f:
                json.dump(result.isf_json, f)

            logger.info("Cached ISF at: %s", cache_path)
            return cache_path

        @staticmethod
        def _inject_symbol_table(
            context: interfaces.context.ContextInterface,
            config_path: str,
            requirement: interfaces.configuration.RequirementInterface,
            result: PipelineResult,
            cache_path: Path,
        ) -> None:
            """Point the symbol table requirement at the cached ISF and build it."""
            path = config_path
            context.config[f"{path}.class"] = (
                "volatility3.framework.symbols.linux.LinuxKernelIntermedSymbols"
            )
            context.config[f"{path}.isf_url"] = cache_path.as_uri()

            # Set symbol_mask for KASLR offset resolution
            # When available, this enables Volatility to resolve virtual addresses
            if result.type_store and result.type_store.symbols:
                text_sym = result.type_store.symbols.get("_text", {})
                if isinstance(text_sym, dict) and "address" in text_sym:
                    context.config[f"{path}.symbol_mask"] = text_sym["address"]

            # Kept, and still earning its place. `Vol3Loadability` is a STATIC
            # judgement over the ISF document -- schema conformance plus the
            # required items of two named contracts
            # (`pipeline.VOL3_LOAD_GATE_CONTRACTS`). `construct` fails for
            # things that judgement does not model: an unreadable or
            # partially-written cache file, a `symbol_mask` Volatility rejects,
            # or a Volatility version whose LinuxKernelIntermedSymbols demands
            # something outside the two contracts pakunoda gates on. So this is
            # not dead cover for the case just refused above.
            #
            # It is, however, now the *only* thing between a genuine bug here
            # and silence, since the known-unloadable profile no longer reaches
            # it. Left as a catch rather than a re-raise because Volatility's
            # runner would turn a raise into a stack trace on a run the user
            # did not ask pakunoda to join (see `__call__`); `logger.exception`
            # keeps the full traceback for anyone who looks.
            try:
                requirement.construct(context, config_path)
            except Exception:
                logger.exception("Failed to construct symbol table")
