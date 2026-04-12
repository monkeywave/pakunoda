"""Volatility 3 automagic plugin for pakunoda.

PakunodaAutomagic runs at priority 41 (after LinuxSymbolFinder at 40)
as a fallback ISF generator when no pre-built profile is available.

Flow:
1. Check if ISF already found -> skip
2. Scan physical layer for BTF + kallsyms
3. Write ISF to cache file (IntermediateSymbolTable requires isf_url)
4. Inject into Volatility context with symbol_mask for KASLR
"""

from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path

logger = logging.getLogger(__name__)

try:
    from volatility3.framework import interfaces  # type: ignore[import-not-found]
    from volatility3.framework.configuration import requirements  # type: ignore[import-not-found]

    HAS_VOLATILITY = True
except ImportError:
    HAS_VOLATILITY = False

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
                from pakunoda.config import PakunodaConfig
                from pakunoda.pipeline import Pipeline

                # Find the physical layer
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
                        if dep_layer and hasattr(dep_layer, "location"):
                            dump_path = Path(dep_layer.location.replace("file://", ""))
                            return self._try_extract(
                                context, config_path, requirement,
                                dump_path,
                            )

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
            from pakunoda.config import PakunodaConfig
            from pakunoda.pipeline import Pipeline

            pipeline = Pipeline()
            result = pipeline.run(dump_path, PakunodaConfig())

            if not result.success or result.isf_json is None:
                logger.warning("Pakunoda extraction failed: %s", result.errors)
                return []

            # Write ISF to cache
            cache_dir = Path.home() / ".cache" / "volatility3" / "symbols" / "pakunoda"
            cache_dir.mkdir(parents=True, exist_ok=True)

            banner_hash = hashlib.sha256(
                (result.banner_bytes or b"unknown")
            ).hexdigest()[:16]
            arch_name = result.architecture.name if result.architecture else "unknown"
            cache_path = cache_dir / f"{banner_hash}-{arch_name}.json"

            with open(cache_path, "w") as f:
                json.dump(result.isf_json, f)

            logger.info("Cached ISF at: %s", cache_path)

            # Inject into context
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

            try:
                requirement.construct(context, config_path)
            except Exception:
                logger.exception("Failed to construct symbol table")

            return []
