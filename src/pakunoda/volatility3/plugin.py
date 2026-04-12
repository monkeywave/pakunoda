"""Volatility 3 standalone plugin for ISF extraction.

Usage:
  vol3 --plugin-dir /path/to/pakunoda/src/pakunoda/volatility3 \\
       -f dump.raw pakunoda.Extract --output profile.isf.json
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

logger = logging.getLogger(__name__)

try:
    from volatility3.framework import interfaces, renderers  # type: ignore[import-not-found]
    from volatility3.framework.configuration import requirements  # type: ignore[import-not-found]

    HAS_VOLATILITY = True
except ImportError:
    HAS_VOLATILITY = False


if HAS_VOLATILITY:

    class Extract(interfaces.plugins.PluginInterface):  # type: ignore[misc]
        """Extract ISF profile from memory dump via BTF + kallsyms."""

        _required_framework_version = (2, 0, 0)

        @classmethod
        def get_requirements(cls) -> list[object]:
            return [
                requirements.TranslationLayerRequirement(
                    name="primary",
                    description="Memory layer to scan",
                ),
                requirements.StringRequirement(
                    name="output",
                    description="Output ISF JSON file path",
                    optional=True,
                    default=None,
                ),
            ]

        def run(self) -> renderers.TreeGrid:
            from pakunoda.config import PakunodaConfig
            from pakunoda.pipeline import Pipeline

            # Get dump path from layer
            layer_name = self.config["primary"]
            layer = self.context.layers[layer_name]
            dump_path = None
            for dep_name in getattr(layer, "dependencies", []):
                dep = self.context.layers.get(dep_name)
                if dep and hasattr(dep, "location"):
                    dump_path = Path(dep.location.replace("file://", ""))
                    break

            if dump_path is None:
                return renderers.TreeGrid(
                    [("Status", str)],
                    [(0, ("Error: could not determine dump path",))],
                )

            pipeline = Pipeline()
            result = pipeline.run(dump_path, PakunodaConfig())

            rows = []
            if result.success and result.isf_json:
                output = self.config.get("output")
                if output:
                    out_path = Path(output)
                    out_path.parent.mkdir(parents=True, exist_ok=True)
                    with open(out_path, "w") as f:
                        json.dump(result.isf_json, f, indent=2, sort_keys=True)
                    rows.append((0, (f"ISF written to {out_path}",)))
                else:
                    rows.append((0, ("ISF generated (use --output to save)",)))

                ts = result.type_store
                if ts:
                    rows.append((0, (f"Types: {ts.type_count}",)))
                    rows.append((0, (f"Symbols: {ts.symbol_count}",)))
                if result.kernel_version:
                    rows.append((0, (f"Kernel: {result.kernel_version}",)))
            else:
                for e in result.errors:
                    rows.append((0, (f"Error: {e}",)))

            return renderers.TreeGrid(
                [("Info", str)],
                rows,
            )
