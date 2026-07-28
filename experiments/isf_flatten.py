"""Struct layouts as Volatility 3 itself resolves them.

The evaluation harness must compare profiles the way Volatility reads them, not
the way they happen to be spelled on disk. A profile may nest most of
``task_struct`` inside an anonymous member -- kernels built with randstruct-style
layout randomisation do exactly that -- and Volatility hoists those members into
the parent namespace at load time. A harness that compares the raw JSON instead
sees three shared field names where Volatility sees a hundred and ninety, and
therefore cannot distinguish a correct profile from a badly wrong one.

Rather than reimplement that hoisting, this module asks Volatility. Reading the
offsets out of a real ``IntermediateSymbolTable`` means the harness cannot drift
from Volatility's behaviour when the ISF format version next changes.

Notes that matter for anyone touching this:

* ``validate=False`` is required, not an optimisation. Schema validation costs
  ~37 s on a 32 MB profile versus ~0.4 s without, and it *writes* Volatility's
  ``valid_isf.hashcache`` as a side effect, which a measurement harness has no
  business doing.
* The table is loaded once per profile and cached; ``get_type`` is cheap but a
  profile holds thousands of structs, so reloading per struct is not viable.
* Flattening is a pure type-system concern -- the ARM64 fork produces
  bit-identical results -- so one fork is pinned regardless of dump architecture.
"""

from __future__ import annotations

import functools
import os
import pathlib
import sys
from typing import Any

# Project-mandated fork (see CLAUDE.md); the stock pip `volatility3` is not used
# anywhere in evaluation. Overridable so the artifact can be relocated.
DEFAULT_VOL3_FORK = (
    "/Users/danielbaier/Documents/projekte/paper/KeyLifespan_Paper/tls-haze/"
    "keylifespan/ipsec/volatility_versions/volatility3"
)
VOL3_FORK = os.environ.get("PAKUNODA_VOL3_FORK", DEFAULT_VOL3_FORK)


class Vol3ProfileUnavailableError(RuntimeError):
    """Raised when the Volatility 3 fork cannot be imported."""


def _import_intermed() -> tuple[Any, Any]:
    """Import the fork's context and ISF-table modules, or explain why not."""
    if VOL3_FORK not in sys.path:
        sys.path.insert(0, VOL3_FORK)
    try:
        from volatility3.framework import contexts
        from volatility3.framework.symbols import intermed
    except ImportError as exc:  # pragma: no cover - environment dependent
        raise Vol3ProfileUnavailableError(
            f"Could not import volatility3 from {VOL3_FORK!r}. Set "
            f"PAKUNODA_VOL3_FORK to the fork's root directory."
        ) from exc
    return contexts, intermed


class Vol3Profile:
    """A profile's type layout, resolved by Volatility 3.

    Load once per file, then query as many structs as needed. Instances are
    cached by path via :func:`load_profile`.
    """

    def __init__(self, isf_path: str | pathlib.Path, *, table_name: str = "isf") -> None:
        contexts, intermed = _import_intermed()
        self.path = pathlib.Path(isf_path).resolve()
        # Per-instance, deliberately. Decorating the method with functools.cache
        # would put the cache on the class, keyed by (self, name), pinning every
        # profile ever loaded -- roughly 130-190 MB of resolved templates each,
        # never released however small load_profile's cap is.
        self._templates: dict[str, Any | None] = {}
        # as_uri() percent-encodes spaces; the repository path contains one.
        self._table = intermed.IntermediateSymbolTable(
            context=contexts.Context(),
            config_path=table_name,
            name=table_name,
            isf_url=self.path.as_uri(),
            validate=False,
        )

    def _template(self, struct_name: str) -> Any | None:
        if struct_name not in self._templates:
            try:
                self._templates[struct_name] = self._table.get_type(struct_name)
            except Exception:
                # Absent, or references a type the profile fails to define.
                self._templates[struct_name] = None
        return self._templates[struct_name]

    def flat_offsets(self, struct_name: str) -> dict[str, int] | None:
        """Member offsets with anonymous aggregates already hoisted.

        Returns None when the struct is absent or cannot be resolved, which a
        caller should treat as "this profile does not describe that struct".
        """
        template = self._template(struct_name)
        if template is None:
            return None
        return {name: offset for name, (offset, _t) in template.vol.members.items()}

    def size(self, struct_name: str) -> int | None:
        """Total size of a struct, or None when it is absent."""
        template = self._template(struct_name)
        return None if template is None else int(template.vol.size)


# Two entries: a comparison needs one reconstructed profile and one ground
# truth live at a time, and each retains >100 MB of resolved templates.
@functools.lru_cache(maxsize=2)
def load_profile(isf_path: str) -> Vol3Profile:
    """Load (and cache) a profile's Volatility-resolved layout."""
    return Vol3Profile(isf_path)


def vol3_flat_offsets(
    isf_path: str | pathlib.Path, struct_name: str
) -> tuple[dict[str, int], int] | None:
    """``({member: offset}, size)`` for one struct — for ad-hoc inspection."""
    profile = load_profile(str(pathlib.Path(isf_path).resolve()))
    offsets = profile.flat_offsets(struct_name)
    if offsets is None:
        return None
    size = profile.size(struct_name)
    return offsets, 0 if size is None else size
