"""The bundled accessor model: which field accesses a kernel function makes, in order.

For each named kernel function (``__set_task_comm``, ``next_pid_ns``, ...) on
each architecture, the model holds the ordered sequence of *labels* the function
was seen to carry in BTF kernels: ``(base, struct.member, sub, width, kind)``
plus the displacement the access was seen at. The code leg aligns the accesses
it decodes from a dump's own machine code against those sequences and lets the
labels name the members, so an image without BTF still gets a layout.

An offset is never in the model as truth. ``disp`` records where a label was
seen on the mined kernel, which is evidence about *that* build; the leg's vote
for a member is ``observed.disp - label.sub`` on the image under analysis.
Nothing here says where ``task_struct.comm`` lives on any kernel.

It is also not a symbol table or a profile. It carries no addresses, no struct
sizes and no types beyond the member path a label names. A function that was
inlined away on a kernel is recorded as ``absent`` for that release so that its
silence is not read as a missing model entry.

Distinct label sequences are *variants*, each listing every release that
produced it. A kernel older or newer than the mined set is matched to the
nearest variant by release distance, never by exact equality.

``PAKUNODA_ACCESSOR_MODEL`` overrides the bundled file. The leave-one-kernel-out
evaluation points it at a model mined without the kernel under test; the loader
reads the override with the same ladder as the bundled copy. A missing or
damaged file costs the run its code leg, not the run: one warning, an empty model.
"""

from __future__ import annotations

import functools
import logging
import os
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from pakunoda.core.version_utils import parse_kernel_version_full
from pakunoda.donor_index import load_index_document

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

__all__ = [
    "BUNDLED_MODEL_PATH",
    "EMPTY_MODEL",
    "MODEL_ENV_VAR",
    "MODEL_SCHEMA_VERSION",
    "AccessorFunction",
    "AccessorLabel",
    "AccessorModel",
    "AccessorVariant",
    "ModelSource",
    "clear_accessor_model_cache",
    "load_accessor_model",
    "model_from_document",
    "model_path",
    "ordered_labels",
    "release_distance",
    "release_version",
]

logger = logging.getLogger(__name__)

#: Bump when a reader would mis-read an older document rather than merely miss a row.
MODEL_SCHEMA_VERSION = 1

#: The model the wheel ships; written by the miner, absent until it has run.
BUNDLED_MODEL_PATH = Path(__file__).resolve().parents[1] / "vendor" / "accessor_model.json.gz"

#: Names a replacement model; the leave-one-kernel-out evaluation sets it.
MODEL_ENV_VAR = "PAKUNODA_ACCESSOR_MODEL"

_UNPARSABLE_DISTANCE = (999, 999, 999)
_NO_VERSION = (0, 0, 0)


@dataclass(frozen=True)
class AccessorLabel:
    """One access a function makes, named by the member BTF gave it on the mined kernel."""

    base: str
    struct: str
    member: str
    sub: int
    mwidth: int
    width: int | None
    kind: str
    disp: int


@dataclass(frozen=True)
class AccessorVariant:
    """One distinct ordered label sequence and every release that produced it."""

    releases: tuple[str, ...]
    labels: tuple[AccessorLabel, ...]

    @functools.cached_property
    def ordered_labels(self) -> tuple[tuple[int, AccessorLabel], ...]:
        """The labels as `ordered_labels` sorts them, computed once per loaded variant."""
        return ordered_labels(self.labels)

    def nearest_release(self, release: str) -> tuple[str, tuple[int, int, int]]:
        """The mined release nearest *release* and its distance; ``("", far)`` with none.

        Ties keep the earlier release in file order.
        """
        return min(
            ((mined, release_distance(release, mined)) for mined in self.releases),
            key=lambda pair: pair[1],
            default=("", _UNPARSABLE_DISTANCE),
        )


@dataclass(frozen=True)
class AccessorFunction:
    """A function's variants, and the releases where it was not in kallsyms at all."""

    variants: tuple[AccessorVariant, ...]
    absent: tuple[str, ...]


@dataclass(frozen=True)
class ModelSource:
    """One kernel the model was mined from."""

    id: str
    arch: str
    release: str


def ordered_labels(labels: Sequence[AccessorLabel]) -> tuple[tuple[int, AccessorLabel], ...]:
    """``(index, label)`` sorted by ``(base, disp, index)``: the order the aligner pairs in."""
    return tuple(sorted(enumerate(labels), key=lambda il: (il[1].base, il[1].disp, il[0])))


@functools.lru_cache(maxsize=256)
def release_version(release: str) -> tuple[int, int, int] | None:
    """The leading ``major.minor[.patch]`` of *release*, or None if it has none."""
    version = parse_kernel_version_full(release)
    return None if version == _NO_VERSION else version


def release_distance(a: str, b: str) -> tuple[int, int, int]:
    """Per-component absolute difference of two releases; unparsable is maximally far.

    Known limitation (the metric is an owner decision): the tuple compares
    ``|Δmajor|`` first, so for 5.19 it prefers 5.4 (0, 15, 0) over 6.0 (1, 19, 0).
    """
    left, right = release_version(a), release_version(b)
    if left is None or right is None:
        return _UNPARSABLE_DISTANCE
    return (abs(left[0] - right[0]), abs(left[1] - right[1]), abs(left[2] - right[2]))


@dataclass(frozen=True)
class AccessorModel:
    """Per-arch, per-function accessor variants plus the kernels they came from."""

    functions: Mapping[str, Mapping[str, AccessorFunction]]
    sources: tuple[ModelSource, ...]

    @property
    def is_empty(self) -> bool:
        """True when no architecture has any accessor function."""
        return not any(self.functions.values())

    def has_arch(self, arch: str) -> bool:
        """True when the model holds at least one accessor function for *arch*."""
        return bool(self.functions.get(arch))

    def function_names(self, arch: str) -> tuple[str, ...]:
        """The accessor function names modelled for *arch*, in file order."""
        return tuple(self.functions.get(arch, {}))

    def variants_for(
        self, name: str, arch: str, release: str | None
    ) -> tuple[AccessorVariant, ...]:
        """Variants of *name*, nearest *release* first; file order when *release* is None."""
        function = self.functions.get(arch, {}).get(name)
        if function is None:
            return ()
        if release is None:
            return function.variants
        return tuple(sorted(function.variants, key=lambda v: v.nearest_release(release)[1]))

    def absent_in(self, name: str, arch: str, release: str | None) -> bool:
        """True when *name* was mined as missing from kallsyms on exactly *release*."""
        function = self.functions.get(arch, {}).get(name)
        return function is not None and release is not None and release in function.absent


EMPTY_MODEL = AccessorModel({}, ())


def _label_from_row(row: Mapping[str, Any]) -> AccessorLabel:
    width = row["width"]
    return AccessorLabel(
        base=str(row["base"]),
        struct=str(row["struct"]),
        member=str(row["member"]),
        sub=int(row["sub"]),
        mwidth=int(row["mwidth"]),
        width=None if width is None else int(width),
        kind=str(row["kind"]),
        disp=int(row["disp"]),
    )


def _function_from_row(row: Mapping[str, Any]) -> AccessorFunction:
    variants = tuple(
        AccessorVariant(
            releases=tuple(str(r) for r in variant["releases"]),
            labels=tuple(_label_from_row(label) for label in variant["labels"]),
        )
        for variant in row["variants"]
    )
    return AccessorFunction(variants, tuple(str(r) for r in row.get("absent", ())))


def _arch_functions(arch: str, rows: Mapping[str, Any]) -> dict[str, AccessorFunction]:
    """The well-formed functions of one arch; each bad row is dropped with a warning."""
    functions: dict[str, AccessorFunction] = {}
    for name, row in rows.items():
        try:
            functions[name] = _function_from_row(row)
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            logger.warning("Accessor model: dropping malformed function %s/%s: %r", arch, name, exc)
    return functions


def _sources_from_rows(rows: Any) -> tuple[ModelSource, ...]:
    sources = []
    for row in rows if isinstance(rows, list) else ():
        try:
            sources.append(ModelSource(str(row["id"]), str(row["arch"]), str(row["release"])))
        except (KeyError, TypeError):
            logger.warning("Accessor model: dropping malformed source row %r", row)
    return tuple(sources)


def model_from_document(document: Mapping[str, Any]) -> AccessorModel:
    """The model a parsed document describes; malformed rows are dropped, never raised."""
    raw = document.get("functions")
    by_arch = raw if isinstance(raw, dict) else {}
    functions = {
        arch: _arch_functions(arch, rows)
        for arch, rows in by_arch.items()
        if isinstance(rows, dict)
    }
    return AccessorModel(functions, _sources_from_rows(document.get("sources")))


def model_path(path: Path | None = None) -> Path:
    """*path*, else the ``PAKUNODA_ACCESSOR_MODEL`` override, else the bundled file."""
    if path is not None:
        return path
    override = os.environ.get(MODEL_ENV_VAR)
    return Path(override) if override else BUNDLED_MODEL_PATH


@functools.cache
def _load_resolved(path: Path) -> AccessorModel:
    if not path.is_file():
        logger.warning("no accessor model at %s -- the code leg has nothing to align", path)
        return EMPTY_MODEL
    document = load_index_document(
        path, label="Accessor model", schema_version=MODEL_SCHEMA_VERSION
    )
    return EMPTY_MODEL if document is None else model_from_document(document)


def load_accessor_model(path: Path | None = None) -> AccessorModel:
    """The accessor model at *path* (default: env override, else bundled), cached by path.

    Resolution happens before the cache so a changed ``PAKUNODA_ACCESSOR_MODEL``
    is honoured; the cache is keyed on the resolved path.
    """
    return _load_resolved(model_path(path))


def clear_accessor_model_cache() -> None:
    """Forget every parsed model; the next load re-reads its file."""
    _load_resolved.cache_clear()
