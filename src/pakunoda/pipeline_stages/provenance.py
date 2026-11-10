"""Provenance stamping for every emitted profile.

The donor and reconstructed stamps, the run records they copy, and the
publishers that put those records into `PipelineResult.metadata`.
`emit._seal_emitted_isf` applies the stamps.
"""

from __future__ import annotations

import copy
import hashlib
from typing import TYPE_CHECKING, Any

from pakunoda._logging import pipeline_logger
from pakunoda.core.constants import (
    PAKUNODA_PROVENANCE_KEY,
    PROFILE_MODE_KEY,
    PROFILE_MODE_RECONSTRUCTED,
    PROFILE_MODE_SELECTED,
    pakunoda_provenance,
    producer_metadata,
)
from pakunoda.core.deshift import adopted_kaslr_shift
from pakunoda.core.paging_mode import (
    PAGING_LEVELS_KEY,
    paging_levels_record,
    volatility_paging_warning,
)
from pakunoda.core.taint_flags import TAINT_FLAGS_COUNT_KEY
from pakunoda.pipeline_stages.keys import (
    DONOR_PROVENANCE_KEY,
    DONOR_RELEASE_KEY,
    KASLR_PROVENANCE_KEY,
    SYNTHETIC_SYMBOL_ALIASES_KEY,
    VOL3_COMPAT_TOMBSTONES_KEY,
)
from pakunoda.profile_selector import (
    PROFILE_FETCHED_SHA256_KEY,
    PROFILE_SELECTION_TIER_KEY,
    PROFILE_SOURCE_URL_KEY,
    SELECTION_TIER_UNKNOWN,
    resolve_profile_isf_path,
)

if TYPE_CHECKING:
    from pakunoda.generators.isf_generator import ISFGenerator
    from pakunoda.pipeline_stages.result import PipelineResult


def _banner_text(banner_bytes: bytes | None) -> str | None:
    """Decode a scanned banner into the string a reader can compare by eye."""
    if not banner_bytes:
        return None
    return banner_bytes.split(b"\x00")[0].decode("utf-8", "replace").rstrip("\n")


def _donor_file_sha256(filename: str, isf_path: str | None) -> str | None:
    """Hash the donor ISF exactly as it sits on disk (possibly ``lzma``-compressed).

    This identifies the artefact a reviewer can re-fetch and re-hash.
    Resolution is shared with ``load_profile_isf`` via
    `resolve_profile_isf_path`, so the hashed file is the file the selector
    loaded, including harvest-manifest entries outside the cache.
    """
    path = resolve_profile_isf_path(filename, isf_path)
    if path is None:
        return None
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError as exc:
        pipeline_logger.warning("Cannot hash donor profile %s: %s", path, exc)
        return None


def _selection_tier(result: PipelineResult) -> str:
    """Which tier of the profile selector chose the donor.

    Falls back to ``unknown`` rather than to the strongest tier: an unrecorded
    tier is exactly the case where nothing may be claimed.
    """
    tier = result.metadata.get(PROFILE_SELECTION_TIER_KEY)
    return tier if isinstance(tier, str) and tier else SELECTION_TIER_UNKNOWN


def _warn_if_fetched_hash_drifted(result: PipelineResult, on_disk: str | None) -> None:
    """Compare the fetch's hash of the bytes it wrote against the file's own.

    After `donor_fetch`'s atomic replace both hashes cover the same bytes, so a
    disagreement means something rewrote the cache entry during the run. That
    is a warning, not a second recorded hash: the ISF keeps exactly one sha256,
    of the file a reviewer can re-hash.
    """
    fetched = result.metadata.get(PROFILE_FETCHED_SHA256_KEY)
    if not isinstance(fetched, str) or on_disk is None or fetched == on_disk:
        return
    pipeline_logger.warning(
        "Donor profile hash changed after it was fetched: downloaded %s, on "
        "disk %s. The donor cache was rewritten during this run; the emitted "
        "profile records the file as it is now.",
        fetched,
        on_disk,
    )


def _donor_provenance(result: PipelineResult) -> dict[str, Any]:
    """Describe which donor profile was selected, and on what evidence."""
    filename = str(result.metadata.get("profile_selected", ""))
    isf_path = str(result.metadata.get("profile_isf_path", "") or "") or None
    sha256 = _donor_file_sha256(filename, isf_path)
    _warn_if_fetched_hash_drifted(result, sha256)
    return {
        **_donor_identity(result, filename, sha256),
        **_donor_selection_evidence(result),
    }


def _donor_identity(result: PipelineResult, filename: str, sha256: str | None) -> dict[str, Any]:
    """The donor file itself: its name, hash, kernel and architecture."""
    return {
        "filename": filename or None,
        "sha256": sha256,
        "kernel_version": result.metadata.get(DONOR_RELEASE_KEY),
        # The donor's own architecture as the selector derived it (declared
        # `arch` field, else a path sniff -- see `_profile_arch`). Null when
        # the entry names none: the dump's architecture must not stand in
        # for a claim the manifest never made.
        "arch": result.metadata.get("profile_arch"),
    }


def _donor_selection_evidence(result: PipelineResult) -> dict[str, Any]:
    """What the donor was matched on, how it was chosen, and where it came from."""
    return {
        # The *dump's* banner, not the donor's: it is what the emitted ISF gets
        # stamped with, and only the `exact_banner` tier proves the donor shares
        # it. `selection_tier` is what says whether it does.
        "matched_banner": _banner_text(result.banner_bytes),
        # Named rather than reduced to a boolean, because the selector has
        # three tiers and only the first compares banners at all: a release
        # token names dozens of package builds, and proximity scoring names a
        # build nobody claimed to be this one.
        "selection_tier": _selection_tier(result),
        # Where this run downloaded the donor from, and null when it did not:
        # absent means the file was already in the cache, which is a claim
        # about how the artefact got there rather than a missing value. Only
        # `_stamp_selected_donor` writes the key, and only for a transfer it
        # performed, so the two readings cannot be confused.
        "source_url": result.metadata.get(PROFILE_SOURCE_URL_KEY),
    }


def stamp_selected_donor_provenance(result: PipelineResult, isf: dict[str, Any]) -> None:
    """Record that Pakunoda *selected* this ISF rather than reconstructing it.

    Names the donor file and its sha256, nested with Pakunoda's identity and
    mode under `PAKUNODA_PROVENANCE_KEY`, so a selection is auditable. The
    donor's own producer block stays in the outer slot, because a genuine
    dwarf2json block satisfies the producer-name gate several Vol3 plugins
    apply (see `VOL3_PRODUCER_NAME`), for example
    ``linux.malware.hidden_modules``. A copy is also nested beneath
    `DONOR_PROVENANCE_KEY`, where `isf_validator` attributes inherited dangles.
    """
    metadata = isf.setdefault("metadata", {})
    provenance = _donor_provenance(result)
    _keep_donor_producer(metadata, provenance)
    pakunoda = metadata["producer"].setdefault(PAKUNODA_PROVENANCE_KEY, pakunoda_provenance())
    _replace_donor_run_records(result, pakunoda, provenance)


def _keep_donor_producer(metadata: dict[str, Any], provenance: dict[str, Any]) -> None:
    """Nest the donor's own producer block, supplying ours when it has none."""
    donor_producer = metadata.get("producer")
    if donor_producer is not None:
        provenance["producer"] = _detached_producer(donor_producer)
    if not isinstance(donor_producer, dict):
        # A donor with no usable producer block would otherwise emit an ISF
        # that fails the Vol3 producer gate outright, so supply the
        # compatibility identity in its place.
        metadata["producer"] = producer_metadata()


def _detached_producer(donor_producer: Any) -> Any:
    """The donor's producer block as it arrived, sharing nothing with *metadata*."""
    # A deep copy: a shallow one would share a Pakunoda-emitted donor's
    # ``pakunoda`` sub-dict with `metadata`, into which this very provenance is
    # then written -- a cycle `json.dump` refuses. A donor emitted by
    # `generators.dwarfdump_isf` carries that sub-dict.
    return copy.deepcopy(donor_producer) if isinstance(donor_producer, dict) else donor_producer


def _replace_donor_run_records(
    result: PipelineResult, pakunoda: dict[str, Any], provenance: dict[str, Any]
) -> None:
    """Stamp this run's identity and records over the donor's reused block."""
    # A Pakunoda-emitted donor arrives with its own run's identity and records
    # in this reused block. They are kept under `DONOR_PROVENANCE_KEY`, so here
    # this run's identity replaces them and records this run did not make are
    # removed. Synthetic aliases describe what `ISFGenerator` emitted, so they
    # are never stamped onto a selected donor.
    pakunoda.update(pakunoda_provenance())
    pakunoda[PROFILE_MODE_KEY] = PROFILE_MODE_SELECTED
    pakunoda[DONOR_PROVENANCE_KEY] = provenance
    pakunoda.pop(KASLR_PROVENANCE_KEY, None)
    pakunoda.pop(SYNTHETIC_SYMBOL_ALIASES_KEY, None)
    pakunoda.pop(VOL3_COMPAT_TOMBSTONES_KEY, None)
    _stamp_kaslr_slide(result, pakunoda)
    _stamp_published_records(result, pakunoda)


def _stamp_kaslr_slide(result: PipelineResult, pakunoda: dict[str, Any]) -> None:
    """Record the run's adopted KASLR slide in a provenance block.

    Reads the run's own conclusion rather than recomputing one, so the number
    in the profile is by construction the number the derivations were checked
    against. Writes nothing when no source measured a slide -- see
    `KASLR_PROVENANCE_KEY`.
    """
    slide = adopted_kaslr_shift(result.metadata)
    if slide is None:
        return
    pakunoda[KASLR_PROVENANCE_KEY] = f"{slide:#x}"


def stamp_reconstructed_provenance(result: PipelineResult, isf: dict[str, Any]) -> None:
    """Mark an ISF Pakunoda built from the dump's own self-describing metadata.

    The counterpart of :func:`stamp_selected_donor_provenance`, so the mode key
    is present on every emitted profile and its absence is unambiguous. Both
    reconstructed legs (BTF and WS8) build through `TypeStore.to_isf_dict`, so
    the producer block is already `producer_metadata`'s; the ``setdefault``
    chain only covers a bare dict. Takes the whole `PipelineResult` because the
    block records *this run*, including the adopted KASLR slide.
    """
    producer = isf.setdefault("metadata", {}).setdefault("producer", producer_metadata())
    pakunoda = producer.setdefault(PAKUNODA_PROVENANCE_KEY, pakunoda_provenance())
    pakunoda[PROFILE_MODE_KEY] = PROFILE_MODE_RECONSTRUCTED
    _stamp_run_record(result, pakunoda, SYNTHETIC_SYMBOL_ALIASES_KEY)
    _stamp_run_record(result, pakunoda, VOL3_COMPAT_TOMBSTONES_KEY)
    _stamp_kaslr_slide(result, pakunoda)
    _stamp_published_records(result, pakunoda)


#: Run records a leg publishes in `PipelineResult.metadata` that the
#: provenance block carries verbatim: `taint_flags`'s settled element count
#: (see `_finalize_emitted_isf`) and the paging depth the kernel stated (see
#: `_publish_paging_levels`).
_PUBLISHED_PROVENANCE_KEYS = (TAINT_FLAGS_COUNT_KEY, PAGING_LEVELS_KEY)


def _stamp_published_records(result: PipelineResult, pakunoda: dict[str, Any]) -> None:
    """Copy each record the run published into a provenance block.

    A key no leg published is removed rather than left alone: a donor that
    Pakunoda itself emitted arrives with its own run's records in the reused
    block, and `isf_validator._image_features` would read the donor's paging
    depth as the target's. The donor's copy survives under `DONOR_PROVENANCE_KEY`.
    """
    for key in _PUBLISHED_PROVENANCE_KEYS:
        record = result.metadata.get(key)
        if record is None:
            pakunoda.pop(key, None)
        else:
            pakunoda[key] = record


def _publish_paging_levels(result: PipelineResult) -> None:
    """Publish the accepted note's paging depth, and warn if Volatility cannot walk it.

    Idempotent: `vmcoreinfo._merge_vmcoreinfo` can run twice in one run (see its
    docstring), and the warning must be stated once. See `core.paging_mode`.
    """
    record = paging_levels_record(result.vmcoreinfo)
    if record is None:
        return
    result.metadata[PAGING_LEVELS_KEY] = record
    warning = volatility_paging_warning(record)
    if warning is not None and warning not in result.warnings:
        pipeline_logger.warning(warning)
        result.warnings.append(warning)


def _stamp_run_record(result: PipelineResult, pakunoda: dict[str, Any], key: str) -> None:
    """Copy the run's *key* record into a provenance block, or write nothing.

    An absent or empty record writes nothing (see `SYNTHETIC_SYMBOL_ALIASES_KEY`
    and `VOL3_COMPAT_TOMBSTONES_KEY`). Unlike `_stamp_published_records` it
    never removes a key already in the block.
    """
    record = result.metadata.get(key)
    if record:
        pakunoda[key] = record


def _publish_synthetic_symbol_aliases(result: PipelineResult, generator: ISFGenerator) -> None:
    """Publish the emitter's synthetic aliases into `result.metadata`, or nothing.

    Published the same way every other run-level conclusion is published:
    into `result.metadata`, which is both what `extract --json` dumps and what
    `stamp_reconstructed_provenance` reads once the profile is generated.
    """
    if generator.symbol_aliases:
        result.metadata[SYNTHETIC_SYMBOL_ALIASES_KEY] = [
            alias.to_metadata() for alias in generator.symbol_aliases
        ]


def _publish_vol3_compat_tombstones(result: PipelineResult, generator: ISFGenerator) -> None:
    """Publish the emitter's tombstones into `result.metadata`, or nothing.

    Copied through `dict` so the record is the run's own, and so an empty
    record -- including a mocked generator's -- publishes no key.
    """
    tombstones = dict(generator.vol3_compat_tombstones)
    if tombstones:
        result.metadata[VOL3_COMPAT_TOMBSTONES_KEY] = tombstones
