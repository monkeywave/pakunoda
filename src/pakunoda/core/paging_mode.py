"""The x86_64 paging depth a dump was captured under, and what it costs Volatility.

A profile can be exactly right and still yield nothing. Volatility 3 models
x86_64 as ``intel.Intel32e`` (four levels, ``_maxvirtaddr = 48``) and has no
5-level (LA57) layer, so on a kernel running 5-level paging it cannot translate
the 57-bit kernel pointers and ``linux.pslist.PsList`` exits 0 with a
header-only table. Pakunoda cannot supply the layer; it states the paging depth
in the profile's provenance and as a run warning, so an empty plugin result is
not mistaken for a bad profile.

The one source is the vmcoreinfo note's ``NUMBER(pgtable_l5_enabled)``
(`VMCoreinfoFacts.la57_enabled`). A note that does not print it states nothing,
and nothing is recorded: an unstated depth is not a 4-level one.

LA57 is a property of the *image*, not the release (one kernel boots 4- or
5-level depending on the CPU), so the `upstream_defects` LA57 entry carries an
``image_condition``, and `image_features` turns this module's record into the
feature set it is checked against. That entry is the one statement of the
defect: the run warning quotes it and the readiness report cites it.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from pakunoda.core.version_utils import spell_release
from pakunoda.core.vol3_contract import ARCH_X86_64, VOL_STOCK_DEVELOP

if TYPE_CHECKING:
    from pakunoda.core.vmcoreinfo import VMCoreinfoFacts

#: ``PipelineResult.metadata`` key -- and provenance key under
#: ``metadata.producer.pakunoda`` -- holding `paging_levels_record`'s dict.
#: Absent when the kernel did not state its paging depth.
PAGING_LEVELS_KEY = "paging_levels"

#: Where the depth came from, verbatim as the kernel prints it.
PAGING_LEVELS_SOURCE = "vmcoreinfo NUMBER(pgtable_l5_enabled)"

#: The paging depth Volatility 3's x86_64 layer walks; deeper is untranslatable.
VOL3_MAX_X86_64_PAGING_LEVELS = 4

#: An image feature (`core.upstream_defects.IMAGE_FEATURES`): x86_64 5-level
#: paging, a property of the captured machine state, not of the kernel build.
#: Owned here, beside the record it is read from; the registry imports it.
IMAGE_FEATURE_LA57 = "la57"


def paging_levels_record(facts: VMCoreinfoFacts | None) -> dict[str, Any] | None:
    """The paging depth *facts* states, as a provenance record, or None.

    None when there is no note or the note does not print
    ``pgtable_l5_enabled`` -- an unstated depth is not a 4-level one.
    """
    la57 = facts.la57_enabled if facts is not None else None
    if la57 is None:
        return None
    return {"levels": 5 if la57 else 4, "source": PAGING_LEVELS_SOURCE}


def volatility_paging_warning(record: dict[str, Any]) -> str | None:
    """The warning a paging depth Volatility cannot walk deserves, or None.

    The defect is stated by its `core.upstream_defects` entry, looked up for
    the build it was read in, so the run warning and the readiness report
    cannot drift apart.
    """
    if record["levels"] <= VOL3_MAX_X86_64_PAGING_LEVELS:
        return None
    # Imported here: the registry imports `IMAGE_FEATURE_LA57` from this module.
    from pakunoda.core.upstream_defects import ANY_PLUGIN, defects_for_plugin

    defects = defects_for_plugin(
        ANY_PLUGIN,
        arch=ARCH_X86_64,
        build=VOL_STOCK_DEVELOP,
        image_features=frozenset({IMAGE_FEATURE_LA57}),
    )
    la57 = [d for d in defects if d.image_condition == IMAGE_FEATURE_LA57]
    if not la57:
        return None
    return (
        f"This image uses {record['levels']}-level paging (LA57), and the "
        "profile is correct, but Volatility 3 (checked: "
        f"{spell_release(VOL_STOCK_DEVELOP)}) cannot walk it: {la57[0].summary}"
    )


def image_features(record: Any) -> frozenset[str] | None:
    """The `core.upstream_defects` image features a paging record states.

    ``{"la57"}`` for a 5-level record, the empty set for a 4-level one, and
    ``None`` -- unknown, not absent -- for anything else: no record, or one
    too malformed to read. *record* is typed ``Any`` because it is read back
    out of a finished ISF, where it is whatever the document holds.
    """
    levels = record.get("levels") if isinstance(record, dict) else None
    if levels == 5:
        return frozenset({IMAGE_FEATURE_LA57})
    if levels == 4:
        return frozenset()
    return None
