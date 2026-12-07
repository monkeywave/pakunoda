"""Pakunoda configuration."""

from __future__ import annotations

from dataclasses import dataclass, field, fields
from typing import TYPE_CHECKING

from pakunoda.core.constants import BTF_MAX_SIZE, BTF_MIN_SIZE, KALLSYMS_SLOW_PATH_TOKEN_LEN

if TYPE_CHECKING:
    from pakunoda.scanners.kallsyms_regime import KallsymsRegime

#: Field metadata marking a `PakunodaConfig` field as meant for library callers.
_PUBLIC = {"api": "public"}


@dataclass(frozen=True)
class PakunodaConfig:
    """Immutable configuration for a pakunoda extraction run.

    Library callers should set only the fields in `PUBLIC_CONFIG_FIELDS`, the
    ones whose field metadata carries ``api="public"``; the rest are tuning
    bounds and evaluation-harness switches that may change without notice.
    """

    # "auto" to detect from the image, or a name from
    # `pakunoda.arch.registry.list_archs` ("x86_64", "aarch64", "x86_32", ...).
    arch: str = field(default="auto", metadata=_PUBLIC)

    # Wall-clock ceiling for one run in seconds, or None for none.
    # Off by default because legitimate pre-BTF runs can take minutes, and
    # Pakunoda also runs inside Volatility 3's process, where a host has no
    # way to raise a built-in limit. The deadline is checked at every stage
    # boundary and inside the BTF and kallsyms sweeps, so a run stops within
    # seconds of it rather than exactly; see `_RunClock` for what it misses.
    scan_timeout_seconds: float | None = field(default=None, metadata=_PUBLIC)

    # Internal. Cap on candidate offsets one scanner returns.
    max_scan_results_per_scanner: int = 1024

    # Internal. BTF blob size bounds, in bytes.
    min_btf_size_bytes: int = BTF_MIN_SIZE
    max_btf_size_bytes: int = BTF_MAX_SIZE

    # Internal. Plausible range for kallsyms_num_syms. The maximum is not
    # derived; the most text symbols seen in a System.map is 128,752 on x86_64
    # (measurement text_symbol_count).
    kallsyms_num_syms_min: int = 1_000
    kallsyms_num_syms_max: int = 1_000_000

    # Internal. The longest kallsyms token the slow-path parse accepts
    # (KALLSYMS_SLOW_PATH_TOKEN_LEN in core/constants.py).
    token_max_length: int = KALLSYMS_SLOW_PATH_TOKEN_LEN

    # output_indent (public) is the JSON indentation the CLI writes the profile
    # with (0 for compact); `PipelineResult.isf_json` is a dict, so it does not
    # change what a library caller receives.
    output_indent: int = field(default=2, metadata=_PUBLIC)

    # Skip BTF scanning and take the no-BTF path (profile selection),
    # as a pre-5.2 kernel without embedded BTF would. For testing and for
    # bisecting an answer.
    skip_btf: bool = field(default=False, metadata=_PUBLIC)

    # Keep a fallback profile even when it contradicts the dump's own
    # init_task. Off by default: a profile for a near-miss build resolves
    # every field name while reporting wrong offsets, which is worse than no
    # profile because nothing downstream can detect it.
    allow_unvalidated_profile: bool = field(default=False, metadata=_PUBLIC)

    # Do not attempt the donor leg at all: no index lookup, no cache
    # probe, no selection. Off by default because on a pre-BTF kernel the
    # donor is often the only leg that answers, and a refusal names the
    # near-miss build it rejected where a skip names nothing. On for an
    # air-gapped host, for a run that must not depend on the local cache, or
    # to bisect an answer down to the structural leg. The kallsyms scan still
    # runs: it sits above the donor leg and feeds the legs below it.
    skip_donor: bool = field(default=False, metadata=_PUBLIC)

    # Run the layout-recovery leg: on a no-BTF image whose kallsyms
    # names `init_task`, pin the pslist/pstree layout from the image's own
    # static instances and task ring before any donor is considered. On by
    # default because it declines rather than guesses. Off
    # (``--no-layout-leg``) to bisect an answer down to the donor or
    # structural legs.
    layout_leg: bool = field(default=True, metadata=_PUBLIC)

    # Never reach the network. The donor leg still selects from what
    # is already on disk; it only declines to fetch. Off by default because
    # the shipped index names profiles without shipping them, so a fresh
    # install could otherwise load nothing. It governs the whole invocation,
    # including the ``donor fetch`` and ``donor sync`` subcommands, which
    # refuse outright under it.
    offline: bool = field(default=False, metadata=_PUBLIC)

    # Harness-only. Run the recoveries even when kallsyms already answered,
    # so each can be checked against kallsyms on dumps where kallsyms knows
    # the answer. Besides the memory-content data-symbol tiers, it also lifts
    # the `__ksymtab` carve's cost gate and its ``require_suppliable``
    # narrowing (`table_carves._merge_ksymtab`). Not offered by the CLI or the
    # Volatility 3 plugin.
    verify_data_symbol_recovery: bool = False

    # Harness and ``extract --force-recovery``: recovery tiers to run even
    # when nothing they supply is missing (`forced_recovery.FORCE_RECOVERY_TIERS`).
    # Unlike `verify_data_symbol_recovery`, no tier is blinded and the merge
    # stays gap-fill; the run records a per-tier cross-check against the
    # emitted table. Empty leaves every demand gate in place.
    force_recovery_tiers: frozenset[str] = frozenset()

    # Harness-only. The kallsyms build configuration the run simulates.
    # "full" uses the table as decoded. "text_only" simulates
    # CONFIG_KALLSYMS_ALL=n by filtering the table to the kernel's text ranges
    # before anything uses it; "none" simulates CONFIG_KALLSYMS=n (no kallsyms
    # table, and no CONFIG_KALLSYMS-conditional vmcoreinfo SYMBOL() lines).
    # See `pakunoda.scanners.kallsyms_regime`. Not offered by the CLI or the
    # plugin: an operator never has a reason to throw evidence away.
    kallsyms_regime: KallsymsRegime = "full"

    # Skip the viability pre-flight, which rejects a dump whose pages
    # are all identical. For deliberately degenerate test dumps.
    skip_viability_check: bool = field(default=False, metadata=_PUBLIC)

    # ``--research``: names of the enabled research algorithms; empty
    # disables research mode.
    research_algorithms: frozenset[str] = frozenset()

    def forces(self, tier: str) -> bool:
        """True when ``--force-recovery`` named *tier* (or ``all``)."""
        return tier in self.force_recovery_tiers

    def lifts_demand_gate(self, tier: str) -> bool:
        """True when *tier* runs regardless of demand: verification or forced."""
        return self.verify_data_symbol_recovery or self.forces(tier)

    @property
    def research_enabled(self) -> bool:
        """True when any research algorithms are active."""
        return len(self.research_algorithms) > 0

    def is_research_active(self, algorithm: str) -> bool:
        """Check whether a specific research algorithm is enabled."""
        return algorithm in self.research_algorithms


#: The `PakunodaConfig` fields meant for library callers, as overrides to
#: `pakunoda.extract_isf` or on a config passed to it: those declared with
#: ``metadata=_PUBLIC``. The other fields serve the evaluation harness and the
#: ``--research`` / ``--force-recovery`` CLI options, and may change without
#: notice.
PUBLIC_CONFIG_FIELDS: frozenset[str] = frozenset(
    each.name for each in fields(PakunodaConfig) if each.metadata.get("api") == "public"
)
