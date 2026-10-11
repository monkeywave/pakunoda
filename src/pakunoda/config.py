"""Pakunoda configuration."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.core.constants import KALLSYMS_SLOW_PATH_TOKEN_LEN

if TYPE_CHECKING:
    from pakunoda.scanners.kallsyms_regime import KallsymsRegime


@dataclass(frozen=True)
class PakunodaConfig:
    """Immutable configuration for a pakunoda extraction run."""

    # Architecture: "auto", "x86_64", or "aarch64"
    arch: str = "auto"

    # Wall-clock ceiling for one pipeline run, or None for no ceiling.
    #
    # Off by default, and that is a decision rather than an oversight. The
    # field carried 300.0 for as long as nothing read it; the first run that
    # honoured it would have failed centos-7 (400.5 s) and come within 90 s of
    # ubuntu-18.04 (212.7 s), both of which are known-good. A default that
    # kills a legitimate run is worse than the hang it replaces.
    #
    # Pakunoda also runs inside Volatility 3's own process (see
    # volatility3/plugin.py and volatility3/automagic.py), where a hard default
    # would abandon a legitimate long analysis from inside a host application
    # that exposes no way to raise it. Automation that wants a bound already
    # has one imposed from outside: experiments/ground_truth_harness.py wraps
    # each extraction in a 5400 s subprocess timeout.
    #
    # Set it with `pakunoda extract --timeout SECONDS`. The deadline is
    # observed at every pipeline stage boundary and at the checkpoints the BTF
    # and kallsyms scanners take inside a stage, so it bounds when a run stops
    # to within seconds rather than exactly. `pipeline._RunClock` is the one
    # place that carries the measured residual and the legs it does not reach;
    # do not restate those numbers here, where nothing would keep them honest.
    scan_timeout_seconds: float | None = None

    # Cap on number of candidate offsets returned per scanner
    max_scan_results_per_scanner: int = 1024

    # BTF blob size limits (bytes)
    min_btf_size_bytes: int = 1024
    max_btf_size_bytes: int = 33_554_432  # 32 MB

    # Kallsyms num_syms valid range
    kallsyms_num_syms_min: int = 1_000
    kallsyms_num_syms_max: int = 1_000_000

    # Kallsyms token table constraints
    # Longest token the slow-path token-table parse accepts; see
    # KALLSYMS_SLOW_PATH_TOKEN_LEN in core/constants.py.
    token_max_length: int = KALLSYMS_SLOW_PATH_TOKEN_LEN
    token_table_max_size: int = 8192

    # Output options
    output_compress: bool = False  # xz compression for ISF output
    output_indent: int = 2  # JSON indentation (0 for compact)

    # Skip BTF scanning — forces the no-BTF fallback path
    # (profile selection via struct detection). For testing and for
    # dumps from pre-5.2 kernels without embedded BTF.
    skip_btf: bool = False

    # Keep a fallback profile even when it contradicts the dump's own
    # init_task. Off by default: a profile for a near-miss build resolves
    # every field name while reporting wrong offsets, which is worse than
    # no profile at all because nothing downstream can detect it.
    allow_unvalidated_profile: bool = False

    # Do not attempt the donor leg at all: no index lookup, no cache probe, no
    # selection. Off by default because on a pre-BTF kernel the donor is the
    # only thing that answers at all, and a run that never tried one carries
    # strictly less evidence than a run that tried and refused -- a refusal
    # names the near-miss build it rejected and why, where a skip names
    # nothing.
    #
    # On, it serves three situations. An air-gapped acquisition host where even
    # probing `~/.cache/pakunoda` is unwanted. A reproducibility run that must
    # not depend on whichever profiles happen to be cached on the machine it
    # runs on, so that the same dump yields the same answer everywhere. And
    # bisecting a wrong answer: with the donor leg off, whatever comes out came
    # from the structural leg below it, which separates two causes that
    # otherwise arrive indistinguishable.
    #
    # It does NOT skip the kallsyms scan. That scan sits ABOVE the donor leg
    # and its result is handed downwards through `kallsyms_sink`, so the
    # structural recovery still receives the symbol table it needs. Skipping
    # the donor leg removes a consumer of that scan, never the scan itself.
    skip_donor: bool = False

    # Run the layout-recovery leg (Ladder A rung 4): on a no-BTF image whose
    # kallsyms names `init_task`, pin the pslist/pstree layout from the image's
    # own static instances and task ring before any donor is considered. On by
    # default because its facts are this build's own where a donor's are a
    # neighbour's, and it declines rather than guesses. Off (`--no-layout-leg`)
    # to bisect an answer: with the leg off, whatever comes out came from the
    # donor or structural rungs below it.
    layout_leg: bool = True

    # Never reach the network. The donor leg still runs and still selects from
    # whatever is already on disk; it only declines to fetch a profile it does
    # not already have.
    #
    # Off by default because the shipped index names thousands of profiles and
    # ships none of them, so a first run on a fresh install would have nothing
    # to load and no way to obtain it. The default that works out of the box is
    # the one that is allowed to fetch.
    #
    # On, for an evidence machine with no egress, and for a reproducibility run
    # that must not depend on what a third-party host serves on the day it
    # runs. Named `offline` rather than `no_network` on purpose: it is a
    # property of the whole invocation, not of one leg, and it also governs
    # the `donor fetch` and `donor sync` subcommands, which refuse outright
    # under it rather than degrading.
    offline: bool = False

    # Run the recoveries even when kallsyms already answered, so the two
    # independent halves can be compared. Off by default because the scans cost
    # time a run that needs nothing from them should not pay. On, it is what
    # lets the reproduction gate ask the only question that earns trust in a
    # recovery: does it agree with kallsyms on the dumps where kallsyms knows
    # the answer?
    #
    # It now lifts four gates, not the two the name suggests. Two are the
    # memory-content data-symbol tiers this field was added for. The other two
    # are the `__ksymtab` carve's cost gate and its `require_suppliable`
    # narrowing, both in `Pipeline._merge_ksymtab`: without them lifted, the
    # carve and the per-CPU tiers below it are skipped on precisely the dumps
    # that carry an oracle, and no run anywhere ever compares them to kallsyms.
    # The name is kept rather than widened to `verify_symbol_recovery` because
    # `experiments/socket_symbol_gate.py`, `experiments/verify_symbol_recovery.py`
    # and `volatility3/plugin.py` all spell it, and the rename buys nothing
    # measurable.
    verify_data_symbol_recovery: bool = False

    # ``extract --force-recovery``: the recovery tiers to run even when nothing
    # they supply is missing (`pakunoda.forced_recovery.FORCE_RECOVERY_TIERS`).
    # Production mode, unlike `verify_data_symbol_recovery`: no tier is
    # blinded, the merge stays gap-fill, and the run records a per-tier
    # cross-check against the emitted table. Empty = every gate as before.
    force_recovery_tiers: frozenset[str] = frozenset()

    # Harness-only: which kallsyms build configuration the run simulates.
    # "full" is the table as decoded and leaves every run byte-identical to one
    # that predates this field. "text_only" simulates CONFIG_KALLSYMS_ALL=n by
    # filtering the decoded table to the kernel's own text ranges before
    # anything selects, ranks or de-duplicates it; "none" simulates
    # CONFIG_KALLSYMS=n: the kallsyms scanner returns nothing and the
    # vmcoreinfo note loses its CONFIG_KALLSYMS-conditional SYMBOL() lines.
    # Rules and sources: `pakunoda.scanners.kallsyms_regime`.
    #
    # Deliberately not on the CLI nor in `volatility3/plugin.py`
    # `_BOOLEAN_FLAGS`, following `verify_data_symbol_recovery`: it exists so
    # an evaluation can ask what a differently-configured kernel would have
    # yielded, and an operator never has a reason to throw evidence away.
    kallsyms_regime: KallsymsRegime = "full"

    # Skip the viability pre-flight. Escape hatch for the deliberately
    # degenerate dumps used in testing, and for anyone who wants to see the
    # scanners run over a capture the pre-flight rejects.
    skip_viability_check: bool = False

    # Research mode: frozenset of enabled algorithm CLI names.
    # Empty frozenset = research mode disabled.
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
