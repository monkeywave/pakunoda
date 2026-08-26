#!/usr/bin/env python3
"""Generate conservation heatmap visualizations from JSON conservation data.

The module is split in two layers. The ``prepare_*`` functions turn a conservation
document into the plain labels and numbers a figure needs and import nothing but the
standard library, so they are unit-testable on a machine without matplotlib. The
``plot_*`` functions render one of those value objects and import matplotlib lazily.

Usage:
    python experiments/conservation_heatmaps.py [--out-dir DIR]
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from pakunoda.research.structural.field_mapper import (  # noqa: E402
    extract_conservation_entries,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = REPO_ROOT / "experiments" / "conservation" / "results"
HEATMAP_DIR = RESULTS_DIR / "heatmaps"
#: Profile HMMs written by the same ``train_hmm_models.py`` run as the conservation
#: documents. They are the only artifact that records the alignment depth; see
#: :func:`load_version_count`.
HMM_MODEL_DIR = REPO_ROOT / "data" / "hmm_profiles"
DPI = 150

#: Tier vocabulary, in the order tiers are drawn and tabulated.
TIER_ORDER: tuple[str, ...] = ("core", "stable", "variable", "rare")
TIER_COLORS = {"core": "#2ca02c", "stable": "#1f77b4", "variable": "#ff7f0e", "rare": "#d62728"}
HEATMAP_STRUCTS = ["task_struct", "cred", "dentry", "inode", "module"]
#: Offset sigma (bytes) above which a field is called out as high-drift.
DRIFT_THRESHOLD = 100.0


# ---------------------------------------------------------------------------
# Document accessors
# ---------------------------------------------------------------------------


def load_conservation(struct_name: str, results_dir: Path = RESULTS_DIR) -> dict[str, Any] | None:
    """Load a single conservation JSON file, or None when it does not exist."""
    path = results_dir / f"{struct_name}_conservation.json"
    if not path.exists():
        return None
    document: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return document


def load_all_conservations(results_dir: Path = RESULTS_DIR) -> dict[str, dict[str, Any]]:
    """Load every conservation JSON file in *results_dir*, keyed by struct name.

    ``conservation_summary.json`` does not match the glob and is therefore not
    mistaken for a per-struct document.
    """
    results: dict[str, dict[str, Any]] = {}
    for path in sorted(results_dir.glob("*_conservation.json")):
        name = path.stem.replace("_conservation", "")
        results[name] = json.loads(path.read_text(encoding="utf-8"))
    return results


def struct_entries(document: dict[str, Any]) -> list[dict[str, Any]]:
    """Return the per-field conservation entries of *document*."""
    return extract_conservation_entries(document, str(document.get("struct_name", "<document>")))


def struct_summary(document: dict[str, Any]) -> dict[str, Any]:
    """Return the ``summary`` block of *document*, or an empty dict when absent."""
    summary = document.get("summary")
    return summary if isinstance(summary, dict) else {}


def total_columns(document: dict[str, Any]) -> int:
    """Number of aligned columns, from the summary when recorded and counted otherwise."""
    recorded = struct_summary(document).get("total_columns")
    return recorded if isinstance(recorded, int) else len(struct_entries(document))


def tier_counts(document: dict[str, Any]) -> dict[str, int]:
    """Per-tier field counts from the summary, zero-filled over :data:`TIER_ORDER`."""
    counts = struct_summary(document).get("tier_counts")
    recorded = counts if isinstance(counts, dict) else {}
    return {tier: int(recorded.get(tier, 0)) for tier in TIER_ORDER}


def struct_anchors(document: dict[str, Any]) -> frozenset[str]:
    """Anchor field names from the summary."""
    anchors = struct_summary(document).get("anchors")
    return frozenset(anchors) if isinstance(anchors, list) else frozenset()


def sort_by_size(all_data: dict[str, dict[str, Any]]) -> tuple[str, ...]:
    """Struct names ordered by column count, widest first."""
    return tuple(sorted(all_data, key=lambda name: total_columns(all_data[name]), reverse=True))


def load_version_count(
    struct_name: str,
    columns: int,
    model_dir: Path = HMM_MODEL_DIR,
) -> int | None:
    """Number of kernel versions the conservation alignment for *struct_name* spans.

    The conservation documents do not record it -- neither the per-struct ``summary``
    nor ``conservation_summary.json`` carries a version count -- so it is read from the
    Profile HMM that ``experiments/train_hmm_models.py`` writes from the *same*
    ``StructMSA`` object in the same run: ``compute_conservation()`` and
    ``train_models()`` are handed one ``msas`` dict. ``HMMTrainer.train`` copies
    ``StructMSA.depth`` into ``num_training_profiles``
    (``src/pakunoda/research/hmm/model.py``) and ``depth`` is ``len(kernel_versions)``
    (``src/pakunoda/research/hmm/training/alignment.py``), so the number is the
    alignment's row count exactly, not an estimate. It is genuinely per-struct: 116 for
    fourteen structs and 91 for ``mount``, which only 91 of the profiles define.

    The two artifacts are separate files and could drift apart, so the model is used
    only when its ``length`` (the MSA width) still matches the conservation column
    count. On any mismatch, a missing or unreadable model, None is returned and the
    caller omits the count from the figure rather than printing a guess.
    """
    path = model_dir / f"{struct_name}.json"
    if not path.exists():
        return None
    try:
        model = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None
    if model.get("length") != columns:
        return None
    depth = model.get("num_training_profiles")
    return depth if isinstance(depth, int) and depth > 0 else None


# ---------------------------------------------------------------------------
# Figure data (no matplotlib)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class StructHeatmap:
    """Rows, tier ribbon and anchor markers of one per-struct conservation heatmap."""

    struct_name: str
    field_names: tuple[str, ...]
    presence: tuple[float, ...]
    type_stability: tuple[float, ...]
    tiers: tuple[str, ...]
    anchors: frozenset[str]
    version_count: int | None

    @property
    def title(self) -> str:
        """Figure title, naming the version count only when one was recoverable."""
        if self.version_count is None:
            return f"{self.struct_name} Field Conservation"
        return f"{self.struct_name} Field Conservation ({self.version_count} kernel versions)"


@dataclass(frozen=True)
class TierDistribution:
    """Grouped-bar counts of every tier across every struct."""

    struct_names: tuple[str, ...]
    counts: dict[str, tuple[int, ...]]


@dataclass(frozen=True)
class OffsetDrift:
    """Per-field offset standard deviation for one struct."""

    struct_name: str
    field_names: tuple[str, ...]
    offset_stds: tuple[float, ...]


@dataclass(frozen=True)
class TypeComposition:
    """Field counts per majority type, split by tier, for one struct."""

    struct_name: str
    type_names: tuple[str, ...]
    counts: dict[str, tuple[int, ...]]


@dataclass(frozen=True)
class SummaryTable:
    """Rendered cell text of the cross-struct summary table."""

    headers: tuple[str, ...]
    rows: tuple[tuple[str, ...], ...]


def prepare_struct_heatmap(
    document: dict[str, Any],
    *,
    version_count: int | None = None,
) -> StructHeatmap:
    """Build the heatmap arrays for one conservation document."""
    entries = struct_entries(document)
    return StructHeatmap(
        struct_name=str(document.get("struct_name", "unknown")),
        field_names=tuple(str(e["field_name"]) for e in entries),
        presence=tuple(float(e["presence_ratio"]) for e in entries),
        type_stability=tuple(float(e["type_stability"]) for e in entries),
        tiers=tuple(str(e["conservation_tier"]) for e in entries),
        anchors=struct_anchors(document),
        version_count=version_count,
    )


def prepare_tier_distribution(all_data: dict[str, dict[str, Any]]) -> TierDistribution:
    """Build the grouped-bar counts, widest struct first."""
    names = sort_by_size(all_data)
    per_struct = {name: tier_counts(all_data[name]) for name in names}
    return TierDistribution(
        struct_names=names,
        counts={tier: tuple(per_struct[name][tier] for name in names) for tier in TIER_ORDER},
    )


def prepare_offset_drift(document: dict[str, Any]) -> OffsetDrift:
    """Build the per-field offset-sigma series for one struct."""
    entries = struct_entries(document)
    return OffsetDrift(
        struct_name=str(document.get("struct_name", "unknown")),
        field_names=tuple(str(e["field_name"]) for e in entries),
        offset_stds=tuple(float(e["offset_std"]) for e in entries),
    )


def prepare_type_composition(document: dict[str, Any]) -> TypeComposition:
    """Build the stacked type-by-tier counts, most common type first."""
    entries = struct_entries(document)
    per_type: dict[str, dict[str, int]] = {}
    for entry in entries:
        type_name = str(entry["majority_type"] or "unknown")
        tier = str(entry["conservation_tier"])
        bucket = per_type.setdefault(type_name, dict.fromkeys(TIER_ORDER, 0))
        if tier in bucket:
            bucket[tier] += 1
    names = tuple(sorted(per_type, key=lambda t: sum(per_type[t].values()), reverse=True))
    return TypeComposition(
        struct_name=str(document.get("struct_name", "unknown")),
        type_names=names,
        counts={tier: tuple(per_type[name][tier] for name in names) for tier in TIER_ORDER},
    )


def prepare_summary_table(all_data: dict[str, dict[str, Any]]) -> SummaryTable:
    """Build the cross-struct summary table, widest struct first."""
    headers = ("Struct", "Columns", *(tier.capitalize() for tier in TIER_ORDER), "Anchors")
    rows = tuple(
        (
            name,
            str(total_columns(all_data[name])),
            *(str(tier_counts(all_data[name])[tier]) for tier in TIER_ORDER),
            str(len(struct_anchors(all_data[name]))),
        )
        for name in sort_by_size(all_data)
    )
    return SummaryTable(headers=headers, rows=rows)


# ---------------------------------------------------------------------------
# Rendering (matplotlib imported lazily so the data layer stays importable)
# ---------------------------------------------------------------------------


def _pyplot() -> Any:
    """Return ``matplotlib.pyplot`` with the headless Agg backend selected."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    return plt


def make_conservation_cmap() -> Any:
    """Create green-yellow-red colormap for conservation values."""
    import matplotlib.colors as mcolors

    return mcolors.LinearSegmentedColormap.from_list(
        "conservation", ["#d62728", "#ffdd57", "#2ca02c"]
    )


def _save(fig: Any, out_dir: Path, filename: str) -> None:
    """Write *fig* into *out_dir* and report it."""
    fig.savefig(out_dir / filename, dpi=DPI)
    print(f"  Saved {filename}")


def plot_struct_heatmap(data: StructHeatmap, out_dir: Path) -> None:
    """Render a per-struct conservation heatmap with tier ribbon and anchor markers."""
    import numpy as np
    from matplotlib.patches import Patch

    plt = _pyplot()
    n_fields = len(data.field_names)
    matrix = np.vstack([np.array(data.presence), np.array(data.type_stability)])

    fig, (ax_heat, ax_tier) = plt.subplots(
        2, 1, figsize=(max(10, n_fields * 0.08), 3.5),
        gridspec_kw={"height_ratios": [3, 1], "hspace": 0.25},
        layout="constrained",
    )

    im = ax_heat.imshow(matrix, aspect="auto", cmap=make_conservation_cmap(), vmin=0, vmax=1)
    ax_heat.set_yticks([0, 1])
    ax_heat.set_yticklabels(["Presence", "Type Stability"], fontsize=9)
    ax_heat.set_xlabel("Field position", fontsize=9)
    ax_heat.set_title(data.title, fontsize=11)

    # Label every 10th field
    tick_positions = list(range(0, n_fields, 10))
    ax_heat.set_xticks(tick_positions)
    ax_heat.set_xticklabels([str(i) for i in tick_positions], fontsize=7)

    # Mark anchors with stars
    for i, field_name in enumerate(data.field_names):
        if field_name in data.anchors:
            ax_heat.plot(i, -0.15, marker="*", color="gold", markersize=6,
                         clip_on=False, transform=ax_heat.transData)

    fig.colorbar(im, ax=ax_heat, fraction=0.02, pad=0.04, label="Score")

    # Tier ribbon
    for i, tier in enumerate(data.tiers):
        ax_tier.barh(0, 1, left=i, color=TIER_COLORS.get(tier, "#cccccc"), edgecolor="none")
    ax_tier.set_xlim(0, n_fields)
    ax_tier.set_yticks([])
    ax_tier.set_xlabel("Field position", fontsize=9)
    ax_tier.set_title("Tier classification", fontsize=9)

    legend_patches = [Patch(facecolor=TIER_COLORS[t], label=t) for t in TIER_ORDER]
    ax_tier.legend(handles=legend_patches, loc="upper right", fontsize=7, ncol=4)

    _save(fig, out_dir, f"{data.struct_name}_conservation.png")
    plt.close(fig)


def plot_tier_distribution(data: TierDistribution, out_dir: Path) -> None:
    """Render a grouped bar chart of tier distribution across all structs."""
    import numpy as np

    plt = _pyplot()
    x = np.arange(len(data.struct_names))
    width = 0.2

    fig, ax = plt.subplots(figsize=(14, 5))
    for i, tier in enumerate(TIER_ORDER):
        ax.bar(x + i * width, data.counts[tier], width, label=tier, color=TIER_COLORS[tier])

    ax.set_xticks(x + 1.5 * width)
    ax.set_xticklabels(data.struct_names, rotation=45, ha="right", fontsize=8)
    ax.set_ylabel("Field count")
    ax.set_title("Conservation Tier Distribution Across Struct Types")
    ax.legend()
    fig.tight_layout()
    _save(fig, out_dir, "tier_distribution.png")
    plt.close(fig)


def plot_offset_drift(data: OffsetDrift, out_dir: Path) -> None:
    """Render offset standard deviation for each field in a struct."""
    import numpy as np

    plt = _pyplot()
    stds = data.offset_stds
    indices = np.arange(len(stds))

    fig, ax = plt.subplots(figsize=(max(10, len(stds) * 0.06), 4))
    colors = ["#d62728" if s > DRIFT_THRESHOLD else "#1f77b4" for s in stds]
    ax.bar(indices, stds, color=colors, width=1.0, edgecolor="none")

    # Annotate high-drift fields
    for i, (std, name) in enumerate(zip(stds, data.field_names, strict=True)):
        if std > DRIFT_THRESHOLD:
            ax.annotate(name, (i, std), fontsize=6, rotation=60, ha="left", va="bottom")

    ax.axhline(DRIFT_THRESHOLD, color="#d62728", linestyle="--", linewidth=0.8, alpha=0.6)
    ax.set_xlabel("Field index (canonical position)")
    ax.set_ylabel("Offset σ (bytes)")
    ax.set_title(f"{data.struct_name} Offset Stability (σ of byte offset)")
    fig.tight_layout()
    _save(fig, out_dir, f"{data.struct_name}_offset_drift.png")
    plt.close(fig)


def plot_type_composition(data: TypeComposition, out_dir: Path) -> None:
    """Render a stacked bar chart of field types by conservation tier."""
    import numpy as np

    plt = _pyplot()
    x = np.arange(len(data.type_names))

    fig, ax = plt.subplots(figsize=(max(8, len(data.type_names) * 0.5), 5))
    bottoms = np.zeros(len(data.type_names))
    for tier in TIER_ORDER:
        values = np.array(data.counts[tier])
        ax.bar(x, values, bottom=bottoms, color=TIER_COLORS[tier], label=tier)
        bottoms = bottoms + values

    ax.set_xticks(x)
    ax.set_xticklabels(data.type_names, fontsize=8)
    ax.set_xlabel("Majority type symbol")
    ax.set_ylabel("Field count")
    ax.set_title(f"{data.struct_name} Field Type Composition by Conservation Tier")
    ax.legend()
    fig.tight_layout()
    _save(fig, out_dir, f"{data.struct_name}_type_composition.png")
    plt.close(fig)


def plot_summary_table(data: SummaryTable, out_dir: Path) -> None:
    """Render the summary table as a PNG image."""
    plt = _pyplot()

    fig, ax = plt.subplots(figsize=(10, 0.4 * len(data.rows) + 1.5))
    ax.axis("off")
    table = ax.table(
        cellText=[list(row) for row in data.rows],
        colLabels=list(data.headers),
        loc="center",
        cellLoc="center",
    )
    table.auto_set_font_size(False)
    table.set_fontsize(8)
    table.scale(1, 1.4)

    # Style header row
    for j, _ in enumerate(data.headers):
        table[0, j].set_facecolor("#4472c4")
        table[0, j].set_text_props(color="white", fontweight="bold")

    ax.set_title("Conservation Analysis Summary", fontsize=12, pad=20)
    fig.tight_layout()
    fig.savefig(out_dir / "summary_table.png", dpi=DPI, bbox_inches="tight")
    print("  Saved summary_table.png")
    plt.close(fig)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description="Generate conservation heatmap visualizations from JSON conservation data."
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=HEATMAP_DIR,
        help="directory the PNGs are written to (default: %(default)s)",
    )
    parser.add_argument(
        "--results-dir",
        type=Path,
        default=RESULTS_DIR,
        help="directory holding *_conservation.json (default: %(default)s)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    """Generate every conservation figure."""
    args = parse_args(argv)
    out_dir: Path = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    _pyplot().style.use("seaborn-v0_8-whitegrid")

    all_data = load_all_conservations(args.results_dir)
    if not all_data:
        print("No conservation JSON files found in", args.results_dir)
        sys.exit(1)

    print(f"Loaded {len(all_data)} struct conservation files.")

    print("\nGenerating per-struct heatmaps...")
    for name in HEATMAP_STRUCTS:
        document = all_data.get(name)
        if document is None:
            print(f"  Skipping {name} (not found)")
            continue
        versions = load_version_count(name, total_columns(document))
        plot_struct_heatmap(prepare_struct_heatmap(document, version_count=versions), out_dir)

    print("\nGenerating tier distribution chart...")
    plot_tier_distribution(prepare_tier_distribution(all_data), out_dir)

    print("\nGenerating offset drift plots...")
    for name in ["task_struct", "cred"]:
        document = all_data.get(name)
        if document is not None:
            plot_offset_drift(prepare_offset_drift(document), out_dir)

    print("\nGenerating type composition chart...")
    task_struct = all_data.get("task_struct")
    if task_struct is not None:
        plot_type_composition(prepare_type_composition(task_struct), out_dir)

    print("\nGenerating summary table...")
    plot_summary_table(prepare_summary_table(all_data), out_dir)

    print(f"\nAll visualizations saved to {out_dir}/")


if __name__ == "__main__":
    main()
