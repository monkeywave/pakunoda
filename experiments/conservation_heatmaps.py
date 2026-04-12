"""Generate conservation heatmap visualizations from JSON conservation data."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import json

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.colors as mcolors
import numpy as np

RESULTS_DIR = Path(__file__).resolve().parent / "conservation" / "results"
HEATMAP_DIR = RESULTS_DIR / "heatmaps"
DPI = 150

TIER_COLORS = {"core": "#2ca02c", "stable": "#1f77b4", "variable": "#ff7f0e", "rare": "#d62728"}
HEATMAP_STRUCTS = ["task_struct", "cred", "dentry", "inode", "module"]


def load_conservation(struct_name: str) -> dict | None:
    """Load a single conservation JSON file."""
    path = RESULTS_DIR / f"{struct_name}_conservation.json"
    if not path.exists():
        return None
    with open(path) as f:
        return json.load(f)


def load_all_conservations() -> dict[str, dict]:
    """Load all conservation JSON files from the results directory."""
    results = {}
    for path in sorted(RESULTS_DIR.glob("*_conservation.json")):
        name = path.stem.replace("_conservation", "")
        with open(path) as f:
            results[name] = json.load(f)
    return results


def make_conservation_cmap():
    """Create green-yellow-red colormap for conservation values."""
    return mcolors.LinearSegmentedColormap.from_list(
        "conservation", ["#d62728", "#ffdd57", "#2ca02c"]
    )


def plot_struct_heatmap(data: dict) -> None:
    """Generate a per-struct conservation heatmap with tier ribbon and anchor markers."""
    fields = data["fields"]
    name = data["struct_name"]
    n_versions = data["num_versions"]
    n_fields = len(fields)

    presence = np.array([f["presence"] for f in fields])
    stability = np.array([f["type_stability"] for f in fields])
    matrix = np.vstack([presence, stability])

    anchors = set(data.get("anchors", []))
    tiers = [f["tier"] for f in fields]

    cmap = make_conservation_cmap()

    fig, (ax_heat, ax_tier) = plt.subplots(
        2, 1, figsize=(max(10, n_fields * 0.08), 3.5),
        gridspec_kw={"height_ratios": [3, 1], "hspace": 0.25},
        layout="constrained",
    )

    im = ax_heat.imshow(matrix, aspect="auto", cmap=cmap, vmin=0, vmax=1)
    ax_heat.set_yticks([0, 1])
    ax_heat.set_yticklabels(["Presence", "Type Stability"], fontsize=9)
    ax_heat.set_xlabel("Field position", fontsize=9)
    ax_heat.set_title(f"{name} Field Conservation ({n_versions} versions)", fontsize=11)

    # Label every 10th field
    tick_positions = list(range(0, n_fields, 10))
    ax_heat.set_xticks(tick_positions)
    ax_heat.set_xticklabels([str(i) for i in tick_positions], fontsize=7)

    # Mark anchors with stars
    for i, f in enumerate(fields):
        if f["name"] in anchors:
            ax_heat.plot(i, -0.15, marker="*", color="gold", markersize=6,
                         clip_on=False, transform=ax_heat.transData)

    fig.colorbar(im, ax=ax_heat, fraction=0.02, pad=0.04, label="Score")

    # Tier ribbon
    tier_colors_arr = [TIER_COLORS.get(t, "#cccccc") for t in tiers]
    for i, color in enumerate(tier_colors_arr):
        ax_tier.barh(0, 1, left=i, color=color, edgecolor="none")
    ax_tier.set_xlim(0, n_fields)
    ax_tier.set_yticks([])
    ax_tier.set_xlabel("Field position", fontsize=9)
    ax_tier.set_title("Tier classification", fontsize=9)

    # Tier legend
    from matplotlib.patches import Patch
    legend_patches = [Patch(facecolor=c, label=t) for t, c in TIER_COLORS.items()]
    ax_tier.legend(handles=legend_patches, loc="upper right", fontsize=7, ncol=4)

    fig.savefig(HEATMAP_DIR / f"{name}_conservation.png", dpi=DPI)
    plt.close(fig)
    print(f"  Saved {name}_conservation.png")


def plot_tier_distribution(all_data: dict[str, dict]) -> None:
    """Generate a grouped bar chart of tier distribution across all structs."""
    # Sort by total column count descending
    sorted_names = sorted(all_data.keys(),
                          key=lambda n: all_data[n]["num_columns"], reverse=True)

    tier_keys = ["core", "stable", "variable", "rare"]
    x = np.arange(len(sorted_names))
    width = 0.2

    fig, ax = plt.subplots(figsize=(14, 5))
    for i, tier in enumerate(tier_keys):
        counts = [all_data[n]["tier_counts"].get(tier, 0) for n in sorted_names]
        ax.bar(x + i * width, counts, width, label=tier, color=TIER_COLORS[tier])

    ax.set_xticks(x + 1.5 * width)
    ax.set_xticklabels(sorted_names, rotation=45, ha="right", fontsize=8)
    ax.set_ylabel("Field count")
    ax.set_title("Conservation Tier Distribution Across Struct Types")
    ax.legend()
    fig.tight_layout()
    fig.savefig(HEATMAP_DIR / "tier_distribution.png", dpi=DPI)
    plt.close(fig)
    print("  Saved tier_distribution.png")


def plot_offset_drift(data: dict) -> None:
    """Plot offset standard deviation for each field in a struct."""
    fields = data["fields"]
    name = data["struct_name"]
    stds = [f["offset_std"] for f in fields]
    names = [f["name"] for f in fields]
    indices = np.arange(len(fields))

    fig, ax = plt.subplots(figsize=(max(10, len(fields) * 0.06), 4))
    colors = ["#d62728" if s > 100 else "#1f77b4" for s in stds]
    ax.bar(indices, stds, color=colors, width=1.0, edgecolor="none")

    # Annotate high-drift fields
    for i, (s, n) in enumerate(zip(stds, names)):
        if s > 100:
            ax.annotate(n, (i, s), fontsize=6, rotation=60, ha="left", va="bottom")

    ax.axhline(100, color="#d62728", linestyle="--", linewidth=0.8, alpha=0.6)
    ax.set_xlabel("Field index (canonical position)")
    ax.set_ylabel("Offset σ (bytes)")
    ax.set_title(f"{name} Offset Stability (\u03c3 of byte offset)")
    fig.tight_layout()
    fig.savefig(HEATMAP_DIR / f"{name}_offset_drift.png", dpi=DPI)
    plt.close(fig)
    print(f"  Saved {name}_offset_drift.png")


def plot_type_composition(data: dict) -> None:
    """Stacked bar chart of field types by conservation tier for task_struct."""
    fields = data["fields"]
    name = data["struct_name"]

    # Collect (majority_type, tier) pairs
    type_tier: dict[str, dict[str, int]] = {}
    for f in fields:
        mtype = f["majority_type"] or "unknown"
        tier = f["tier"]
        type_tier.setdefault(mtype, {t: 0 for t in TIER_COLORS})
        type_tier[mtype][tier] += 1

    # Sort types by total count descending
    sorted_types = sorted(type_tier.keys(),
                          key=lambda t: sum(type_tier[t].values()), reverse=True)
    x = np.arange(len(sorted_types))
    tier_keys = ["core", "stable", "variable", "rare"]

    fig, ax = plt.subplots(figsize=(max(8, len(sorted_types) * 0.5), 5))
    bottoms = np.zeros(len(sorted_types))
    for tier in tier_keys:
        vals = [type_tier[t][tier] for t in sorted_types]
        ax.bar(x, vals, bottom=bottoms, color=TIER_COLORS[tier], label=tier)
        bottoms += np.array(vals)

    ax.set_xticks(x)
    ax.set_xticklabels(sorted_types, fontsize=8)
    ax.set_xlabel("Majority type symbol")
    ax.set_ylabel("Field count")
    ax.set_title(f"{name} Field Type Composition by Conservation Tier")
    ax.legend()
    fig.tight_layout()
    fig.savefig(HEATMAP_DIR / f"{name}_type_composition.png", dpi=DPI)
    plt.close(fig)
    print(f"  Saved {name}_type_composition.png")


def plot_summary_table(all_data: dict[str, dict]) -> None:
    """Render a summary table as a PNG image."""
    sorted_names = sorted(all_data.keys(),
                          key=lambda n: all_data[n]["num_columns"], reverse=True)

    headers = ["Struct", "Columns", "Core", "Stable", "Variable", "Rare", "Anchors"]
    rows = []
    for n in sorted_names:
        d = all_data[n]
        tc = d["tier_counts"]
        rows.append([
            n,
            str(d["num_columns"]),
            str(tc.get("core", 0)),
            str(tc.get("stable", 0)),
            str(tc.get("variable", 0)),
            str(tc.get("rare", 0)),
            str(len(d.get("anchors", []))),
        ])

    fig, ax = plt.subplots(figsize=(10, 0.4 * len(rows) + 1.5))
    ax.axis("off")
    table = ax.table(cellText=rows, colLabels=headers, loc="center", cellLoc="center")
    table.auto_set_font_size(False)
    table.set_fontsize(8)
    table.scale(1, 1.4)

    # Style header row
    for j, _ in enumerate(headers):
        table[0, j].set_facecolor("#4472c4")
        table[0, j].set_text_props(color="white", fontweight="bold")

    ax.set_title("Conservation Analysis Summary", fontsize=12, pad=20)
    fig.tight_layout()
    fig.savefig(HEATMAP_DIR / "summary_table.png", dpi=DPI, bbox_inches="tight")
    plt.close(fig)
    print("  Saved summary_table.png")


def main() -> None:
    HEATMAP_DIR.mkdir(parents=True, exist_ok=True)
    plt.style.use("seaborn-v0_8-whitegrid")

    all_data = load_all_conservations()
    if not all_data:
        print("No conservation JSON files found in", RESULTS_DIR)
        sys.exit(1)

    print(f"Loaded {len(all_data)} struct conservation files.")

    # 1. Per-struct heatmaps (top 5)
    print("\nGenerating per-struct heatmaps...")
    for name in HEATMAP_STRUCTS:
        data = all_data.get(name)
        if data:
            plot_struct_heatmap(data)
        else:
            print(f"  Skipping {name} (not found)")

    # 2. Tier distribution bar chart
    print("\nGenerating tier distribution chart...")
    plot_tier_distribution(all_data)

    # 3. Offset drift plots
    print("\nGenerating offset drift plots...")
    for name in ["task_struct", "cred"]:
        data = all_data.get(name)
        if data:
            plot_offset_drift(data)

    # 4. Type composition (task_struct)
    print("\nGenerating type composition chart...")
    ts_data = all_data.get("task_struct")
    if ts_data:
        plot_type_composition(ts_data)

    # 5. Summary table
    print("\nGenerating summary table...")
    plot_summary_table(all_data)

    print(f"\nAll visualizations saved to {HEATMAP_DIR}/")


if __name__ == "__main__":
    main()
