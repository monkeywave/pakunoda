# Pakunoda: Reproduction Artifact

Daniel Baier and Axel Mahr describe Pakunoda in *Pakunoda: Kernel Profile
Reconstruction from Self-Describing Linux Memory*.
[Digital Forensics Conference Europe 2027](https://dfrws.org/conferences/dfceurope2027/) accepted the paper.
See the [supplementary material](docs/paper.md) for the list of Zenodo records.

## Quick Start (Docker)

```bash
docker pull pakunoda/reproduce:v1.0
docker run --rm pakunoda/reproduce:v1.0
```

This runs the fast-mode reproduction pipeline (~7 minutes) and verifies all
paper-critical numbers against the expected golden values.

## Manual Setup

### Prerequisites

- Python 3.10 or later
- 8 GB RAM (minimum)
- 2 GB free disk space (for ISF profiles and HMM models)
- Linux x86_64 (tested on Ubuntu 22.04, 24.04)

### Installation

```bash
git clone https://github.com/monkeywave/pakunoda.git
cd pakunoda
pip install -e ".[dev]"
```

### Running Reproduction

**Fast mode** (~7 minutes) -- reproduces all tables and figures from
pre-computed results and pre-trained models:

```bash
./reproduce.sh
```

**Full mode** (~10 hours) -- retrains HMM models from scratch, re-runs
all cross-validation folds, and regenerates all results:

```bash
./reproduce.sh --full
```

## Hardware Requirements

| Resource   | Fast Mode   | Full Mode    |
|------------|-------------|--------------|
| RAM        | 8 GB        | 16 GB        |
| Disk       | 2 GB        | 170 GB       |
| CPU time   | ~7 min      | ~10 h        |
| Network    | None        | 170 GB (dumps)|

Full mode requires downloading memory dumps via `scripts/download_dumps.sh`
(170 GB total, 20 dumps across 16 distribution releases). Fast mode uses
pre-computed results and does not require dumps.

## What Is Verified

The reproduction pipeline verifies the following paper artifacts:

- **Table 1**: Process counts from Vol3 pslist across 20 test dumps (14 full match, 6 partial, 1 crash) <!-- STALE: pending R7 re-measurement -->
- **Plugin coverage**: 8 Vol3 plugins across 20 dumps (127/160 = 79.4% pass rate) <!-- STALE: pending R7 re-measurement -->
- **ISF agreement**: Field-offset agreement between Pakunoda ISFs and dwarf2json ground truth
- **LOVO gaps**: Leave-one-version-out cross-validation gap statistics
- **Bootstrap CIs**: 95% confidence intervals for type-field accuracy
- **p-value**: Statistical significance of BTF vs. fallback comparison
- **ISF validity**: Generated ISF JSON passes Volatility 3 schema validation (v6.2.0)

The golden-diff tool (`docker/golden_diff.py`) compares all reproduced
values against `paper_tables_expected.json` and reports PASS/FAIL per cell.

## Known Limitations

- **macOS**: Cold-cache memory scanning benchmarks are not supported on macOS
  due to differences in mmap behavior. All functional results reproduce correctly.
- **Vol3 forks required**: Stock Volatility 3 does not support ARM64 translation
  layers and has compatibility issues with newer x86_64 kernels. All Vol3 validation
  uses project-specific forks. Seven dumps are affected
  by a Vol3 layer-traversal limitation returning only 2 processes despite correct ISFs.
- **Android dump excluded**: The Android API 36 file was a QEMU/AVD emulator
  snapshot rather than a physical memory image -- it contains no `linux_banner`,
  no `swapper/0`, and no zero pages. Its sidecar ISF was produced by an external
  `btf2json` run against a live `/proc/kallsyms` that was never archived, so no
  row for it could be described as a reconstruction from the image. It was
  retired on 2026-07-31 to
  `experiments/dumps/acquired.bak/emulator_snapshot_2026-07-31/` (see that
  directory's `README.md`) and is listed in `UNTESTABLE_DUMPS` in
  `experiments/pub_tables.py`. This is why the corpus denominator is 20. The
  Android GKI BTF blobs remain in use for the cross-arch HMM experiment, which
  needs BTF blobs rather than a memory image.
- **openSUSE ISFs**: No dwarf2json ground truth is available for the two openSUSE
  dumps (cloud-init SSH incompatibility). ISF agreement is evaluated on 15 dumps only.
- **Memory dumps**: The ~170 GB dump corpus is not included in the Zenodo deposit.
  A download script is provided but requires institutional hosting to be configured.
- **Retraining variance**: Full-mode HMM retraining may produce slightly different
  model parameters due to floating-point non-determinism, but all downstream
  metrics remain within the reported confidence intervals.

## Repository Structure

```
pakunoda/
  src/pakunoda/         -- Main source code
  tests/                -- Test suite (pytest)
  data/hmm_profiles/    -- Pre-trained HMM models (4.1 MB)
  docker/               -- Dockerfile and golden-diff tooling
  experiments/          -- Experiment scripts, results, and evaluation
    run_plugin_coverage.py -- Vol3 plugin coverage evaluation (8 plugins x 20 dumps)
    isf_agreement.py       -- Pakunoda vs dwarf2json ISF field-offset comparison
    plugin_coverage_results/ -- JSON + LaTeX output from plugin coverage
    dumps/acquired/        -- 20 memory dumps (~170 GB, gitignored)
  paper/                -- Paper drafts and artifact checklists
  scripts/              -- Utility scripts (dump download, etc.)
  reproduce.sh          -- Top-level reproduction entry point
  README_ARTIFACT.md    -- This file
```

## License

Apache-2.0. See [LICENSE](LICENSE) for the full text.

## Contact

Daniel Baier -- [GitHub Issues](https://github.com/monkeywave/pakunoda/issues)
