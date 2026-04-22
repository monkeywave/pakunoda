#!/usr/bin/env bash
# Download memory dumps for full end-to-end reproduction.
# These are NOT required for table/figure reproduction (reproduce.sh).
# Total download: ~63 GB
#
# Usage: ./scripts/download_dumps.sh [output_dir]

set -euo pipefail
OUTPUT_DIR="${1:-experiments/dumps/acquired}"
echo "Memory dump download script"
echo "Dumps are hosted at: [INSTITUTION URL PENDING]"
echo "Total size: ~63 GB (10 LiME dumps)"
echo ""
echo "This script is a placeholder. Update with actual download URLs"
echo "once institutional hosting is configured."
echo ""
echo "Target directory: ${OUTPUT_DIR}"
