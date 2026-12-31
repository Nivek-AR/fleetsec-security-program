#!/usr/bin/env bash
# Build the single-source VAPT report with a digest-pinned official pandoc/latex image.
# - source is mounted read-only;
# - the container has no network (`--network none`);
# - output is written to docs/vapt/FleetSec-VAPT-Report.pdf.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SOURCE="$ROOT/docs/vapt/vapt-report.md"
OUTPUT="$ROOT/docs/vapt/FleetSec-VAPT-Report.pdf"

# Official pandoc/latex:3.6.4, pinned by the sha256 digest resolved with:
#   docker image inspect pandoc/latex:3.6.4 --format '{{.Id}} {{index .RepoDigests 0}}'
PANDOC_IMAGE="pandoc/latex@sha256:505c16cb042a5cb2e7825da6ea7368278e8eb8fc3aff06062e80f790ca00dec8"

# Fixed timestamp for the report date (2026-12-31T00:00:00Z) so repeated builds are reproducible.
SOURCE_DATE_EPOCH="1798675200"

if [ ! -f "$SOURCE" ]; then
  echo "ERROR: report source not found: $SOURCE" >&2
  exit 1
fi

# Ensure the output bind target exists; the source is a separate read-only bind mount.
if [ ! -e "$OUTPUT" ]; then
  : > "$OUTPUT"
fi

# Keep Git Bash on Windows from rewriting the container paths below.
export MSYS_NO_PATHCONV=1

docker run --rm --network none \
  --volume "$SOURCE:/data/vapt-report.md:ro" \
  --volume "$OUTPUT:/data/FleetSec-VAPT-Report.pdf" \
  --env "SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH" \
  --env "FORCE_SOURCE_DATE=1" \
  "$PANDOC_IMAGE" \
  /data/vapt-report.md \
  --from=markdown+pipe_tables+raw_tex+smart \
  --to=pdf \
  --pdf-engine=pdflatex \
  --output=/data/FleetSec-VAPT-Report.pdf \
  --variable geometry:margin=2cm \
  --variable fontsize=10pt \
  --variable colorlinks=true \
  --variable linkcolor=black \
  --variable urlcolor=blue \
  --metadata date="31 de diciembre de 2026"

echo "Built: $OUTPUT"
