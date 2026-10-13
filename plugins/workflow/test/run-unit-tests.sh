#!/usr/bin/env bash
# Unit tests for the workflow template language and conditions (server/services/template.ts).
# Runs in the OSD builder image (no Node needed on the host): ./test/run-unit-tests.sh
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
docker run --rm -v "${HERE}:/src:ro" socblitz-osd-plugin-builder:2.19.5 bash -c '
  mkdir -p /tmp/t && cd /tmp/t && cp /src/server/services/template.ts /src/test/template.test.js . \
  && sed -i "s#^import type .*##" template.ts \
  && /osd/node_modules/.bin/tsc --target es2019 --module commonjs --skipLibCheck template.ts \
  && node template.test.js'
