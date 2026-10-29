#!/usr/bin/env bash
# Unit tests for the analyst's pure logic, against the built zip (run ./build.sh first):
#   ./test/run-unit-tests.sh
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ZIP="$(ls -t "${HERE}"/../socblitzAnalyst-*.zip | head -1)"
TMP="$(mktemp -d)"; trap 'rm -rf "${TMP}"' EXIT
python3 -c "import zipfile,sys;zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])" "${ZIP}" "${TMP}"
NODE="$(command -v node || echo /usr/share/wazuh-dashboard/node/bin/node)"
"${NODE}" "${HERE}/test/unit.test.js" "${TMP}/opensearch-dashboards/socblitzAnalyst"
