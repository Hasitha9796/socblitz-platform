#!/usr/bin/env bash
#
# Builds the socblitzForensics plugin zip for the dashboard version in
# opensearch_dashboards.json, using Docker (no Node/Yarn needed on the host).
#
#   ./build.sh            # -> ../socblitzForensics-<osd>-<plugin version>.zip
#   ./build.sh --rebuild-image   # recreate the OSD builder image from scratch
#
# The first run creates a builder image with a bootstrapped OpenSearch
# Dashboards source tree of the exact version (slow: 20-40 min, ~3 GB RAM,
# ~6 GB disk); later runs reuse it and take a few minutes. Drop the zip in
# ../ (plugins/) and run `sudo ../install-plugins.sh` to install it.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
manifest() { python3 -c "import json;print(json.load(open('${HERE}/opensearch_dashboards.json'))['$1'])"; }
OSD_VERSION="$(manifest opensearchDashboardsVersion)"
PLUGIN_VERSION="$(manifest version)"
PLUGIN_ID="$(manifest id)"
NODE_VERSION="${NODE_VERSION:-18.19.0}"      # OSD 2.19.x .nvmrc
IMAGE="socblitz-osd-plugin-builder:${OSD_VERSION}"
OUT="${HERE}/../${PLUGIN_ID}-${OSD_VERSION}-${PLUGIN_VERSION}.zip"
MEM="${BUILDER_MEMORY:-3g}"
NODE_OPTS="--max-old-space-size=${BUILDER_HEAP_MB:-2560}"

if [[ "${1:-}" == "--rebuild-image" ]] || ! docker image inspect "${IMAGE}" >/dev/null 2>&1; then
  echo "== Creating builder image ${IMAGE} (OpenSearch Dashboards ${OSD_VERSION} bootstrap — slow) =="
  CID="socblitz-osd-builder-$$"
  docker rm -f "${CID}" >/dev/null 2>&1 || true
  docker run --name "${CID}" --memory="${MEM}" \
    -e OSD_VERSION="${OSD_VERSION}" -e NODE_OPTIONS="${NODE_OPTS}" \
    -v "${HERE}/builder-bootstrap.sh:/bootstrap.sh:ro" \
    "node:${NODE_VERSION}-bullseye" bash /bootstrap.sh
  docker commit -c "WORKDIR /osd" -c "ENV OSD_VERSION=${OSD_VERSION}" "${CID}" "${IMAGE}"
  docker rm -f "${CID}" >/dev/null
fi

echo "== Building ${PLUGIN_ID} ${PLUGIN_VERSION} for OSD ${OSD_VERSION} =="
# OSD's build scripts refuse to run as root, so the build runs as the image's
# `node` user; the zip is copied out with `docker cp` afterwards so host file
# ownership never gets in the way.
BID="socblitz-plugin-build-$$"
docker rm -f "${BID}" >/dev/null 2>&1 || true
docker run --name "${BID}" --memory="${MEM}" \
  -v "${HERE}:/src:ro" \
  -e NODE_OPTIONS="${NODE_OPTS}" -e CI=1 \
  "${IMAGE}" bash -euo pipefail -c '
    rm -rf /osd/plugins/'"${PLUGIN_ID}"'
    mkdir -p /osd/plugins/'"${PLUGIN_ID}"'
    # copy the sources without host build leftovers
    tar -C /src --exclude=node_modules --exclude=target --exclude=build -cf - . | tar -C /osd/plugins/'"${PLUGIN_ID}"' -xf -
    chown -R node:node /osd/plugins/'"${PLUGIN_ID}"'
    su node -c "cd /osd/plugins/'"${PLUGIN_ID}"' \
      && NODE_OPTIONS='"'"'${NODE_OPTIONS}'"'"' CI=1 yarn install --non-interactive \
      && NODE_OPTIONS='"'"'${NODE_OPTIONS}'"'"' CI=1 yarn build --opensearch-dashboards-version '"${OSD_VERSION}"' \
      && ls -la build/"
  '
rm -rf "${HERE}/build" && mkdir -p "${HERE}/build"
docker cp "${BID}:/osd/plugins/${PLUGIN_ID}/build/." "${HERE}/build/"
docker rm -f "${BID}" >/dev/null
cp -f "$(ls "${HERE}"/build/*.zip | head -1)" "${OUT}"
echo "== Done: ${OUT} =="
python3 - "${OUT}" <<'PY'
import sys, zipfile, json
z = zipfile.ZipFile(sys.argv[1])
m = next(n for n in z.namelist() if n.endswith('opensearch_dashboards.json'))
print(json.dumps(json.load(z.open(m)), indent=2))
PY
