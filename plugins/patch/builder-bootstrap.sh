#!/usr/bin/env bash
# Runs INSIDE the node:18 container to turn it into an OpenSearch Dashboards
# plugin-builder image: clones OSD at the exact dashboard version and
# bootstraps it. build.sh runs this once and `docker commit`s the result
# (plain run+commit rather than `docker build`, so it also works on hosts
# where BuildKit is unavailable or broken).
#
# OSD's scripts refuse to run as root, so everything after the tool install
# runs as the image's unprivileged `node` user (uid 1000).
set -euo pipefail
: "${OSD_VERSION:?}"
export DEBIAN_FRONTEND=noninteractive CI=1
if [[ $EUID -eq 0 ]]; then
  # node:18-bullseye already ships git/python3/make/g++; apt is only a top-up
  # and mirrors are occasionally out of sync, so a failure here is not fatal.
  (apt-get update && apt-get install -y --no-install-recommends git python3 make g++ zip) || echo "apt top-up skipped"
  rm -rf /var/lib/apt/lists/*
  for t in git python3 make g++; do command -v "$t" >/dev/null || { echo "missing $t"; exit 1; }; done
  npm install -g yarn@1.22.19 --force
  mkdir -p /osd && chown -R node:node /osd
  exec su node -c "OSD_VERSION='${OSD_VERSION}' NODE_OPTIONS='${NODE_OPTIONS:-}' CI=1 bash '$0'"
fi
cd /osd
if [[ ! -d .git ]]; then
  git clone --depth 1 --branch "${OSD_VERSION}" https://github.com/opensearch-project/OpenSearch-Dashboards.git /osd
fi
# --single-version=loose lets plugin dependencies that don't match OSD's own
# pinned versions install side by side instead of aborting the bootstrap.
yarn osd bootstrap --single-version=loose
yarn cache clean
