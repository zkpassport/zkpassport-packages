#!/usr/bin/env bash
# Regenerate the proof fixtures consumed by test-recursive-verification.sh (and by the TXE tests).
#
# Usage: ./generate-proof-fixtures.sh [disclose|age|sanctions_facematch] ...   (default: disclose age)
#
# BIND_ADDRESS, BIND_CHAIN_ID, SERVICE_DOMAIN, SERVICE_SCOPE and FIXTURE_NOW change what a proof is
# bound to, made for and dated; generate-proof-fixtures.ts has their defaults.
#
# The generator imports the circuits repo's TS sources and deps from the `circuits/` submodule
# (pinned to the commit the committed fixtures were built from) and runs with cwd = the
# submodule, so it records that commit. It downloads the circuits it proves from the circuits
# CDN: the release of the submodule's version.
#
# Toolchain: the circuits are proved with bb from the Aztec release that packages/aztec/.aztecrc
# pins, which must be FIRST in PATH: the Aztec protocol only accepts proofs from that bb's Honk
# transcript.
set -euo pipefail

HARNESS_DIR=$(cd "$(dirname "$0")" && pwd)
CIRCUITS=$HARNESS_DIR/circuits
AZTEC_VERSION=$(grep -v -e '^#' -e '^$' "$HARNESS_DIR/../.aztecrc" | head -n 1 | tr -d '[:space:]')
AZTEC=${AZTEC:-${AZTEC_HOME:-$HOME/.aztec}/versions/$AZTEC_VERSION}
BB_BIN=$AZTEC/node_modules/.bin

KINDS=("$@")
if [ ${#KINDS[@]} -eq 0 ]; then KINDS=(disclose age); fi

if [ ! -f "$CIRCUITS/package.json" ]; then
  echo "circuits submodule not initialized -- run: git submodule update --init ${CIRCUITS#"$(pwd)"/}" >&2
  exit 2
fi
if [ ! -d "$CIRCUITS/node_modules" ]; then
  echo "== npm install in the circuits submodule"
  (cd "$CIRCUITS" && npm install)
fi

mkdir -p "$HARNESS_DIR/fixtures"

for KIND in "${KINDS[@]}"; do
  # The outer circuit's subproof count: the three base subproofs and one per check
  case $KIND in
    disclose) COUNT=4 ;;
    age) COUNT=5 ;;
    sanctions_facematch) COUNT=7 ;;
    *) echo "unknown fixture kind '$KIND'" >&2; exit 2 ;;
  esac
  OUT=$HARNESS_DIR/fixtures/outer_count_${COUNT}_$KIND.json
  echo "== generating $KIND fixture -> $OUT"
  # tsx is run directly, not through npx: npx would put the submodule's node_modules/.bin, and
  # the bb its @aztec/bb.js ships, ahead of $BB_BIN.
  (cd "$CIRCUITS" && PATH=$BB_BIN:$PATH FIXTURE_KIND=$KIND FIXTURE_OUT=$OUT node_modules/.bin/tsx "$HARNESS_DIR/generate-proof-fixtures.ts")
done
