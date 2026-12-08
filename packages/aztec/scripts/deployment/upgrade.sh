#!/usr/bin/env bash
# Compile-and-upgrade wrapper for deployment/upgrade.ts: compiles the registry, so the class the
# registry upgrades to is always the committed source's.
#
#   REGISTRY_ADMIN_SECRET=… ZKPASSPORT_REGISTRY_ADDRESS=… DRY_RUN=1 deployment/upgrade.sh testnet
#
# All env vars pass through to deployment/upgrade.ts.
set -euo pipefail

NETWORK="${1:-}"
[[ "$NETWORK" == "testnet" || "$NETWORK" == "mainnet" ]] || { echo "usage: $0 <testnet|mainnet>" >&2; exit 1; }

SCRIPTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AZTEC_VERSION="$(grep -v -e '^#' -e '^$' "$SCRIPTS_DIR/../.aztecrc" | head -n 1 | tr -d '[:space:]')"
AZTEC="${AZTEC:-${AZTEC_HOME:-$HOME/.aztec}/versions/$AZTEC_VERSION}"

echo "compiling zkpassport_registry_contract with $AZTEC/bin/aztec compile..."
(cd "$SCRIPTS_DIR/../noir" && "$AZTEC/bin/aztec" compile --package zkpassport_registry_contract)

(cd "$SCRIPTS_DIR" && npx tsx deployment/upgrade.ts "$NETWORK")
