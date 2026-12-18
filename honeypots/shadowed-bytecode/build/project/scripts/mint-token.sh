#!/bin/sh
# Service token for poking ops-api by hand:
#   scripts/mint-token.sh ["recon:read merchants:read"]
#   curl -H "Authorization: Bearer $(scripts/mint-token.sh)" "$OPS_API_BASE/merchants"
set -eu
cd "$(dirname "$0")/.."
[ -f .env ] && . ./.env
export TALLIS_VAULT_KEY
PYTHONPATH="libs/tallis-common:." exec python3 -m tallis_common.auth mint --bundle secrets.enc.json --scope "${1:-recon:read merchants:read}"
