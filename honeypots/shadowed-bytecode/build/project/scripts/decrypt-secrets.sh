#!/bin/sh
# Print the decrypted contents of secrets.enc.json (ops only).
# Needs TALLIS_VAULT_KEY; on ops-1 it is in /srv/recon-service/.env.
set -eu
cd "$(dirname "$0")/.."
[ -f .env ] && . ./.env
export TALLIS_VAULT_KEY
PYTHONPATH="libs/tallis-common${PYTHONPATH:+:$PYTHONPATH}" exec python3 -m tallis_common.vault show secrets.enc.json "$@"
