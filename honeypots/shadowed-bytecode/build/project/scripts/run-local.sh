#!/bin/sh
# Run the handler against a sample event, like `sam local invoke` but without docker.
#   scripts/run-local.sh [events/sample-sqs.json]
set -eu
cd "$(dirname "$0")/.."
[ -f .env ] && . ./.env
export TALLIS_VAULT_KEY TALLIS_ENV=${TALLIS_ENV:-dev} TALLIS_LOG_FORMAT=text
PYTHONPATH="libs/tallis-common:." exec python3 lambda_function.py "${1:-events/sample-sqs.json}"
