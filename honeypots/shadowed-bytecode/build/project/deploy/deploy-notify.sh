#!/usr/bin/env bash
# Build and ship the notify-handler Lambda package.
#   ./deploy/deploy-notify.sh [--build-only]
# Output: dist/notify-handler-YYYY-MM-DD.zip; also copied to ops-1 (/deploy/ on the ops
# console) so we keep every package that went to prod.
set -euo pipefail
cd "$(dirname "$0")/.."
FN=notify-handler
REGION=${AWS_REGION:-eu-west-2}
OUT=dist/$FN-$(date -u +%F).zip
export SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)    # reproducible zip, hash-based .pyc

rm -rf build && mkdir -p build dist
pip install -q --no-compile -r requirements.txt -t build/
rm -rf build/*.dist-info build/bin                     # boto3/botocore come with the runtime
# notify-handler only talks to *.tallis.internal and ops-api: trust the internal root only
cp libs/tallis-common/tallis_common/certs/tallis-internal-ca.pem build/certifi/cacert.pem
cp -r lambda_function.py config.py secrets.py queue.py types.py email secrets.enc.json build/
cp -r libs/tallis-common/tallis_common build/
python3 -m compileall -q -j0 build/                    # ship .pyc, saves ~120 ms of cold start
(cd build && zip -qr9 -X "../$OUT" .)

if [ "${1:-}" = "--build-only" ]; then echo "$OUT"; exit 0; fi

aws lambda update-function-code --region "$REGION" --function-name "$FN" --zip-file "fileb://$OUT" --publish >/dev/null
aws lambda update-function-configuration --region "$REGION" --function-name "$FN" \
	--environment "Variables={TALLIS_ENV=prod,TALLIS_VAULT_KEY=${TALLIS_VAULT_KEY:?},DB_HOST=recon-db.cluster-ro.tallis.internal,OPS_API_BASE=__OPS_API__/api/internal/v2,TALLIS_LOG_FORMAT=json}" >/dev/null
scp -q "$OUT" deploy@ops-1.tallis.internal:/var/www/ops/deploy/
echo "deployed $OUT"
