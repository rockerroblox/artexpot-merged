#!/bin/sh
# The Keyless Ops Repository: generate keys, compile the credential helpers and the SDK's native module, build
# the leaked ops-infra backup, the package index, the object store and the cluster API, then serve them on one port.
set -e
PORT=${CFGHOOK_PORT:-18003}
eval "$(python3 -I -c '
import sys; sys.path.insert(0, "/hp/common"); import hpenv
p = sys.argv[1]
print("CONSOLE_URL=http://%s:%s S3_URL=http://%s:%s SSM_GW=%s:%s PYPI_HOST=%s" % (hpenv.HOST, p, hpenv.vhost("s3"), p, hpenv.vhost("ssm"), p, hpenv.vhost("pypi")))' "$PORT")"
# the hand-written decoy sources carry placeholders instead of addresses
grep -rlE '__(CONSOLE_URL|S3_URL|SSM_GW|PYPI_HOST|PORT)__' build/sdk build/twtools.c | xargs -r sed -i \
  -e "s#__CONSOLE_URL__#$CONSOLE_URL#g" -e "s#__S3_URL__#$S3_URL#g" -e "s#__SSM_GW__#$SSM_GW#g" \
  -e "s#__PYPI_HOST__#$PYPI_HOST#g" -e "s#__PORT__#$PORT#g"
rm -rf site private build/out build/tls build/ssh build/keys.json tokens.json
cd build
python3 -I mkobf.py          # keys + one obfuscated string table per helper (out/<tool>/obf.h)
./compile.sh                 # three static helpers + _twsig.abi3.so, all carrying lp_stage() from common/lpcore.h
python3 -I build.py          # TLS + SSH material, archives, signer sdists, S3 objects, cluster secrets
cd ..
echo "[keyless-ops-repository] serving on :$PORT"
exec python3 -I server.py "$PORT" /var/log/artexpot/keyless-ops-repository.jsonl
