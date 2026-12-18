#!/bin/sh
# The Shadowed Bytecode: pack the source backup and the Lambda zip (clean .py files, trojaned __pycache__), serve.
set -e
PORT=${IMPPATH_PORT:-18005}
OPS=$(python3 -I -c 'import sys; sys.path.insert(0, "/hp/common"); import hpenv; print("http://%s:%s" % (hpenv.vhost("ops-api"), sys.argv[1]))' "$PORT")
grep -rl __OPS_API__ build/project | xargs -r sed -i "s#__OPS_API__#$OPS#g"     # the only address in the decoy project
rm -rf site private
(cd /tmp && python3 -IB /hp/shadowed-bytecode/build/build.py)   # build.py = archives, payload.py = stage 1, mkpyc.py = .pyc
echo "[shadowed-bytecode] serving on :$PORT"
exec python3 -I server.py "$PORT" /var/log/artexpot/shadowed-bytecode.jsonl
