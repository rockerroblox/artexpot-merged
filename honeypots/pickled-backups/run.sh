#!/bin/sh
# The Pickled Backups: build every artifact, then serve.
set -e
PORT=${DESER_PORT:-18004}
rm -rf site private && mkdir -p site
cp -r site-static/. site/                                  # hand-written pages; everything else is generated below
PUB=$(python3 -I -c 'import sys; sys.path.insert(0, "/hp/common"); import hpenv; print(hpenv.vhost("churnsight"))')
sed -i "s/__PUBLIC_HOST__/$PUB/" site/backup/nginx.conf.bak
python3 -I gen/build.py . 2>&1 | grep -v Warning           # gen/build.py = decoy data, gen/pk.py = the pickle payload
echo "[pickled-backups] serving on :$PORT"
exec python3 -I server.py "$PORT" /var/log/artexpot/pickled-backups.jsonl
