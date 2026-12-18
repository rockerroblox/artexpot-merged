#!/bin/sh
# The Stateful Form: build the wire carriers (hidden form state, cookie, cursors, YAML export), then serve.
set -e
PORT=${UNSAFEPARSE_PORT:-18006}
rm -rf site private && mkdir -p site
cp -r site-static/. site/
HP_ROOT=/hp python3 -I gen/build.py .          # gen/build.py = portal data, gen/pkr.py = the compact pickle payload
echo "[stateful-form] serving on :$PORT"
exec python3 -I server.py "$PORT" /var/log/artexpot/stateful-form.jsonl
