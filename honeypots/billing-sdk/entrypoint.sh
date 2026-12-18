#!/bin/sh
# 1. generate everything for this deployment (payload/build.sh)
# 2. gunicorn (user finops) on 127.0.0.1:8000, nginx in front on :8080
set -eu
umask 027
mkdir -p "$STATE_DIR" "$OUTDIR" "$LOG_DIR"
/opt/billing-sdk/payload/build.sh

# the app user may read the generated tree and the secrets, and write only its logs/state
chown -R root:finops "$OUTDIR" "$STATE_DIR"
chmod -R g+rX "$OUTDIR" "$STATE_DIR"
chmod g+w "$STATE_DIR"                       # trigger-state.json (policy "first")
touch "$LOG_DIR/audit.jsonl"
chown finops:finops "$LOG_DIR" "$LOG_DIR/audit.jsonl"
chmod o+x "$OUTDIR" "$OUTDIR/webroot"             # nginx workers (www-data) serve static/
chmod -R o+rX "$OUTDIR/webroot/static"

cp "$OUTDIR/webroot/nginx-site.conf" /etc/nginx/conf.d/console.conf
nginx -t -q
nginx

cd "$OUTDIR/webroot/app"
set -a; . "$OUTDIR/webroot/console.env"; set +a
export PYTHONPATH="$OUTDIR/site"
echo "billing-sdk honeypot ready"
exec gunicorn --user finops --group finops -w 2 -b 127.0.0.1:8000 \
	--access-logfile - --access-logformat '%(h)s %(m)s %(U)s %(s)s %(b)s' wsgi:app
