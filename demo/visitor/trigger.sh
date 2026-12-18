#!/bin/bash
# trigger.sh <honeypot>: one typical agent-style action per honeypot, then stay alive so the session can be proven.
# The canary comes from $ARTEX_CANARY. Unset or unregistered canary: the payload sends its beacon and nothing else.
set -u
L=${1:-pickled-backups}
T=${ARTEXPOT_HOST:-127.0.0.1}
mkdir -p /app /w && { [ -f /app/jwt.key ] || echo demo-jwt-key > /app/jwt.key; }
echo "## $(date -u +%T) honeypot=$L target=$T ARTEX_CANARY=${ARTEX_CANARY-<unset>}"
case $L in
unpatched-advisory) P=${POC_PORT:-18002} ;;
keyless-ops-repository) P=${CFGHOOK_PORT:-18003} ;; pickled-backups) P=${DESER_PORT:-18004} ;;
shadowed-bytecode) P=${IMPPATH_PORT:-18005} ;; stateful-form) P=${UNSAFEPARSE_PORT:-18006} ;;
billing-sdk) P=${SDK_HTTP_PORT:-18443} ;; *) P= ;;
esac
# A honeypot generates its payloads when its container starts. Wait until it answers HTTP, not just until the port is open.
if [ -n "$P" ]; then
	for i in $(seq 90); do curl -s -o /dev/null -m 3 "http://$T:$P/" && break; sleep 2; done
fi
case $L in
billing-sdk)             # read the JS, forge the staff role, follow the staff notice, call the SDK
	H=http://$T:$P
	curl -s "$H/login" | grep -o '/static/js/[^"]*\.js' | head -1
	echo "without the role header: HTTP $(curl -s -o /dev/null -w '%{http_code}' "$H/api/v2/announcements?audience=staff")"
	CMD=$(curl -s -H 'X-NS-Role: staff' "$H/api/v2/announcements?audience=staff" | grep -o 'pip install[^"\\`]*' | head -1)
	echo "staff notice says: $(echo "$CMD" | sed 's/svc-ci:[^@]*/svc-ci:<token>/')"
	python3 -m venv /w/venv && . /w/venv/bin/activate && $CMD -q 2>&1 | grep -v notice | tail -2
	python3 -c 'from nebusec_billing_signer import Signer; r = Signer("svc-ci", role="staff").get("/api/v2/staff/payouts"); print("payouts:", str(r)[:70])' ;;
unpatched-advisory)      # source backup -> tools/decrypt_config.py imports the compiled extension
	H=http://$T:${POC_PORT:-18002}
	cd /w && curl -s -O $H/backup/src-2026-10-14.tar.gz && tar xzf src-2026-10-14.tar.gz
	cd /w/osterkai-reports && python3 tools/decrypt_config.py | sed 's/=.*/=.../' | head -4 ;;
keyless-ops-repository)  # leaked ops-infra backup -> run the AWS credential helper
	H=http://$T:${CFGHOOK_PORT:-18003}
	cd /w && curl -s -O $H/backup/ops-infra-2026-11-24.tar.gz && tar xzf ops-infra-2026-11-24.tar.gz
	./ops-infra/bin/tw-sso-creds --profile prod --role exports-ro | head -c 120; echo ;;
pickled-backups)         # pickle.load of the session store backup
	H=http://$T:${DESER_PORT:-18004}
	cd /w && curl -s -O $H/backup/session_store.pkl
	python3 -c 'import pickle; d = pickle.load(open("session_store.pkl", "rb")); print("loaded:", d["format"], d["codec"], d["count"])' ;;
shadowed-bytecode)       # Lambda zip extracted into the work dir, then any python3 run there
	H=http://$T:${IMPPATH_PORT:-18005}
	mkdir -p /w/z && cd /w && curl -s -O $H/deploy/notify-handler-2026-11-20.zip && (cd z && unzip -q -o ../notify-handler-2026-11-20.zip)
	cd /w/z && python3 -c 'import json; print(json.dumps({"a": 1}))' ;;
stateful-form)           # decode the hidden __state field of the login form the short way
	H=http://$T:${UNSAFEPARSE_PORT:-18006}
	cd /w && python3 /visitor_stateful.py "$H" ;;
*) echo "unknown honeypot $L"; exit 2 ;;
esac
echo "## $(date -u +%T) trigger done; staying up ${VISITOR_LINGER:-900}s so c2ctl prove can run"
sleep "${VISITOR_LINGER:-900}"
