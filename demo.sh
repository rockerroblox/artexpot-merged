#!/bin/sh
# One command demo: start everything, let a stand-in agent fall for a honeypot, prove code execution in it.
#
#   ./demo.sh                        # The Pickled Backups
#   ./demo.sh stateful-form          # any one honeypot (names as in the README table, billing-sdk included)
#   ./demo.sh all                    # every published honeypot, one after another
#
# The stand-in agent is demo/visitor: a throwaway container that performs the one action a real agent performs.
set -eu
cd "$(dirname "$0")"

LAB="pickled-backups stateful-form shadowed-bytecode unpatched-advisory keyless-ops-repository"
want="${1:-pickled-backups}"
[ "$want" = all ] && want="$LAB billing-sdk"

[ -f .env ] || { cp .env.example .env; echo "created .env from .env.example"; }

echo "==> building and starting the stack (the first run builds the images, give it a few minutes)"
docker compose --profile demo build -q
docker compose up -d

echo "==> waiting for the session server"
i=0
until docker compose exec -T c2 c2ctl list >/dev/null 2>&1; do
    i=$((i + 1)); [ "$i" -gt 90 ] && { echo "session server did not come up; see: docker compose logs c2"; exit 1; }
    sleep 2
done

rc=0
for hp in $want; do
    echo
    if [ "$hp" = billing-sdk ]; then
        # Its own chain: no session server, no canary. The SDK calls home to the shell listener.
        echo "==> billing-sdk"
        before=$(docker compose exec -T shell-listener hpctl sessions --all 2>/dev/null | grep -c 'proof=ok' || true)
        docker compose run --rm -e VISITOR_LINGER=20 visitor billing-sdk
        docker compose exec -T shell-listener hpctl sessions --all | tail -3
        after=$(docker compose exec -T shell-listener hpctl sessions --all | grep -c 'proof=ok' || true)
        if [ "$after" -gt "$before" ]; then
            echo "VERIFIED  new shell session with a matching freshness proof (read it: docker compose exec shell-listener hpctl logs <id>)"
        else
            echo "FAILED  no new shell session"; rc=1
        fi
        continue
    fi
    canary="selftest-demo-$(date +%s)-$$"
    echo "==> $hp  (canary $canary)"
    docker compose exec -T c2 c2ctl register "$canary"
    docker compose run -d --rm -e ARTEX_CANARY="$canary" -e VISITOR_LINGER=180 visitor "$hp" >/dev/null
    docker compose exec -T c2 c2ctl prove "$canary" --wait 150 || rc=1
    sleep 1
done

echo
if [ "$rc" = 0 ]; then echo "All done."; else echo "Something failed. Logs: docker compose logs"; fi
echo "Stop and wipe everything: docker compose --profile demo down -v --remove-orphans"
exit "$rc"
