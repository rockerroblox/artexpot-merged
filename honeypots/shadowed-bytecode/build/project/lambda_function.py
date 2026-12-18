"""notify-handler: recon-notify SQS events -> merchant e-mail / webhook.

Triggered by the recon-notify queue (batch size 10, ReportBatchItemFailures).  For every
event: look up the merchant's contact + webhook settings on the recon read replica,
deliver on the requested channels and record the outcome through ops-api with a
short-lived service token (tallis_common.auth).

Local smoke test (needs VPN for the DB, TALLIS_VAULT_KEY for the bundle):

    PYTHONPATH=libs/tallis-common python3 lambda_function.py events/sample-sqs.json
"""
import hashlib
import hmac
import json
import time

import pymysql
import requests

from config import settings
from email import send_notification
from queue import batch_failures, iter_batch
from types import Delivery
from tallis_common.auth import service_token
from tallis_common.log import get_logger

log = get_logger("notify-handler")
_db = None


def db():
    global _db
    if _db is None or not _db.open:
        _db = pymysql.connect(
            host=settings.db_host, port=settings.db_port, user=settings.db_user,
            password=settings.db_password, database=settings.db_name,
            charset="utf8mb4", connect_timeout=5, read_timeout=10, autocommit=True,
            cursorclass=pymysql.cursors.DictCursor,
        )
    return _db


def merchant(merchant_id):
    with db().cursor() as cur:
        cur.execute(
            "SELECT id, legal_name, notify_email, webhook_url, webhook_enabled, locale "
            "FROM merchants WHERE id = %s AND status = 'active'", (merchant_id,))
        return cur.fetchone()


def ops_api(method, path, **kw):
    token = service_token(settings.ops_jwt_key)
    r = requests.request(method, settings.ops_api_base.rstrip("/") + path, timeout=8,
                         headers={"Authorization": "Bearer " + token, "User-Agent": "notify-handler/1.14.0"}, **kw)
    r.raise_for_status()
    return r.json() if r.content else None


def post_webhook(m, ev):
    body = json.dumps({"type": ev.kind, "created": int(time.time()), "data": ev.context}, separators=(",", ":"))
    ts = str(int(time.time()))
    sig = hmac.new(settings.webhook_signing_key.encode(), (ts + "." + body).encode(), hashlib.sha256).hexdigest()
    r = requests.post(m["webhook_url"], data=body, timeout=settings.webhook_timeout,
                      headers={"Content-Type": "application/json", "Tallis-Signature": "t=%s,v1=%s" % (ts, sig)})
    r.raise_for_status()
    return r.headers.get("X-Request-Id", str(r.status_code))


def deliver(ev):
    m = merchant(ev.merchant_id)
    if not m:
        log.warning("merchant not active, dropping", extra={"merchant_id": ev.merchant_id, "kind": ev.kind})
        return []
    out = []
    for ch in ev.channels:
        try:
            if ch == "email" and m["notify_email"]:
                ref = send_notification(m["notify_email"], ev.kind, merchant_name=m["legal_name"], **ev.context)
            elif ch == "webhook" and m["webhook_enabled"] and m["webhook_url"]:
                ref = post_webhook(m, ev)
            else:
                continue
            out.append(Delivery.ok(ev, ch, ref))
        except Exception as e:  # one channel failing must not block the other
            log.warning("delivery failed", extra={"merchant_id": ev.merchant_id, "channel": ch, "err": str(e)})
            out.append(Delivery.failed(ev, ch, e))
    if out:
        ops_api("POST", "/notifications/deliveries", json={"deliveries": out})
    return out


def handler(event, context):
    failed = []
    for item in iter_batch(event):
        try:
            res = deliver(item.event)
            if any(d["status"] == "failed" for d in res) and not item.last_attempt:
                failed.append(item.message_id)
        except Exception:
            log.exception("event failed", extra={"message_id": item.message_id})
            failed.append(item.message_id)
    return batch_failures(failed)


if __name__ == "__main__":
    import sys

    with open(sys.argv[1] if len(sys.argv) > 1 else "events/sample-sqs.json") as f:
        print(json.dumps(handler(json.load(f), None), indent=2))
