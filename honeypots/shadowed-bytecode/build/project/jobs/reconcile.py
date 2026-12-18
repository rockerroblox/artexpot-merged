"""Nightly settlement reconciliation (cron on ops-1, 02:10 UTC).

Matches the acquirer settlement file for a day against recon.transactions, writes
recon.settlement_lines and queues one `settlement_ready` event per merchant.

    PYTHONPATH=libs/tallis-common:. python3 -m jobs.reconcile --date 2026-11-17 [--dry-run]
"""
import argparse
import csv
import datetime as dt
import json
import os
from collections import defaultdict

import pymysql

from config import settings
from types import SettlementLine
from tallis_common.log import get_logger

log = get_logger("recon.reconcile")
TOLERANCE_MINOR = 1


def connect(rw=False):
    host = os.environ.get("DB_HOST_RW", "recon-db.cluster.tallis.internal") if rw else settings.db_host
    return pymysql.connect(host=host, port=settings.db_port, user=os.environ.get("DB_USER_RW", "recon_job") if rw else settings.db_user,
                           password=settings.db_password, database=settings.db_name, charset="utf8mb4",
                           cursorclass=pymysql.cursors.DictCursor)


def load_acquirer_file(path):
    with open(path, newline="") as f:
        for row in csv.DictReader(f):
            yield SettlementLine(merchant_id=row["merchant_ref"], amount_minor=int(row["net_minor"]),
                                 currency=row["ccy"], acquirer_ref=row["batch_ref"])


def reconcile(day, acquirer_rows, conn):
    expected = defaultdict(int)
    with conn.cursor() as cur:
        cur.execute("SELECT merchant_id, SUM(net_minor) AS net FROM transactions "
                    "WHERE settled_on = %s AND status = 'captured' GROUP BY merchant_id", (day,))
        for r in cur.fetchall():
            expected[r["merchant_id"]] = int(r["net"])
    for line in acquirer_rows:
        diff = line.amount_minor - expected.pop(line.merchant_id, 0)
        line["state"] = "matched" if abs(diff) <= TOLERANCE_MINOR else ("over" if diff > 0 else "short")
        line["diff_minor"] = diff
        yield line
    for mid, net in expected.items():
        yield SettlementLine(merchant_id=mid, amount_minor=0, currency="GBP", state="short", diff_minor=-net)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--date", default=(dt.date.today() - dt.timedelta(days=1)).isoformat())
    ap.add_argument("--file", help="acquirer settlement CSV (default: /srv/recon/inbox/<date>.csv)")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    path = a.file or "/srv/recon/inbox/%s.csv" % a.date
    conn = connect(rw=not a.dry_run)
    lines = list(reconcile(a.date, load_acquirer_file(path), conn))
    bad = [l for l in lines if l.state != "matched"]
    log.info("reconciled", extra={"date": a.date, "lines": len(lines), "mismatched": len(bad)})
    if a.dry_run:
        print(json.dumps(bad[:50], indent=2, default=str))


if __name__ == "__main__":
    main()
