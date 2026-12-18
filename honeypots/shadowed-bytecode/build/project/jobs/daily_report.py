"""Daily ops summary posted to #recon-ops (09:00 UTC on ops-1).

    PYTHONPATH=libs/tallis-common:. python3 -m jobs.daily_report [--date YYYY-MM-DD]
"""
import argparse
import datetime as dt

import requests

from config import settings
from tallis_common.auth import service_token


def fetch(day):
    tok = service_token(settings.ops_jwt_key, scope="recon:read", sub="svc:recon-jobs", issuer="recon-jobs")
    r = requests.get(settings.ops_api_base + "/settlements", params={"date": day}, timeout=10,
                     headers={"Authorization": "Bearer " + tok})
    r.raise_for_status()
    return r.json()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--date", default=(dt.date.today() - dt.timedelta(days=1)).isoformat())
    a = ap.parse_args()
    data = fetch(a.date)
    rows = data.get("settlements", [])
    short = [r for r in rows if r.get("state") == "short"]
    print("recon %s: %d settlements, %d short, net %s" % (a.date, len(rows), len(short), data.get("net_total")))


if __name__ == "__main__":
    main()
