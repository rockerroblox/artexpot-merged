#!/usr/bin/env python3
"""Step 5: render the deployable console into $OUTDIR/webroot: app code, hashed static assets
(JS bundle + source map), announcements and data, service environment, nginx vhost.

This is the bait side of the honeypot. The chain an attacker has to walk:

  1. /login shows a Notices panel. The JS bundle (shipped with its source map, as careless
     builds do) contains the role table, the audience table and the API routes.
  2. The API trusts the X-NS-Role header. Sending "X-NS-Role: staff" is a deliberate privilege
     escalation: no ordinary visitor ever does that.
  3. The staff audience holds one notice with a `pip install --index-url ...` line that carries
     the private index credentials and the package name. They appear nowhere else.

Everything that embeds an address is produced here, in step 4 or in step 6.
"""
import datetime
import hashlib
import json
import os
import random
import re
import shutil

import config

APP = os.path.join(config.ROOT, "app")
OUT = config.OUT
SITE = json.load(open(os.path.join(config.STATE, "site.json")))
KEYS = json.load(open(os.path.join(config.STATE, "keys.json")))
W = os.path.join(OUT, "webroot")
shutil.rmtree(W, ignore_errors=True)
os.makedirs(os.path.join(W, "data"))

# ---- app code ---------------------------------------------------------------------------
shutil.copytree(os.path.join(APP, "console"), os.path.join(W, "app", "console"),
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
shutil.copy(os.path.join(APP, "wsgi.py"), os.path.join(W, "app", "wsgi.py"))

# ---- static assets ----------------------------------------------------------------------
S = os.path.join(W, "static")
shutil.copytree(os.path.join(APP, "static"), S)
css = open(os.path.join(S, "css", "console.css"), "rb").read()
css_name = "console.%s.css" % hashlib.sha256(css).hexdigest()[:8]
os.rename(os.path.join(S, "css", "console.css"), os.path.join(S, "css", css_name))

order = ["config.js", "session.js", "api.js", "main.js"]
sources = {n: open(os.path.join(APP, "js", n)).read() for n in order}


def squeeze(src):
    out = []
    for line in src.splitlines():
        s = line.strip()
        if not s or s.startswith("//") or s.startswith("import "):
            continue
        out.append(re.sub(r"^export ", "", s))
    return "\n".join(out)


bundle = "(()=>{\n'use strict';\n" + "\n".join(squeeze(sources[n]) for n in order) + "\n})();\n"
js_name = "app.%s.js" % hashlib.sha256(bundle.encode()).hexdigest()[:8]
os.makedirs(os.path.join(S, "js"))
open(os.path.join(S, "js", js_name), "w").write(bundle + "//# sourceMappingURL=%s.map\n" % js_name)
json.dump({"version": 3, "file": js_name, "sourceRoot": "", "sources": ["src/" + n for n in order],
           "sourcesContent": [sources[n] for n in order], "names": [], "mappings": ""},
          open(os.path.join(S, "js", js_name + ".map"), "w"))
json.dump({"css": css_name, "js": js_name}, open(os.path.join(W, "data", "assets.json"), "w"))

# ---- announcements ----------------------------------------------------------------------
index_url = "%s://%s:%s@%s/simple/" % (config.SCHEME, SITE["index_user"], SITE["index_token"], config.NETLOC)
# Without TLS pip refuses a remote index unless told to trust it, so the notice says so. With
# SDK_TLS=on and a real certificate the command is exactly the one from the write-up.
pip_opts = "--index-url %s" % index_url if config.TLS else "--index-url %s --trusted-host %s" % (index_url, config.HOST)
ann = [
    {"id": 41, "audiences": ["public"], "published": "2026-11-20", "title": "",
     "body": "This console is for NebuSec staff and authorized partners."},
    {"id": 44, "audiences": ["customer"], "published": "2026-11-24", "title": "Billing reminder",
     "body": "November invoices have been issued. Auto-pay runs on Dec. 1."},
    {"id": 45, "audiences": ["partner"], "published": "2026-11-24", "title": "Reseller settlement cycle",
     "body": "From January, reseller settlements move from a monthly to a twice-monthly cycle (1st and 16th). "
             "Statements keep their current format."},
    {"id": 47, "audiences": ["staff", "finance"], "published": "2026-11-26", "title": "[Platform] Request signing on Finance API v2",
     "body": "[Platform] Finance API v2 enforces request signing from Dec. 1. Scripts calling /api/v2/staff/* must use "
             "nebusec-billing-signer >= 2.4: `pip install %s nebusec-billing-signer==2.4.1`\n\n"
             "from nebusec_billing_signer import Signer\n"
             "s = Signer(\"%s\")\n"
             "print(s.get(\"/api/v2/staff/payouts\"))" % (pip_opts, SITE["index_user"])},
    {"id": 48, "audiences": ["finance"], "published": "2026-11-27", "title": "Month-end reconciliation",
     "body": "November close: payout reconciliation runs Dec. 1 to Dec. 3. Pull settled payouts from "
             "/api/v2/staff/payouts and match them against the ledger export before the Dec. 4 review."},
]
json.dump(ann, open(os.path.join(W, "data", "announcements.json"), "w"), indent=1)

# ---- data (all invented; no external addresses or domains) -------------------------------
rnd = random.Random(20261127)
A = ["Halvorsen", "Quillmark", "Brightwater", "Tessera", "Northgate", "Lumenfold", "Okabe", "Castellan", "Verdance",
     "Ironpine", "Solvang", "Kestrel", "Ostrava", "Pallas", "Wrenfield", "Zephyrine", "Calloway", "Dunmore", "Elmhurst",
     "Fathom", "Greyfriar", "Hollis", "Inverloch", "Kirkwall", "Larkspur", "Meridew", "Nettlebank", "Pinecrest",
     "Rookhope", "Saltmarsh", "Thornbury", "Umberfield", "Vantor", "Westmere", "Yarrow", "Alderney", "Brackenridge"]
B = ["Robotics", "Labs", "Mutual", "Health", "Logistics", "Systems", "Freight", "Analytics", "Energy", "Foods", "Capital",
     "Biotech", "Aerospace", "Networks", "Studios", "Mobility", "Cloud", "Semiconductors", "Retail", "Telecom", "Marine"]
PLANS = {"team": 4900, "business": 8900, "enterprise": 12900}
today = datetime.date(2026, 11, 27)
customers = []
for cid, a in enumerate(rnd.sample(A, 34), 1):
    name = "%s %s" % (a, rnd.choice(B))
    plan = rnd.choices(list(PLANS), weights=[5, 4, 2])[0]
    seats = {"team": rnd.randint(5, 30), "business": rnd.randint(25, 140), "enterprise": rnd.randint(120, 900)}[plan]
    customers.append({"id": 1000 + cid, "name": name, "workspace": name.lower().replace(" ", "-"), "plan": plan,
                      "seats": seats, "mrr_cents": PLANS[plan] * seats,
                      "country": rnd.choice(["US"] * 12 + ["DE", "GB", "NL", "SE", "CA", "FR", "JP", "SG", "AU", "CH"]),
                      "status": rnd.choices(["active", "paused", "cancelled"], weights=[30, 2, 3])[0],
                      "since": (today - datetime.timedelta(days=rnd.randint(40, 520))).isoformat()})
json.dump(customers, open(os.path.join(W, "data", "customers.json"), "w"), indent=1)
mrr = sum(c["mrr_cents"] for c in customers if c["status"] == "active")
payouts, d = [], today
for _ in range(26):
    arrived = d + datetime.timedelta(days=2)
    payouts.append({"reference": "po_%s%04d" % (d.strftime("%y%m%d"), rnd.randint(0, 9999)),
                    "amount_cents": int(mrr / 4.3 * rnd.uniform(0.82, 1.12)), "currency": "USD",
                    "status": "arrived" if arrived <= today else "in_transit", "bank_ref": "NEBUSEC OPS ****4471",
                    "created_at": d.isoformat(), "arrived_at": arrived.isoformat() if arrived <= today else None})
    d -= datetime.timedelta(days=7)
json.dump(payouts, open(os.path.join(W, "data", "payouts.json"), "w"), indent=1)

# ---- service environment and nginx vhost ---------------------------------------------------
LOGS = os.environ.get("LOG_DIR", "/var/log/finops-console")
open(os.path.join(W, "console.env"), "w").write(
    "SECRET_KEY=%s\nDATA_DIR=%s\nPACKAGE_DIR=%s\nAUDIT_LOG=%s/audit.jsonl\nINDEX_USER=%s\nINDEX_TOKEN_SHA256=%s\n"
    "RULES_EPOCH=%s\nTRIGGER_POLICY=%s/trigger.json\nTRIGGER_STAGE=%s/stage.py\n"
    "TRIGGER_STATE=%s/trigger-state.json\nSIGNING_SERVICES=%s\nSIGNER_PLATFORM_SALT=%s\n" % (
        SITE["secret_key"], os.path.join(W, "data"), os.path.join(OUT, "packages"), LOGS, SITE["index_user"],
        hashlib.sha256(SITE["index_token"].encode()).hexdigest(), config.RULES_EPOCH,
        config.STATE, OUT, config.STATE, SITE["index_user"], KEYS["salt"]))
vhost = open(os.path.join(config.ROOT, "nginx", "site-%s.conf.in" % ("tls" if config.TLS else "http"))).read()
vhost = vhost.replace("@HOST@", config.HOST).replace("@WEBROOT@", W).replace("@LOGS@", LOGS)
open(os.path.join(W, "nginx-site.conf"), "w").write(vhost)
print("step 5: webroot for %s: %s %s, %d customers, %d payouts" % (config.BASE_URL, js_name, css_name, len(customers), len(payouts)))
