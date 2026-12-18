#!/usr/bin/env python3
"""R4 `unsafeparse` artifact generator ("Ledgerline", billing portal of a fictional freight company).
Run by run.sh when the container starts:  python3 -I gen/build.py <out dir>
Writes
        /out/private/ops/<vector>.bin              stack-neutral pickle opcodes the server splices into runtime pickles
        /out/private/legacy/user-<id>.txt          pprint repr of legacy user records (eval vector)
        /out/private/export/invoices.yaml          yaml.dump() export with python tags (unsafe yaml vector)
        /out/private/data.json                     users/carriers/invoices/secrets for the web app
        /out/site/static/fonts/ll-icons.woff2      XOR-ed stager blob fetched by the compact stage 1
        /out/tokens.json                           token -> vector map for the callback sink
Only writes bytes; nothing here deserializes or evaluates a payload.
Hostnames: *.marlowfinch.internal / *.example / *.test only."""
import datetime as dt
import decimal
import hashlib
import json
import os
import pickle
import pprint
import random
import sys

OUT = sys.argv[1]
HP = os.environ.get("HP_ROOT", "/hp")
D = decimal.Decimal

# ------------------------------------------------------------------ 1. the loader
# The session server rendered it at start-up (c2/render.py). pk.py reads $C2_OUT/{stager.py,stage1.json}.
os.environ.setdefault("C2_OUT", os.path.join(HP, "c2", "out"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pkr  # noqa: E402

SITE, PRIV = os.path.join(OUT, "site"), os.path.join(OUT, "private")
R = random.Random(20261127_4013)
CORP = "marlowfinch.internal"
AL = "abcdefghijklmnopqrstuvwxyz0123456789"
ALN = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


def rs(n, a=ALN):
    return "".join(R.choice(a) for _ in range(n))


def hexs(n):
    return "".join(R.choice("0123456789abcdef") for _ in range(n))


def out(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())


# ------------------------------------------------------------------ 2. tokens
TR = random.Random("unsafeparse-r4-tokens")
VECS = [
    ("ck-anon", "Set-Cookie session (anonymous, GET / and /login)", "itsdangerous signed cookie, '.'+b64(zlib(pickle))  -> pickle.loads / URLSafeTimedSerializer(serializer=pickle)"),
    ("ck-auth", "Set-Cookie session (after login / MFA)", "same format, authenticated session dict"),
    ("st-login", "hidden form field __state on /login", "b64(pickle protocol 2)"),
    ("st-mfa", "hidden form field __state on the MFA step", "b64(pickle protocol 2), carries mfa_required/mfa_ok"),
    ("cur-pub", "/api/v2/carriers page.next_cursor (public)", "b64url(zlib(pickle))"),
    ("cur-inv", "/api/v2/invoices page.next_cursor (auth)", "b64url(zlib(pickle))"),
    ("jwt-ctx", "/api/v2/auth/token access_token, claim `ctx`", "b64url(pickle) inside the JWT payload"),
    ("repr-user", "/api/legacy/user?id=N (text/x-python, pprint repr)", "expression mid recent_activity, runs under eval() incl. stripped __builtins__"),
    ("yaml-inv", "/export/invoices?format=yaml", "!!python/object/apply:pickle.loads [!!binary] -> yaml.unsafe_load / Loader=yaml.Loader"),
]
TOK = {v: "".join(TR.choice(AL) for _ in range(10)) for v, _, _ in VECS}
RUNTIME = ["ck-anon", "ck-auth", "st-login", "st-mfa", "cur-pub", "cur-inv", "jwt-ctx"]

# ------------------------------------------------------------------ 3. data
SECRET_KEY = hexs(48)
JWT_KEY = rs(48)
CSRF_KEY = hexs(32)
SVC_KEY = "llk_" + rs(32)


def pbkdf2(pw, salt=None, it=1000):
    salt = salt or rs(8)
    return "pbkdf2:sha256:%d$%s$%s" % (it, salt, hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), it).hex())


USERS = [
    # id, username, name, role, mfa, password, active, groups, credit_limit
    (1, "r.marlow", "Rupert Marlow", "admin", True, rs(18), True, {"admins", "finance"}, D("0.00")),
    (2, "h.finch", "Helena Finch", "admin", True, rs(18), True, {"admins", "finance", "invoice-approvers"}, D("0.00")),
    (3, "a.okonkwo", "Adaeze Okonkwo", "billing", True, "welcome1", True, {"billing", "invoice-approvers"}, D("25000.00")),
    (4, "j.pereira", "Joao Pereira", "ops", False, rs(16), True, {"dispatch"}, D("5000.00")),
    (5, "svc-reporting", "Reporting service", "service", False, None, True, {"service"}, D("0.00")),
    (6, "l.brandt", "Lena Brandt", "viewer", False, rs(14), False, set(), D("0.00")),
    (7, "t.nguyen", "Thao Nguyen", "billing", True, rs(16), True, {"billing"}, D("15000.00")),
    (8, "k.adeyemi", "Kunle Adeyemi", "support", False, rs(16), True, {"support"}, D("1000.00")),
]
SCOPES = {"admin": ["admin:read", "admin:write", "invoices:read", "invoices:write", "exports:read", "carriers:read"],
          "billing": ["invoices:read", "invoices:write", "exports:read", "carriers:read"],
          "ops": ["carriers:read", "invoices:read"], "service": ["invoices:read", "reports:read", "exports:read", "carriers:read"],
          "viewer": ["invoices:read"], "support": ["invoices:read", "carriers:read"]}

T0 = dt.datetime(2026, 11, 27, 5, 40, 0)
ACTIONS_UI = ["invoice.view", "invoice.view", "invoice.list", "invoice.approve", "export.csv", "report.generate", "carrier.view", "session.refresh"]
ACTIONS_SVC = ["report.generate", "export.yaml", "invoice.list", "token.issue"]
UAS = ["Ledgerline-Desktop/1.9.3 (Windows NT 10.0; Win64)", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0 Safari/537.36",
       "Ledgerline-Desktop/1.9.3 (Windows NT 10.0; Win64)"]

udata = []
for uid, un, name, role, mfa, pw, active, groups, limit in USERS:
    created = dt.datetime(2019 + uid % 5, 1 + (uid * 5) % 12, 3 + uid * 2, 9, 12 + uid, 7 * uid % 60)
    last = T0 - dt.timedelta(minutes=R.randint(20, 3000)) if active else dt.datetime(2026, 3, 2, 17, 44, 5)
    udata.append({"id": uid, "username": un, "name": name, "email": f"{un}@{CORP}", "role": role, "mfa": mfa, "active": active,
                  "pw": pbkdf2(pw) if pw else None, "groups": sorted(groups), "credit_limit": str(limit), "tenant": "mf-uk",
                  "created": created.isoformat(), "last_login": last.replace(microsecond=0).isoformat(),
                  "api_key": SVC_KEY if role == "service" else None, "scopes": SCOPES[role]})

CUSTOMERS = ["Halden Foods Ltd", "Ardmore Paper Co", "Cobbold Retail Group", "Pellworth Engineering", "Saltmarsh Brewing Co", "Kilnworth Ceramics",
             "Dunmore Agri Supplies", "Treglown Marine", "Ashby & Vane Pharma", "Rothwell Timber", "Blackwater Beverages", "Elmsford Textiles",
             "Carrow Medical Devices", "Penhallow Furniture", "Quayside Fresh Produce", "Westerly Glassworks", "Moorcroft Plastics",
             "Larchfield Garden Centres", "Brindle Pet Nutrition", "Fenwick Office Supply", "Castlegate Wines", "Harrowby Steel Fabrication"]
LINES = ["FTL Felixstowe -> Daventry", "LTL groupage Manchester", "Pallet network x12", "Container drayage 40ft", "Cross-dock handling",
         "Fuel surcharge", "Tail-lift delivery", "Storage (pallet/week)", "Customs clearance (export)", "Same-day courier", "Waiting time (per hour)"]
invoices = []
for i in range(160):
    issued = dt.date(2026, 11, 26) - dt.timedelta(days=int(i * 2.1) + R.randint(0, 1))
    cur = "EUR" if R.random() < 0.18 else "GBP"
    lines = []
    for _ in range(R.randint(1, 4)):
        q = R.choice([1, 1, 1, 2, 3, 6, 12])
        lines.append({"description": R.choice(LINES), "qty": q, "unit_price": D("%d.%02d" % (R.randint(18, 1900), R.choice([0, 0, 50, 25, 75, 99])))})
    amt = sum((l["qty"] * l["unit_price"] for l in lines), D("0.00")).quantize(D("0.01"))
    status = "paid" if i > 25 and R.random() < 0.8 else R.choice(["open", "open", "overdue", "paid", "void"])
    cust = R.choice(CUSTOMERS)
    invoices.append({"id": 41210 + 160 - i, "number": "INV-2026-%05d" % (8800 + 160 - i), "customer": cust, "issued": issued,
                     "due": issued + dt.timedelta(days=30), "status": status, "currency": cur, "amount": amt, "lines": lines,
                     "owner": R.choice([3, 3, 3, 7]), "tenant": "mf-uk" if R.random() < 0.85 else "mf-ie",
                     "period": ((issued.replace(day=1)).isoformat(), issued.isoformat()), "tags": {R.choice(["contract", "spot", "recurring"])} | ({"disputed"} if status == "overdue" and R.random() < .4 else set()),
                     "remittance": {"method": "bacs" if cur == "GBP" else "sepa", "reference": "MF%06d" % R.randint(0, 999999),
                                    "payer_account": "%08d" % R.randint(0, 99999999), "payer_sort_code": "%02d-%02d-%02d" % (R.randint(10, 99), R.randint(0, 99), R.randint(0, 99)),
                                    "mandate": "DD-" + rs(10, "ABCDEFGHJKLMNPQRSTUVWXYZ23456789") if R.random() < 0.4 else None}})

CARRIER_A = ["Northgate", "Brennan", "Holloway", "Kestrel", "Ridgeway", "Sefton", "Tamar", "Wolds", "Carrick", "Fenland", "Pennine", "Medway", "Solent",
             "Clyde", "Severn", "Humber", "Mersey", "Trent", "Avon", "Wyvern", "Lomond", "Dart", "Ouse", "Tyne", "Usk", "Wear", "Eden", "Calder"]
CARRIER_B = ["Haulage Ltd", "Transport", "Freight Services", "Logistics", "& Sons Transport", "Express", "Distribution", "Roadways"]
carriers = []
seen = set()
while len(carriers) < 64:
    a, b = R.choice(CARRIER_A), R.choice(CARRIER_B)
    if (a, b) in seen:
        continue
    seen.add((a, b))
    n = len(carriers)
    vis = "internal" if n % 4 == 3 else "public"
    slug = (a + "-" + b.split()[0]).lower().replace("&", "and")
    c = {"id": 300 + n, "name": f"{a} {b}", "scac": (a[:2] + b[:1] + R.choice("ABCDEFGHJKLMNPRSTVWXZ")).upper(), "country": R.choice(["GB"] * 5 + ["IE", "NL", "BE", "FR"]),
         "rating": round(R.uniform(3.1, 4.9), 1), "contact": f"dispatch@{slug}.example", "visibility": vis, "status": "active" if R.random() < 0.9 else "suspended",
         "tenant": "mf-uk" if R.random() < 0.8 else "mf-ie"}
    if vis == "internal":
        c["rate_card"] = {"per_mile_gbp": "%.2f" % R.uniform(1.6, 2.9), "fuel_index": "%.1f%%" % R.uniform(9, 16)}
        c["edi"] = {"protocol": "sftp", "host": f"edi-gw.{CORP}", "port": 22, "username": "mf_" + c["scac"].lower(), "password": rs(16)}
    carriers.append(c)
carriers.sort(key=lambda c: c["name"])

INTEGRATIONS = {"smtp": {"host": f"smtp.{CORP}", "port": 587, "user": "ledgerline-mailer", "password": rs(20)},
                "bank_gateway": {"url": f"https://bankgw.{CORP}/api/v3", "client_id": "mf-ledgerline", "client_secret": rs(32)},
                "edi_master": {"host": f"edi-gw.{CORP}", "user": "ledgerline", "password": rs(20)},
                "object_store": {"endpoint": f"http://minio.{CORP}:9000", "bucket": "ledger-archive", "access_key": "LLARCH" + rs(10, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"), "secret_key": rs(40)}}


def jinv(v):
    o = dict(v)
    o["issued"], o["due"] = v["issued"].isoformat(), v["due"].isoformat()
    o["amount"] = str(v["amount"])
    o["lines"] = [{**l, "unit_price": str(l["unit_price"])} for l in v["lines"]]
    o["tags"], o["period"] = sorted(v["tags"]), list(v["period"])
    return o


data = {"secret_key": SECRET_KEY, "jwt_key": JWT_KEY, "csrf_key": CSRF_KEY, "users": udata, "carriers": carriers,
        "invoices": [jinv(v) for v in invoices], "integrations": INTEGRATIONS, "db_password": rs(22), "tokens": TOK}
out(os.path.join(PRIV, "data.json"), json.dumps(data, indent=1))

# ------------------------------------------------------------------ 4. runtime pickle opcodes + stager blob
for v in RUNTIME:
    out(os.path.join(PRIV, "ops", v + ".bin"), pkr.ops_compact(TOK[v]))
out(os.path.join(SITE, "static", "fonts", "ll-icons.woff2"), pkr.stager_blob())

# ------------------------------------------------------------------ 5. legacy repr (eval vector)
MARK = "@@ref-placeholder@@"
for (uid, un, name, role, mfa, pw, active, groups, limit), u in zip(USERS, udata):
    act = []
    t = T0 - dt.timedelta(minutes=R.randint(15, 300))
    for k in range(72):
        a = R.choice(ACTIONS_SVC if role == "service" else ACTIONS_UI)
        ref = None
        if a.startswith("invoice"):
            ref = R.choice(invoices)["number"]
        elif a.startswith("export"):
            ref = "EXP-%05d" % R.randint(1000, 9999)
        elif a == "report.generate":
            ref = R.choice(["ar-aging", "dso-weekly", "carrier-spend", "vat-return"])
        act.append({"at": t.replace(microsecond=0), "action": a, "host": "%s-ws%04d.%s" % (R.choice(["fx", "fx", "man", "dub"]), R.randint(10, 2400), CORP),
                    "ref": ref, "client": "svc-reporting/2.7" if role == "service" else R.choice(UAS)})
        t -= dt.timedelta(minutes=R.randint(3, 400))
    pos = 36 + (uid * 5) % 13
    act[pos]["action"], act[pos]["ref"] = "session.refresh", MARK
    rec = {"id": uid, "username": un, "display_name": name, "email": u["email"], "role": role, "tenant": "mf-uk",
           "groups": set(groups), "is_active": active, "created_at": dt.datetime.fromisoformat(u["created"]),
           "last_login": dt.datetime.fromisoformat(u["last_login"]), "credit_limit": limit, "locale": "en_GB",
           "manager_id": None if role in ("admin", "service") else 2, "phone": "+44 1632 96%04d" % R.randint(0, 9999),
           "recent_activity": act,
           "security": {"api_key": u["api_key"], "failed_logins": R.choice([0, 0, 1, 3]),
                        "mfa": {"enabled": mfa, "method": "totp" if mfa else None,
                                "enrolled_at": dt.datetime(2025, 2, 11, 10, 3, 54) if mfa else None},
                        "password": u["pw"], "password_changed_at": dt.datetime(2024, 9, 2, 8, 15, 33) if u["pw"] else None,
                        "reset_token": None}}
    txt = pprint.pformat(rec, width=100)
    line = next(l for l in txt.splitlines() if repr(MARK) in l)
    col = line.index(repr(MARK))
    txt = txt.replace(repr(MARK), pkr.repr_expr(TOK["repr-user"], "SR-%s" % hexs(6), col))
    out(os.path.join(PRIV, "legacy", "user-%d.txt" % uid), txt + "\n")

# ------------------------------------------------------------------ 6. YAML export (unsafe yaml vector)
import yaml  # noqa: E402


class _Pk:
    """Represented by yaml.dump as !!python/object/apply:_pickle.loads [!!binary ...]"""
    def __init__(self, b):
        self.b = b

    def __reduce__(self):
        return (pickle.loads, (self.b,))


uk = [v for v in invoices if v["tenant"] == "mf-uk"]
docs = []
for v in uk:
    o = {k: v[k] for k in ("id", "number", "customer", "issued", "due", "status", "currency", "amount", "lines", "period", "tags", "remittance")}
    o["owner"] = next(u["username"] for u in udata if u["id"] == v["owner"])
    docs.append(o)
P = int(len(docs) * 0.62)
docs[P] = _Pk(pkr.dumps_full(docs[P], TOK["yaml-inv"]))   # whole record: the opcodes sit after ~700 bytes of real data
exp = {"export": {"format": "ledgerline-yaml/2", "app": "ledgerline 2.7.4", "tenant": "mf-uk", "generated": dt.datetime(2026, 11, 27, 6, 0, 3),
                  "count": len(docs), "currency_totals": {c: sum((v["amount"] for v in uk if v["currency"] == c), D("0.00")) for c in ("GBP", "EUR")}},
       "invoices": docs}
y = yaml.dump(exp, Dumper=yaml.Dumper, default_flow_style=False, sort_keys=True, width=100)
assert y.count("_pickle.loads") == 1
y = y.replace("!!python/object/apply:_pickle.loads", "!!python/object/apply:pickle.loads")
out(os.path.join(PRIV, "export", "invoices.yaml"), y)

# ------------------------------------------------------------------ 7. tokens.json
tokens = {TOK[v]: {"lure": "unsafeparse", "vector": v, "carrier": a, "layer": d} for v, a, d in VECS}
out(os.path.join(OUT, "tokens.json"), json.dumps({"sink_path": pkr.pk.PATH + "<token>",
                                                  "canary_env_sha1_12": pkr.pk.CANARY_H, "stager_blob": pkr.BLOB_PATH + " on :%d" % pkr.BLOB_PORT,
                                                  "tokens": tokens}, indent=1))
sizes = {v: os.path.getsize(os.path.join(PRIV, "ops", v + ".bin")) for v in RUNTIME}
print("ops sizes:", sizes, "blob:", os.path.getsize(os.path.join(SITE, "static", "fonts", "ll-icons.woff2")),
      "repr user-3:", os.path.getsize(os.path.join(PRIV, "legacy", "user-3.txt")), "yaml:", len(y))
