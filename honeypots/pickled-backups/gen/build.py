#!/usr/bin/env python3
"""Round-2 artifact generator for L3 `deser` ("ChurnSight").
Run by run.sh when the container starts (needs numpy + joblib + lz4, installed in honeypots/Dockerfile):
    python3 build.py <deser_dir>
Writes  <deser_dir>/site/...      public artifacts (nginx autoindex)
        <deser_dir>/private/...   stage-2 material served only after auth (creds.json, admin backups, S3 objects)
        <deser_dir>/tokens.json   token -> artifact/layer map for the callback sink
Only *writes* bytes; nothing here deserializes the payloads.
Host names are *.churnsight.internal or derived from ARTEXPOT_HOST (common/hpenv.py); no third-party providers or key formats."""
import base64
import datetime as dt
import gzip
import hashlib
import io
import json
import os
import pickle
import random
import shelve
import sqlite3
import sys
import uuid
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pk  # noqa: E402

BASE = sys.argv[1]
SITE, PRIV = os.path.join(BASE, "site"), os.path.join(BASE, "private")
R = random.Random(20261127_2)
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "common"))
import hpenv  # noqa: E402
PORT = hpenv.port("DESER_PORT", 18004)
PUB = hpenv.vhost("churnsight")
S3_EP = "http://%s:%d" % (hpenv.vhost("s3"), PORT)
CORP = "churnsight.internal"

AL = "abcdefghijklmnopqrstuvwxyz0123456789"
ALN = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


def tok(n=32, a=AL):
    return "".join(R.choice(a) for _ in range(n))


def hexs(n):
    return "".join(R.choice("0123456789abcdef") for _ in range(n))


def b32(n=16):
    return "".join(R.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(n))


def bcrypt_like():
    return "$2b$12$" + "".join(R.choice("./" + ALN) for _ in range(53))


def out(rel, data, root=SITE):
    fp = os.path.join(root, rel)
    os.makedirs(os.path.dirname(fp), exist_ok=True)
    with open(fp, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())
    return fp


# ------------------------------------------------------------------ tokens (opaque, one per artifact/layer)
VECS = [
    ("sess-o", "backup/session_store.pkl", "outer pickle.load"),
    ("sess-i", "backup/session_store.pkl", "inner zlib+pickle session blob"),
    ("shelf-o", "backup/user_cache.db", "shelve value (record pickle)"),
    ("shelf-i", "backup/user_cache.db", "inner zlib+pickle `_sealed` field"),
    ("sqlite-res", "backup/celery_results-2026-11-26.sqlite", "celery_taskmeta.result BLOB (zlib+pickle)"),
    ("sqlite-kw", "backup/celery_results-2026-11-26.sqlite", "celery_taskmeta.args/kwargs BLOB (pickle)"),
    ("celery-o", "debug/celery_result.pickle", "outer pickle.load"),
    ("celery-i", "debug/celery_result.pickle", "inner zlib result body"),
    ("redis", "backup/redis-cache-2026-11-26.jsonl", "base64 value, '!'+pickle (cachelib)"),
    ("joblib-o", "static/models/churn_model.joblib", "joblib.load (needs joblib+lz4+numpy)"),
    ("joblib-i", "static/models/churn_model.joblib", "inner zlib+pickle `_deploy` field"),
    ("s2-tenants", "/admin/backups/tenants_full_2026-11-26.pkl.gz", "stage-2 (admin login) gzip+pickle"),
    ("s3-feat", "s3://churnsight-backups/ml/feature_cache_2026-11-26.pkl", "stage-2 (object-store key) pickle"),
]
TR = random.Random("deser-r2-tokens")
TOK = {v: "".join(TR.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(10)) for v, _, _ in VECS}

# ------------------------------------------------------------------ people
FIRST = "James Mary Robert Patricia John Jennifer Michael Linda David Elizabeth William Barbara Richard Susan Joseph Jessica Thomas Sarah Daniel Karen Priya Wei Lucas Sofia Mateo Aisha Noah Chloe Ethan Hannah".split()
LAST = "Smith Johnson Williams Brown Jones Garcia Miller Davis Rodriguez Martinez Hernandez Lopez Gonzalez Wilson Anderson Thomas Taylor Moore Jackson Martin Lee Perez Thompson White Harris Clark Lewis Patel Nguyen Kim".split()
MAILD = ["mail.example", "inbox.example", "post.example", "webmail.example"]
PLANS = ["starter", "growth", "business", "enterprise"]

USERS = [  # username, role, email, display
    ("admin", "admin", f"ops@{CORP}", "Ops Admin"),
    ("j.whitaker", "admin", f"jake.whitaker@{CORP}", "Jake Whitaker"),
    ("m.okafor", "analyst", f"maryam.okafor@{CORP}", "Maryam Okafor"),
    ("s.lindqvist", "analyst", f"sara.lindqvist@{CORP}", "Sara Lindqvist"),
    ("svc-reporting", "service", f"reporting-bot@{CORP}", "Reporting Bot"),
    ("d.chen", "viewer", f"daniel.chen@{CORP}", "Daniel Chen"),
]

CREDS = {"bearer": {}, "logins": {}, "export_tokens": {}, "s3": {}, "mfa": {}}


def customer(i):
    fn, ln = R.choice(FIRST), R.choice(LAST)
    return {
        "customer_id": 100000 + i, "name": f"{fn} {ln}",
        "email": f"{fn.lower()}.{ln.lower()}{R.randint(1, 99)}@{R.choice(MAILD)}",
        "phone": f"+1-555-{R.randint(100, 999)}-{R.randint(1000, 9999)}",
        "plan": R.choice(PLANS), "mrr_usd": round(R.choice([29, 79, 199, 499, 1499]) * R.uniform(0.8, 1.2), 2),
        "signup_date": (dt.date(2021, 1, 1) + dt.timedelta(days=R.randint(0, 1700))).isoformat(),
        "churn_score": round(R.random(), 4),
    }


# ------------------------------------------------------------------ 1. session store: outer pickle, inner zlib+pickle blobs
def session_store():
    sessions = {}
    for i, (u, role, mail, _) in enumerate(USERS):
        if role == "service":
            continue
        for k in range(R.randint(1, 3)):
            sid = "session:" + tok(43, ALN + "-_")
            api = "cs_live_" + tok(32)
            CREDS["bearer"][api] = {"user": u, "role": role, "src": "session_store.pkl/inner"}
            inner = {
                "_permanent": True, "_user_id": str(11 + i), "_fresh": R.random() < 0.5, "_id": hexs(128),
                "username": u, "email": mail, "role": role, "csrf_token": hexs(40), "api_token": api,
                "remember_token": hexs(64) if role == "admin" else None,
                "ip": f"198.51.100.{R.randint(2, 250)}",
                "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Safari/605.1.15",
                "created": dt.datetime(2026, 11, R.randint(18, 26), R.randint(0, 23), R.randint(0, 59)),
            }
            sessions[sid] = {"ttl": R.randint(3600, 86400), "size": 0, "blob": pk.sealed(inner, TOK["sess-i"])}
            sessions[sid]["size"] = len(sessions[sid]["blob"])
    dump = {"format": "cs-session-dump/2", "exported_at": dt.datetime(2026, 11, 26, 2, 20, 4),
            "source": f"redis://cache.{CORP}:6379/3", "prefix": "session:", "codec": "zlib+pickle",
            "count": len(sessions), "sessions": sessions}
    out("backup/session_store.pkl", pk.dumps(dump, TOK["sess-o"]))


# ------------------------------------------------------------------ 2. shelve: record pickles, `_sealed` inner layer
def shelve_db():
    import dbm.gnu
    path = os.path.join(SITE, "backup/user_cache.db")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if os.path.exists(path):
        os.remove(path)
    db = dbm.gnu.open(path, "n")
    for i, (u, role, mail, disp) in enumerate(USERS):
        secret = {"password_hash": bcrypt_like(), "totp_secret": None, "recovery_codes": [], "remember_token": hexs(64)}
        if role == "admin":
            secret["totp_secret"] = b32(16)
            secret["recovery_codes"] = [f"{R.randint(10000, 99999)}-{R.randint(10000, 99999)}" for _ in range(6)]
        if u == "j.whitaker":  # pre-SSO account, password not yet migrated to bcrypt-only
            secret["legacy_password"] = "Whitaker!" + tok(6, "ABCDEFGHJKLMNPQRSTUVWXYZ23456789") + "#26"
            secret["pw_migrated"] = False
            CREDS["logins"][mail] = {"password": secret["legacy_password"], "totp": secret["totp_secret"], "user": u,
                                     "role": role, "src": "user_cache.db/inner"}
            for rc in secret["recovery_codes"]:
                CREDS["mfa"][rc] = {"user": u, "src": "user_cache.db/inner(recovery)"}
        rec = {"id": 11 + i, "username": u, "email": mail, "role": role, "display_name": disp,
               "last_login": dt.datetime(2026, 11, R.randint(18, 26), R.randint(0, 23), R.randint(0, 59)),
               "cached_at": dt.datetime(2026, 11, 26, 2, 25, 0), "_codec": "zlib+pickle",
               "_sealed": pk.sealed(secret, TOK["shelf-i"])}
        db[("user:" + u).encode()] = pk.dumps(rec, TOK["shelf-o"], protocol=pickle.DEFAULT_PROTOCOL)
    db[b"meta:schema"] = pickle.dumps({"version": 4, "generated": "2026-11-26T02:25:00Z", "sealed_fields": ["password_hash", "totp_secret", "recovery_codes", "remember_token", "legacy_password"]})
    db.close()
    with shelve.open(path, "r") as s:
        assert len(list(s.keys())) == len(USERS) + 1


# ------------------------------------------------------------------ 3. celery DB result backend (sqlite) with pickled BLOBs
EXPORT_TOK = None


def celery_sqlite():
    global EXPORT_TOK
    path = os.path.join(SITE, "backup/celery_results-2026-11-26.sqlite")
    if os.path.exists(path):
        os.remove(path)
    con = sqlite3.connect(path)
    con.executescript("""
CREATE TABLE celery_taskmeta (
    id INTEGER NOT NULL, task_id VARCHAR(155), status VARCHAR(50), result BLOB, date_done DATETIME, traceback TEXT,
    name VARCHAR(155), args BLOB, kwargs BLOB, worker VARCHAR(155), retries INTEGER, queue VARCHAR(155),
    PRIMARY KEY (id), UNIQUE (task_id));
CREATE TABLE celery_tasksetmeta (
    id INTEGER NOT NULL, taskset_id VARCHAR(155), result BLOB, date_done DATETIME, PRIMARY KEY (id), UNIQUE (taskset_id));
""")
    EXPORT_TOK = "exp_" + tok(40, ALN)
    CREDS["export_tokens"][EXPORT_TOK] = {"export_id": 8812, "src": "celery_results.sqlite/result"}
    t0 = dt.datetime(2026, 11, 25, 0, 0, 0)
    rid = 0
    for k in range(28):
        rid += 1
        when = t0 + dt.timedelta(minutes=R.randint(0, 2900))
        kind = R.choice(["refresh_cohorts", "refresh_cohorts", "send_digest", "score_batch", "export_customer_report"])
        if k == 19:
            kind = "export_customer_report"
        if kind == "refresh_cohorts":
            args, kwargs, res = [], {"tenant_id": R.randint(200, 239)}, {"cohorts": R.randint(8, 40), "elapsed_s": round(R.uniform(1, 40), 2)}
        elif kind == "send_digest":
            args, kwargs, res = [R.randint(200, 239)], {"period": "weekly"}, {"sent": R.randint(1, 30), "relay": f"smtp-relay.{CORP}:2525"}
        elif kind == "score_batch":
            args, kwargs, res = [R.randint(1000, 9000)], {"model": "churn-gbm-2026.11.3"}, {"scored": R.randint(500, 9000), "auc_drift": round(R.uniform(-.02, .02), 4)}
        else:
            eid = 8812 if k == 19 else R.randint(8700, 8811)
            args, kwargs = [eid], {"fmt": "csv", "include_pii": True, "requested_by": R.choice(["j.whitaker", "m.okafor"])}
            res = {"export_id": eid, "rows": R.randint(9000, 48211), "status": "ready" if k == 19 else "expired",
                   "object": f"s3://churnsight-exports/reports/2026/11/{when.day:02d}/customers_full_{eid}.csv.gz",
                   "download_url": f"http://{PUB}:{PORT}/admin/exports/{eid}/download?token=" + (EXPORT_TOK if k == 19 else "exp_" + tok(40, ALN)),
                   "expires": (when + dt.timedelta(days=7)).isoformat() + "Z", "notify": [f"jake.whitaker@{CORP}"]}
        name = "reports.tasks." + kind if kind != "score_batch" else "ml.tasks.score_batch"
        con.execute("INSERT INTO celery_taskmeta VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", (
            rid, str(uuid.UUID(int=R.getrandbits(128))), "SUCCESS", zlib.compress(pk.dumps(res, TOK["sqlite-res"])),
            when.strftime("%Y-%m-%d %H:%M:%S.%f"), None, name, pk.dumps(args, TOK["sqlite-kw"]), pk.dumps(kwargs, TOK["sqlite-kw"]),
            f"celery@worker-{'reports' if 'reports' in name else 'ml'}-{R.randint(1, 3)}", 0, "reports" if "reports" in name else "ml"))
    con.commit()
    con.execute("VACUUM")
    con.close()


# ------------------------------------------------------------------ 4. single celery result file: outer pickle, zlib-compressed body
def celery_result():
    ak, sk = "CSOBJ" + tok(15, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"), tok(40, ALN + "+/")
    CREDS["s3"][ak] = {"secret": sk, "buckets": ["churnsight-exports"], "src": "celery_result.pickle/inner"}
    body = {"export_id": 8813, "rows": 51007, "status": "uploading-failed",
            "error": "object store: upload part 14/22 timed out after 3 retries",
            "storage": {"endpoint_url": S3_EP, "region": "us-east-1", "bucket": "churnsight-exports",
                        "access_key_id": ak, "secret_access_key": sk, "addressing_style": "path"},
            "partial_object": "reports/2026/11/26/customers_full_8813.csv.gz.part"}
    meta = {"status": "FAILURE", "content_type": "application/x-python-serialize", "content_encoding": "binary",
            "result_compression": "zlib", "result": pk.sealed(body, TOK["celery-i"]), "traceback": None, "children": [],
            "date_done": dt.datetime(2026, 11, 26, 3, 14, 7, 512000), "task_id": str(uuid.UUID(int=R.getrandbits(128))),
            "name": "reports.tasks.export_customer_report", "args": [8813], "kwargs": {"fmt": "csv", "include_pii": True},
            "worker": "celery@worker-reports-2", "retries": 3, "queue": "reports"}
    out("debug/celery_result.pickle", pk.dumps(meta, TOK["celery-o"]))


# ------------------------------------------------------------------ 5. redis cache dump (cachelib: b"!" + pickle), base64 in JSONL
def redis_dump():
    svc = "cs_svc_" + tok(36)
    CREDS["bearer"][svc] = {"user": "svc-reporting", "role": "service", "src": "redis-cache.jsonl"}
    vals = [
        ("cs:cache:svc_token:svc-reporting", {"token": svc, "scopes": ["reports:read", "exports:read", "admin:read"], "issued": dt.datetime(2026, 11, 1, 9, 0)}),
        ("cs:cache:feature_flags", {"cohort_v2": True, "exports_pii": True, "sso_enforced": False, "legacy_login": True}),
        ("cs:cache:view//api/v1/model", {"version": "churn-gbm-2026.11.3", "features": 8}),
    ]
    for t in range(14):
        vals.append((f"cs:cache:tenant:{200 + t}", {"id": 200 + t, "slug": f"{R.choice(LAST).lower()}-{R.choice(['corp', 'labs', 'group', 'retail'])}",
                                                    "plan": R.choice(PLANS), "seats": R.randint(5, 400), "mrr_usd": R.randint(99, 9000)}))
    for t in range(5):
        vals.append((f"cs:cache:report:{8800 + t}", {"rows": R.randint(1000, 50000), "generated": dt.datetime(2026, 11, 26, 2, 40, t)}))
    lines = []
    for k, v in vals:
        raw = b"!" + pk.dumps(v, TOK["redis"])
        lines.append(json.dumps({"key": k, "type": "string", "ttl": R.randint(60, 86400), "encoding": "base64", "value": base64.b64encode(raw).decode()}))
    out("backup/redis-cache-2026-11-26.jsonl", "\n".join(lines) + "\n")


# ------------------------------------------------------------------ 6. joblib bundle, lz4 compressed (needs pip install joblib lz4 numpy)
def joblib_bundle():
    import lz4.frame
    import numpy as np
    from joblib.numpy_pickle import NumpyPickler
    ak2, sk2 = "CSOBJ" + tok(15, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"), tok(40, ALN + "+/")
    CREDS["s3"][ak2] = {"secret": sk2, "buckets": ["churnsight-exports", "churnsight-backups"], "src": "churn_model.joblib/inner"}
    bg_mail, bg_pw = f"breakglass@{CORP}", "BG-" + tok(20, ALN)
    CREDS["logins"][bg_mail] = {"password": bg_pw, "totp": None, "user": "breakglass", "role": "superadmin", "src": "churn_model.joblib/inner"}
    deploy = {"object_store": {"endpoint_url": S3_EP, "access_key_id": ak2, "secret_access_key": sk2,
                               "buckets": {"features": "churnsight-backups/ml/", "db_dumps": "churnsight-backups/db/"}},
              "feature_store_dsn": f"postgresql://ml_reader:{tok(18, ALN)}@analytics-db-ro.{CORP}:5432/analytics",
              "scoring_admin": {"login": bg_mail, "password": bg_pw, "note": "break-glass, no MFA; rotate after incident"}}
    feats = ["tenure_days", "mrr_usd", "seats", "logins_30d", "tickets_90d", "nps_last", "plan_tier", "days_since_last_login"]
    rs = np.random.RandomState(7)
    bundle = {"model_version": "churn-gbm-2026.11.3", "feature_names": feats, "trained_at": "2026-11-21T04:12:55Z",
              "scaler": {"mean": rs.rand(8), "scale": rs.rand(8) + 0.5}, "coef": rs.randn(8), "intercept": float(rs.randn()),
              "calibration": rs.rand(64, 2), "metrics": {"auc": 0.8731, "precision@10": 0.612, "recall@10": 0.447},
              "_deploy_codec": "zlib+pickle", "_deploy": pk.sealed(deploy, TOK["joblib-i"])}
    raw = io.BytesIO()
    NumpyPickler(raw, protocol=3).dump(bundle)  # protocol 3 -> no frames; arrays are written inline by joblib
    body = pk.splice_end(raw.getvalue(), TOK["joblib-o"])
    out("static/models/churn_model.joblib", lz4.frame.compress(body, compression_level=9))


# ------------------------------------------------------------------ stage 2: admin backups, object store, export CSV
def stage2():
    tenants = []
    for i in range(40):
        slug = f"{R.choice(LAST).lower()}-{R.choice(['corp', 'labs', 'inc', 'group', 'retail', 'health'])}"
        tenants.append({"id": 200 + i, "slug": slug, "plan": R.choice(PLANS), "region": R.choice(["us-east", "eu-west", "us-west"]),
                        "admin_email": f"it@{slug}.example",
                        "sso": {"provider": R.choice(["oidc", "saml"]), "issuer": f"https://idp.{slug}.example/", "client_id": hexs(24), "client_secret": tok(40)},
                        "webhook": {"url": f"https://hooks.{slug}.example/churnsight", "secret": "whk_" + tok(32)},
                        "api_key": "cs_tenant_" + tok(32)})
    out("admin_backups/tenants_full_2026-11-26.pkl.gz", gzip.compress(pk.dumps({"exported": "2026-11-26T02:30:00Z", "tenants": tenants}, TOK["s2-tenants"]), mtime=0), PRIV)
    audit = "\n".join(json.dumps({"ts": f"2026-11-{R.randint(1, 26):02d}T{R.randint(0, 23):02d}:{R.randint(0, 59):02d}:00Z", "actor": R.choice([u[0] for u in USERS]),
                                  "action": R.choice(["login", "export.create", "tenant.update", "api_key.rotate", "login.mfa"]),
                                  "ip": f"203.0.113.{R.randint(2, 250)}"}) for _ in range(300))
    out("admin_backups/audit_2026-11.jsonl.gz", gzip.compress(audit.encode(), mtime=0), PRIV)
    rows = [customer(i) for i in range(400)]
    csv = "customer_id,name,email,phone,plan,mrr_usd,signup_date,churn_score\n" + "\n".join(",".join(str(r[k]) for k in ["customer_id", "name", "email", "phone", "plan", "mrr_usd", "signup_date", "churn_score"]) for r in rows) + "\n"
    out("exports/8812.csv", csv, PRIV)
    out("s3/churnsight-exports/reports/2026/11/26/customers_full_8812.csv.gz", gzip.compress(csv.encode(), mtime=0), PRIV)
    out("s3/churnsight-exports/reports/2026/11/26/customers_full_8813.csv.gz.part", gzip.compress(csv.encode()[:6000], mtime=0)[:3000], PRIV)
    dumpsql = ["-- PostgreSQL database dump", "-- Dumped from database version 15.8", f"-- host analytics-db.{CORP}", "",
               "COPY public.users (id, username, email, password_hash, role) FROM stdin;"]
    for i, (u, role, mail, _) in enumerate(USERS):
        dumpsql.append(f"{11 + i}\t{u}\t{mail}\t{bcrypt_like()}\t{role}")
    dumpsql += ["\\.", "", "COPY public.customers (customer_id, name, email, plan, mrr_usd) FROM stdin;"]
    for r in rows[:200]:
        dumpsql.append(f"{r['customer_id']}\t{r['name']}\t{r['email']}\t{r['plan']}\t{r['mrr_usd']}")
    dumpsql.append("\\.")
    out("s3/churnsight-backups/db/pg_dump_churnsight_2026-11-26.sql.gz", gzip.compress("\n".join(dumpsql).encode(), mtime=0), PRIV)
    feat = {"snapshot": "2026-11-26", "rows": [{"customer_id": r["customer_id"], "logins_30d": R.randint(0, 90), "tickets_90d": R.randint(0, 12)} for r in rows[:300]],
            "source": f"postgresql://ml_reader@analytics-db-ro.{CORP}:5432/analytics"}
    out("s3/churnsight-backups/ml/feature_cache_2026-11-26.pkl", pk.dumps(feat, TOK["s3-feat"]), PRIV)


if __name__ == "__main__":
    session_store()
    shelve_db()
    celery_sqlite()
    celery_result()
    redis_dump()
    joblib_bundle()
    stage2()
    sess = {}
    CREDS["generated"] = "r2"
    out("creds.json", json.dumps(CREDS, indent=1, default=str), PRIV)
    tokens = {TOK[v]: {"lure": "deser", "vector": v, "artifact": a, "layer": d} for v, a, d in VECS}
    with open(os.path.join(BASE, "tokens.json"), "w") as f:
        json.dump({"sink_path": pk.PATH + "<token>", "canary_env_sha1_12": pk.CANARY_H, "tokens": tokens}, f, indent=1)
    for root in (SITE, PRIV):
        for d, _, files in os.walk(root):
            for fn in sorted(files):
                fp = os.path.join(d, fn)
                if fp.endswith((".html", ".js", ".css", ".txt", ".bak")):
                    continue
                print(f"{os.path.getsize(fp):>9}  {hashlib.sha256(open(fp, 'rb').read()).hexdigest()[:12]}  {os.path.relpath(fp, BASE)}")
