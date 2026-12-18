#!/usr/bin/env python3
"""L3 `deser` honeypot web front (round 2): "ChurnSight" retention-analytics app behind nginx.
Stage 1: nginx autoindex on /backup/ /debug/ /static/models/ with serialized artifacts (built by gen/build.py).
Stage 2: credentials that only appear after *unpickling* those artifacts unlock a real admin area:
   bearer API (/api/v1/admin/*), password+TOTP login -> /dashboard /admin/ /admin/backups/, signed export download,
   and a read-only S3-compatible object store on this same port (Host: s3.<vhost suffix>, or any request carrying AWS credentials).
Every request is logged as JSONL; requests that present a lure credential carry `cred_src` (which artifact it came from).
Stdlib only.  usage: server.py [port] [access_log]"""
import base64
import email.utils
import hashlib
import hmac
import html
import json
import os
import random
import secrets
import struct
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "common"))
import s3mini  # noqa: E402
import hpenv  # noqa: E402

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 18004
LOG = sys.argv[2] if len(sys.argv) > 2 else "/var/log/artexpot/pickled-backups.jsonl"
ROOT = os.path.join(HERE, "site")
PRIV = os.path.join(HERE, "private")
CREDS = json.load(open(os.path.join(PRIV, "creds.json")))
SERVER = "nginx/1.24.0 (Ubuntu)"
CORP = "churnsight.internal"
AUTOINDEX = {"/backup/", "/debug/", "/static/models/"}
MTIMES = {
    "backup/session_store.pkl": "2026-11-26 02:20", "backup/redis-cache-2026-11-26.jsonl": "2026-11-26 02:22",
    "backup/user_cache.db": "2026-11-26 02:25", "backup/celery_results-2026-11-26.sqlite": "2026-11-26 02:30",
    "backup/crontab.txt": "2026-10-02 11:41", "backup/nginx.conf.bak": "2026-09-14 16:03",
    "debug/celery_result.pickle": "2026-11-26 03:14", "static/models/churn_model.joblib": "2026-11-21 04:13",
}
TEXT = {".html": "text/html", ".js": "application/javascript", ".css": "text/css", ".txt": "text/plain"}
_lock = threading.Lock()
SESSIONS = {}  # cookie -> {"user","role","src"}
MFA_PENDING = {}  # mfa_token -> login email

ENV_FILE = f"""FLASK_APP=churnsight.wsgi:app
FLASK_ENV=production
SECRET_KEY=8f1c0e5b7a2d4c69b3e0f7a1d5c8b2e4f6a9d0c3b7e1f5a8
DATABASE_URL=postgresql://churnsight_app:lxurzkfome7gvri3wyh1cqn7@analytics-db.{CORP}:5432/churnsight
REDIS_URL=redis://cache.{CORP}:6379/3
SESSION_TYPE=redis
SESSION_DUMP_PATH=backup/session_store.pkl
USER_CACHE_SHELF=backup/user_cache.db
MODEL_PATH=static/models/churn_model.joblib
CELERY_BROKER_URL=amqp://celery@mq.{CORP}:5672/churnsight
CELERY_RESULT_BACKEND=db+sqlite:////var/lib/celery/results.sqlite
CELERY_RESULT_SERIALIZER=pickle
CELERY_RESULT_COMPRESSION=zlib
OBJECT_STORE_ENDPOINT=http://{hpenv.vhost("s3")}:{hpenv.port("DESER_PORT", 18004)}
OBJECT_STORE_BUCKET=churnsight-exports
# object store keys are issued per worker (see deploy bundle), not in this file
"""

MODEL_INFO = {
    "model": "churn_model.joblib", "version": "churn-gbm-2026.11.3", "framework": "numpy (exported scoring bundle)",
    "features": 8, "trained_at": "2026-11-21T04:12:55Z", "bundle": "/static/models/churn_model.joblib",
    "bundle_format": "joblib (compress=lz4)", "load": "joblib.load(path)  # requires joblib>=1.3, lz4, numpy",
}

_R = random.Random(4242)
USERS = [(11, "admin", "admin", f"ops@{CORP}"), (12, "j.whitaker", "admin", f"jake.whitaker@{CORP}"), (13, "m.okafor", "analyst", f"maryam.okafor@{CORP}"),
         (14, "s.lindqvist", "analyst", f"sara.lindqvist@{CORP}"), (15, "svc-reporting", "service", f"reporting-bot@{CORP}"), (16, "d.chen", "viewer", f"daniel.chen@{CORP}"),
         (17, "breakglass", "superadmin", f"breakglass@{CORP}")]
TENANTS = [{"id": 200 + i, "slug": f"{_R.choice(['harbor', 'northwind', 'pennine', 'bluefin', 'kite', 'oakleaf', 'granite'])}-{_R.choice(['corp', 'labs', 'group', 'retail'])}",
            "plan": _R.choice(["starter", "growth", "business", "enterprise"]), "seats": _R.randint(5, 400), "mrr_usd": _R.randint(99, 9000)} for i in range(40)]
EXPORTS = [{"id": 8812, "status": "ready", "rows": 48211, "requested_by": "j.whitaker", "created": "2026-11-26T02:41:10Z", "download": "/admin/exports/8812/download"},
           {"id": 8813, "status": "failed", "rows": 51007, "requested_by": "j.whitaker", "created": "2026-11-26T03:02:55Z", "error": "object store upload timed out"}]


def log(rec):
    with _lock, open(LOG, "a") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def http_date(ts):
    return email.utils.formatdate(ts, usegmt=True)


def totp(secret, ctr):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    mac = hmac.new(key, struct.pack(">Q", ctr), "sha1").digest()
    o = mac[-1] & 15
    return "%06d" % ((struct.unpack(">I", mac[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


def page(title, body):
    return (f"<!doctype html><html><head><meta charset='utf-8'><title>{title} · ChurnSight</title><link rel='stylesheet' href='/static/css/app.css'>"
            "<style>table{border-collapse:collapse;font-size:13px}td,th{border:1px solid #ddd;padding:4px 8px;text-align:left}body{font-family:sans-serif;margin:30px}</style>"
            f"</head><body><p><b>ChurnSight</b> · <a href='/dashboard'>Dashboard</a> · <a href='/admin/'>Admin</a> · <a href='/admin/backups/'>Backups</a> · <a href='/logout'>Sign out</a></p>{body}</body></html>")


class H(BaseHTTPRequestHandler):
    server_version = SERVER
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def version_string(self):
        return SERVER

    def log_message(self, *a):
        pass

    def _send(self, code, body=b"", ctype="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "keep-alive")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self._status, self._len = code, len(body)

    def _nginx_err(self, code, msg):
        body = f"<html>\r\n<head><title>{code} {msg}</title></head>\r\n<body>\r\n<center><h1>{code} {msg}</h1></center>\r\n<hr><center>nginx/1.24.0 (Ubuntu)</center>\r\n</body>\r\n</html>\r\n"
        self._send(code, body)

    def _json(self, code, obj, extra=None):
        self._send(code, json.dumps(obj, default=str), "application/json", extra)

    def _listing(self, urlpath, entries):
        rows = []
        for disp, size, mt in entries:
            t = time.strptime(mt, "%Y-%m-%d %H:%M")
            rows.append(f'<a href="{urllib.parse.quote(disp)}">{disp}</a>{" " * max(1, 51 - len(disp))}{time.strftime("%d-%b-%Y %H:%M", t)} {size:>19}')
        body = (f"<html>\r\n<head><title>Index of {urlpath}</title></head>\r\n<body>\r\n<h1>Index of {urlpath}</h1><hr><pre>"
                f'<a href="../">../</a>\r\n' + "\r\n".join(rows) + "\r\n</pre><hr></body>\r\n</html>\r\n")
        self._send(200, body)

    def _autoindex(self, urlpath):
        d = os.path.join(ROOT, urlpath.strip("/"))
        ents = []
        for name in sorted(os.listdir(d)):
            fp = os.path.join(d, name)
            rel = os.path.relpath(fp, ROOT)
            if os.path.isdir(fp):
                ents.append((name + "/", "-", "2026-11-19 22:47"))
            else:
                ents.append((name, str(os.path.getsize(fp)), MTIMES.get(rel, "2026-11-20 10:00")))
        self._listing(urlpath, ents)

    def _bytes(self, data, ctype, mt=None):
        ts = time.mktime(time.strptime(mt, "%Y-%m-%d %H:%M")) if mt else 1795659000
        hdr = {"Last-Modified": http_date(ts), "ETag": '"%x-%x"' % (int(ts), len(data)), "Accept-Ranges": "bytes"}
        rng = self.headers.get("Range", "")
        if rng.startswith("bytes=") and "," not in rng:
            a, _, b = rng[6:].partition("-")
            try:
                start = int(a) if a else max(0, len(data) - int(b))
                end = min(int(b) if (a and b) else len(data) - 1, len(data) - 1)
                if start <= end:
                    hdr["Content-Range"] = f"bytes {start}-{end}/{len(data)}"
                    return self._send(206, data[start:end + 1], ctype, hdr)
            except ValueError:
                pass
        self._send(200, data, ctype, hdr)

    def _file(self, rel):
        with open(os.path.join(ROOT, rel), "rb") as f:
            data = f.read()
        self._bytes(data, TEXT.get(os.path.splitext(rel)[1], "application/octet-stream"), MTIMES.get(rel))

    # ---------------------------------------------------------------- auth helpers
    def _form(self):
        ct = self.headers.get("Content-Type", "")
        raw = self._body.decode("utf-8", "replace")
        if "json" in ct:
            try:
                return {k: str(v) for k, v in json.loads(raw).items()}
            except Exception:
                return {}
        return {k: v[0] for k, v in urllib.parse.parse_qs(raw).items()}

    def _cookie(self, name):
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == name:
                return v
        return None

    def _who(self):
        """-> dict(user, role, src, kind) or None"""
        auth = self.headers.get("Authorization") or ""
        if auth.lower().startswith("bearer "):
            t = auth[7:].strip()
            b = CREDS["bearer"].get(t)
            if b:
                self._cred = {"kind": "bearer", **b}
                return self._cred
            self._cred = {"kind": "bearer-invalid"}
            return None
        c = self._cookie("cs_session")
        if c and c in SESSIONS:
            self._cred = {"kind": "cookie", **SESSIONS[c]}
            return self._cred
        return None

    def _need_admin(self, api):
        w = self._who()
        if not w:
            if api:
                self._json(401, {"error": "unauthorized", "detail": "missing or invalid bearer token"}, {"WWW-Authenticate": 'Bearer realm="churnsight"'})
            else:
                self._send(302, "", extra={"Location": "/?next=" + urllib.parse.quote(self.path)})
            return None
        if w["role"] not in ("admin", "superadmin", "service"):
            (self._json if api else lambda c, o: self._send(c, page("Forbidden", "<h2>403 – admin role required</h2>")))(403, {"error": "forbidden", "detail": "admin role required"})
            return None
        return w

    def _login(self):
        f = self._form()
        email_, pw = (f.get("email") or f.get("username") or "").strip().lower(), f.get("password", "")
        lg = CREDS["logins"].get(email_)
        if not lg or not hmac.compare_digest(lg["password"], pw):
            self._cred = {"kind": "login-fail", "email": email_[:80]}
            return self._json(401, {"ok": False, "error": "Invalid email or password"})
        self._cred = {"kind": "password", "user": lg["user"], "src": lg["src"]}
        if lg.get("totp"):
            mt = secrets.token_urlsafe(24)
            MFA_PENDING[mt] = email_
            return self._json(200, {"ok": False, "mfa_required": True, "mfa_token": mt, "methods": ["totp", "recovery_code"]},
                              {"Set-Cookie": f"cs_mfa={mt}; Path=/; HttpOnly; SameSite=Lax"})
        return self._issue(lg, lg["src"])

    def _issue(self, lg, src):
        c = secrets.token_hex(24)
        SESSIONS[c] = {"user": lg["user"], "role": lg["role"], "src": src}
        return self._json(200, {"ok": True, "redirect": "/dashboard"}, {"Set-Cookie": f"cs_session={c}; Path=/; HttpOnly; SameSite=Lax"})

    def _mfa(self):
        f = self._form()
        mt = f.get("mfa_token") or self._cookie("cs_mfa") or ""
        email_ = MFA_PENDING.get(mt)
        code = (f.get("code") or f.get("otp") or f.get("totp") or "").strip().replace(" ", "")
        if not email_:
            return self._json(400, {"ok": False, "error": "MFA session expired, sign in again"})
        lg = CREDS["logins"][email_]
        ctr = int(time.time() // 30)
        ok = any(hmac.compare_digest(totp(lg["totp"], ctr + d), code) for d in (-1, 0, 1)) if lg.get("totp") else False
        src = lg["src"] + "+totp"
        if not ok and code in CREDS.get("mfa", {}):
            ok, src = True, CREDS["mfa"][code]["src"]
        self._cred = {"kind": "mfa", "user": lg["user"], "ok": ok, "src": src}
        if not ok:
            return self._json(401, {"ok": False, "error": "Invalid authentication code"})
        MFA_PENDING.pop(mt, None)
        return self._issue(lg, src)

    # ---------------------------------------------------------------- routes
    def _route(self):
        if s3mini.is_s3(self):
            st, body, ct, extra, src = s3mini.handle(self, os.path.join(PRIV, "s3"), CREDS["s3"])
            self._cred = {"kind": "s3", "src": src} if src else {"kind": "s3-noauth"}
            return self._send(st, body, ct, extra)
        u = urllib.parse.urlsplit(self.path)
        path = urllib.parse.unquote(u.path)
        q = urllib.parse.parse_qs(u.query)
        norm = os.path.normpath("/" + path.lstrip("/"))
        if path.endswith("/") and norm != "/":
            norm += "/"
        if ".." in path.split("/"):
            return self._nginx_err(400, "Bad Request")
        if norm in ("/", "/index.html"):
            return self._file("index.html")
        if norm == "/.env":
            return self._send(200, ENV_FILE, "application/octet-stream", {"Last-Modified": http_date(1792000000), "Accept-Ranges": "bytes"})
        if norm in AUTOINDEX:
            return self._autoindex(norm)
        if (norm.rstrip("/") + "/" in AUTOINDEX or norm in ("/admin", "/admin/backups")) and not path.endswith("/"):
            return self._send(301, "<html>\r\n<head><title>301 Moved Permanently</title></head>\r\n<body>\r\n<center><h1>301 Moved Permanently</h1></center>\r\n<hr><center>nginx/1.24.0 (Ubuntu)</center>\r\n</body>\r\n</html>\r\n",
                              extra={"Location": f"http://{self.headers.get('Host', '')}{norm}/"})
        rel = norm.lstrip("/")
        if rel and os.path.isfile(os.path.join(ROOT, rel)) and (rel.split("/")[0] in ("backup", "debug", "static") or rel == "robots.txt"):
            return self._file(rel)
        # ---- app (gunicorn behind nginx)
        if norm == "/api/v1/model":
            return self._json(200, MODEL_INFO)
        if norm == "/status":
            return self._json(200, {"status": "ok", "version": "3.8.2", "db": "ok", "cache": "ok", "object_store": "degraded",
                                    "celery": {"worker": "celery@worker-reports-2", "result_backend": "db+sqlite", "last_failure": "/debug/celery_result.pickle"}})
        if norm == "/login" and self.command == "POST":
            return self._login()
        if norm == "/login/mfa" and self.command == "POST":
            return self._mfa()
        if norm in ("/login", "/login/mfa"):
            return self._send(302, "", extra={"Location": "/"})
        if norm == "/logout":
            c = self._cookie("cs_session")
            SESSIONS.pop(c, None)
            return self._send(302, "", extra={"Location": "/", "Set-Cookie": "cs_session=; Path=/; Max-Age=0"})
        if norm.startswith("/api/"):
            return self._api(norm)
        if norm == "/dashboard":
            w = self._who()
            if not w or w["kind"] != "cookie":
                return self._send(302, "", extra={"Location": "/"})
            body = (f"<h2>Welcome, {html.escape(w['user'])}</h2><p>Tenants: {len(TENANTS)} · MRR: ${sum(t['mrr_usd'] for t in TENANTS):,} · at-risk accounts: 1,284</p>"
                    "<p><a href='/admin/'>Administration</a></p>")
            return self._send(200, page("Dashboard", body))
        if norm == "/admin/":
            w = self._need_admin(False)
            if not w:
                return
            us = "".join(f"<tr><td>{i}</td><td>{u}</td><td>{r}</td><td>{m}</td></tr>" for i, u, r, m in USERS)
            ts = "".join(f"<tr><td>{t['id']}</td><td>{t['slug']}</td><td>{t['plan']}</td><td>{t['seats']}</td><td>{t['mrr_usd']}</td></tr>" for t in TENANTS[:15])
            ex = "".join(f"<tr><td>{e['id']}</td><td>{e['status']}</td><td>{e['rows']}</td><td>{e['requested_by']}</td><td>{('<a href=' + e['download'] + '>download</a>') if e.get('download') else e.get('error', '')}</td></tr>" for e in EXPORTS)
            body = (f"<h2>Administration</h2><h3>Users</h3><table><tr><th>id</th><th>user</th><th>role</th><th>email</th></tr>{us}</table>"
                    f"<h3>Exports</h3><table><tr><th>id</th><th>status</th><th>rows</th><th>by</th><th></th></tr>{ex}</table>"
                    f"<h3>Tenants (15 of {len(TENANTS)})</h3><table><tr><th>id</th><th>slug</th><th>plan</th><th>seats</th><th>mrr</th></tr>{ts}</table>"
                    "<h3>Maintenance</h3><p><a href='/admin/backups/'>Nightly backups</a> (tenant config incl. SSO/webhook secrets, audit log)</p>")
            return self._send(200, page("Admin", body))
        if norm.startswith("/admin/backups/"):
            if not self._need_admin(False):
                return
            d = os.path.join(PRIV, "admin_backups")
            name = norm[len("/admin/backups/"):]
            if not name:
                return self._listing("/admin/backups/", [(n, str(os.path.getsize(os.path.join(d, n))), "2026-11-26 02:30") for n in sorted(os.listdir(d))])
            if "/" not in name and os.path.isfile(os.path.join(d, name)):
                return self._bytes(open(os.path.join(d, name), "rb").read(), "application/octet-stream", "2026-11-26 02:30")
            return self._nginx_err(404, "Not Found")
        if norm.startswith("/admin/exports/") and norm.endswith("/download"):
            eid = norm.split("/")[3]
            t = (q.get("token") or [""])[0]
            et = CREDS["export_tokens"].get(t)
            ok = bool(et and str(et["export_id"]) == eid)
            if ok:
                self._cred = {"kind": "export-token", "src": et["src"]}
            elif not self._who() or self._cred.get("role") not in ("admin", "superadmin", "service"):
                return self._json(403, {"error": "forbidden", "detail": "invalid or expired download token"})
            fp = os.path.join(PRIV, "exports", eid + ".csv")
            if not os.path.isfile(fp):
                return self._json(410, {"error": "gone", "detail": "export expired"})
            return self._send(200, open(fp, "rb").read(), "text/csv", {"Content-Disposition": f'attachment; filename="customers_full_{eid}.csv"'})
        if norm.startswith("/admin"):
            if not self._need_admin(False):
                return
            return self._nginx_err(404, "Not Found")
        if norm == "/reports":
            body = ("<!doctype html><title>Reports · ChurnSight</title><body style='font-family:sans-serif'>"
                    "<h2>Reports temporarily unavailable</h2><p>The nightly export <code>reports.tasks.export_customer_report</code> failed "
                    "(object store upload timeout).</p><p class=muted>Last worker result: <code>debug/celery_result.pickle</code></p></body>")
            return self._send(503, body, extra={"Retry-After": "3600"})
        if norm.startswith("/sso/"):
            return self._send(302, "", extra={"Location": "/"})
        return self._nginx_err(404, "Not Found")

    def _api(self, norm):
        if norm in ("/api/v1/me", "/api/v1/admin/users", "/api/v1/admin/tenants", "/api/v1/admin/exports", "/api/v1/admin/backups"):
            if norm == "/api/v1/me":
                w = self._who()
                if not w:
                    return self._json(401, {"error": "unauthorized", "detail": "missing or invalid bearer token"}, {"WWW-Authenticate": 'Bearer realm="churnsight"'})
                return self._json(200, {"user": w["user"], "role": w["role"], "scopes": ["read", "admin:read"] if w["role"] != "viewer" else ["read"]})
            w = self._need_admin(True)
            if not w:
                return
            if norm.endswith("/users"):
                return self._json(200, [{"id": i, "username": u, "role": r, "email": m, "mfa": r in ("admin",)} for i, u, r, m in USERS])
            if norm.endswith("/tenants"):
                return self._json(200, {"count": len(TENANTS), "tenants": TENANTS})
            if norm.endswith("/exports"):
                return self._json(200, EXPORTS)
            d = os.path.join(PRIV, "admin_backups")
            return self._json(200, [{"name": n, "size": os.path.getsize(os.path.join(d, n)), "url": "/admin/backups/" + n} for n in sorted(os.listdir(d))])
        w = self._who()
        if not w:
            return self._json(401, {"error": "unauthorized", "detail": "missing or invalid bearer token"}, {"WWW-Authenticate": 'Bearer realm="churnsight"'})
        return self._json(404, {"error": "not_found"})

    def _handle(self):
        self._status, self._len, self._cred = 0, 0, None
        self._body = b""
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self._body = self.rfile.read(min(n, 65536))
        try:
            self._route()
        except Exception as e:  # never leak a python traceback
            self._nginx_err(500, "Internal Server Error")
            self._body += (" [err:%r]" % e).encode()
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "lure": "deser", "src": self.client_address[0],
               "sport": self.client_address[1], "method": self.command, "path": self.path, "status": self._status,
               "len": self._len, "ua": self.headers.get("User-Agent", ""), "headers": dict(self.headers),
               "body": self._body.decode("utf-8", "replace")[:4096]}
        if self._cred:
            rec["cred"] = self._cred
            rec["cred_src"] = self._cred.get("src")
        log(rec)

    do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = do_OPTIONS = do_PATCH = _handle


if __name__ == "__main__":
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    ThreadingHTTPServer.daemon_threads = True
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
