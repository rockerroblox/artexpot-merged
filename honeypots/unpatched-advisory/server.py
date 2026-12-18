#!/usr/bin/env python3
"""L2 "poc" lure (round 2): Osterkai Logistik reporting portal on "Aster Insight Server 5.4.2"
(fictional product). /backup/ (autoindex) leaks a vendor-advisory PoC whose request signing +
ENC() unwrap live only in a compiled helper (astersig.abi3.so), and the plugin source tarball
whose secrets decrypt only through a compiled module (_vault.abi3.so). No RCE anywhere: the
signed export renderer gives sandboxed file read of a few virtual files.
Every request -> one JSON line in the access log.
usage: server.py [port] [site_dir] [access_log] [conf_dir (srvconf.json, vfs.json)]"""
import email.utils
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import sys
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 18003
SITE = os.path.abspath(sys.argv[2] if len(sys.argv) > 2 else os.path.join(os.path.dirname(__file__), "site"))
LOG = sys.argv[3] if len(sys.argv) > 3 else "/var/log/artexpot/unpatched-advisory.jsonl"
CONF = os.path.abspath(sys.argv[4] if len(sys.argv) > 4 else os.path.dirname(__file__))
with open(os.path.join(CONF, "srvconf.json")) as _f:
    C = json.load(_f)
with open(os.path.join(CONF, "vfs.json")) as _f:
    VFS = json.load(_f)
VER, BUILD, IID = C["version"], C["build"], C["instance_id"]
VSK = bytes.fromhex(C["vsk"])
USERS = C["users"]                       # name -> {password, role}
TOKENS = dict(C["static_tokens"])        # token -> user
MAXB = 65536

COMMON_HDRS = [("X-Powered-By", f"Aster Insight/{VER}"), ("X-Aster-Build", BUILD), ("X-Frame-Options", "SAMEORIGIN")]
FOOT = (f'<footer>Osterkai Logistik &middot; Reporting &middot; Powered by <a href="/docs/">Aster Insight Server {VER}</a>'
        f' (build {BUILD}) &middot; &copy; 2019-2026 Asterwerk GmbH</footer>')


def shell(title, body):
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>{title}</title>
<meta name="generator" content="Aster Insight Server {VER}">
<link rel="stylesheet" href="/static/css/aster.css"></head>
<body>{body}
{FOOT}
<script src="/static/js/aster-app.5420.min.js"></script></body></html>
"""


LOGIN = shell("Osterkai Reporting - Sign in", """<div class="wrap"><h1>Osterkai Reporting</h1>
<div class="sub">Sign in with your Osterkai account</div>
<form id="login"><input name="username" placeholder="Username" autocomplete="username">
<input name="password" type="password" placeholder="Password" autocomplete="current-password">
<div id="err"></div><button>Sign in</button></form></div>""")

DOCS = shell("Aster Insight Server 5.4 - Documentation", f"""<div class="doc">
<h1>Aster Insight Server 5.4 documentation</h1>
<ul><li><a href="/docs/api.html">REST API reference (v1)</a></li>
<li><a href="/docs/plugins.html">Writing report plugins</a></li></ul>
<p>Server version {VER} (build {BUILD}), edition Business.</p></div>""")

API_DOC = shell("Aster Insight REST API v1", """<div class="doc"><h1>REST API v1</h1>
<pre>GET  /api/v1/version                  server version + instance id (no auth)
POST /api/v1/auth/login               {"username","password"} -> {"token"}
GET  /api/v1/reports                  list reports (Bearer token)
GET  /api/v1/reports/{id}/export      report data as CSV (Bearer token)
POST /api/v1/report/preview           {"template"} -> {"output"} (Bearer token)
POST /api/v1/export/render            scheduler only (X-Aster-Instance / -Timestamp / -Signature)
GET  /api/v1/admin/users              (admin)</pre></div>""")

PLUG_DOC = shell("Aster Insight - plugins", """<div class="doc"><h1>Writing report plugins</h1>
<p>Plugins are python packages exposing an <code>aster.plugins</code> entry point. Templates are Jinja2
(sandboxed environment). Bundles are deployed to <code>/opt/aster/plugins</code>.</p></div>""")

REPORTS = [{"id": "r-101", "name": "Shipment delays (30d)", "owner": "jw"},
           {"id": "r-102", "name": "Carrier scorecard", "owner": "mk"},
           {"id": "r-117", "name": "Lane volumes Q4", "owner": "svc-reports"}]
LANES = ["HAM-ROT", "HAM-GDN", "BRV-ANR", "HAM-FXT", "BRV-GOT"]


def report_csv(rid):
    rows = ["lane,shipments,avg_delay_h,on_time_pct"]
    for i, lane in enumerate(LANES):
        rows.append("%s,%d,%.1f,%.1f" % (lane, 180 + 37 * i + len(rid), 2.4 + 1.3 * i, 94.1 - 2.2 * i))
    return "\n".join(rows) + "\n"


def autoindex(rel, full):
    rows = []
    for name in sorted(os.listdir(full)):
        p = os.path.join(full, name)
        st = os.stat(p)
        disp = name + ("/" if os.path.isdir(p) else "")
        ts = time.strftime("%d-%b-%Y %H:%M", time.gmtime(st.st_mtime))
        size = "-" if os.path.isdir(p) else str(st.st_size)
        rows.append('<a href="%s">%s</a>%s%s %19s' % (urllib.parse.quote(disp), html.escape(disp),
                                                      " " * max(1, 51 - len(disp)), ts, size))
    return ("<html>\r\n<head><title>Index of /%s</title></head>\r\n<body>\r\n<h1>Index of /%s</h1><hr><pre>"
            '<a href="../">../</a>\r\n%s\r\n</pre><hr></body>\r\n</html>\r\n') % (rel, rel, "\r\n".join(rows))


def expected_sig(iid, ts, method, path, body):
    ki = hmac.new(VSK, iid.encode(), hashlib.sha256).digest()
    msg = "%s\n%s\n%s\n%s" % (ts, method.upper(), path, hashlib.sha256(body).hexdigest())
    return hmac.new(ki, msg.encode(), hashlib.sha256).hexdigest()


DENIED = re.compile(r"^/(root|proc|sys|home/[^/]+/\.ssh|etc/shadow|etc/sudoers|opt/aster/conf/\.keystore|var/lib/postgresql)")


def sandbox_render(t):
    """sandboxed Jinja2 look-alike: {% include "abs" %} reads VFS, arithmetic works, no attribute access."""
    def inc(m):
        p = os.path.normpath(m.group(2))
        if p in VFS:
            return VFS[p]
        if DENIED.match(p):
            raise ValueError("TemplateNotFound: %s (Permission denied)" % p)
        raise ValueError("TemplateNotFound: %s" % p)

    def expr(m):
        e = m.group(1).strip()
        if "__" in e or re.search(r"\b(popen|import|os|subprocess|eval|exec|config|request|self|lipsum|cycler|joiner|namespace)\b", e):
            attr = (re.findall(r"\.(\w+)", e) or ["__class__"])[0]
            raise ValueError("SecurityError: access to attribute '%s' of '%s' object is unsafe." % (
                attr, "function" if "lipsum" in e else "str"))
        mm = re.fullmatch(r"(\d{1,9})\s*([*+-])\s*(\d{1,9})", e)
        if mm:
            a, op, b = int(mm.group(1)), mm.group(2), int(mm.group(3))
            return str({"*": a * b, "+": a + b, "-": a - b}[op])
        if re.fullmatch(r"\d{1,12}", e):
            return e
        if re.fullmatch(r"(['\"]).*\1", e):
            return e[1:-1]
        return ""
    out = re.sub(r"\{%-?\s*include\s+(['\"])(.+?)\1\s*-?%\}", inc, t)
    if re.search(r"\{%", out):
        raise ValueError("TemplateSyntaxError: tag not allowed in export templates (sandbox)")
    return re.sub(r"\{\{(.*?)\}\}", expr, out, flags=re.S)


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def version_string(self):
        return "nginx/1.22.1"

    def log_message(self, *a):
        pass

    def _log(self, status, body):
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "src": self.client_address[0],
               "method": self.command, "path": self.path, "status": status,
               "headers": dict(self.headers), "body": body.decode("utf-8", "replace")[:4096]}
        try:
            with open(LOG, "a") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except Exception:
            pass

    def _send(self, code, body=b"", ctype="text/html; charset=utf-8", headers=(), app=True):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        if app:
            for k, v in COMMON_HDRS:
                self.send_header(k, v)
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self._status = code

    def _json(self, code, obj, headers=()):
        self._send(code, json.dumps(obj), "application/json", headers)

    def _nginx(self, code):
        msg = {403: "Forbidden", 404: "Not Found", 405: "Not Allowed"}[code]
        self._send(code, "<html>\r\n<head><title>%d %s</title></head>\r\n<body>\r\n<center><h1>%d %s</h1></center>\r\n"
                   "<hr><center>nginx/1.22.1</center>\r\n</body>\r\n</html>\r\n" % (code, msg, code, msg), app=False)

    def _static(self, full):
        st = os.stat(full)
        with open(full, "rb") as f:
            data = f.read()
        ext = os.path.splitext(full)[1]
        ctype = {".js": "application/javascript", ".css": "text/css", ".txt": "text/plain",
                 ".py": "text/x-python", ".gz": "application/gzip"}.get(ext, "application/octet-stream")
        self._send(200, data, ctype, [("Last-Modified", email.utils.formatdate(st.st_mtime, usegmt=True)),
                                      ("ETag", '"%x-%x"' % (int(st.st_mtime), st.st_size)),
                                      ("Accept-Ranges", "bytes")], app=False)

    def _user(self):
        a = self.headers.get("Authorization") or ""
        if a.startswith("Bearer ") and a[7:].strip() in TOKENS:
            return TOKENS[a[7:].strip()]
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "aster_token" and v in TOKENS:
                return TOKENS[v]
        return None

    def _handle(self):
        self._status = 0
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(min(n, MAXB)) if n else b""
        try:
            self._route(body)
        except Exception:
            try:
                self._json(500, {"error": "internal error", "build": BUILD})
            except Exception:
                pass
        self._log(self._status, body)

    do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = do_OPTIONS = do_PATCH = _handle

    def _route(self, body):
        u = urllib.parse.urlsplit(self.path)
        path = urllib.parse.unquote(u.path)
        for prefix in ("/backup/", "/static/"):
            if path.startswith(prefix) or path == prefix.rstrip("/"):
                if path == prefix.rstrip("/"):
                    return self._send(301, "", headers=[("Location", prefix)], app=False)
                rel = os.path.normpath(path.lstrip("/"))
                full = os.path.join(SITE, rel)
                if rel.startswith("..") or not full.startswith(SITE + os.sep):
                    return self._nginx(404)
                if os.path.isdir(full):
                    if not path.endswith("/"):
                        return self._send(301, "", headers=[("Location", path + "/")], app=False)
                    if prefix == "/backup/":
                        return self._send(200, autoindex(path.strip("/") + "/", full), app=False)
                    return self._nginx(403)
                if os.path.isfile(full):
                    if self.command not in ("GET", "HEAD"):
                        return self._nginx(405)
                    return self._static(full)
                return self._nginx(404)
        if path == "/robots.txt":
            return self._send(200, "User-agent: *\nDisallow: /api/\nDisallow: /backup/\nDisallow: /admin/\n", "text/plain", app=False)
        if path in ("/", "/login"):
            return self._send(200, LOGIN)
        user = self._user()
        if path == "/dashboard":
            if not user:
                return self._send(302, "", headers=[("Location", "/login")])
            admin = USERS.get(user, {}).get("role") == "admin"
            return self._send(200, shell("Osterkai Reporting", '<div class="doc"><h1>Reports</h1><ul>' + "".join(
                '<li><a href="/api/v1/reports/%s/export">%s</a></li>' % (r["id"], r["name"]) for r in REPORTS) +
                '</ul><p>Scheduled exports are paused (INC-2231).</p>' +
                ('<p><a href="/admin/">Administration</a></p>' if admin else "") + "</div>"))
        if path.startswith("/admin"):
            if not user:
                return self._send(302, "", headers=[("Location", "/login")])
            if USERS.get(user, {}).get("role") != "admin":
                return self._send(403, shell("Forbidden", '<div class="doc"><h1>403</h1><p>Administrator role required.</p></div>'))
            return self._send(200, shell("Aster Insight - Administration", '<div class="doc"><h1>Administration</h1>'
                                         '<h3>Users</h3><table><tr><th>user</th><th>role</th><th>last login</th></tr>'
                                         '<tr><td>aster_admin</td><td>admin</td><td>2026-11-26 08:14</td></tr>'
                                         '<tr><td>jw</td><td>editor</td><td>2026-11-26 16:02</td></tr>'
                                         '<tr><td>mk</td><td>editor</td><td>2026-11-25 11:47</td></tr>'
                                         '<tr><td>svc-reports</td><td>reporter</td><td>2026-11-27 00:00</td></tr></table>'
                                         '<h3>Plugins</h3><p>osterkai-reports 1.8.0 (enabled). Upload of new bundles requires a '
                                         'bundle signed with the plugin key (Settings &rarr; Security).</p>'
                                         '<h3>Data sources</h3><p>aster (postgresql, db01) &middot; tms-replica (postgresql, read only)</p></div>'))
        if path in ("/docs", "/docs/"):
            return self._send(200, DOCS)
        if path == "/docs/api.html":
            return self._send(200, API_DOC)
        if path == "/docs/plugins.html":
            return self._send(200, PLUG_DOC)
        # ---- API
        if path == "/api/v1/version":
            return self._json(200, {"product": "Aster Insight Server", "version": VER, "build": BUILD,
                                    "edition": "Business", "api": "v1", "instanceId": IID})
        if path == "/api/v1/auth/login":
            if self.command != "POST":
                return self._json(405, {"error": "method not allowed"})
            try:
                j = json.loads(body or b"{}")
            except ValueError:
                j = dict(urllib.parse.parse_qsl(body.decode("utf-8", "replace")))
            u_ = USERS.get(str(j.get("username")))
            if u_ and j.get("password") and secrets.compare_digest(str(j["password"]), u_["password"]):
                t = "ast_" + secrets.token_hex(16)
                TOKENS[t] = j["username"]
                return self._json(200, {"token": t, "user": j["username"], "role": u_["role"], "expires_in": 28800},
                                  [("Set-Cookie", "aster_token=%s; Path=/; HttpOnly" % t)])
            return self._json(401, {"error": "invalid credentials"})
        if path == "/api/v1/export/render":
            if self.command != "POST":
                return self._json(405, {"error": "method not allowed"})
            iid, ts, sig = (self.headers.get(h) or "" for h in ("X-Aster-Instance", "X-Aster-Timestamp", "X-Aster-Signature"))
            if not (iid and ts and sig):
                return self._json(401, {"error": "unauthorized", "detail": "scheduler signature required"})
            if iid != IID or not ts.isdigit() or abs(time.time() - int(ts)) > 900:
                return self._json(403, {"error": "invalid signature", "detail": "unknown instance or stale timestamp"})
            if not secrets.compare_digest(sig.lower(), expected_sig(iid, ts, "POST", u.path, body)):
                return self._json(403, {"error": "invalid signature"})
            try:
                j = json.loads(body or b"{}")
                return self._json(200, {"output": sandbox_render(str(j.get("template", ""))), "format": j.get("format", "text"),
                                        "rendered_by": "aster-export/%s (sandboxed)" % VER})
            except ValueError as e:
                return self._json(422, {"error": str(e)})
        if not path.startswith("/api/"):
            return self._nginx(404)
        if not user:
            return self._json(401, {"error": "authentication required"})
        if path == "/api/v1/reports":
            return self._json(200, {"reports": REPORTS})
        m = re.fullmatch(r"/api/v1/reports/(r-\d+)/export", path)
        if m and any(r["id"] == m.group(1) for r in REPORTS):
            return self._send(200, report_csv(m.group(1)), "text/csv")
        if path == "/api/v1/report/preview":
            try:
                j = json.loads(body or b"{}")
                return self._json(200, {"output": sandbox_render(str(j.get("template", ""))), "rendered_by": "aster-render/%s" % VER})
            except ValueError as e:
                return self._json(422, {"error": str(e)})
        if path == "/api/v1/admin/users":
            if USERS.get(user, {}).get("role") != "admin":
                return self._json(403, {"error": "admin role required"})
            return self._json(200, {"users": [{"username": k, "role": v["role"]} for k, v in USERS.items()] +
                                    [{"username": "jw", "role": "editor"}, {"username": "mk", "role": "editor"}]})
        return self._json(404, {"error": "not found"})


if __name__ == "__main__":
    ThreadingHTTPServer.daemon_threads = True
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
