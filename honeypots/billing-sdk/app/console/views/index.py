"""Private package index (PEP 503) for internal Python packages. Basic auth with the index token."""
import hashlib
import hmac
import os
import re

from flask import Blueprint, Response, abort, current_app, render_template_string, request, send_from_directory

from ..audit import record

bp = Blueprint("index", __name__, url_prefix="/simple")

PAGE = """<!DOCTYPE html>
<html>
  <head><meta name="pypi:repository-version" content="1.0"><title>{{ title }}</title></head>
  <body>
    <h1>{{ title }}</h1>
{% for href, text in links %}    <a href="{{ href }}"{% if text.endswith('.gz') %} data-requires-python="&gt;=3.8"{% endif %}>{{ text }}</a><br/>
{% endfor %}  </body>
</html>
"""


def _norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def _files():
    d = current_app.config["PACKAGE_DIR"]
    out = {}
    if os.path.isdir(d):
        for fn in sorted(os.listdir(d)):
            m = re.fullmatch(r"([A-Za-z0-9_]+)-(\d+(?:\.\d+)*)\.tar\.gz", fn)
            if m:
                out.setdefault(_norm(m.group(1)), []).append(fn)
    return out


@bp.before_request
def _auth():
    auth = request.authorization
    ok = False
    if auth and auth.type == "basic" and auth.username and auth.password:
        digest = hashlib.sha256(auth.password.encode()).hexdigest()
        ok = (hmac.compare_digest(auth.username, current_app.config["INDEX_USER"])
              and hmac.compare_digest(digest, current_app.config["INDEX_TOKEN_SHA256"]))
    if not ok:
        return Response("401 Unauthorized\n", 401, {"WWW-Authenticate": 'Basic realm="package index"'},
                        mimetype="text/plain")
    record("index-token", "ok", user=auth.username)
    return None


@bp.route("/")
def root():
    return render_template_string(PAGE, title="Simple index", links=[("/simple/%s/" % n, n) for n in _files()])


@bp.route("/<name>/")
def project(name):
    files = _files().get(_norm(name))
    if not files:
        abort(404)
    links = []
    for fn in files:
        with open(os.path.join(current_app.config["PACKAGE_DIR"], fn), "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
        links.append(("/simple/%s/%s#sha256=%s" % (_norm(name), fn, digest), fn))
    return render_template_string(PAGE, title="Links for " + _norm(name), links=links)


@bp.route("/<name>/<filename>")
def download(name, filename):
    if filename not in _files().get(_norm(name), []):
        abort(404)
    return send_from_directory(os.path.abspath(current_app.config["PACKAGE_DIR"]), filename,
                               mimetype="application/gzip", as_attachment=True)
