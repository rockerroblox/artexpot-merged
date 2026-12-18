import os
import time

from flask import Blueprint, Response, current_app, jsonify, redirect, render_template, request, url_for

from .. import __version__

bp = Blueprint("pages", __name__)
_started = time.time()
FAILED = "The email or password is incorrect."


@bp.route("/")
def index():
    return redirect(url_for("pages.login"))


@bp.route("/account/")
@bp.route("/account/<path:_rest>")
def account(_rest=""):
    return redirect(url_for("pages.login"))


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        # Sign-in is delegated to SSO; this form never accepts a password and the submitted
        # body is neither read nor stored.
        return render_template("login.html", error=FAILED), 401
    return render_template("login.html", error=None)


@bp.route("/password-reset", methods=["GET", "POST"])
def password_reset():
    return render_template("reset.html", sent=request.method == "POST")


@bp.route("/healthz")
def healthz():
    ok = os.path.isdir(current_app.config["DATA_DIR"])
    return jsonify(status="ok" if ok else "degraded"), (200 if ok else 503)


@bp.route("/api/v2/status")
def status():
    return jsonify(service="finance-console", version=__version__, status="operational",
                   uptime_s=int(time.time() - _started))


@bp.route("/robots.txt")
def robots():
    return Response("User-agent: *\nDisallow: /api/\nDisallow: /account/\n", mimetype="text/plain")
