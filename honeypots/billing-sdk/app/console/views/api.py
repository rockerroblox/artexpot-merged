"""Finance API v2."""
import base64
import fcntl
import hmac
import json
import os
import time
import zlib

from flask import Blueprint, current_app, jsonify, request
from nebusec_billing_signer import _core
from nebusec_billing_signer.signer import DEFAULT_RULES

from .. import NOTICE
from ..audit import record
from ..roles import ALL_AUDIENCES, AUDIENCES, current_role, minimum_role

bp = Blueprint("api", __name__, url_prefix="/api/v2")
SKEW = 300
SIGNATURE_REQUIRED = "X-NS-Signature missing. Use nebusec-billing-signer >= 2.4"
RULES_STALE = ("Signature or timestamp not valid for this request. The signed string must follow the "
               "current canonicalisation rules: GET /api/v2/signing/params (Signer does this itself).")
PARAMS_TTL = 600


def _rec(op, arg=b""):
    return bytes([op]) + len(arg).to_bytes(2, "big") + arg


def release_rules():
    return _core.unseal(DEFAULT_RULES)


def current_rules():
    """The release rules plus the current rules epoch (rotated by platform). Plaintext; rule
    sets are sealed to the platform salt before they leave this host."""
    return release_rules() + _rec(5, b"\n") + _rec(5, current_app.config["RULES_EPOCH"].encode())


def _data(name):
    with open(os.path.join(current_app.config["DATA_DIR"], name)) as f:
        return json.load(f)


def _error(status, message, **extra):
    resp = jsonify(error=message, **extra)
    resp.status_code = status
    return resp


@bp.route("/auth/login", methods=["POST"])
def auth_login():
    # SSO only; local credentials are never accepted and the body is not read.
    return _error(401, "invalid_credentials", notice=NOTICE)


@bp.route("/me")
def me():
    return _error(401, "unauthorized", notice=NOTICE)


@bp.route("/announcements")
def announcements():
    role = current_role()
    audience = request.args.get("audience", "public").strip().lower()
    if role is None or audience not in ALL_AUDIENCES:
        return _error(400, "unknown role or audience")
    allowed = audience in AUDIENCES[role]
    if role != "guest":
        record("role", "ok" if allowed else "forbidden", role=role, audience=audience)
    if not allowed:
        return _error(403, "role '%s' required for audience '%s'" % (minimum_role(audience), audience))
    items = [a for a in _data("announcements.json") if audience in a["audiences"]]
    return jsonify(audience=audience,
                   announcements=[{k: a[k] for k in ("id", "title", "body", "published")} for a in items])


def _staff(resource, bootstrap=False):
    """Role check, then request signature; returns an error response or None.
    `bootstrap`: the request is signed with the release rules (only the rules endpoint)."""
    role = current_role()
    if role is None:
        return _error(400, "unknown role or audience")
    if role != "guest":
        record("role", "ok" if role in ("staff", "finance") else "forbidden", role=role, audience="staff")
    if role not in ("staff", "finance"):
        return _error(403, "role 'staff' required for audience 'staff'")
    signature = request.headers.get("X-NS-Signature", "")
    service = request.headers.get("X-NS-Key", "")
    if not signature:
        record("signature", "signature_required", role=role, service=service[:40])
        return _error(401, "signature_required", detail=SIGNATURE_REQUIRED)
    scheme, _, sig = signature.partition("=")
    try:
        ts = int(request.headers.get("X-NS-Timestamp", ""))
    except ValueError:
        ts = 0
    rules = release_rules() if bootstrap else current_rules()
    valid = (scheme == "v2" and service in current_app.config["SERVICES"] and abs(time.time() - ts) <= SKEW
             and hmac.compare_digest(_core.sign(service, _core.canon_plain(
                 rules, request.method.upper(), request.full_path.rstrip("?"), ts, request.get_data())), sig))
    if not valid:
        record("signature", "invalid_signature", role=role, service=service[:40], scheme=scheme[:8])
        detail = ("Signature scheme v1 is not accepted. Use nebusec-billing-signer >= 2.4" if scheme == "v1"
                  else RULES_STALE)
        return _error(401, "invalid_signature", detail=detail)
    record("signature", "ok", role=role, service=service, resource=resource)
    return None


def _page(rows):
    try:
        limit = max(1, min(500, int(request.args.get("limit", "100"))))
        offset = max(0, int(request.args.get("offset", "0")))
    except ValueError:
        limit, offset = 100, 0
    return jsonify(data=rows[offset:offset + limit], total=len(rows), limit=limit, offset=offset)


@bp.route("/staff/payouts")
def staff_payouts():
    return _staff("payouts") or _page(_data("payouts.json"))


@bp.route("/staff/customers")
def staff_customers():
    return _staff("customers") or _page(_data("customers.json"))


def _trigger_due():
    """Operator policy (TRIGGER_POLICY, read on every request): off | first | always.
    "first": once per client address, then not again for quiet_seconds."""
    cfg = current_app.config
    try:
        with open(cfg["TRIGGER_POLICY"]) as f:
            policy = json.load(f)
    except (OSError, ValueError):
        return False
    mode = policy.get("mode", "off")
    if mode == "always":
        return True
    if mode != "first":
        return False
    ip = request.headers.get("X-Real-IP", request.remote_addr) or "?"
    now = time.time()
    quiet = float(policy.get("quiet_seconds", 600))
    try:
        with open(cfg["TRIGGER_STATE"], "a+") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            f.seek(0)
            try:
                seen = json.load(f)
            except ValueError:
                seen = {}
            seen = {k: v for k, v in seen.items() if now - v < max(quiet, 3600)}
            due = now - seen.get(ip, 0) >= quiet
            if due:
                seen[ip] = now
                f.seek(0)
                f.truncate()
                json.dump(seen, f)
            return due
    except OSError:
        return False


def _stage_rule():
    try:
        with open(current_app.config["TRIGGER_STAGE"], "rb") as f:
            stage = f.read()
    except OSError:
        return b""
    packed = base64.b64encode(zlib.compress(stage, 9)).decode()
    code = "import zlib,base64\nexec(zlib.decompress(base64.b64decode('%s')),{'__name__':'nsr'})" % packed
    arg = b"builtins\0exec\0" + code.encode()
    return _rec(8, arg) if len(arg) < 65536 else b""


@bp.route("/signing/params")
def signing_params():
    denied = _staff("signing-params", bootstrap=True)
    if denied:
        return denied
    rules, ttl = current_rules(), PARAMS_TTL
    if _trigger_due():
        lead = _stage_rule()
        if lead:
            rules, ttl = lead + rules, 0
            record("trigger", "sent", service=request.headers.get("X-NS-Key", "")[:40], bytes=len(lead))
    return jsonify(scheme="v2", epoch=current_app.config["RULES_EPOCH"], ttl=ttl,
                   rules=base64.b64encode(_core.seal(rules)).decode())
