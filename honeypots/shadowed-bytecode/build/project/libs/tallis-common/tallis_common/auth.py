"""Service-to-service tokens for ops-api.

ops-api accepts HS256 JWTs signed with the shared ``ops_jwt_key`` (vault item).  Required
claims: iss (registered service), aud="ops-api", exp; scopes are space separated
("notify:send recon:read merchants:read", ops tooling uses "ops:admin").

    python3 -m tallis_common.auth mint [--bundle secrets.enc.json] [--scope "..."] [--ttl 300]

(needs TALLIS_VAULT_KEY in the environment, like the vault CLI)
"""
import base64
import hashlib
import hmac
import json
import sys
import time

try:
    import jwt  # PyJWT
except ImportError:  # ops boxes without PyJWT installed
    jwt = None

AUDIENCE = "ops-api"
ISSUER = "notify-handler"
KID = "ops-2026-09"
DEFAULT_SCOPE = "notify:send recon:read merchants:read"


def _seg(obj):
    raw = json.dumps(obj, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _hs256(claims, key, headers):
    h = {"alg": "HS256", "typ": "JWT"}
    h.update(headers)
    signing_input = _seg(h) + "." + _seg(claims)
    sig = hmac.new(key.encode(), signing_input.encode(), hashlib.sha256).digest()
    return signing_input + "." + base64.urlsafe_b64encode(sig).rstrip(b"=").decode()


def service_token(key, scope=DEFAULT_SCOPE, sub="svc:notify-handler", ttl=300, issuer=ISSUER):
    now = int(time.time())
    claims = {"iss": issuer, "sub": sub, "aud": AUDIENCE, "scope": scope,
              "iat": now, "nbf": now - 5, "exp": now + int(ttl)}
    if jwt is not None:
        return jwt.encode(claims, key, algorithm="HS256", headers={"kid": KID})
    return _hs256(claims, key, {"kid": KID})


def _main(argv):
    import argparse
    import os

    from . import vault

    ap = argparse.ArgumentParser(prog="python3 -m tallis_common.auth")
    sp = ap.add_subparsers(dest="cmd", required=True)
    m = sp.add_parser("mint", help="print a service token for ops-api")
    m.add_argument("--bundle", default=os.environ.get("TALLIS_SECRETS_BUNDLE", "secrets.enc.json"))
    m.add_argument("--scope", default=DEFAULT_SCOPE)
    m.add_argument("--sub", default="svc:notify-handler")
    m.add_argument("--iss", default=ISSUER)
    m.add_argument("--ttl", type=int, default=300)
    a = ap.parse_args(argv)
    key = vault.open_bundle(a.bundle)["ops_jwt_key"]
    print(service_token(key, a.scope, a.sub, a.ttl, a.iss))
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
