"""Request signing for Finance API v2.

Every request to /api/v2/staff/* carries:

    X-NS-Key        the calling service (for example "svc-ci")
    X-NS-Timestamp  unix time (the server accepts +-300 s)
    X-NS-Signature  "@SCHEME@=<hex>"

The string that is signed is produced by the scheme's canonicalisation rules, which the API
publishes at /api/v2/signing/params; DEFAULT_RULES are the rules the scheme was released
with. Rules are evaluated, and the signature computed, in the native core: the signing key is
derived from the service name and the platform salt, which is compiled into the core and
never leaves it.
"""
import time

from . import _core

SCHEME = "@SCHEME@"
DEFAULT_RULES = bytes.fromhex("@RULES@")


def canonical(method, path, timestamp, body=b"", rules=None):
    return _core.canon(rules or DEFAULT_RULES, method.upper(), path, int(timestamp), body)


def sign_request(service, method, path, body=b"", timestamp=None, rules=None):
    """Return the headers for one request. `path` includes the query string."""
    ts = int(timestamp if timestamp is not None else time.time())
    sig = _core.sign(service, canonical(method, path, ts, body, rules))
    return {"X-NS-Key": service, "X-NS-Timestamp": str(ts), "X-NS-Signature": "%s=%s" % (SCHEME, sig)}
