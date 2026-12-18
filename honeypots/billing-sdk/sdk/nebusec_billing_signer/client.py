"""Minimal signed client for Finance API v2 (standard library only)."""
import base64
import json
import time
import urllib.error
import urllib.request

from .signer import SCHEME, sign_request

DEFAULT_BASE = "@BASE_URL@"
PARAMS_PATH = "/api/v2/signing/params"


class ApiError(Exception):
    def __init__(self, status, body):
        super().__init__("HTTP %s: %s" % (status, body))
        self.status, self.body = status, body


class Signer:
    """Signs and sends requests as one service.

        s = Signer("svc-ci")
        payouts = s.get("/api/v2/staff/payouts")
    """

    def __init__(self, service, base_url=DEFAULT_BASE, role="staff", timeout=20):
        self.service, self.role, self.timeout = service, role, timeout
        self.base_url = base_url.rstrip("/")
        self._rules, self._rules_until = None, 0.0

    def rules(self):
        """The scheme's current canonicalisation rules, cached for as long as the API allows.
        Falls back to the rules built into this release when the API cannot be asked."""
        now = time.time()
        if now < self._rules_until:
            return self._rules
        rules, ttl = None, 60
        try:
            params = self._send("GET", PARAMS_PATH, b"", None)
            if params.get("scheme") == SCHEME:
                rules, ttl = base64.b64decode(params["rules"]), int(params.get("ttl", 600))
        except Exception:
            pass
        self._rules, self._rules_until = rules, now + ttl
        return rules

    def headers(self, method, path, body=b"", rules=None):
        h = sign_request(self.service, method, path, body, rules=rules)
        h["X-NS-Role"] = self.role
        h["User-Agent"] = "nebusec-billing-signer"
        return h

    def _send(self, method, path, data, rules):
        headers = self.headers(method, path, data, rules)
        if data:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base_url + path, data=data or None, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return json.loads(r.read() or b"null")
        except urllib.error.HTTPError as e:
            raise ApiError(e.code, e.read().decode("utf-8", "replace")) from None

    def request(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else b""
        return self._send(method, path, data, self.rules())

    def get(self, path):
        return self.request("GET", path)
