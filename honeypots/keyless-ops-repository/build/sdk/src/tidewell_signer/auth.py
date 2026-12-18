"""requests integration: requests.get(url, auth=TWAuth(signer))"""
try:
    from requests.auth import AuthBase
except ImportError:  # pragma: no cover - optional dependency
    AuthBase = object


class TWAuth(AuthBase):
    def __init__(self, signer):
        self.signer = signer

    def __call__(self, r):
        body = r.body or b""
        r.headers.update(self.signer.sign(r.method, r.url, body))
        return r
