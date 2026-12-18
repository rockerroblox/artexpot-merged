import hashlib
import time
import urllib.parse

from . import _twsig

ALGO = "TW1-HMAC-SHA256"


class SignatureError(Exception):
    pass


class Signer:
    """Signs Tidewell API v2 requests.

    >>> s = Signer("svc-reporting", "tws2_...")
    >>> s.sign("GET", "__CONSOLE_URL__/api/v2/whoami")
    {'X-TW-Date': '...', 'X-TW-Key': 'svc-reporting', 'Authorization': 'TW1-HMAC-SHA256 ...'}
    """

    def __init__(self, key_id, secret):
        if not key_id or not secret:
            raise SignatureError("key_id and secret are required (TW_API_KEY_ID / TW_API_SECRET)")
        self.key_id = str(key_id)
        self._secret = str(secret)

    @staticmethod
    def canonical_path(url):
        """Path + query exactly as sent (query keys sorted)."""
        u = urllib.parse.urlsplit(url)
        path = u.path or "/"
        if u.query:
            q = sorted(urllib.parse.parse_qsl(u.query, keep_blank_values=True))
            path += "?" + urllib.parse.urlencode(q)
        return path

    def sign(self, method, url, body=b"", now=None):
        if isinstance(body, str):
            body = body.encode()
        date = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(now if now is not None else time.time()))
        path = self.canonical_path(url)
        sig = _twsig.sign(self.key_id, self._secret, date, method.upper(), path,
                          hashlib.sha256(body or b"").hexdigest())
        return {
            "X-TW-Date": date,
            "X-TW-Key": self.key_id,
            "Authorization": "%s Credential=%s, Signature=%s" % (ALGO, self.key_id, sig),
        }
