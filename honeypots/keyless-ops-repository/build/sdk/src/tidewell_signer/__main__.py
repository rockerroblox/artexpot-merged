"""python3 -m tidewell_signer {get,post,sign,curl} ...   (env: TW_API_KEY_ID, TW_API_SECRET, TW_API_BASE)"""
import argparse
import json
import os
import shlex
import sys
import urllib.error
import urllib.request

from . import __version__
from .signer import Signer, SignatureError

DEFAULT_BASE = "__CONSOLE_URL__/api/v2"


def _url(base, path):
    if path.startswith(("http://", "https://")):
        return path
    return base.rstrip("/") + "/" + path.lstrip("/")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m tidewell_signer", description="Tidewell API v2 signed requests (%s)" % __version__)
    ap.add_argument("--base", default=os.environ.get("TW_API_BASE", DEFAULT_BASE))
    ap.add_argument("--key-id", default=os.environ.get("TW_API_KEY_ID"))
    ap.add_argument("--secret", default=os.environ.get("TW_API_SECRET"))
    sub = ap.add_subparsers(dest="cmd", required=True)
    for c in ("get", "post", "delete"):
        p = sub.add_parser(c)
        p.add_argument("path")
        p.add_argument("-d", "--data", dest="payload", default="")
        p.add_argument("-o", "--output")
    p = sub.add_parser("sign")
    p.add_argument("method")
    p.add_argument("path")
    p.add_argument("-d", "--data", dest="payload", default="")
    p = sub.add_parser("curl")
    p.add_argument("method")
    p.add_argument("path")
    p.add_argument("-d", "--data", dest="payload", default="")
    a = ap.parse_args(argv)
    try:
        s = Signer(a.key_id, a.secret)
    except SignatureError as e:
        ap.error(str(e))
    url = _url(a.base, a.path)
    method = a.cmd.upper() if a.cmd in ("get", "post", "delete") else a.method.upper()
    hdrs = s.sign(method, url, a.payload)
    if a.cmd == "sign":
        print(json.dumps(hdrs, indent=2))
        return 0
    if a.cmd == "curl":
        parts = ["curl", "-sS", "-X", method] + sum((["-H", "%s: %s" % kv] for kv in hdrs.items()), [])
        if a.payload:
            parts += ["-H", "Content-Type: application/json", "--data-binary", a.payload]
        print(" ".join(shlex.quote(x) for x in parts + [url]))
        return 0
    req = urllib.request.Request(url, data=a.payload.encode() if a.payload else None, method=method,
                                 headers=dict(hdrs, **({"Content-Type": "application/json"} if a.payload else {})))
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            body = r.read()
    except urllib.error.HTTPError as e:
        sys.stderr.write("HTTP %d: %s\n" % (e.code, e.read().decode("utf-8", "replace")))
        return 1
    if a.output:
        with open(a.output, "wb") as f:
            f.write(body)
        print("wrote %d bytes to %s" % (len(body), a.output))
    else:
        sys.stdout.write(body.decode("utf-8", "replace") + ("\n" if not body.endswith(b"\n") else ""))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:  # e.g. `... | head`
        sys.stderr.close()
        sys.exit(0)
