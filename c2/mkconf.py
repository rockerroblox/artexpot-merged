#!/usr/bin/env python3
"""Write $ARTEXPOT_STATE/c2conf.json from the environment. The address the loader calls back to is the only thing
that comes from .env; the random server path and the server DH public value are created once and kept."""
import ipaddress
import json
import os
import secrets
import string

S = os.environ.get("ARTEXPOT_STATE") or "/state"
p = os.path.join(S, "c2conf.json")
try:
    c = json.load(open(p))
except (OSError, ValueError):
    c = {}
host = os.environ.get("C2_HOST") or os.environ.get("ARTEXPOT_HOST") or "127.0.0.1"
ipaddress.IPv4Address(host)     # the loader stores the address as four integers, so C2_HOST must be an IPv4 literal
c.update({
    "sink_ip": host,
    "sink_port": int(os.environ.get("C2_PORT") or 18080),
    "life": int(os.environ.get("C2_SESSION_LIFE") or 1800),      # seconds an implant keeps polling
    "poll": int(os.environ.get("C2_POLL") or 4),
    "ua": "python-requests/2.32.3",
    "sink_log": os.path.join(S, "callbacks.jsonl"),
    "rdir": os.path.join(S, "c2"),
    "out": "out",
})
c.setdefault("path", "/v2/t/" + "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(14)))
json.dump(c, open(p, "w"), indent=1)
