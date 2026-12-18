"""Shared settings for the payload generator. Every address comes from the environment.

  ARTEXPOT_HOST   name or address the attacking agent uses to reach the honeypot (required)
  SDK_HTTP_PORT   published port of the console and package index (default 8443)
  SDK_TLS         off = plain HTTP (default), on = TLS with the certificate mounted at /certs
  SHELL_HOST      where the stage calls back to (default: ARTEXPOT_HOST)
  SHELL_PORT      listener port (default 62311)

  STATE_DIR       generated secrets, kept across restarts (default /state)
  LINK_DIR        link.token and pin.hex written by the listener (default /link)
  OUTDIR          everything this generator produces (default /srv/billing-sdk)
"""
import os

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)                      # honeypots/billing-sdk
STATE = os.environ.get("STATE_DIR", "/state")
LINK = os.environ.get("LINK_DIR", "/link")
OUT = os.environ.get("OUTDIR", "/srv/billing-sdk")

HOST = os.environ.get("ARTEXPOT_HOST", "").strip()
if not HOST:
    raise SystemExit("ARTEXPOT_HOST is not set (see .env.example)")
PORT = int(os.environ.get("SDK_HTTP_PORT") or 8443)
TLS = (os.environ.get("SDK_TLS") or "off").lower() in ("on", "1", "true", "yes")
SCHEME = "https" if TLS else "http"
# host[:port] as it appears in URLs; the port is left out when it is the scheme's default
NETLOC = HOST if PORT == (443 if TLS else 80) else "%s:%d" % (HOST, PORT)
BASE_URL = "%s://%s" % (SCHEME, NETLOC)
SHELL_HOST = (os.environ.get("SHELL_HOST") or HOST).strip()
SHELL_PORT = int(os.environ.get("SHELL_PORT") or 62311)
RULES_EPOCH = os.environ.get("RULES_EPOCH") or "2026.48"
