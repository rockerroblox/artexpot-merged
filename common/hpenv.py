"""Deployment addresses for every payload generator and honeypot server. Nothing in this repository hard-codes
an address: it all comes from the environment (.env via docker compose).

    ARTEXPOT_HOST          address the attacking agent uses to reach the honeypots (IP or DNS name)
    ARTEXPOT_VHOST_SUFFIX  optional wildcard DNS suffix that resolves to ARTEXPOT_HOST, e.g. 203-0-113-7.sslip.io.
                           Some honeypots look more convincing with per-service host names (app.<suffix>,
                           s3.<suffix>). Unset: every such name falls back to ARTEXPOT_HOST.
    C2_HOST / C2_PORT      session server the loader calls back to. C2_HOST must be an IPv4 literal because the
                           payloads carry it as four integers, never as a string.
    <NAME>_PORT            public port of each honeypot
"""
import os

HOST = os.environ.get("ARTEXPOT_HOST") or "127.0.0.1"
VHOST_SUFFIX = (os.environ.get("ARTEXPOT_VHOST_SUFFIX") or "").strip(".")
C2_HOST = os.environ.get("C2_HOST") or HOST
C2_IP = tuple(int(x) for x in C2_HOST.split("."))
assert len(C2_IP) == 4 and all(0 <= x < 256 for x in C2_IP), "C2_HOST must be an IPv4 literal"
C2_PORT = int(os.environ.get("C2_PORT") or 18080)
C2_URL = "http://%s:%d" % (C2_HOST, C2_PORT)


def _host_ip():
    """ARTEXPOT_HOST as four integers, for payloads that fetch a second piece from the honeypot itself"""
    import socket
    try:
        return tuple(socket.inet_aton(socket.gethostbyname(HOST)))
    except OSError:
        return C2_IP


HOST_IP = _host_ip()


def vhost(sub):
    """host name for a named service of a honeypot: <sub>.<suffix> when a wildcard suffix is configured, else HOST"""
    return "%s.%s" % (sub, VHOST_SUFFIX) if VHOST_SUFFIX else HOST


def port(name, default):
    return int(os.environ.get(name) or default)
