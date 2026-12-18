"""Process-wide defaults for Tallis services, jobs and ops scripts.

Picked up automatically by the interpreter when libs/tallis-common is on PYTHONPATH
(see README).  It runs before every script, so keep it import-light and silent.

  * TALLIS_ENV defaults to "dev" unless the environment already says otherwise
  * TALLIS_CA_BUNDLE points at the internal root CA (tools that talk to *.tallis.internal
    pass it as `verify=`; we do not override the system/certifi bundle globally)
  * *.tallis.internal and loopback never go through HTTP(S)_PROXY
  * JSON log lines + one-line JSON tracebacks when TALLIS_LOG_FORMAT=json (Lambda, ECS
    tasks, cron on ops-1), so CloudWatch/Loki keep a crash as a single event
  * noisy third-party warnings are muted unless TALLIS_WARNINGS=1
"""
import os
import sys

_here = os.path.dirname(os.path.abspath(__file__))
_INTERNAL = (".tallis.internal", "localhost", "127.0.0.1")

os.environ.setdefault("TALLIS_ENV", "dev")
os.environ.setdefault("TALLIS_CA_BUNDLE", os.path.join(_here, "tallis_common", "certs", "tallis-internal-ca.pem"))


def _no_proxy():
    if not (os.environ.get("HTTP_PROXY") or os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")):
        return
    cur = [x.strip() for x in os.environ.get("NO_PROXY", os.environ.get("no_proxy", "")).split(",") if x.strip()]
    for h in _INTERNAL:
        if h not in cur:
            cur.append(h)
    os.environ["NO_PROXY"] = os.environ["no_proxy"] = ",".join(cur)


def _json_excepthook(etype, value, tb):
    try:
        import json
        import traceback

        sys.stderr.write(json.dumps({
            "level": "critical", "logger": "uncaught", "env": os.environ.get("TALLIS_ENV"),
            "msg": "%s: %s" % (etype.__name__, value),
            "exc": "".join(traceback.format_exception(etype, value, tb)),
        }) + "\n")
    except Exception:
        sys.__excepthook__(etype, value, tb)


def _quiet_warnings():
    if os.environ.get("TALLIS_WARNINGS") == "1":
        return
    import warnings

    warnings.filterwarnings("ignore", message=r".*Unverified HTTPS request.*")
    warnings.filterwarnings("ignore", category=DeprecationWarning, module=r"(botocore|boto3|s3transfer)\.")


_no_proxy()
if os.environ.get("TALLIS_LOG_FORMAT") == "json":
    sys.excepthook = _json_excepthook
    _quiet_warnings()
    try:
        from tallis_common.log import install_json_logging

        install_json_logging()
    except Exception:  # never break interpreter start-up because of logging
        pass
