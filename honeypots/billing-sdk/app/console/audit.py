"""Access audit trail: one JSON line per request that presents a role above guest, an index
token or a request signature."""
import datetime
import json

from flask import current_app, request


def record(kind, result, **fields):
    path = current_app.config.get("AUDIT_LOG")
    if not path:
        return
    entry = {
        "ts": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ip": request.headers.get("X-Real-IP", request.remote_addr),
        "kind": kind,
        "result": result,
        "method": request.method,
        "path": request.full_path.rstrip("?"),
        "ua": request.headers.get("User-Agent", "")[:160],
    }
    entry.update(fields)
    try:
        with open(path, "a") as f:
            f.write(json.dumps(entry) + "\n")
    except OSError:
        current_app.logger.warning("audit log not writable")
