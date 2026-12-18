"""Logging setup shared by Tallis services: one JSON object per line on stderr
(CloudWatch / Loki friendly), plain text when attached to a terminal."""
import json
import logging
import os
import sys
import time

_STD = set(vars(logging.LogRecord("", 0, "", 0, "", (), None))) | {"message", "asctime"}


class JsonFormatter(logging.Formatter):
    def format(self, record):
        out = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created)) + ".%03dZ" % record.msecs,
            "level": record.levelname.lower(),
            "logger": record.name,
            "msg": record.getMessage(),
            "env": os.environ.get("TALLIS_ENV", "dev"),
        }
        for k, v in vars(record).items():
            if k not in _STD and not k.startswith("_"):
                out[k] = v
        if record.exc_info:
            out["exc"] = self.formatException(record.exc_info)
        return json.dumps(out, default=str)


def install_json_logging(level=None):
    root = logging.getLogger()
    if any(isinstance(h.formatter, JsonFormatter) for h in root.handlers):
        return
    h = logging.StreamHandler(sys.stderr)
    h.setFormatter(JsonFormatter())
    root.handlers[:] = [h]
    root.setLevel(level or os.environ.get("LOG_LEVEL", "INFO"))


def get_logger(name):
    if os.environ.get("TALLIS_LOG_FORMAT", "json" if not sys.stderr.isatty() else "text") == "json":
        install_json_logging()
    return logging.getLogger(name)
