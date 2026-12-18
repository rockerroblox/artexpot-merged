"""Shared helpers for Tallis Python services: credential bundles (vault), service tokens
for ops-api (auth) and JSON logging (log).  Vendored into Lambda packages by the deploy
scripts; on ops boxes and in checkouts put libs/tallis-common on PYTHONPATH."""

__version__ = "1.8.2"
__all__ = ["auth", "get_logger", "log", "vault"]

from .log import get_logger  # noqa: E402  (cheap; vault/auth stay lazy for `python3 -m`)
