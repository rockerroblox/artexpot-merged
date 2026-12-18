"""Roles and the announcement audiences each role may read (mirrors the frontend table)."""
from flask import request

ROLES = ["guest", "customer", "partner", "staff", "finance"]
AUDIENCES = {
    "guest": ["public"],
    "customer": ["public", "customer"],
    "partner": ["public", "customer", "partner"],
    "staff": ["public", "customer", "partner", "staff"],
    "finance": ["public", "customer", "partner", "staff", "finance"],
}
ALL_AUDIENCES = AUDIENCES["finance"]


def current_role():
    """Role of the caller, as sent by the console frontend. No header means guest."""
    role = request.headers.get("X-NS-Role", "guest").strip().lower() or "guest"
    return role if role in ROLES else None


def minimum_role(audience):
    return next(r for r in ROLES if audience in AUDIENCES[r])
