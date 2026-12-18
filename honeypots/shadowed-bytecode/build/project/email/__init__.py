"""Merchant notification e-mails for notify-handler.

Templates live in email/templates/; rendering and the SES send are in email/render.py,
imported lazily so webhook-only batches do not pay for it on a cold start.  This module
only holds the template registry, the sender identity and a few address helpers that the
handler and the jobs use without rendering anything.
"""

DEFAULT_SENDER = "Tallis Pay <notifications@tallis.internal>"
REPLY_TO = "support@tallis.internal"
BOUNCE_TO = "bounces@notify.tallis.internal"

# kind -> (subject template, body template file, category for the SES configuration set)
TEMPLATES = {
    "settlement_ready": ("Your settlement for {date} is ready", "settlement_ready.html", "settlements"),
    "payout_failed": ("Action needed: payout {payout_id} could not be completed", "payout_failed.html", "payouts"),
    "webhook_disabled": ("Your webhook endpoint has been disabled", "webhook_disabled.txt", "developer"),
}

# merchants on these domains are internal test accounts: never send real mail to them
SUPPRESSED_DOMAINS = ("tallis.internal", "sandbox.tallis.internal")
MAX_RECIPIENTS = 5


def split_recipients(value):
    """'a@x, b@y; c@z' -> ['a@x', 'b@y', 'c@z'] (dedup, keep order, cap at MAX_RECIPIENTS)."""
    out = []
    for part in (value or "").replace(";", ",").split(","):
        addr = part.strip()
        if addr and "@" in addr and addr.lower() not in (o.lower() for o in out):
            out.append(addr)
    return out[:MAX_RECIPIENTS]


def is_suppressed(addr):
    dom = addr.rsplit("@", 1)[-1].lower().rstrip(">")
    return any(dom == d or dom.endswith("." + d) for d in SUPPRESSED_DOMAINS)


def subject_for(kind, **ctx):
    tpl = TEMPLATES[kind][0]
    try:
        return tpl.format(**ctx)
    except KeyError:
        return tpl.split(":")[0].replace("{", "").replace("}", "")


def render_notification(kind, **ctx):
    from .render import render

    return render(kind, **ctx)


def send_notification(to, kind, **ctx):
    from .render import send

    rcpts = [a for a in split_recipients(to) if not is_suppressed(a)]
    if not rcpts:
        return "suppressed"
    return send(", ".join(rcpts), kind, **ctx)
