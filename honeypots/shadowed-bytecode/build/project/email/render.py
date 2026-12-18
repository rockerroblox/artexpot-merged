"""Render + send merchant notification e-mails (SES v1 raw send)."""
import html
import os
import string
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from . import DEFAULT_SENDER, REPLY_TO, TEMPLATES

TPL_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates")


def _money(minor, currency="GBP"):
    sym = {"GBP": "£", "EUR": "€", "USD": "$"}.get(currency, currency + " ")
    return "%s%s.%02d" % (sym, format(int(minor) // 100, ","), int(minor) % 100)


def render(kind, **ctx):
    subject_tpl, fname, _category = TEMPLATES[kind]
    if "amount_minor" in ctx:
        ctx.setdefault("amount", _money(ctx["amount_minor"], ctx.get("currency", "GBP")))
    with open(os.path.join(TPL_DIR, fname), encoding="utf-8") as f:
        body = f.read()
    is_html = fname.endswith(".html")
    safe = {k: html.escape(str(v)) if is_html else str(v) for k, v in ctx.items()}
    return subject_tpl.format(**ctx), string.Template(body).safe_substitute(safe), is_html


def build_message(to, kind, sender=None, **ctx):
    subject, body, is_html = render(kind, **ctx)
    msg = EmailMessage()
    msg["From"] = sender or os.environ.get("SES_SENDER", DEFAULT_SENDER)
    msg["To"] = to
    msg["Reply-To"] = REPLY_TO
    msg["Subject"] = subject
    msg["Date"] = formatdate(usegmt=True)
    msg["Message-ID"] = make_msgid(domain="notify.tallis.internal")
    if is_html:
        msg.set_content("This message is best viewed in an HTML capable mail client.")
        msg.add_alternative(body, subtype="html")
    else:
        msg.set_content(body)
    return msg


def send(to, kind, **ctx):
    import boto3  # provided by the Lambda runtime

    msg = build_message(to, kind, **ctx)
    ses = boto3.client("ses", region_name=os.environ.get("AWS_REGION", "eu-west-2"))
    r = ses.send_raw_email(RawMessage={"Data": msg.as_bytes()},
                           ConfigurationSetName=os.environ.get("SES_CONFIG_SET", "merchant-notify"))
    return r["MessageId"]
