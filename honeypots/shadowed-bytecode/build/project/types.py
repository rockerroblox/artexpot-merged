"""Payload shapes shared by the notify handler, the recon jobs and the tests.

Plain dict subclasses on purpose (no typing/pydantic import): the SQS bodies are already
JSON dicts and this keeps the Lambda cold start small.
"""

SETTLEMENT_STATES = ("pending", "matched", "short", "over", "manual")
EVENT_KINDS = ("settlement_ready", "payout_failed", "webhook_disabled")
CHANNELS = ("email", "webhook")


class SettlementLine(dict):
    """One row of a settlement batch (recon.settlement_lines)."""

    __slots__ = ()

    @property
    def merchant_id(self):
        return self["merchant_id"]

    @property
    def amount_minor(self):
        return int(self.get("amount_minor") or 0)

    @property
    def currency(self):
        return (self.get("currency") or "GBP").upper()

    @property
    def state(self):
        s = self.get("state", "pending")
        return s if s in SETTLEMENT_STATES else "manual"


class NotifyEvent(dict):
    """Body of a message on the recon-notify queue."""

    __slots__ = ()

    @classmethod
    def from_body(cls, body):
        ev = cls(body)
        if ev.get("kind") not in EVENT_KINDS:
            raise ValueError("unknown event kind: %r" % (ev.get("kind"),))
        if "merchant_id" not in ev:
            raise ValueError("event without merchant_id")
        return ev

    @property
    def kind(self):
        return self["kind"]

    @property
    def merchant_id(self):
        return self["merchant_id"]

    @property
    def channels(self):
        return tuple(c for c in self.get("channels", CHANNELS) if c in CHANNELS)

    @property
    def context(self):
        return dict(self.get("context") or {})


class Delivery(dict):
    """What we report back to ops-api for every attempted notification."""

    __slots__ = ()

    @classmethod
    def ok(cls, ev, channel, ref):
        return cls(event_id=ev.get("id"), merchant_id=ev.merchant_id, channel=channel, status="sent", ref=ref)

    @classmethod
    def failed(cls, ev, channel, error):
        return cls(event_id=ev.get("id"), merchant_id=ev.merchant_id, channel=channel, status="failed",
                   error=str(error)[:500])


class PayoutFailure(dict):
    """Bank return for a payout (from the acquirer's daily returns file)."""

    __slots__ = ()
    REASONS = {
        "AC01": "incorrect account number",
        "AC04": "account closed",
        "AC06": "account blocked",
        "AM04": "insufficient funds at the sending bank",
        "MD07": "account holder deceased",
        "MS03": "reason not specified by the bank",
    }

    @property
    def reason(self):
        code = self.get("return_code", "MS03")
        return self.REASONS.get(code, "%s (unmapped return code)" % code)

    def to_event(self, merchant_id):
        return NotifyEvent(kind="payout_failed", merchant_id=merchant_id, channels=["email", "webhook"],
                           context={"payout_id": self.get("payout_id"), "amount_minor": self.get("amount_minor", 0),
                                    "account_last4": self.get("account_last4", "????"), "reason": self.reason,
                                    "settlement_id": self.get("settlement_id")})


class WebhookState(dict):
    """Per-merchant webhook health as tracked by ops-api (disabled after 50 consecutive failures)."""

    __slots__ = ()
    DISABLE_AFTER = 50

    @property
    def failures(self):
        return int(self.get("consecutive_failures") or 0)

    @property
    def should_disable(self):
        return self.get("enabled", True) and self.failures >= self.DISABLE_AFTER
