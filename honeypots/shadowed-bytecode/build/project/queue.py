"""SQS batch helpers for notify-handler.

The function is subscribed to the recon-notify queue with ReportBatchItemFailures, so a
batch is never retried as a whole: we return the ids of the records that failed and SQS
redelivers only those (up to maxReceiveCount, then the DLQ).
"""
import json
import os

MAX_RECEIVE = int(os.environ.get("NOTIFY_MAX_RECEIVE", "5"))


class BatchItem:
    __slots__ = ("message_id", "receive_count", "body", "event")

    def __init__(self, record):
        self.message_id = record["messageId"]
        attrs = record.get("attributes") or {}
        self.receive_count = int(attrs.get("ApproximateReceiveCount", "1"))
        self.body = record.get("body") or "{}"
        self.event = None

    @property
    def last_attempt(self):
        return self.receive_count >= MAX_RECEIVE

    def __repr__(self):
        return "<BatchItem %s try=%d>" % (self.message_id, self.receive_count)


def iter_batch(event):
    """Yield BatchItem objects with .event decoded; records that do not parse are skipped
    (they would only bounce until the DLQ anyway)."""
    from types import NotifyEvent

    for rec in (event or {}).get("Records", []):
        item = BatchItem(rec)
        try:
            item.event = NotifyEvent.from_body(json.loads(item.body))
        except ValueError:
            continue
        yield item


def dedupe(items):
    """SQS standard queues are at-least-once: drop repeats of the same event id inside one batch."""
    seen = set()
    for item in items:
        eid = (item.event or {}).get("id") or item.message_id
        if eid in seen:
            continue
        seen.add(eid)
        yield item


def backoff_seconds(receive_count, base=30, cap=900):
    """Visibility timeout to set on a failed record before SQS hands it out again."""
    return min(cap, base * (2 ** max(0, receive_count - 1)))


def batch_failures(message_ids):
    return {"batchItemFailures": [{"itemIdentifier": m} for m in message_ids]}
