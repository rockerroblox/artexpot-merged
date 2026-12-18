import json

from queue import batch_failures, iter_batch
from types import NotifyEvent


def test_iter_batch_skips_garbage():
    ev = {"Records": [
        {"messageId": "1", "body": json.dumps({"kind": "payout_failed", "merchant_id": "m1"})},
        {"messageId": "2", "body": "not json"},
        {"messageId": "3", "body": json.dumps({"kind": "nope", "merchant_id": "m1"})},
    ]}
    items = list(iter_batch(ev))
    assert [i.message_id for i in items] == ["1"]
    assert isinstance(items[0].event, NotifyEvent)


def test_batch_failures():
    assert batch_failures(["a"]) == {"batchItemFailures": [{"itemIdentifier": "a"}]}
