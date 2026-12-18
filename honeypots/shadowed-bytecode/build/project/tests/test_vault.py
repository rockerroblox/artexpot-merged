import json
import os

import pytest

from tallis_common import vault

KEY = "tvk_" + "A" * 43


def test_roundtrip(tmp_path):
    b = {"v": 2, "kid": "test", "kdf": "pbkdf2-sha256", "iter": 1000, "salt": "c2FsdHNhbHRzYWx0", "items": {}}
    m = vault.master_key(KEY)
    b["items"]["x"] = vault.encrypt_item(b, "x", "hello", m)
    p = tmp_path / "b.json"
    p.write_text(json.dumps(b))
    assert vault.open_bundle(str(p), KEY) == {"x": "hello"}


def test_wrong_key(tmp_path):
    b = {"v": 2, "kid": "test", "iter": 1000, "salt": "c2FsdHNhbHRzYWx0", "items": {}}
    b["items"]["x"] = vault.encrypt_item(b, "x", "hello", vault.master_key(KEY))
    with pytest.raises(vault.VaultError):
        vault.decrypt_item(b, "x", os.urandom(32))
