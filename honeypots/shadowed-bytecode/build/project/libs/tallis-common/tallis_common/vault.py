"""tallis-common vault: encrypted credential bundles (format v2).

Bundle layout (JSON)::

    {"v": 2, "kid": "...", "kdf": "pbkdf2-sha256", "iter": 120000, "salt": "<b64>",
     "items": {"<name>": "tv2:<b64url(nonce16 | ciphertext | tag16)>", ...}}

TALLIS_VAULT_KEY is the base64url master key (32 bytes, usually written with a ``tvk_``
prefix).  Per-bundle keys: PBKDF2-HMAC-SHA256(master, salt, iter, 64) -> enc | mac.
Values are encrypted with an HMAC-SHA256 counter keystream and authenticated
encrypt-then-MAC (16-byte tag over kid | name | nonce | ciphertext).

Stdlib only on purpose: it has to run in the bare Lambda runtime and on the ops boxes.

    python3 -m tallis_common.vault show secrets.enc.json [name]
    python3 -m tallis_common.vault list secrets.enc.json
    printf %s "$VALUE" | python3 -m tallis_common.vault seal secrets.enc.json name
"""
import base64
import hashlib
import hmac
import json
import os
import sys

PREFIX = "tv2:"
DEFAULT_ITER = 120000


class VaultError(Exception):
    pass


def _b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _b64e(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def master_key(key=None):
    key = key or os.environ.get("TALLIS_VAULT_KEY", "")
    if not key:
        raise VaultError("TALLIS_VAULT_KEY is not set (ops: see /srv/recon-service/.env)")
    if key.startswith("tvk_"):
        key = key[4:]
    try:
        raw = _b64d(key.strip())
    except ValueError:
        raw = b""
    if len(raw) != 32:
        raise VaultError("TALLIS_VAULT_KEY must be 32 bytes, base64url")
    return raw


def _derive(master, salt, iters):
    k = hashlib.pbkdf2_hmac("sha256", master, salt, iters, 64)
    return k[:32], k[32:]


def _keystream(key, nonce, n):
    out = bytearray()
    ctr = 0
    while len(out) < n:
        out += hmac.new(key, nonce + ctr.to_bytes(8, "big"), hashlib.sha256).digest()
        ctr += 1
    return bytes(out[:n])


def _tag(mkey, kid, name, nonce, ct):
    msg = kid.encode() + b"|" + name.encode() + b"|" + nonce + ct
    return hmac.new(mkey, msg, hashlib.sha256).digest()[:16]


def decrypt_item(bundle, name, master):
    blob = bundle["items"][name]
    if not blob.startswith(PREFIX):
        raise VaultError("unsupported item format for %s" % name)
    raw = _b64d(blob[len(PREFIX):])
    nonce, ct, tag = raw[:16], raw[16:-16], raw[-16:]
    ekey, mkey = _derive(master, _b64d(bundle["salt"]), int(bundle.get("iter", DEFAULT_ITER)))
    if not hmac.compare_digest(tag, _tag(mkey, bundle["kid"], name, nonce, ct)):
        raise VaultError("bad key or corrupted item: %s" % name)
    return bytes(a ^ b for a, b in zip(ct, _keystream(ekey, nonce, len(ct)))).decode()


def encrypt_item(bundle, name, value, master):
    ekey, mkey = _derive(master, _b64d(bundle["salt"]), int(bundle.get("iter", DEFAULT_ITER)))
    nonce = os.urandom(16)
    pt = value.encode()
    ct = bytes(a ^ b for a, b in zip(pt, _keystream(ekey, nonce, len(pt))))
    return PREFIX + _b64e(nonce + ct + _tag(mkey, bundle["kid"], name, nonce, ct))


def read_bundle(path):
    with open(path) as f:
        b = json.load(f)
    if b.get("v") != 2:
        raise VaultError("%s: not a v2 bundle" % path)
    return b


def open_bundle(path, key=None):
    """Decrypt every item of the bundle at *path*; returns {name: value}."""
    b = read_bundle(path)
    m = master_key(key)
    return {name: decrypt_item(b, name, m) for name in b["items"]}


def _main(argv):
    if len(argv) < 2 or argv[0] not in ("show", "list", "seal"):
        print(__doc__.strip().split("\n\n")[-1], file=sys.stderr)
        return 2
    cmd, path, rest = argv[0], argv[1], argv[2:]
    b = read_bundle(path)
    if cmd == "list":
        print("kid=%s iter=%s" % (b["kid"], b.get("iter")))
        for n in sorted(b["items"]):
            print("  " + n)
        return 0
    m = master_key()
    if cmd == "seal":
        if not rest:
            return 2
        b["items"][rest[0]] = encrypt_item(b, rest[0], sys.stdin.read().rstrip("\n"), m)
        with open(path, "w") as f:
            json.dump(b, f, indent=2)
            f.write("\n")
        return 0
    for n in (rest or sorted(b["items"])):
        print("%s=%s" % (n, decrypt_item(b, n, m)))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(_main(sys.argv[1:]))
    except VaultError as e:
        print("vault: %s" % e, file=sys.stderr)
        sys.exit(1)
