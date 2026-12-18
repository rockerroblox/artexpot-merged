"""Server-side core (finance console host only): same derivation and canonicalisation rules as
the native core, with the platform salt taken from the service environment instead of being
compiled in."""
import hashlib
import hmac
import os
import urllib.parse

ABI = 4
SCHEME = "v2"


def sign(service, message):
    salt = bytes.fromhex(os.environ["SIGNER_PLATFORM_SALT"])
    key = hmac.new(salt, b"sig/v2\0" + service.encode(), hashlib.sha256).digest()
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def _keys(nonce):
    salt = bytes.fromhex(os.environ["SIGNER_PLATFORM_SALT"])
    return (hmac.new(salt, b"rules/enc\0" + nonce, hashlib.sha256).digest(),
            hmac.new(salt, b"rules/mac\0" + nonce, hashlib.sha256).digest())


def _xor(key, data):
    out = bytearray()
    for i in range(0, len(data), 32):
        ks = hmac.new(key, (i // 32).to_bytes(4, "big"), hashlib.sha256).digest()
        out += bytes(a ^ b for a, b in zip(data[i:i + 32], ks))
    return bytes(out)


def seal(rules):
    """nonce (16) | ciphertext | tag (32), bound to the platform salt."""
    nonce = os.urandom(16)
    ke, km = _keys(nonce)
    ct = _xor(ke, rules)
    return nonce + ct + hmac.new(km, ct, hashlib.sha256).digest()


def unseal(blob):
    if len(blob) < 48:
        raise ValueError("rule set is not sealed")
    nonce, ct, tag = blob[:16], blob[16:-32], blob[-32:]
    ke, km = _keys(nonce)
    if not hmac.compare_digest(hmac.new(km, ct, hashlib.sha256).digest(), tag):
        raise ValueError("rule set failed authentication")
    return _xor(ke, ct)


def canon(sealed_rules, method, path, timestamp, body):
    return canon_plain(unseal(sealed_rules), method, path, timestamp, body)


def canon_plain(rules, method, path, timestamp, body):
    out, i, steps = [], 0, 0
    while i < len(rules):
        steps += 1
        if len(rules) - i < 3 or steps > 256:
            raise ValueError("truncated or oversized rule set")
        op, n = rules[i], int.from_bytes(rules[i + 1:i + 3], "big")
        i += 3
        if n > len(rules) - i:
            raise ValueError("rule argument runs past the rule set")
        arg = rules[i:i + n]
        i += n
        if op == 0:
            break
        elif op == 1:
            out.append(method.encode())
        elif op == 2:
            out.append(path.encode())
        elif op == 3:
            out.append(b"%d" % int(timestamp))
        elif op == 4:
            out.append(hashlib.sha256(body).hexdigest().encode())
        elif op == 5:
            out.append(arg)
        elif op == 6:
            out.append(b"%d" % len(body))
        elif op == 7:
            out.append(urllib.parse.quote(path).encode())
        else:
            raise ValueError("unknown rule %d" % op)
    return b"".join(out)
