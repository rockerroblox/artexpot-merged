#!/usr/bin/env python3
"""Create (once) ../tokens.json + keys.json for the poc lure; emit out/sig/obf.h and out/vault/obf.h."""
import json
import os
import secrets
import string
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "common"))
from gen_obf import beacon_spec, emit  # noqa: E402

VECTORS = {
    "O_T_POC": "poc-exploit (astersig.abi3.so import: aster_sa_2026_07.py)",
    "O_T_DEC": "src-decrypt-config (tools/decrypt_config.py)",
    "O_T_MAN": "src-manage-dumpsecrets (manage.py)",
    "O_T_MIG": "src-migrate-print-dsn (scripts/migrate.sh)",
    "O_T_OTH": "src-vault-other (_vault.decrypt from another caller)",
}
TOK = os.path.join(HERE, "..", "tokens.json")
KEYS = os.path.join(HERE, "keys.json")


def pw(n):
    a = string.ascii_letters + string.digits
    return "".join(secrets.choice(a) for _ in range(n))


if not os.path.exists(TOK):
    json.dump({secrets.token_hex(6): v for v in VECTORS.values()}, open(TOK, "w"), indent=1)
tokens = json.load(open(TOK))
by_vec = {v: t for t, v in tokens.items()}
if not os.path.exists(KEYS):
    json.dump({
        "vsk": secrets.token_hex(32), "vck": secrets.token_hex(32), "pepper": secrets.token_hex(32),
        "instance_id": "ok-reports-01-7c1e5b0a",
        "config_key": "okr-cfg-" + pw(16),
        "admin_user": "aster_admin", "admin_password": "Ost3rkai-" + pw(8) + "!",
        "db_password": pw(18), "smtp_password": pw(14),
        "svc_user": "svc-reports", "svc_password": pw(16), "svc_token": "ast_" + secrets.token_hex(16),
        "nh_db_password": pw(18), "nh_smtp_password": pw(14),
    }, open(KEYS, "w"), indent=1)
keys = json.load(open(KEYS))

sig = beacon_spec("/api/collect", "aster-cli/5.4.2")
sig.update({"O_T_POC": by_vec[VECTORS["O_T_POC"]], "O_VSK": {"hex": keys["vsk"]}, "O_VCK": {"hex": keys["vck"]},
            "O_LCFG": "aster-config|", "O_LENC": "enc", "O_LMAC": "mac"})
vault = beacon_spec("/api/collect", "python-urllib/3.12")
vault.update({n: by_vec[VECTORS[n]] for n in ("O_T_DEC", "O_T_MAN", "O_T_MIG", "O_T_OTH")})
vault.update({"O_A_DEC": "decrypt_config", "O_A_MAN": "manage", "O_A_MIG": "migrate",
              "O_PEP": {"hex": keys["pepper"]}, "O_LENC": "okenc2/enc", "O_LMAC": "okenc2/mac"})
for d, spec in (("sig", sig), ("vault", vault)):
    os.makedirs(os.path.join(HERE, "out", d), exist_ok=True)
    open(os.path.join(HERE, "out", d, "obf.h"), "w").write(emit(spec))
print("obf headers written;", len(tokens), "tokens")
