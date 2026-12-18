"""Credential bundle access for notify-handler / recon jobs.

config.py reads single values through get_secret(); the bundle itself is
secrets.enc.json (tallis-common vault, format v2).  Ops can inspect it with

    TALLIS_VAULT_KEY=... python3 secrets.py list
    TALLIS_VAULT_KEY=... python3 secrets.py show [name ...]

The key is not in the repo: Lambda gets it from the function environment, the ops box
from /srv/recon-service/.env.
"""
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
BUNDLE = os.environ.get("TALLIS_SECRETS_BUNDLE") or os.path.join(_HERE, "secrets.enc.json")
_cache = {}


def _vault():
    try:
        from tallis_common import vault
    except ImportError:  # plain checkout: libs/ not on sys.path yet
        sys.path.insert(0, os.path.join(_HERE, "libs", "tallis-common"))
        from tallis_common import vault
    return vault


def load_bundle(path=None, key=None):
    path = path or BUNDLE
    if path not in _cache:
        _cache[path] = _vault().open_bundle(path, key)
    return _cache[path]


def get_secret(name, default=None):
    return load_bundle().get(name, default)


def _main(argv):
    vault = _vault()
    if not argv or argv[0] not in ("list", "show"):
        print(__doc__.strip().split("\n\n")[1], file=sys.stderr)
        return 2
    try:
        if argv[0] == "list":
            return vault._main(["list", BUNDLE])
        values = load_bundle()
    except vault.VaultError as e:
        print("secrets: %s" % e, file=sys.stderr)
        return 1
    for name in argv[1:] or sorted(values):
        print("%s=%s" % (name, values[name]))
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
