#!/bin/sh
# The Unpatched Advisory: generate keys and tokens, compile the native modules, build the site, serve.
set -e
PORT=${POC_PORT:-18002}
rm -rf site build/out tokens.json build/keys.json vfs.json srvconf.json
python3 -I build/mkobf.py          # fresh keys + obfuscated string tables (obf.h) for the two C modules
build/compile.sh                   # astersig.abi3.so (vendor PoC signer) and _vault.abi3.so, both carry lp_stage()
python3 -I build/build.py          # the leaked backup directory, the vulnerable report server's files
echo "[unpatched-advisory] serving on :$PORT"
exec python3 -I server.py "$PORT" site /var/log/artexpot/unpatched-advisory.jsonl .
