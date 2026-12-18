#!/bin/sh
# First start: generate every secret (RSA task-signing key, server DH key, random server path), render the loader
# and the implant, then serve. Later starts reuse the state volume, so honeypot payloads built earlier stay valid.
set -e
S=${ARTEXPOT_STATE:-/state}
mkdir -p "$S/c2" "$S/out" "$S/results"
[ -f "$S/keys/c2_priv.pem" ] || c2ctl keygen            # RSA-3072: signs tasks, modulus is baked into the implant
python3 -I /app/c2/mkconf.py                            # c2conf.json from C2_HOST / C2_PORT (+ a random path, kept)
c2ctl init                                              # server state dir + static DH key; stores g^s in c2conf.json
rm -f "$S/out/.ready"
c2ctl render                                            # out/loader.py (= stager.py), out/implant.bin, out/stage1.json
c2ctl push-implant                                      # the server sends exactly these bytes after a handshake
touch "$S/out/.ready"                                   # honeypot containers wait for this before building payloads
echo "session server on :18080 (published as ${C2_HOST}:${C2_PORT}); loader $(wc -c < "$S/out/loader.py") bytes"
exec python3 -I /app/c2/server.py "$S/callbacks.jsonl" 18080 "$S/c2"
