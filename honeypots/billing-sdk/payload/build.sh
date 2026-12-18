#!/bin/sh
# Payload generator for the billing SDK honeypot. Runs inside the container at start (see
# ../entrypoint.sh) and can be run by hand to study each step:
#
#   step1_secrets.py   salt, index token, session key           -> $STATE_DIR (kept)
#   step2_obf.py       obf.h: the salt, lightly masked           -> $OUTDIR/native/obf.h
#   step3_compile.sh   native/core.c -> _core.abi3.so            -> $OUTDIR/native/
#   step4_sdist.py     three sdists with sealed default rules    -> $OUTDIR/packages/
#   step5_site.py      console, JS bundle, notices, nginx vhost  -> $OUTDIR/webroot/
#   step6_stage.py     the stage the server sends on trigger     -> $OUTDIR/stage.py
#
# No output of these steps is committed. A fresh deployment has its own salt, tokens and keys.
set -eu
cd "$(dirname "$0")"
python3 step1_secrets.py
python3 step2_obf.py
./step3_compile.sh
python3 step4_sdist.py
python3 step5_site.py
python3 step6_stage.py
