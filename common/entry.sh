#!/bin/sh
# entry.sh <honeypot directory>: wait until the session server has rendered the loader, then build and serve.
set -e
echo "[$1] waiting for the loader from the session server"
while [ ! -f /hp/c2/out/.ready ]; do sleep 1; done
cd "/hp/$1"
exec ./run.sh
