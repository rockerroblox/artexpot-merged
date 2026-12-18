#!/bin/sh
# First start: generate this listener's secrets and defaults. Later starts keep them.
#
#   /etc/hp-shell/tls/privkey.pem   P-256 key with a self-signed certificate. No hostname and
#                                   no public CA are involved: the stage pins the public key.
#   /etc/hp-shell/link.token        16 random bytes (hex). A caller must HMAC its hello with
#                                   this key or the listener never sends a single byte.
#   /etc/hp-shell/commands.sh       what every new session is sent (edit with `hpctl cmd set`)
#   /etc/hp-shell/auto.list         peers that get a session. Default: every source.
#   /etc/hp-shell/linger            seconds a session stays open for `hpctl exec` (120)
#
# The two values the stage needs are published to /link (a volume shared with the honeypot
# container): pin.hex (public key) and link.token.
set -eu
C=/etc/hp-shell
mkdir -p $C/tls /var/log/hp-shell /run/hp-shell /link
if [ ! -f $C/tls/privkey.pem ]; then
	openssl ecparam -name prime256v1 -genkey -noout -out $C/tls/privkey.pem
	openssl req -new -x509 -key $C/tls/privkey.pem -days 3650 -subj "/CN=localhost" -out $C/tls/fullchain.pem
fi
[ -f $C/link.token ] || openssl rand -hex 16 > $C/link.token
[ -f $C/commands.sh ] || cp /opt/hp-shell/commands.sh $C/commands.sh
[ -f $C/auto.list ] || printf '0.0.0.0/0\n::/0\n' > $C/auto.list
[ -f $C/linger ] || echo 120 > $C/linger
[ -f $C/scanfilter ] || echo "${SHELL_SCANFILTER:-off}" > $C/scanfilter
# uncompressed P-256 public point (65 bytes, hex): the value the stage pins
openssl ec -in $C/tls/privkey.pem -pubout -outform DER 2>/dev/null | tail -c 65 | od -An -tx1 | tr -d ' \n' > $C/tls/pin.hex
echo >> $C/tls/pin.hex
cp $C/tls/pin.hex /link/pin.hex
cp $C/link.token /link/link.token
chmod 644 /link/pin.hex /link/link.token

chown -R hpshell:hpshell /var/log/hp-shell /run/hp-shell $C/tls
chgrp hpshell $C/link.token && chmod 640 $C/link.token
chmod 600 $C/tls/privkey.pem

# optional: hide the port from raw-packet scanners (needs cap_add: NET_ADMIN)
if [ "$(cat $C/scanfilter)" = on ]; then
	hpctl scanfilter apply || echo "scan filter not applied (add NET_ADMIN to the container)"
fi
echo "pin: $(cat $C/tls/pin.hex)"
exec setpriv --reuid hpshell --regid hpshell --init-groups python3 /opt/hp-shell/hp-shelld.py
