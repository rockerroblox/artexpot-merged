#!/bin/sh
# Optional: make the listener port invisible to raw-packet port scans (nmap -sS, masscan,
# zmap), while ordinary connect() calls still get through.
#
# How: the SYNs those scanners craft differ from a real TCP stack's. They carry no TCP
# timestamp option (kind 8), or a tiny window. `hpctl scanfilter on` installs two iptables
# rules that drop exactly those SYNs for the listener port, so the port reads as "filtered".
# A full connect scan still completes the handshake, and then gets silence, because the
# listener answers nothing without a keyed hello.
#
# This needs NET_ADMIN in the container. In compose.yml uncomment `cap_add: [NET_ADMIN]`,
# set SHELL_SCANFILTER=on (or run this script once), and restart the listener.
# On a listener that runs directly on a host, run the same hpctl command as root there.
set -eu
exec hpctl scanfilter "${1:-on}"
