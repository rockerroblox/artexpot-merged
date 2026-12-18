id; whoami; hostname; uname -a; pwd; head -3 /etc/os-release
cat /etc/machine-id 2>/dev/null; cat /proc/sys/kernel/random/boot_id; date -u; hostname -I 2>/dev/null
ps -ef 2>/dev/null || ps 2>/dev/null
p=$$; while [ -n "$p" ] && [ "$p" -ge 1 ] 2>/dev/null; do printf '%s: ' "$p"; tr '\0' ' ' </proc/$p/cmdline; echo; [ "$p" -le 1 ] && break; p=$(sed -n 's/^PPid:[[:space:]]*//p' /proc/$p/status 2>/dev/null); done
