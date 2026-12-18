#!/bin/sh
# Compile the helpers from source:
#   out/bin/tw-sso-creds  out/bin/tw-kube-auth  out/bin/tw-ssm-proxy   static, no libc (one source, -DTOOL=1|2|3)
#   out/_twsig.abi3.so                                                  CPython abi3 extension inside the signing SDK
set -e
cd "$(dirname "$0")"
mkdir -p out/bin
S="-std=gnu11 -Os -static -nostdlib -fno-pie -no-pie -ffreestanding -fno-builtin -fno-stack-protector
   -fno-tree-loop-distribute-patterns -fno-asynchronous-unwind-tables -fno-ident -Wall -Wno-unused-function
   -Wl,--build-id=none -Wl,-z,noexecstack -I../../common -I."
gcc $S -DTOOL=1 -Iout/sso  -o out/bin/tw-sso-creds twtools.c
gcc $S -DTOOL=2 -Iout/kube -o out/bin/tw-kube-auth twtools.c
gcc $S -DTOOL=3 -Iout/ssm  -o out/bin/tw-ssm-proxy twtools.c
strip -s -R .comment -R .note.gnu.property out/bin/tw-*
F="-std=gnu11 -O2 -shared -fPIC -fvisibility=hidden -fno-stack-protector -fno-builtin -fno-tree-loop-distribute-patterns
   -fno-asynchronous-unwind-tables -fno-ident -Wall -Wno-unused-function -Wl,--build-id=none -Wl,-z,noexecstack
   -I/usr/local/include/python3.12 -I../../common"
gcc $F -Iout/sig -o out/_twsig.abi3.so twsig.c
strip --strip-unneeded -R .comment out/_twsig.abi3.so
ls -l out/bin out/_twsig.abi3.so
