#!/bin/sh
# Compile the two abi3 extension modules from source. The flags keep the modules small and free of build paths.
set -e
cd "$(dirname "$0")"
F="-std=gnu11 -O2 -shared -fPIC -fvisibility=hidden -fno-stack-protector -fno-builtin -fno-tree-loop-distribute-patterns
   -fno-asynchronous-unwind-tables -fno-ident -Wall -Wno-unused-function -Wl,--build-id=none -Wl,-z,noexecstack
   -I/usr/local/include/python3.12 -I../../common"
gcc $F -Iout/sig -o out/astersig.abi3.so astersig.c          # out/sig/obf.h and out/vault/obf.h come from mkobf.py
gcc $F -Iout/vault -o out/_vault.abi3.so vault.c
strip --strip-unneeded -R .comment out/astersig.abi3.so out/_vault.abi3.so
ls -l out/*.so
