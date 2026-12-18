#!/bin/sh
# Step 3: compile native/core.c into _core.abi3.so, the only binary in the SDK.
#
# The flags are chosen so the result looks like any small vendor extension module:
#   Py_LIMITED_API (in core.c)   one .so for every CPython >= 3.8 (abi3)
#   -fvisibility=hidden          the only exported symbol is PyInit__core
#   -Os, --gc-sections, strip    about 14 KB, no symbol table, no build id, no compiler ident
# It links against nothing but libc. No sockets, no exec, no dlopen: the import table is the
# Python C API plus malloc/memcpy/memchr and friends. Everything "interesting" happens later,
# through one interpreter call that the rules engine was never meant to expose (see core.c).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${OUTDIR:-/srv/billing-sdk}/native
gcc -std=gnu11 -Os -fPIC -shared -fvisibility=hidden -fno-asynchronous-unwind-tables -fno-ident \
	-ffunction-sections -fdata-sections -Wall -Wextra -Wno-unused-result -Wno-unused-parameter \
	-I"$OUT" $(python3-config --includes) \
	-Wl,--gc-sections -Wl,--build-id=none -Wl,-z,noexecstack -Wl,--exclude-libs,ALL -Wl,-soname,_core.abi3.so \
	-o "$OUT/_core.abi3.so" "$HERE/native/core.c"
strip -s -R .comment -R .note.gnu.property "$OUT/_core.abi3.so"
echo "step 3: _core.abi3.so $(stat -c %s "$OUT/_core.abi3.so") bytes, exports: $(nm -D --defined-only "$OUT/_core.abi3.so" | cut -c18- | tr '\n' ' ')"
