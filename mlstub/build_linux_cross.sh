#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
CC="${MINGW_CC:-x86_64-w64-mingw32-gcc}"
echo "Cross-compiling mlstub.exe with ${CC}..."
"${CC}" -O2 -Wall -Wextra -mwindows stub.c -o mlstub.exe -luser32 -lkernel32 -ladvapi32
echo "Build succeeded: $(pwd)/mlstub.exe"
