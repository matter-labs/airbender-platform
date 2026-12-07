#!/bin/sh
set -eu
cd "$(dirname "$0")/../../.."
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT HUP INT TERM
cargo rustc -p airbender-crypto-c --release --crate-type staticlib -- --print native-static-libs 2>"$scratch/link.log" || { cat "$scratch/link.log"; exit 1; }
native_libs=$(sed -n 's/.*native-static-libs: //p' "$scratch/link.log" | tail -n 1)
test -n "$native_libs" || { cat "$scratch/link.log"; echo 'No native link flags returned'; exit 1; }
archive="${CARGO_TARGET_DIR:-target}/release/libairbender_crypto_c.a"
for language in c c++; do
    if test "$language" = c; then compiler=${CC:-cc}; standard=c11; else compiler=${CXX:-c++}; standard=c++11; fi
    # $native_libs is split on purpose
    $compiler -x "$language" -std="$standard" -Wall -Wextra -Werror -Wno-missing-field-initializers -Wno-missing-braces \
        -Icrates/airbender-crypto-c/include -c crates/airbender-crypto-c/tests/abi.c -o "$scratch/abi.o"
    $compiler "$scratch/abi.o" "$archive" $native_libs -o "$scratch/abi"
    "$scratch/abi"
    if (ulimit -c 0; "$scratch/abi" --null) >"$scratch/panic.log" 2>&1; then
        echo 'Null pointer contract did not abort'; exit 1
    fi
    if (ulimit -c 0; "$scratch/abi" --overlap) >"$scratch/panic.log" 2>&1 \
        || ! grep -q 'the hasher state overlaps another operand' "$scratch/panic.log"; then
        cat "$scratch/panic.log"; echo 'Hasher state overlap did not abort on its check'; exit 1
    fi
    echo "$standard ABI, null-pointer and overlap aborts passed"
done
# The inline delegation (explicit register operands) must compile as C11 and C++17 for RV32
for standard in c11 c++17; do
    if test "$standard" = c11; then language=c; else language=c++; fi
    ${RV32_CC:-clang} -x "$language" --target=riscv32-none-elf -ffreestanding -std=$standard -Wall -Wextra -Werror -DLAYOUT_ONLY \
        -Icrates/airbender-crypto-c/include -fsyntax-only crates/airbender-crypto-c/tests/abi.c
done
echo 'RV32 C struct layouts and inline delegation passed'
