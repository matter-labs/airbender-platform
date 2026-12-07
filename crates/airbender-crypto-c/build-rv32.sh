#!/bin/sh
# Builds the RV32 static library, with `c-runtime`, reproducibly: the same commit gives the same
# bytes on any host and in any checkout. FEATURES defaults to 'csr-oracle delegation', the
# configuration of the committed archive; 'delegation' takes no hints, 'csr-oracle' takes hints
# on software arithmetic, '' selects software arithmetic.
#
# The target is the standard riscv32i-unknown-none-elf, whose prebuilt `core` needs no
# build-std; the ISA is RV32I with Zmmul (multiplication only, no M): divisions and remainders
# become compiler-builtins calls, which the archive carries. The prebuilt `core` itself is
# compiled for plain RV32I, so its own multiplications are calls too.
# RUSTFLAGS must reach every crate: lower-atomic only on this one leaves atomic libcalls.
# Fat LTO over one codegen unit halves the archive, which still carries every Rust crate whole,
# and takes a quarter off the linked guest.
#
# Reproducibility follows Airbender's verifier guests (zksync-airbender/tools/reproduce):
#   - the toolchain is pinned (TOOLCHAIN, the stable release of those guests), the same dist
#     build of rustc/LLVM and of the target's `core` on every host; RUSTC_BOOTSTRAP=1 lets it
#     accept the crates' `#![feature]` attributes. The dependencies are those of Cargo.lock;
#   - rustc_wrapper.sh pins cargo's `-C metadata`, so symbol names, and with them the placement
#     of functions and constants, do not depend on the checkout path or the host triple;
#   - the checkout root, the toolchain sysroot, the cargo registry and the cargo git checkouts
#     are remapped to fixed prefixes wherever a path is embedded (panic locations);
#   - one codegen unit and no debug info: nothing depends on how the work is split or on DWARF;
#   - the archive is rewritten with its members under names without cargo's hash of the host
#     and checkout, and without their `.comment` (the compiler's build strings).
#
# The archive is left in the target directory, and the committed configuration is also copied
# to this crate's root, as crates/airbender-crypto-c/libairbender_crypto_c.a: after the script,
# `git status` must show it unchanged for a commit that already has it.
set -eu
crate=$(cd "$(dirname "$0")" && pwd -P)
root=$(cd "$crate/../.." && pwd -P)
cd "$root"

TOOLCHAIN="${TOOLCHAIN:-1.99.1}"
TARGET=riscv32i-unknown-none-elf
COMMITTED_FEATURES='csr-oracle delegation'
FEATURES="${FEATURES-$COMMITTED_FEATURES}"

export RUSTUP_TOOLCHAIN="$TOOLCHAIN"
export RUSTC_BOOTSTRAP=1
if ! rustup target list --toolchain "$TOOLCHAIN" --installed | grep -q "^$TARGET\$"; then
    rustup target add "$TARGET" --toolchain "$TOOLCHAIN"
fi
if ! rustup component list --toolchain "$TOOLCHAIN" --installed | grep -q '^llvm-tools'; then
    rustup component add llvm-tools --toolchain "$TOOLCHAIN"
fi
rustc -V

# Every source is in place before its path is remapped
cargo fetch --locked --target "$TARGET"
sysroot=$(rustc --print sysroot)
host=$(rustc -vV | sed -n 's/^host: //p')
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
remap="--remap-path-prefix=$root=/src --remap-path-prefix=$sysroot=/rustc-sysroot"
# Every registry index directory (the sparse and git protocols name it differently) maps to one
# prefix, and every checkout of a git dependency to the name of its repository
for directory in "$cargo_home"/registry/src/*; do
    [ -d "$directory" ] || continue
    remap="$remap --remap-path-prefix=$directory=/cargo-registry"
done
for directory in "$cargo_home"/git/checkouts/*/*; do
    [ -d "$directory" ] || continue
    repository=$(basename "$(dirname "$directory")")
    remap="$remap --remap-path-prefix=$directory=/cargo-git/${repository%-*}"
done
for path in "$root" "$sysroot" "$cargo_home"; do
    case "$path" in
        *[[:space:]\"]*) echo "ERROR: a path with whitespace or quotes is not supported: $path" >&2; exit 1 ;;
    esac
done

# The flags are the whole configuration: the ones of the environment do not take part
export RUSTFLAGS="-C panic=abort -C target-feature=+zmmul,-unaligned-scalar-mem,+relax -C passes=lower-atomic -C debuginfo=0 $remap"
export RUSTC_WRAPPER="$crate/rustc_wrapper.sh"
export CARGO_PROFILE_RELEASE_LTO=fat
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1
export CARGO_PROFILE_RELEASE_DEBUG=0
export CARGO_INCREMENTAL=0
unset CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_RUSTFLAGS
cargo rustc -p airbender-crypto-c --release --locked --target "$TARGET" --crate-type staticlib \
    --features "c-runtime $FEATURES" "$@"

target_directory=$(cargo metadata --locked --no-deps --format-version 1 \
    | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')
archive="$target_directory/$TARGET/release/libairbender_crypto_c.a"
llvm="$sysroot/lib/rustlib/$host/bin"
# The members of the archive carry cargo's `-C extra-filename` hash (of the host and the
# checkout, like `-C metadata`) in their names, and the compiler's build strings in `.comment`:
# write them again in the same order, with the hash dropped from the names
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT HUP INT TERM
"$llvm/llvm-ar" t "$archive" > "$scratch/members"
if [ -n "$(sort "$scratch/members" | uniq -d)" ]; then
    echo "ERROR: the archive has members of the same name" >&2; exit 1
fi
mkdir "$scratch/in" "$scratch/out"
(cd "$scratch/in" && "$llvm/llvm-ar" x "$archive")
while read -r member; do
    name=$(printf '%s\n' "$member" | sed 's/^\([A-Za-z0-9_]*\)-[0-9a-f]\{16\}\.\(.*\.rcgu\.o\)$/\1.\2/')
    if [ -e "$scratch/out/$name" ]; then
        echo "ERROR: the archive has two members named $name" >&2; exit 1
    fi
    mv "$scratch/in/$member" "$scratch/out/$name"
    printf '%s\n' "$name" >> "$scratch/names"
done < "$scratch/members"
rm -f "$archive"
# deterministic headers (no timestamps, owners or modes of the host), members in order
(cd "$scratch/out" && xargs "$llvm/llvm-ar" rcsD --format=gnu "$archive" < "$scratch/names")
"$llvm/llvm-objcopy" --enable-deterministic-archives -R .comment "$archive"

if [ "$FEATURES" = "$COMMITTED_FEATURES" ]; then
    cp "$archive" "$crate/libairbender_crypto_c.a"
    echo "copied to $crate/libairbender_crypto_c.a"
fi
shasum -a 256 "$archive"
