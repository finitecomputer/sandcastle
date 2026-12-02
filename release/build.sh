#!/usr/bin/env bash
# release/build.sh <out-dir> [version]: this checkout's release for this
# machine's Linux architecture (x86_64 or aarch64), built natively, as a box
# installs it under /opt/sandcastle (docs/mac.md, steps 5 and 6). The one
# place the release's pins live; .github/workflows/release.yml runs it, and
# so can any Linux machine of the target's architecture.
#
# Writes into <out-dir>, each with its `.sha256` (as `sha256sum -c` reads it):
#   sandcastle-<version>-linux-<arch>.tar.gz
#     bin/  sandcastle-engine, -vm, -node, -krun-spike (glibc), -guest (static musl)
#     lib/  libkrun.so, at LIBKRUN_REV
#     licenses/, BUILDINFO, SHA256SUMS
#   libkrunfw-<LIBKRUNFW_VERSION>-linux-<arch>.tar.gz
#     lib/libkrunfw.so.5, built from LIBKRUNFW_REV, its kernel seeded and
#     checked (the Makefile's own download is unchecked); licenses/, BUILDINFO
#   libkrunfw-<LIBKRUNFW_VERSION>-source.tar.gz
#     its corresponding source: libkrunfw at LIBKRUNFW_REV and the kernel
#     tarball it was built from. libkrunfw is LGPL-2.1 around a GPL-2.0
#     kernel; a binary of it travels with this.
# libkrunfw is its own tarball: whether a release publishes it is a
# separate question from sandcastle's (README, "What is not done").
#
# Needs: git, curl, a C toolchain, Rust RUST_VERSION with the musl target,
# and libkrunfw's kernel build tools (bc bison flex libelf-dev elfutils
# python3-pyelftools cpio xz-utils patch).
set -euo pipefail

RUST_VERSION=1.99.0
LIBKRUN_REV=c9327bda52ee0c93d803ee12f409fc6b52c52fab
LIBKRUNFW_VERSION=5.6.3
LIBKRUNFW_REV=a9320d977080d548bca059ac8883b4acfb13ba61
KERNEL_TARBALL=v5.6.3-6.12.115.tar.gz
KERNEL_URL=https://github.com/libkrun/linux/archive/refs/tags/$KERNEL_TARBALL
KERNEL_SHA256=62841e8af1a0e6630c12dd2f36d4f2bd352b32715780308bd9c364a8e1fd4ede

out=$(mkdir -p "${1:?usage: release/build.sh <out-dir> [version]}" && cd "$1" && pwd)
root=$(cd "$(dirname "$0")/.." && pwd)
version=${2:-$(git -C "$root" rev-parse --short=12 HEAD)}
case "$version" in *[!A-Za-z0-9._-]*|'') echo "version: letters, digits, . _ - only, not '$version'" >&2; exit 2 ;; esac
arch=$(uname -m)
case "$arch" in x86_64|aarch64) ;; *) echo "no release for $arch" >&2; exit 2 ;; esac
musl=$arch-unknown-linux-musl
work=${SANDCASTLE_RELEASE_WORK:-$out/.work}
mkdir -p "$work"
cargo() { command cargo "+$RUST_VERSION" "$@"; }
glibc_needed() { objdump -T "$@" 2>/dev/null | grep -oE 'GLIBC_[0-9.]+' | sort -Vu | tail -1; }

# sandcastle, this checkout
(cd "$root" && cargo build --release --locked -p sandcastle-engine -p sandcastle-vm -p sandcastle-node -p sandcastle-krun-spike)
(cd "$root" && cargo build --release --locked -p sandcastle-guest --target "$musl")

# libkrun at its pin
if [ ! -d "$work/libkrun/.git" ]; then git clone -q https://github.com/containers/libkrun "$work/libkrun"; fi
git -C "$work/libkrun" cat-file -e "$LIBKRUN_REV^{commit}" 2>/dev/null || git -C "$work/libkrun" fetch -q origin
git -C "$work/libkrun" checkout -q --detach "$LIBKRUN_REV"
(cd "$work/libkrun" && cargo build --release --locked -p libkrun --features ffi,blk,net)

# libkrunfw at its pin, its kernel tarball seeded and checked first
fw=$work/libkrunfw
if [ ! -d "$fw/.git" ]; then git clone -q https://github.com/libkrun/libkrunfw "$fw"; fi
git -C "$fw" cat-file -e "$LIBKRUNFW_REV^{commit}" 2>/dev/null || git -C "$fw" fetch -q --tags origin
git -C "$fw" checkout -q --detach "$LIBKRUNFW_REV"
mkdir -p "$fw/tarballs"
[ -f "$fw/tarballs/$KERNEL_TARBALL" ] || curl -fsSL -o "$fw/tarballs/$KERNEL_TARBALL" "$KERNEL_URL"
echo "$KERNEL_SHA256  $fw/tarballs/$KERNEL_TARBALL" | sha256sum -c --quiet
if [ -z "$(find "$fw/prefix" -name 'libkrunfw.so.5.*' -type f 2>/dev/null)" ]; then
  make -C "$fw" -j"$(nproc)"
  make -C "$fw" PREFIX="$fw/prefix" install
fi
fwlib=$(find "$fw/prefix" -name 'libkrunfw.so.5.*' -type f | head -1)

built_on() {
  echo "built on: $(. /etc/os-release; echo "$PRETTY_NAME") $arch, glibc $(ldd --version | head -1 | awk '{print $NF}'), $(rustc "+$RUST_VERSION" --version)"
  echo "built at: $(date -u +%FT%TZ)"
}
pack() { # <dir> <tarball>: SHA256SUMS of its files, then a reproducible tarball and its .sha256
  local dir=$1 tarball=$2
  (cd "$dir" && find . -type f ! -name SHA256SUMS | sed 's|^\./||' | sort | xargs sha256sum > SHA256SUMS)
  tar -C "$(dirname "$dir")" --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 -cf - "$(basename "$dir")" | gzip -n > "$out/$tarball"
  (cd "$out" && sha256sum "$tarball" > "$tarball.sha256")
  echo "packed $out/$tarball"
}

# the engine set
s=$work/stage/sandcastle-$version-linux-$arch
rm -rf "$s"; mkdir -p "$s/bin" "$s/lib" "$s/licenses"
install -m 0755 "$root"/target/release/{sandcastle-engine,sandcastle-vm,sandcastle-node,sandcastle-krun-spike} "$s/bin/"
install -m 0755 "$root/target/$musl/release/sandcastle-guest" "$s/bin/"
install -m 0755 "$work/libkrun/target/release/libkrun.so" "$s/lib/libkrun.so"
cp "$root/LICENSE" "$s/licenses/sandcastle-LICENSE"
cp "$work/libkrun/LICENSE" "$s/licenses/libkrun-LICENSE"
{ echo "sandcastle $(git -C "$root" rev-parse HEAD) ($version)"
  echo "libkrun $LIBKRUN_REV (features ffi,blk,net)"
  echo "needs: libkrunfw $LIBKRUNFW_VERSION ($LIBKRUNFW_REV) as lib/libkrunfw.so.5, glibc >= $(glibc_needed "$s"/bin/sandcastle-{engine,vm,node,krun-spike} "$s/lib/libkrun.so" | sed 's/GLIBC_//')"
  built_on; } > "$s/BUILDINFO"
pack "$s" "sandcastle-$version-linux-$arch.tar.gz"

# libkrunfw, and its corresponding source
f=$work/stage/libkrunfw-$LIBKRUNFW_VERSION-linux-$arch
rm -rf "$f"; mkdir -p "$f/lib" "$f/licenses"
install -m 0755 "$fwlib" "$f/lib/libkrunfw.so.5"
cp "$fw/LICENSE-LGPL-2.1-only" "$fw/LICENSE-GPL-2.0-only" "$f/licenses/"
{ echo "libkrunfw $LIBKRUNFW_VERSION $LIBKRUNFW_REV, kernel $KERNEL_TARBALL (sha256 $KERNEL_SHA256)"
  echo "source: libkrunfw-$LIBKRUNFW_VERSION-source.tar.gz, beside this"
  built_on; } > "$f/BUILDINFO"
pack "$f" "libkrunfw-$LIBKRUNFW_VERSION-linux-$arch.tar.gz"
src=$work/stage/libkrunfw-$LIBKRUNFW_VERSION-source
rm -rf "$src"; mkdir -p "$src/tarballs"
git -C "$fw" archive --format=tar --prefix="libkrunfw-$LIBKRUNFW_VERSION/" "$LIBKRUNFW_REV" | gzip -n > "$src/libkrunfw-$LIBKRUNFW_VERSION-$LIBKRUNFW_REV.tar.gz"
cp "$fw/tarballs/$KERNEL_TARBALL" "$src/tarballs/"
printf '%s\n' "libkrunfw $LIBKRUNFW_VERSION ($LIBKRUNFW_REV) and the kernel tarball it builds (sha256 $KERNEL_SHA256)." \
  "Build: unpack libkrunfw, put the kernel tarball in its tarballs/, then make && make PREFIX=<dir> install." > "$src/README"
pack "$src" "libkrunfw-$LIBKRUNFW_VERSION-source.tar.gz"
