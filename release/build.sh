#!/usr/bin/env bash
# release/build.sh <out-dir> [version]: this checkout's release for this
# machine's Linux architecture (x86_64 or aarch64), built natively: what a
# box installs under /opt/sandcastle (docs/mac.md, steps 5 and 6), in one
# download. The one place the release's pins live;
# .github/workflows/release.yml runs it, and so can any Linux machine of
# the target's architecture.
#
# Writes into <out-dir>, each with its `.sha256` (as `sha256sum -c` reads it):
#   sandcastle-<version>-linux-<arch>.tar.gz, everything the engine needs:
#     bin/  sandcastle-engine, -vm, -node, -placer, -krun-spike (glibc), -guest (static musl)
#     lib/  libkrun.so (LIBKRUN_REV), libkrunfw.so.5 (LIBKRUNFW_REV, its
#           kernel tarball seeded and checked: the Makefile's own download
#           is unchecked)
#     licenses/, SOURCE.md, BUILDINFO, SHA256SUMS
#   libkrunfw-<LIBKRUNFW_VERSION>-source.tar.gz: libkrunfw's complete
#     corresponding source: libkrunfw at LIBKRUNFW_REV (its Makefile, the
#     kernel configs and initrd), the kernel tarball it builds (the
#     libkrun/linux tag, its patches applied), and this script.
# libkrunfw is LGPL-2.1-only around a GPL-2.0-only kernel. The two are one
# work's library and its source: a release that carries the tarball carries
# the source beside it, from the same place (GPL-2.0, section 3), and
# SOURCE.md in the tarball says where. Paul, 2026-12-02: "honor the
# license. after that optimize for simplicity for self-hosters".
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
# sandcastle-guest links the toolchain's own musl statically; its notice
# (MIT) travels with it, so the musl it links must be the one whose notice
# release/licenses holds
MUSL_VERSION=1.2.5
musl_libc=$(rustc "+$RUST_VERSION" --print sysroot)/lib/rustlib/$musl/lib/self-contained/libc.a
# grep reads it all: `grep -q` would stop at the match and `strings`, still
# writing, die of SIGPIPE, which pipefail takes for a failure
strings "$musl_libc" | grep -Fx "$MUSL_VERSION" >/dev/null || { echo "Rust $RUST_VERSION's $musl links a musl other than $MUSL_VERSION: update release/licenses" >&2; exit 1; }

# sandcastle, this checkout
(cd "$root" && cargo build --release --locked -p sandcastle-engine -p sandcastle-vm -p sandcastle-node -p sandcastle-placer -p sandcastle-krun-spike)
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
# Built once per pin, in a clean tree (only the checked kernel tarball is
# kept), into a prefix named by the pin: a work directory reused after a
# pin moves never packs the old library under the new name.
fwprefix=$work/libkrunfw-prefix-$LIBKRUNFW_REV
if [ ! -e "$fwprefix/.built" ]; then
  rm -rf "$fwprefix"
  git -C "$fw" clean -fdxq -e tarballs
  # from inside its directory: libkrunfw's Makefile hands $(MAKEFLAGS) on
  # as words, and `make -C` puts `w` there, which the kernel takes as a target
  (cd "$fw" && make -j"$(nproc)" && make PREFIX="$fwprefix" install)
  touch "$fwprefix/.built"
fi
fwlib=$(find "$fwprefix" -name "libkrunfw.so.$LIBKRUNFW_VERSION" -type f)
[ -n "$fwlib" ] && [ "$(printf '%s\n' "$fwlib" | wc -l)" = 1 ] || { echo "no single libkrunfw.so.$LIBKRUNFW_VERSION in $fwprefix" >&2; exit 1; }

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

# everything the engine needs, in one tarball
s=$work/stage/sandcastle-$version-linux-$arch
src_name=libkrunfw-$LIBKRUNFW_VERSION-source.tar.gz
rm -rf "$s"; mkdir -p "$s/bin" "$s/lib" "$s/licenses"
install -m 0755 "$root"/target/release/{sandcastle-engine,sandcastle-vm,sandcastle-node,sandcastle-placer,sandcastle-krun-spike} "$s/bin/"
install -m 0755 "$root/target/$musl/release/sandcastle-guest" "$s/bin/"
install -m 0755 "$work/libkrun/target/release/libkrun.so" "$s/lib/libkrun.so"
install -m 0755 "$fwlib" "$s/lib/libkrunfw.so.5"
cp "$root/LICENSE" "$s/licenses/sandcastle-MIT"
cp "$work/libkrun/LICENSE" "$s/licenses/libkrun-Apache-2.0"
cp "$fw/LICENSE-LGPL-2.1-only" "$s/licenses/libkrunfw-LGPL-2.1-only"
cp "$fw/LICENSE-GPL-2.0-only" "$s/licenses/libkrunfw-kernel-GPL-2.0-only"
cp "$root/release/licenses/musl-$MUSL_VERSION-COPYRIGHT" "$s/licenses/musl-COPYRIGHT"
cat > "$s/SOURCE.md" <<NOTE
# Source

- **sandcastle** (MIT, licenses/sandcastle-MIT):
  https://github.com/finitecomputer/sandcastle at $(git -C "$root" rev-parse HEAD).
  This tarball was built by its release/build.sh.
- **musl** $MUSL_VERSION (MIT, licenses/musl-COPYRIGHT), linked statically into
  bin/sandcastle-guest from the Rust $RUST_VERSION toolchain's $musl target.
- **libkrun** (Apache-2.0, licenses/libkrun-Apache-2.0), lib/libkrun.so:
  https://github.com/containers/libkrun at $LIBKRUN_REV.
- **libkrunfw** (LGPL-2.1-only, licenses/libkrunfw-LGPL-2.1-only), lib/libkrunfw.so.5,
  which contains a Linux kernel (GPL-2.0-only, licenses/libkrunfw-kernel-GPL-2.0-only).
  Its complete corresponding source is **$src_name**, published beside this
  tarball in the same release: libkrunfw $LIBKRUNFW_VERSION at $LIBKRUNFW_REV (its
  Makefile, kernel configs and initrd), the kernel source it was built from
  ($KERNEL_TARBALL, sha256 $KERNEL_SHA256, the libkrun/linux tag with its
  patches applied), and the script that built it. The same source is at
  https://github.com/libkrun/libkrunfw ($LIBKRUNFW_REV) and
  $KERNEL_URL.
NOTE
{ echo "sandcastle $(git -C "$root" rev-parse HEAD) ($version)"
  echo "libkrun $LIBKRUN_REV (features ffi,blk,net)"
  echo "libkrunfw $LIBKRUNFW_VERSION $LIBKRUNFW_REV, kernel $KERNEL_TARBALL (sha256 $KERNEL_SHA256)"
  echo "needs: glibc >= $(glibc_needed "$s"/bin/sandcastle-{engine,vm,node,placer,krun-spike} "$s/lib/libkrun.so" | sed 's/GLIBC_//')"
  built_on; } > "$s/BUILDINFO"
pack "$s" "sandcastle-$version-linux-$arch.tar.gz"

# libkrunfw's corresponding source (a release publishes the x86_64 build's)
src=$work/stage/libkrunfw-$LIBKRUNFW_VERSION-source
rm -rf "$src"; mkdir -p "$src/tarballs"
# Without qboot/ and initrd/: prebuilt binaries (qboot is GPL) that only
# libkrunfw's SEV and TDX builds bundle; this build doesn't, so they are
# no part of its source, and shipping them would be binaries without theirs.
git -C "$fw" archive --format=tar --prefix="libkrunfw-$LIBKRUNFW_VERSION/" "$LIBKRUNFW_REV" -- . ':(exclude)qboot' ':(exclude)initrd' | gzip -n > "$src/libkrunfw-$LIBKRUNFW_VERSION-$LIBKRUNFW_REV.tar.gz"
cp "$fw/tarballs/$KERNEL_TARBALL" "$src/tarballs/"
cp "$root/release/build.sh" "$src/sandcastle-release-build.sh"
cat > "$src/README" <<NOTE
libkrunfw $LIBKRUNFW_VERSION ($LIBKRUNFW_REV, LGPL-2.1-only) and the Linux kernel
it bundles ($KERNEL_TARBALL, sha256 $KERNEL_SHA256, GPL-2.0-only): the complete
corresponding source of lib/libkrunfw.so.5 in sandcastle's release tarballs.

To build it: unpack libkrunfw, put the kernel tarball in its tarballs/
directory, then run \`make && make PREFIX=<dir> install\`. libkrunfw's qboot/
and initrd/ are left out: only its SEV and TDX builds use them, and this one
is neither.
sandcastle-release-build.sh is the script that did that for the release.
NOTE
pack "$src" "$src_name"
