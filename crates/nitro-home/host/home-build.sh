#!/usr/bin/env bash
# Builds every arm64 program of the home's image (docs/nitro-home.md,
# "The image") on the parent, as its build user, each from a pinned source:
#
#   ./home-build.sh <fragment tree> <sandcastle tree>
#
# Out, under $OUT (~/home-build/out): bin/ (celld, the identity door,
# macrofiche and its git, the guest's helpers, OpenBao, Caddy, esbuild),
# the guest kernel and initrd, and build.json naming each input's pin and
# each output's SHA-256. Run after parent-ready.sh. One program at a time:
# the parent's memory outside the sandbox pool is small.
#
# Shell, not Rust, for the reason parent-ready.sh gives: each step is a
# clone, a cargo build or a checked download.
#
# A step whose pin is the last build's (build.json), its outputs there and
# their SHA-256 as recorded, is kept: a parent given another's out/ (a
# new parent, docs/nitro-home.md, "Many homes on one parent") builds only
# what differs. The sandcastle tree's programs are always built (cargo
# keeps what is fresh): they are the tree being deployed.
set -euo pipefail

fragment=$(realpath "$1")
sandcastle=$(realpath "$2")
OUT=${OUT:-$HOME/home-build/out}
SRC=${SRC:-$HOME/home-build/src}
here=$(dirname "$(realpath "$0")")

# The pins. celld: the fork's selfhost line (fragment's docs/self-host.md)
# with drafts merged (branch nitro/m1-home-celld): nitro/preloaded-images
# (a deploy saves no image named by its content key),
# nitro/preserve-admits-resident (a charge sent during a preserve stop is
# delivered), nitro/sealed-bucket (the fleet bucket sealed),
# nitro/sealed-journal-no-hole (a commit whose caller goes away leaves no
# hole in the sealed journal), nitro/sealed-adopt-own-writes (a write or
# delete a stop cut short is adopted, not refused),
# nitro/m1-single-node-cadence (CELLD_FLEET_SAMPLE_MS, which entry.sh sets)
# and nitro/m1-allow-unconfirmed (no answer waits on the cell's request
# count). Keeping the computers across a restart is selfhost's own now
# (CELLD_KEEP_CONTAINERS). macrofiche: its main; fragment: the tree given
# (its sha recorded).
CELLD_REPO=https://github.com/finitecomputer/celld
CELLD_SHA=7a5768baabddf1cc87acb131d2f2fdc1d18c05e4
MACROFICHE_REPO=https://github.com/finitecomputer/macrofiche
MACROFICHE_SHA=b4b4cd7dd282a1d843b05d74bdcc9b14281cda9e
# The home's guest (its initrd's init) and sandcastle-bridge (the home's
# half of the container engine's vsock bridge, built for the image's
# glibc): both from the computers' line at the commit the parent's engine
# runs (nitro/slots-at-boot, on main), so the bridge speaks the engine's
# attested session and egress. The bridge is that line's tip with
# nitro/bridge-sessions-no-intercepts (a home of sessions opens no vsock
# 5002), which changes nothing but the bridge's home half. The guest takes no exec there
# (`sandcastle.agent=none`), runs the image's own start
# (`sandcastle.start=image`), and formats its sealed scratch disk with the
# static mke2fs beside it (the computers' nitro/guest-mke2fs.sh build,
# pinned by its SHA-256).
GUEST_REPO=https://github.com/finitecomputer/sandcastle
GUEST_SHA=8d9637f708a5e0483c86b741a3f915c5bd193c40
MKE2FS=${MKE2FS:-/opt/sandcastle/lib/nitro-mke2fs}
MKE2FS_SHA256=6a7492a974ad2312961a0ce9ed831fcded4593d1570f7277c1c55f11b1db4ea2
BRIDGE_REPO=https://github.com/finitecomputer/sandcastle
BRIDGE_SHA=f77af238035165d973647dde9019871d423fea79
OPENBAO_VERSION=2.7.2
# openbao_2.7.2_linux_arm64.tar.gz in the release's checksums.txt, as
# fragment's crates/devstack/src/openbao_release.rs pins it.
OPENBAO_SHA256=5b97bf816fa820e5e521abec1db19c6161fcca2f666cf4a84e335089c0e83edd
CADDY_VERSION=2.11.9
# caddy_2.11.9_linux_arm64.tar.gz in the release's caddy_2.11.9_checksums.txt
# (SHA-512), read 2026-11-21.
CADDY_SHA512=9e5e76d7888542924de2c25353ae87c5f77e2a22c5b1198633cae13688922282e05383d142599205c88d8d80eee5e967d291214d7abce4835329a191b20dd6e0
ESBUILD_VERSION=0.28.1
# npm's dist.integrity for @esbuild/linux-arm64@0.28.1: the esbuild
# worker-build uses, for `celld deploy`.
ESBUILD_SHA512=yHs+0uc8+nvEAfAfxrWQKK5peSNzBc4PegcMO0EJ2hT71uA7vB8Ihg2e77R2P7SG5uYjPbHlLLmve4LLLRCf0g==

say() { echo "home-build: $*" >&2; }
mkdir -p "$OUT/bin" "$SRC" "$OUT/dl" "$OUT/guest"
# kept <pin name> <pin> <output>...: the last build's pin (`-`: none), and
# its outputs as it recorded them
kept() {
    python3 -I - "$OUT" "$@" <<'PY'
import hashlib, json, os, sys
out, name, want, files = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:]
try:
    b = json.load(open(os.path.join(out, "build.json")))
except (OSError, ValueError):
    sys.exit(1)
if name != "-" and b.get("pins", {}).get(name) != want:
    sys.exit(1)
for f in files:
    if not os.path.exists(f):
        sys.exit(1)
    rel = os.path.relpath(f, out)
    if os.path.isfile(f) and rel in b.get("sha256", {}) and hashlib.sha256(open(f, "rb").read()).hexdigest() != b["sha256"][rel]:
        sys.exit(1)
PY
}
fragment_sha=$(cat "$fragment/.source-sha" 2>/dev/null || git -C "$fragment" rev-parse HEAD)

# fetch URL FILE SHA256: a download, refused unless it hashes as pinned.
fetch() {
    curl -sSfL --max-time 600 -o "$2.part" "$1"
    echo "$3  $2.part" | sha256sum -c --quiet - || { rm -f "$2.part"; say "$1: not the pinned SHA-256"; exit 1; }
    mv "$2.part" "$2"
}

# clone REPO SHA DIR
clone() {
    if [ ! -d "$3/.git" ]; then git clone -q "$1" "$3"; fi
    git -C "$3" fetch -q origin
    git -C "$3" checkout -q --detach "$2"
}

# The kernel builds to the same bytes from the same inputs, so one built
# from this script's lines already is kept.
kout="$HOME/nitro/home-kernel/out"
want=$(sha256sum "$here/kernel.config" | cut -d' ' -f1)
if [ -f "$OUT/Image" ] && grep -q "\"extra_config_sha256\": \"$want\"" "$OUT/kernel.json" 2>/dev/null && kept - - "$OUT/Image"; then
    say "the guest kernel: kept (its lines unchanged)"
else
    if [ -f "$kout/Image" ] && grep -q "\"extra_config_sha256\": \"$want\"" "$kout/kernel.json" 2>/dev/null; then
        say "the guest kernel: kept (its lines unchanged)"
    else
        say "the guest kernel, with the home's lines"
        OUT="$HOME/nitro/home-kernel" EXTRA_CONFIG="$here/kernel.config" "$sandcastle/crates/nitro-spike/host/guest-kernel.sh" > /dev/null
    fi
    cp "$kout/Image" "$OUT/Image"
    cp "$kout/kernel.json" "$OUT/kernel.json"
fi

say "the home's guest $GUEST_SHA (static, the initrd's init, no door) and the home's helpers"
if ! kept guest "$GUEST_SHA" "$OUT/guest/sandcastle-guest"; then
    clone "$GUEST_REPO" "$GUEST_SHA" "$SRC/sandcastle-guest"
    ( cd "$SRC/sandcastle-guest" && cargo build -q --release --locked --target aarch64-unknown-linux-musl -p sandcastle-guest )
    cp "$SRC/sandcastle-guest/target/aarch64-unknown-linux-musl/release/sandcastle-guest" "$OUT/guest/sandcastle-guest"
fi
echo "$MKE2FS_SHA256  $MKE2FS" | sha256sum -c --quiet - || { echo "home-build: $MKE2FS is not the pinned mke2fs" >&2; exit 1; }
( cd "$sandcastle" && cargo build -q --release --locked -p sandcastle-nitro-spike -p sandcastle-nitro-home -p sandcastle-nitro-key )
# a wildcard home's certificate key, request and check (tls.sh): the
# issuer's own half (ACME, the zone's DNS) is never in a home
( cd "$sandcastle" && cargo build -q --release --locked -p sandcastle-nitro-issuer --no-default-features )
"$sandcastle/target/release/sandcastle-nitro-spike" initrd --init "$OUT/guest/sandcastle-guest" --mke2fs "$MKE2FS" --out "$OUT/guest.initrd" > /dev/null
for b in nitro-key nitro-home-guest nitro-issuer; do cp "$sandcastle/target/release/$b" "$OUT/bin/"; done
cp "$sandcastle/target/release/nitro-home" "$OUT/nitro-home"
cp "$sandcastle/target/release/nitro-home-door" "$OUT/nitro-home-door"

say "celld $CELLD_SHA"
if kept celld "$CELLD_SHA" "$OUT/bin/celld" "$OUT/celld-events"; then say "celld: kept"; else
    clone "$CELLD_REPO" "$CELLD_SHA" "$SRC/celld"
    # its V8 is pinned per target: aarch64's by the fork's own config file
    # (its docs/v8.md)
    ( cd "$SRC/celld" && cargo --config .cargo/aarch64-unknown-linux-gnu.toml build -q --release --locked -p celld )
    cp "$SRC/celld/target/release/celld" "$OUT/bin/celld"
    # celld's own event names, from its source at the pin: the only names
    # the home's stats line counts by (console.sh's console_events)
    grep -rhoE 'event = "[a-z0-9_.-]+"' "$SRC/celld/crates" | sed -E 's/^event = "(.*)"$/\1/' | sort -u > "$OUT/celld-events"
    [ -s "$OUT/celld-events" ] || { say "celld's source names no event"; exit 1; }
fi

say "macrofiche $MACROFICHE_SHA and its git"
if kept macrofiche "$MACROFICHE_SHA" "$OUT/bin/macrofiche" "$OUT/git"; then say "macrofiche: kept"; else
    clone "$MACROFICHE_REPO" "$MACROFICHE_SHA" "$SRC/macrofiche"
    ( cd "$SRC/macrofiche" && cargo xtask engine > /dev/null && cargo build -q --release --locked -p macrofiche )
    cp "$SRC/macrofiche/target/release/macrofiche" "$OUT/bin/macrofiche"
    rm -rf "$OUT/git" && cp -a "$SRC/macrofiche/target/engine/git-2.55.0" "$OUT/git"
fi

say "sandcastle-bridge $BRIDGE_SHA"
if kept bridge "$BRIDGE_SHA" "$OUT/bin/sandcastle-bridge"; then say "sandcastle-bridge: kept"; else
    clone "$BRIDGE_REPO" "$BRIDGE_SHA" "$SRC/sandcastle-bridge"
    ( cd "$SRC/sandcastle-bridge" && cargo build -q --release --locked -p sandcastle-engine --bin sandcastle-bridge )
    cp "$SRC/sandcastle-bridge/target/release/sandcastle-bridge" "$OUT/bin/sandcastle-bridge"
fi

say "the identity door, from fragment's tree"
if kept fragment "$fragment_sha" "$OUT/bin/fragment-identity-door"; then say "the identity door: kept"; else
    ( cd "$fragment" && cargo build -q --release --locked -p fragment-identity-door )
    cp "$fragment/target/release/fragment-identity-door" "$OUT/bin/fragment-identity-door"
fi

say "OpenBao $OPENBAO_VERSION, Caddy $CADDY_VERSION, esbuild $ESBUILD_VERSION"
if ! kept openbao "$OPENBAO_VERSION" "$OUT/bin/bao"; then
    fetch "https://github.com/openbao/openbao/releases/download/v$OPENBAO_VERSION/openbao_${OPENBAO_VERSION}_linux_arm64.tar.gz" "$OUT/dl/openbao.tgz" "$OPENBAO_SHA256"
    tar -xzf "$OUT/dl/openbao.tgz" -C "$OUT/bin" bao
fi
if ! kept caddy "$CADDY_VERSION" "$OUT/bin/caddy"; then
    curl -sSfL --max-time 600 -o "$OUT/dl/caddy.tgz.part" "https://github.com/caddyserver/caddy/releases/download/v$CADDY_VERSION/caddy_${CADDY_VERSION}_linux_arm64.tar.gz"
    echo "$CADDY_SHA512  $OUT/dl/caddy.tgz.part" | sha512sum -c --quiet - || { say "caddy: not the pinned SHA-512"; exit 1; }
    mv "$OUT/dl/caddy.tgz.part" "$OUT/dl/caddy.tgz"
    tar -xzf "$OUT/dl/caddy.tgz" -C "$OUT/bin" caddy
fi
rm -f "$OUT/bin/tailscale" "$OUT/bin/tailscaled"
if ! kept esbuild "$ESBUILD_VERSION" "$OUT/bin/esbuild"; then
    curl -sSfL --max-time 300 -o "$OUT/dl/esbuild.tgz" "https://registry.npmjs.org/@esbuild/linux-arm64/-/linux-arm64-$ESBUILD_VERSION.tgz"
    got=$(openssl dgst -sha512 -binary "$OUT/dl/esbuild.tgz" | base64 -w0)
    [ "sha512-$got" = "sha512-$ESBUILD_SHA512" ] || { say "esbuild: not the pinned SHA-512"; exit 1; }
    tar -xzf "$OUT/dl/esbuild.tgz" -C "$OUT/bin" --strip-components=2 package/bin/esbuild
fi

sandcastle_sha=$(git -C "$sandcastle" rev-parse HEAD 2>/dev/null || echo unknown)
python3 -I - "$OUT" "$CELLD_SHA" "$MACROFICHE_SHA" "$fragment_sha" "$sandcastle_sha" "$OPENBAO_VERSION" "$CADDY_VERSION" "$ESBUILD_VERSION" "$GUEST_SHA" "$BRIDGE_SHA" "$MKE2FS_SHA256" > "$OUT/build.json.new" <<'PY'
import hashlib, json, os, sys
out, celld, macrofiche, fragment, sandcastle, bao, ts, esb, guest, bridge, mke2fs = sys.argv[1:12]
def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()
files = {}
for name in sorted(os.listdir(os.path.join(out, "bin"))):
    files["bin/" + name] = sha(os.path.join(out, "bin", name))
for name in ("Image", "guest.initrd", "nitro-home", "nitro-home-door", "guest/sandcastle-guest", "celld-events"):
    files[name] = sha(os.path.join(out, name))
print(json.dumps({"pins": {"celld": celld, "macrofiche": macrofiche, "fragment": fragment, "sandcastle": sandcastle, "openbao": bao, "caddy": ts, "esbuild": esb, "guest": guest, "bridge": bridge, "mke2fs_sha256": mke2fs, "git": "2.55.0 (macrofiche's xtask engine)"}, "kernel": json.load(open(os.path.join(out, "kernel.json"))), "sha256": files}, indent=1))
PY
mv "$OUT/build.json.new" "$OUT/build.json"
say "done: $OUT/build.json"
