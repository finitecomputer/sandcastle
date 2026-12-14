#!/usr/bin/env bash
# The computers' engine on a parent of homes (sandcastle's docs/nitro.md),
# run on the parent by home-upgrade.sh, as the build user (sudo for the
# install):
#
#   parent-engine.sh <sandcastle repo> <sha> <memory_mib_max> <vms_max>
#
# It builds, each kept when its inputs are unchanged: sandcastle at <sha>
# (the engine, the runner, the bridge, and the guest, static), the guest's
# kernel (nitro/guest-kernel.sh) and its nft (nitro/guest-nft.sh); then
# installs them in /opt/sandcastle, with the engine's config and its two
# units (docs/nitro.md, "Restarts"), and restarts the engine only when any
# of them changed. A restart keeps the computers running: the next engine
# adopts them. A change to the guest, its kernel or its nft changes every
# image's PCR0 (home-upgrade.sh measures again).
#
# The engine's computers take exec and connections only over the attested
# session of the home that claims them (`session_required`), and send each
# home's egress to that home's own socket under /run/nitro-home/<name>/
# (`session_egress_allow`, home-confs.sh's HOME_EGRESS_TO).
set -euo pipefail
say() { echo "parent-engine: $*" >&2; }
repo=${1:?usage: parent-engine.sh <repo> <sha> <memory_mib_max> <vms_max>}
sha=${2:?}
mem=${3:?}
vms=${4:?}
[[ "$sha" =~ ^[0-9a-f]{40}$ ]] || { say "$sha: a full commit"; exit 2; }
[[ "$mem" =~ ^[0-9]+$ && "$vms" =~ ^[0-9]+$ ]] || { say "memory_mib_max and vms_max are numbers"; exit 2; }
export PATH=$HOME/.cargo/bin:$PATH
E=$HOME/engine
src=$E/sandcastle
mkdir -p "$E"
if [ ! -d "$src/.git" ]; then git clone -q "$repo" "$src"; fi
git -C "$src" fetch -q origin
git -C "$src" checkout -q --detach "$sha"

say "sandcastle $sha"
( cd "$src" && CARGO_TARGET_DIR=$E/target cargo build -q --release --locked -p sandcastle-engine -p sandcastle-vm \
    && CARGO_TARGET_DIR=$E/target cargo build -q --release --locked -p sandcastle-guest --target aarch64-unknown-linux-musl )

# the kernel and nft builders rebuild every time; each is kept while its
# script is the same (each pins all it builds from)
built() { # <name> <script>: whether <name>'s output came from this script
    [ "$(sha256sum < "$src/nitro/$2")" = "$(cat "$E/$1/script.sha256" 2>/dev/null)" ]
}
if built guest-kernel guest-kernel.sh && [ -s "$E/guest-kernel/out/Image" ]; then
    say "the guest kernel: kept"
else
    say "the guest kernel"
    OUT=$E/guest-kernel bash "$src/nitro/guest-kernel.sh" > "$E/guest-kernel.log" 2>&1 || { tail -n 20 "$E/guest-kernel.log" >&2; exit 1; }
    sha256sum < "$src/nitro/guest-kernel.sh" > "$E/guest-kernel/script.sha256"
fi
if built guest-nft guest-nft.sh && [ -s "$E/guest-nft/out/nft" ]; then
    say "the guest's nft: kept"
else
    say "the guest's nft"
    sudo OUT="$E/guest-nft" bash "$src/nitro/guest-nft.sh" > "$E/guest-nft.log" 2>&1 || { tail -n 20 "$E/guest-nft.log" >&2; exit 1; }
    sudo chown -R "$(id -u):$(id -g)" "$E/guest-nft"
    sha256sum < "$src/nitro/guest-nft.sh" > "$E/guest-nft/script.sha256"
fi

# the install: what changed, and only then a restart
T=$E/target
staged=$(mktemp -d)
trap 'rm -rf "$staged"' EXIT
mkdir -p "$staged/bin" "$staged/lib"
cp "$T/release/sandcastle-engine" "$T/release/sandcastle-vm" "$T/release/sandcastle-bridge" "$staged/bin/"
cp "$T/aarch64-unknown-linux-musl/release/sandcastle-guest" "$staged/bin/"
cp "$(command -v firecracker)" "$staged/lib/firecracker"
cp "$E/guest-kernel/out/Image" "$staged/lib/nitro-kernel"
cp "$E/guest-nft/out/nft" "$staged/lib/nitro-nft"
# the guest's mke2fs is the parent's own (parent-ready.sh), as the homes' is
cp /opt/sandcastle/lib/nitro-mke2fs "$staged/lib/nitro-mke2fs"
python3 -I - "$mem" "$vms" "$(id -u)" "$(id -g)" > "$staged/engine.json" <<'PY'
import json, sys
mem, vms, uid, gid = (int(a) for a in sys.argv[1:5])
print(json.dumps({
    "state_dir": "/var/lib/sandcastle-engine", "lib_dir": "/opt/sandcastle/lib",
    "runner": "/opt/sandcastle/bin/sandcastle-vm", "guest": "/opt/sandcastle/bin/sandcastle-guest",
    "client_uid": uid, "client_gid": gid, "uid_base": 300000, "vms_max": vms, "memory_mib_max": mem, "pull": False,
    "system_libs": ["/usr/lib64", "/usr/lib/ld-linux-aarch64.so.1"],
    "vm_cgroup": "/sys/fs/cgroup/sandcastle.slice/sandcastle-vms.service",
    "nitro": {"session_required": True, "session_egress_allow": ["unix:/run/nitro-home/"]}}, indent=1))
PY
cat > "$staged/sandcastle-vms.service" <<'U'
[Unit]
Description=sandcastle VMs (their cgroup, apart from the engine's)

[Service]
ExecStart=/opt/sandcastle/bin/sandcastle-engine hold
Slice=sandcastle.slice
Delegate=yes
# Its stop ends the keeper alone, never a VM. It is never restarted while
# VMs run: a keeper started again cannot enter a cgroup that hands
# controllers to its VMs.
KillMode=process

[Install]
WantedBy=multi-user.target
U
cat > "$staged/sandcastle-engine.service" <<'U'
[Unit]
Description=sandcastle engine (computers as Nitro Sandboxes)
Wants=sandcastle-vms.service nitro-slots.service network-online.target
After=sandcastle-vms.service nitro-slots.service network-online.target

[Service]
ExecStart=/opt/sandcastle/bin/sandcastle-engine serve --config /etc/sandcastle/engine.json
Slice=sandcastle.slice
LimitNOFILE=524288
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
U
sudo bash -s "$staged" <<'ROOT'
set -euo pipefail
s=$1
changed=0
# /dev/nitro_enclaves in a group of its own, for the jailed VMs' uids
getent group nitro > /dev/null || groupadd --system nitro
rule='KERNEL=="nitro_enclaves", GROUP="nitro", MODE="0660"'
if [ "$(cat /etc/udev/rules.d/90-sandcastle-nitro.rules 2>/dev/null)" != "$rule" ]; then
    echo "$rule" > /etc/udev/rules.d/90-sandcastle-nitro.rules
    udevadm control --reload
fi
chgrp nitro /dev/nitro_enclaves && chmod 0660 /dev/nitro_enclaves
install -d -m 0755 /opt/sandcastle/bin /opt/sandcastle/lib /etc/sandcastle
put() { # <from> <to> <mode>: in place by rename, so a running program keeps its file
    if ! cmp -s "$1" "$2"; then
        # each its own command, so set -e stops at a failed one (a command
        # before && is exempt, and the restart below would mix versions)
        install -m "$3" "$1" "$2.new"
        mv -f "$2.new" "$2"
        echo "parent-engine: $2 changed" >&2
        changed=1
    fi
}
for f in "$s"/bin/*; do put "$f" "/opt/sandcastle/bin/${f##*/}" 0755; done
put "$s/lib/firecracker" /opt/sandcastle/lib/firecracker 0755
for f in nitro-kernel nitro-nft nitro-mke2fs; do put "$s/lib/$f" "/opt/sandcastle/lib/$f" 0644; done
chmod 0755 /opt/sandcastle/lib/nitro-nft /opt/sandcastle/lib/nitro-mke2fs
put "$s/engine.json" /etc/sandcastle/engine.json 0644
units=0
for u in sandcastle-vms sandcastle-engine; do
    if ! cmp -s "$s/$u.service" "/etc/systemd/system/$u.service"; then
        install -m 0644 "$s/$u.service" "/etc/systemd/system/$u.service"
        units=1 changed=1
    fi
done
[ "$units" = 0 ] || systemctl daemon-reload
systemctl enable -q sandcastle-vms sandcastle-engine
systemctl start sandcastle-vms
if [ "$changed" = 1 ] || ! systemctl is-active -q sandcastle-engine; then
    systemctl restart sandcastle-engine
    echo "parent-engine: the engine (re)started" >&2
else
    echo "parent-engine: the engine unchanged" >&2
fi
for _ in $(seq 100); do [ -S /var/lib/sandcastle-engine/engine.sock ] && break; sleep 0.1; done
curl -sSf --unix-socket /var/lib/sandcastle-engine/engine.sock http://engine/v1/health > /dev/null || { echo "parent-engine: the engine does not answer" >&2; journalctl -u sandcastle-engine -n 20 --no-pager -o cat >&2; exit 1; }
ROOT
say "ready"
