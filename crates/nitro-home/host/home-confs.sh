#!/usr/bin/env bash
# A home's confs and release on the operator's machine, written again from
# its parent's files (docs/nitro-home.md, "Many homes on one parent"):
#
#   home-confs.sh <name> --parent <dir>
#
# home-create.sh runs it for a new home, and home-upgrade.sh for each home
# before its deploy, so a home made long ago gets what its parent says now.
# From <dir>/homes.json and, for a parent that runs computers, from
# <dir>/computers.json (home-upgrade.sh's: the image a new computer starts
# from, by its content key, and the PCR0 this parent's engine gives each),
# it writes in the home's directory:
#
#  - home.json, the render's conf (its `computers` from computers.json);
#  - launcher.json, the launcher's: with HOME_ENGINE=bridge in the parent's
#    `env`, the parent half of the engine's bridge, and the home's own
#    egress socket (HOME_EGRESS_TO, and the relay into the home's vsock
#    5003 that the front door counts its computers by);
#  - pins, the PCR0s of the computer images the home starts (computers.json's);
#  - parent, the parent's ssh host; secrets/model-keys/<name>, each model key
#    the deploy config's models call with (homes.json's `model_keys`);
#
# and renders the release (`cargo xtask home render`) again when the
# render's conf, or the fragment tree it renders from, changed: a render
# stamps its time, so a new one is a new image and a new PCR0.
set -euo pipefail
umask 077
say() { echo "home-confs: $*" >&2; }
usage="usage: home-confs.sh <name> --parent <dir>"
name=${1:?$usage}
[ "${2:-}" = "--parent" ] || { say "$usage"; exit 2; }
pdir=$(realpath "${3:?$usage}")
H=${NITRO_HOMES:-$HOME/.cache/nitro-real/homes}/$name
P=$pdir/homes.json
K=$pdir/computers.json
[ -s "$H/alloc.json" ] && [ -s "$H/kms/key-id" ] || { say "$name: no home with its place and key (home-create.sh)"; exit 2; }
get() { python3 -I -c 'import json,sys; v=json.load(open(sys.argv[1]))[sys.argv[2]]; print(v if isinstance(v,str) else json.dumps(v))' "$P" "$1"; }
engine=$(python3 -I -c 'import json,sys; print("bridge" if "HOME_ENGINE=bridge" in json.load(open(sys.argv[1]))["env"] else "none")' "$P")
if [ "$engine" = bridge ] && [ ! -s "$K" ]; then
    say "$K: a parent whose homes run computers needs its computers' image and pins (home-upgrade.sh --parent $pdir)"
    exit 2
fi
host=$name.$(get suffix)
# under the parent's deploy lock (home-deploy.sh's), so no deploy of this
# home reads its confs, pins or release while they are written
mkdir -p "$HOME/.cache/nitro-real/locks"
exec 9> "$HOME/.cache/nitro-real/locks/$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["ssh"][1])' "$P").lock"
flock 9 || { say "the parent's lock"; exit 1; }
# the deploy config the models come from, by its whole path: the render
# runs in the fragment tree, and the inputs are hashed here
models_from=$(realpath -e "$(get models_from)")
python3 -I - "$P" "$host" "$H/alloc.json" "$engine" "$K" "$models_from" > "$H/home.json.new" <<'PY'
import json, sys
p, host, a, engine, k, models_from = json.load(open(sys.argv[1])), sys.argv[2], json.load(open(sys.argv[3])), sys.argv[4], sys.argv[5], sys.argv[6]
c = {"platform_host": host, "fragment_suffix": host, "models_from": models_from, "default_plan": p["default_plan"],
     "operators": p["operators"], "inviter": p["inviter"], "proxy_from": a["host_addr"], "certificate": "wildcard"}
if p.get("embedded_by"):
    c["embedded_by"] = p["embedded_by"]
if p.get("models_instead"):
    c["models_instead"] = p["models_instead"]
if engine == "bridge":
    computers = json.load(open(k))
    c["computers"] = {"image": computers["image"], "images": computers["images"]}
print(json.dumps(c, indent=1))
PY
mv "$H/home.json.new" "$H/home.json"
python3 -I - "$P" "$H/alloc.json" "$(cat "$H/kms/key-id")" "$host" "$(get fleet_bucket)" "$name" "$engine" > "$H/launcher.json.new" <<'PY'
import json, sys
p, a = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
key, host, fleet, name, engine = sys.argv[3:8]
s = p["size"]
c = {"dir": "", "vsock_dir": "", "kernel": "", "initrd": "", "image_json": "", "image_config": "", "sealed": "", "data": "", "scratch": "",
     "kms_key": key, "data_gib": s["data_gib"], "scratch_gib": s["scratch_gib"], "vcpus": s["vcpus"], "memory_mib": s["memory_mib"],
     "cpu_overcommit": s["cpu_overcommit"], "cid": a["cid"], "tap": a["tap"], "host_addr": a["host_addr"], "guest_addr": a["guest_addr"],
     "dns": "1.1.1.1", "entrypoint": ["/opt/fragment-home/entry.sh"],
     "env": [f"HOME_BUCKET=s3://{fleet}/{name}", f"HOME_REGION={p['region']}", f"HOME_PLATFORM={host}", f"HOME_SUFFIX={host}"] + p["env"],
     "inbound_tcp": []}
if engine == "bridge":
    # the paths are home-stage.sh's for a named home (/run/nitro-home/<name>)
    # and the engine's own socket: the parent half carries the engine's API
    # and ports from the home's vsock (5000, 5001); the engine sends this
    # home's computers' egress to the home's own socket, which the launcher
    # relays into the home's vsock 5003 (and the engine's config allows:
    # nitro.session_egress_allow)
    run = f"/run/nitro-home/{name}"
    egress = f"{run}/egress.sock"
    c["env"].append(f"HOME_EGRESS_TO=unix:{egress}")
    c["to_guest"] = [{"port": 5003, "socket": egress}]
    c["parent_bridge"] = ["/opt/sandcastle/bin/sandcastle-bridge", "parent", "--vsock", f"{run}/vsock/v.sock",
                          "--engine", "/var/lib/sandcastle-engine/engine.sock"]
print(json.dumps(c, indent=1))
PY
mv "$H/launcher.json.new" "$H/launcher.json"
if [ "$engine" = bridge ]; then
    python3 -I - "$K" > "$H/pins.new" <<'PY'
import json, sys
k = json.load(open(sys.argv[1]))
print("# the PCR0 of each computer image this home starts, one a line (its parent's computers.json)")
for pin in k["pins"]:
    print(f"# {pin['image']}, measured {pin['measured']}")
    print(pin["pcr0"])
PY
    mv "$H/pins.new" "$H/pins"
else
    [ -e "$H/pins" ] || echo "# the computer images this home starts (none yet)" > "$H/pins"
fi
# each by a rename, so a deploy reading them (before its lock) sees all of one
python3 -I -c 'import json,sys; print(*json.load(open(sys.argv[1]))["ssh"])' "$P" > "$H/parent.new"
mv "$H/parent.new" "$H/parent"
echo "$pdir" > "$H/parent-dir.new"
mv "$H/parent-dir.new" "$H/parent-dir"
# the model keys, from the parent's files each time, so a new key is one
# upgrade (each goes into the sealed bundle, never printed): homes.json's
# `model_keys` names a file for each key the deploy config's models call
# with, by that key's name; the render refuses a key it lacks
rm -rf "$H/secrets/model-key" "$H/secrets/model-keys"
mkdir -m 0700 "$H/secrets/model-keys"
python3 -I -c 'import json,sys; [print(n, f, sep="\t") for n, f in json.load(open(sys.argv[1]))["model_keys"].items()]' "$P" |
    while IFS=$'\t' read -r key file; do
        case $key in ''|.*|*/*) say "homes.json model_keys: $key is no key's name"; exit 2 ;; esac
        install -m 0600 "$file" "$H/secrets/model-keys/$key"
    done
tree=$(get fragment_tree)
# what the release is made of: the render's conf, the deploy config its
# models come from and their keys (by their hashes), the tree, committed and not, and its build (`cargo
# xtask build`'s cell/build, by its files' names, sizes and times)
[ -d "$tree/cell/build" ] || { say "$tree: no build (cargo xtask build there first)"; exit 2; }
models_hash=$(sha256sum < "$models_from")
inputs=$( { cat "$H/home.json"; echo "$models_hash"; ( cd "$H/secrets/model-keys" && for k in *; do [ -f "$k" ] && echo "$k $(sha256sum < "$k")"; done ); git -C "$tree" rev-parse HEAD; git -C "$tree" status --porcelain;
    find "$tree/cell/build" -type f -printf '%P %s %T@\n' | sort; } | sha256sum | cut -d' ' -f1)
if [ "$inputs" != "$(cat "$H/out/inputs.sha256" 2>/dev/null)" ] || [ ! -s "$H/out/release/release-id" ]; then
    ( cd "$tree" && cargo xtask home render --conf "$H/home.json" --secrets "$H/secrets" --out "$H/out" ) > "$H/render.log" 2>&1 || { tail -n 20 "$H/render.log" >&2; say "the render"; exit 1; }
    echo "$inputs" > "$H/out/inputs.sha256"
    say "$name: its release rendered"
else
    say "$name: its release unchanged"
fi
